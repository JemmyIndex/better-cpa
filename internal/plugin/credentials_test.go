package plugin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCredentialEncryptionRoundTripAndAAD(t *testing.T) {
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "synthetic-management-key-for-tests")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "")
	plain := accountCredential{Email: "sample@example.org", Password: "synthetic-password-42", TwoFA: "jbsw y3dp ehpk 3pxp"}
	blob, err := sealCredential("file-a", "sample@example.org", plain)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(blob)
	if strings.Contains(string(raw), plain.Password) || strings.Contains(strings.ToLower(string(raw)), "jbsw") {
		t.Fatal("encrypted blob leaked plaintext")
	}
	opened, err := openCredential("file-a", "SAMPLE@example.org", blob)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Password != plain.Password || opened.TwoFA != "JBSWY3DPEHPK3PXP" || opened.Email != "sample@example.org" {
		t.Fatalf("round trip mismatch: %+v", opened)
	}
	if _, err := openCredential("file-b", "sample@example.org", blob); err == nil {
		t.Fatal("ciphertext accepted for another auth file")
	}
	if _, err := openCredential("file-a", "other@example.org", blob); err == nil {
		t.Fatal("ciphertext accepted for another email")
	}
	blob.Ciphertext = "AAAA" + blob.Ciphertext[4:]
	if _, err := openCredential("file-a", "sample@example.org", blob); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestCredentialKeySourcesAndRotation(t *testing.T) {
	t.Setenv("BETTER_CPA_KEY_FILE", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "synthetic-management-key")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", "")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "")
	derived, err := credentialKey()
	if err != nil || len(derived) != 32 {
		t.Fatalf("derived key: %v %d", err, len(derived))
	}
	blob, err := sealCredential("file-a", "sample@example.org", accountCredential{Email: "sample@example.org", Password: "synthetic-password", TwoFA: "JBSWY3DPEHPK3PXP"})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if _, err := openCredential("file-a", "sample@example.org", blob); err == nil {
		t.Fatal("credential decrypted after key rotation")
	}
}

func TestCredentialKeyFileAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/credential.key"
	if err := os.WriteFile(path, []byte("dedicated-test-key"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", path)
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "")
	key, err := credentialKey()
	if err != nil || len(key) != 32 {
		t.Fatalf("key file: %v %d", err, len(key))
	}
	if _, err := sealCredential("file-a", "sample@example.org", accountCredential{Email: "sample@example.org", Password: "", TwoFA: "JBSWY3DPEHPK3PXP"}); err == nil {
		t.Fatal("empty password accepted")
	}
	if _, err := sealCredential("file-a", "sample@example.org", accountCredential{Email: "sample@example.org", Password: "synthetic", TwoFA: "not base32"}); err == nil {
		t.Fatal("invalid TOTP accepted")
	}
}

func TestOAuthCredentialEncryptionRoundTrip(t *testing.T) {
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "dedicated-oauth-test-key")
	plain := accountCredential{
		Email:        "oauth@example.org",
		RefreshToken: "synthetic-refresh-token",
		AccessToken:  "synthetic-access-token",
		IDToken:      "synthetic-id-token",
		AccountID:    "synthetic-account-id",
		LastRefresh:  "2026-12-19T00:00:00Z",
		Expired:      "2026-12-19T01:00:00Z",
		PlanType:     "plus",
	}
	blob, err := sealCredential("file-oauth", "OAUTH@example.org", plain)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(blob)
	for _, secret := range []string{plain.RefreshToken, plain.AccessToken, plain.IDToken} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("encrypted OAuth blob leaked plaintext")
		}
	}
	opened, err := openCredential("file-oauth", "oauth@example.org", blob)
	if err != nil {
		t.Fatal(err)
	}
	if opened.RefreshToken != plain.RefreshToken || opened.AccessToken != plain.AccessToken || opened.IDToken != plain.IDToken ||
		opened.AccountID != plain.AccountID || opened.PlanType != plain.PlanType || opened.Password != "" || opened.TwoFA != "" {
		t.Fatalf("unexpected OAuth round trip: %+v", opened)
	}
	if _, err := openCredential("other-file", "oauth@example.org", blob); err == nil {
		t.Fatal("OAuth blob accepted for another auth id")
	}
}
