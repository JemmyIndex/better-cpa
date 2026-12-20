package plugin

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"better-cpa/internal/credentials"
)

func syntheticJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".synthetic-signature"
}

func TestTokenClaimsAndImportedCredentialExtraction(t *testing.T) {
	idToken := syntheticJWT(t, map[string]any{
		"email": "OAuth@example.org",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "synthetic-account-id",
			"chatgpt_plan_type":  "plus",
		},
	})
	email, accountID, planType := tokenClaims(idToken)
	if email != "oauth@example.org" || accountID != "synthetic-account-id" || planType != "plus" {
		t.Fatalf("unexpected JWT identity: %q %q %q", email, accountID, planType)
	}
	raw := func(value any) json.RawMessage {
		data, _ := json.Marshal(value)
		return data
	}
	record := credentials.Record{Data: map[string]json.RawMessage{
		"type":          raw("codex"),
		"id_token":      raw(idToken),
		"access_token":  raw("synthetic-access"),
		"refresh_token": raw("synthetic-refresh"),
	}}
	imported, ok := importedCredential(record)
	if !ok || imported.Email != "oauth@example.org" || imported.AccountID != "synthetic-account-id" ||
		imported.PlanType != "plus" || imported.RefreshToken != "synthetic-refresh" {
		t.Fatalf("unexpected imported credential: %+v %v", imported, ok)
	}
}

func TestSelectOAuthRefreshTokenUsesNewerSavedCopy(t *testing.T) {
	current := map[string]any{
		"refresh_token": "synthetic-cpa-older",
		"last_refresh":  "2026-12-18T00:00:00Z",
	}
	saved := accountCredential{
		RefreshToken: "synthetic-plugin-newer",
		LastRefresh:  "2026-12-19T00:00:00Z",
	}
	if got := selectOAuthRefreshToken(saved, current); got != "synthetic-plugin-newer" {
		t.Fatalf("newer saved token was not preferred: %q", got)
	}
	saved.LastRefresh = "2026-12-17T00:00:00Z"
	if got := selectOAuthRefreshToken(saved, current); got != "synthetic-cpa-older" {
		t.Fatalf("newer CPA token was not preferred: %q", got)
	}
}
