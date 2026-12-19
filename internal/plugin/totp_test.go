package plugin

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPNormalizationAndRFC6238(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	normalized, err := normalizeTOTPSecret("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====")
	if err != nil || normalized != secret {
		t.Fatalf("normalize: %q %v", normalized, err)
	}
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range cases {
		got, err := totpCode(secret, time.Unix(tc.unix, 0).UTC())
		if err != nil || got != tc.want {
			t.Fatalf("time %d: got %q err %v, want %q", tc.unix, got, err, tc.want)
		}
	}
}

func TestTOTPInvalidInputDoesNotEchoSecret(t *testing.T) {
	bad := "NOT-BASE32-SECRET-1234"
	if _, err := normalizeTOTPSecret(bad); err == nil {
		t.Fatal("invalid secret accepted")
	} else if strings.Contains(err.Error(), bad) {
		t.Fatal("error echoed secret")
	}
	if _, err := totpCode("ABC", time.Now()); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestFreshTOTPWindowWaitsNearBoundary(t *testing.T) {
	now := func() time.Time { return time.Unix(29, 0).UTC() }
	done := make(chan struct{})
	got, err := waitForFreshTOTPWindow(done, now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Unix() != 29 {
		t.Fatalf("unexpected clock read %d", got.Unix())
	}
	// Near a boundary the helper waits; a cancelled context must return promptly.
	cancelled := make(chan struct{})
	close(cancelled)
	if _, err := waitForFreshTOTPWindow(cancelled, now); err == nil {
		t.Fatal("cancelled wait succeeded")
	}
}
