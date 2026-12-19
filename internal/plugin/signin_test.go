package plugin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRefreshSignInState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v8/management/credentials" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected status request %s %s", r.Method, r.URL.Path)
		}
		io.WriteString(w, `{"files":[{"id":"a","name":"a.json","requires_sign_in":true},{"id":"b","name":"b.json","requires_sign_in":false},{"name":"c.json","requires_sign_in":true}]}`)
	}))
	defer srv.Close()
	t.Setenv("BETTER_CPA_KEY_FILE", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "test-key")
	t.Setenv("BETTER_CPA_PORT", strings.Split(srv.URL, ":")[2])
	accounts := []credential{
		{ID: "a", Name: "a.json"},
		{ID: "b", Name: "b.json"},
		{ID: "renamed", Name: "c.json"},
		{ID: "missing", Name: "missing.json"},
	}
	refreshSignInState(accounts)
	if !accounts[0].RequiresSignIn || accounts[1].RequiresSignIn || !accounts[2].RequiresSignIn || accounts[3].RequiresSignIn {
		t.Fatalf("requires_sign_in not merged by id/name: %+v", accounts)
	}
}

func TestViewExposesSignInRequirement(t *testing.T) {
	setup(t)
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"email":"sample@example.org","access_token":"synthetic-token"}}`), nil
		default:
			return nil, io.EOF
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v8/management/credentials" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		io.WriteString(w, `{"files":[{"id":"file-a","name":"file-a","requires_sign_in":true}]}`)
	}))
	defer srv.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(srv.URL, ":")[2])
	response := view(managementRequest{})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("view status = %d: %s", response.StatusCode, response.Body)
	}
	var parsed struct {
		Accounts []struct {
			Bound          bool `json:"bound"`
			RequiresSignIn bool `json:"requires_sign_in"`
		} `json:"accounts"`
	}
	if json.Unmarshal(response.Body, &parsed) != nil || len(parsed.Accounts) != 1 || !parsed.Accounts[0].RequiresSignIn || parsed.Accounts[0].Bound {
		t.Fatalf("unexpected projection: %s", response.Body)
	}
}
