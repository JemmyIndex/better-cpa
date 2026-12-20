package plugin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSetAccountStatusSingleAccount(t *testing.T) {
	setup(t)
	var disabled atomic.Bool
	var patches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing CPA management authorization")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v0/management/plugins":
			io.WriteString(w, `{"plugins":[{"id":"better-cpa","registered":true}]}`)
		case "/v0/management/auth-files/status":
			var body struct {
				Name     string `json:"name"`
				Index    string `json:"auth_index"`
				Disabled bool   `json:"disabled"`
			}
			if r.Method != http.MethodPatch || json.NewDecoder(r.Body).Decode(&body) != nil ||
				body.Name != "file-a" || body.Index != "1" {
				t.Error("unexpected status patch")
			}
			patches.Add(1)
			disabled.Store(body.Disabled)
			json.NewEncoder(w).Encode(map[string]bool{"disabled": body.Disabled})
		default:
			t.Errorf("unexpected CPA request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org","disabled":` + map[bool]string{true: "true", false: "false"}[disabled.Load()] + `}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"email":"sample@example.org","access_token":"synthetic-token"}}`), nil
		default:
			return nil, errors.New("unexpected host call: " + method)
		}
	}

	response := setAccountStatus(managementRequest{Body: []byte(`{"id":"file-a","disabled":true}`)})
	var result struct {
		Changed  bool `json:"changed"`
		Disabled bool `json:"disabled"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(response.Body, &result) != nil || !result.Changed || !result.Disabled || patches.Load() != 1 {
		t.Fatalf("disable response: %d %s patches=%d", response.StatusCode, response.Body, patches.Load())
	}
	response = setAccountStatus(managementRequest{Body: []byte(`{"id":"file-a","disabled":true}`)})
	if response.StatusCode != http.StatusOK || json.Unmarshal(response.Body, &result) != nil || result.Changed || !result.Disabled || patches.Load() != 1 {
		t.Fatalf("idempotent disable response: %d %s patches=%d", response.StatusCode, response.Body, patches.Load())
	}
	response = setAccountStatus(managementRequest{Body: []byte(`{"id":"file-a","disabled":false}`)})
	if response.StatusCode != http.StatusOK || json.Unmarshal(response.Body, &result) != nil || !result.Changed || result.Disabled || patches.Load() != 2 {
		t.Fatalf("enable response: %d %s patches=%d", response.StatusCode, response.Body, patches.Load())
	}
	if response := setAccountStatus(managementRequest{Body: []byte(`{"id":"file-a"}`)}); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing desired status accepted: %d %s", response.StatusCode, response.Body)
	}
}

func TestSetAccountStatusRejectsDuringInspection(t *testing.T) {
	setup(t)
	mu.Lock()
	stop = func() {}
	mu.Unlock()
	defer func() {
		mu.Lock()
		stop = nil
		mu.Unlock()
	}()
	response := setAccountStatus(managementRequest{Body: []byte(`{"id":"file-a","disabled":true}`)})
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("status changed during inspection: %d %s", response.StatusCode, response.Body)
	}
}
