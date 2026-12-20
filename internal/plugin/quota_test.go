package plugin

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func quotaTestHost() hostCall {
	return func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"email":"sample@example.org","account_id":"synthetic-account-id","access_token":"synthetic-access","id_token":"synthetic-id"}}`), nil
		default:
			return nil, errors.New("unexpected host call: " + method)
		}
	}
}

func TestQueryAccountQuota(t *testing.T) {
	setup(t)
	host = quotaTestHost()
	usage := map[string]any{
		"plan_type": "plus",
		"rate_limit": map[string]any{
			"allowed": true, "limit_reached": false,
			"primary_window":   map[string]any{"used_percent": 20, "limit_window_seconds": 18000, "reset_at": 1893456000},
			"secondary_window": map[string]any{"used_percent": 35, "limit_window_seconds": 604800, "reset_after_seconds": 1000},
		},
		"credits":                  map[string]any{"balance": "12.5", "unlimited": false},
		"rate_limit_reset_credits": map[string]any{"available_count": 2, "applicable_available_count": 1},
	}
	usageBytes, _ := json.Marshal(usage)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v8/management/requests/api-call" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("unexpected quota request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body struct {
			AuthIndex string            `json:"auth_index"`
			Method    string            `json:"method"`
			URL       string            `json:"url"`
			Header    map[string]string `json:"header"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.AuthIndex != "1" || body.Method != http.MethodGet ||
			body.Header["Authorization"] != "Bearer $TOKEN$" || body.Header["Chatgpt-Account-Id"] != "synthetic-account-id" ||
			body.Header["User-Agent"] != codexQuotaUserAgent {
			t.Fatalf("unexpected quota api-call body: %+v", body)
		}
		switch {
		case body.URL == codexUsageURL:
			json.NewEncoder(w).Encode(map[string]any{"status_code": 200, "body": string(usageBytes)})
		case strings.HasPrefix(body.URL, codexSubscriptionsURL+"?account_id="):
			json.NewEncoder(w).Encode(map[string]any{"status_code": 200, "body": `{"active_until":1893456000}`})
		default:
			t.Errorf("unexpected quota upstream URL %s", body.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])

	response := queryAccountQuota(managementRequest{Body: []byte(`{"id":"file-a"}`)})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("quota response: %d %s", response.StatusCode, response.Body)
	}
	var result quotaResult
	if json.Unmarshal(response.Body, &result) != nil || result.PlanType != "plus" || len(result.Windows) != 2 ||
		result.CreditBalance != "12.5" || result.ResetCreditsAvailable == nil || *result.ResetCreditsAvailable != 2 {
		t.Fatalf("unexpected quota result: %s", response.Body)
	}
	if result.Windows[0].RemainingPercent == nil || *result.Windows[0].RemainingPercent != 80 ||
		result.Windows[1].RemainingPercent == nil || *result.Windows[1].RemainingPercent != 65 ||
		result.Windows[0].Label != "5 小时限额" || result.Windows[1].Label != "周限额" {
		t.Fatalf("unexpected quota windows: %+v", result.Windows)
	}
	if result.SubscriptionActiveUntil == nil || result.SubscriptionActiveUntil.Unix() != 1893456000 {
		t.Fatalf("missing subscription expiry: %+v", result.SubscriptionActiveUntil)
	}
}

func TestQuotaErrorRedactsUpstreamBody(t *testing.T) {
	setup(t)
	host = quotaTestHost()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		json.NewEncoder(w).Encode(map[string]any{
			"status_code": 401,
			"body":        `{"error":{"message":"synthetic-provider-secret","code":"invalid_token"}}`,
		})
	}))
	defer server.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])
	response := queryAccountQuota(managementRequest{Body: []byte(`{"id":"file-a"}`)})
	if response.StatusCode != http.StatusBadGateway || !strings.Contains(string(response.Body), "需要重新登录") {
		t.Fatalf("unexpected quota auth error: %d %s", response.StatusCode, response.Body)
	}
	if strings.Contains(string(response.Body), "synthetic-provider-secret") {
		t.Fatal("quota error leaked provider body")
	}
}
