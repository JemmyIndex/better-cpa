package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type openAIMock struct {
	t          *testing.T
	email      string
	password   string
	twofa      string
	state      string
	code       string
	clientID   string
	manualOTP  bool
	blockLogin chan struct{}
	entered    chan struct{}
	enteredOne sync.Once
}

func (m *openAIMock) response(r *http.Request, status int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	if body != "" {
		h.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func (m *openAIMock) RoundTrip(r *http.Request) (*http.Response, error) {
	switch r.URL.Host {
	case "sentinel.openai.com":
		if r.Method == http.MethodGet && r.URL.Path == "/backend-api/sentinel/frame.html" {
			return m.response(r, 200, "<html>frame</html>", nil), nil
		}
		if r.Method == http.MethodPost && r.URL.Path == "/backend-api/sentinel/req" {
			var body struct {
				P    string `json:"p"`
				ID   string `json:"id"`
				Flow string `json:"flow"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.P == "" || body.ID == "" || body.Flow == "" {
				m.t.Error("bad sentinel request")
			}
			payload, _ := json.Marshal(map[string]any{
				"token":       "challenge-" + body.Flow,
				"proofofwork": map[string]any{"required": true, "seed": "synthetic-seed", "difficulty": "0"},
				"turnstile":   map[string]any{"required": false},
				"so":          map[string]any{"required": false},
			})
			return m.response(r, 200, string(payload), nil), nil
		}
	case "auth.openai.com":
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/oauth/authorize":
			return m.response(r, 302, "", map[string]string{"Location": "/log-in"}), nil
		case r.Method == http.MethodGet && r.URL.Path == "/log-in":
			if m.entered != nil {
				m.enteredOne.Do(func() { close(m.entered) })
				if m.blockLogin != nil {
					select {
					case <-m.blockLogin:
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				}
			}
			workspace := base64.RawURLEncoding.EncodeToString([]byte(`{"workspaces":[{"id":"workspace-1"}]}`)) + ".signature"
			return m.response(r, 200, "<html>login</html>", map[string]string{
				"Set-Cookie": "oai-client-auth-session=" + workspace + "; Path=/; Domain=auth.openai.com; Secure; HttpOnly",
			}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/accounts/authorize/continue":
			var body struct {
				Username struct {
					Kind  string `json:"kind"`
					Value string `json:"value"`
				} `json:"username"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Username.Kind != "email" || body.Username.Value != m.email {
				m.t.Error("wrong email payload")
			}
			m.checkSentinel(r, "authorize_continue")
			if m.manualOTP {
				return m.response(r, 200, `{"page":{"type":"email_verification"},"continue_url":"/email-verification"}`, nil), nil
			}
			return m.response(r, 200, `{"page":{"type":"login_password"},"continue_url":"/log-in/password"}`, nil), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/accounts/password/verify":
			var body struct {
				Password string `json:"password"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Password != m.password {
				m.t.Error("wrong password payload")
			}
			m.checkSentinel(r, "password_verify")
			return m.response(r, 200, `{"page":{"type":"mfa_challenge","payload":{"factor_id":"factor-1"}},"continue_url":"/mfa-challenge/factor-1"}`, nil), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/accounts/mfa/issue_challenge":
			var body struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.ID != "factor-1" || body.Type != "totp" {
				m.t.Error("wrong MFA challenge payload")
			}
			return m.response(r, 200, `{"id":"factor-1"}`, nil), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/accounts/mfa/verify":
			var body struct {
				ID   string `json:"id"`
				Type string `json:"type"`
				Code string `json:"code"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.ID != "factor-1" || body.Type != "totp" {
				m.t.Error("wrong MFA verify payload")
			}
			valid := false
			now := time.Now()
			for offset := -2; offset <= 2; offset++ {
				code, err := totpCode(m.twofa, now.Add(time.Duration(offset)*30*time.Second))
				if err == nil && code == body.Code {
					valid = true
				}
			}
			if !valid {
				m.t.Error("wrong TOTP code")
			}
			return m.response(r, 200, `{"page":{"type":"consent"},"continue_url":"/sign-in-with-chatgpt/codex/consent"}`, nil), nil
		case r.Method == http.MethodGet && r.URL.Path == "/sign-in-with-chatgpt/codex/consent":
			return m.response(r, 200, "<html>consent</html>", nil), nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/accounts/workspace/select":
			var body struct {
				WorkspaceID string `json:"workspace_id"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.WorkspaceID != "workspace-1" {
				m.t.Error("wrong workspace")
			}
			location := "http://127.0.0.1:1455/auth/callback?code=" + m.code + "&state=" + m.state + "&client_id=" + m.clientID
			return m.response(r, 302, "", map[string]string{"Location": location}), nil
		}
	}
	m.t.Errorf("unexpected OpenAI request %s %s", r.Method, r.URL.String())
	return m.response(r, 404, `{}`, nil), nil
}

func (m *openAIMock) checkSentinel(r *http.Request, flow string) {
	raw := r.Header.Get("OpenAI-Sentinel-Token")
	var header struct {
		P    string `json:"p"`
		C    string `json:"c"`
		ID   string `json:"id"`
		Flow string `json:"flow"`
	}
	if json.Unmarshal([]byte(raw), &header) != nil || header.C != "challenge-"+flow || header.ID == "" || header.Flow != flow || !strings.HasPrefix(header.P, "gAAAAAB") {
		m.t.Errorf("bad sentinel header for %s: %q", flow, raw)
	}
}

func (m *openAIMock) install(t *testing.T) {
	t.Helper()
	previous := openAIHTTPClientFactory
	openAIHTTPClientFactory = func() (*http.Client, error) {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
		return &http.Client{
			Jar: jar, Transport: m,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, nil
	}
	t.Cleanup(func() { openAIHTTPClientFactory = previous })
}

func waitForAutomation(t *testing.T, id string) automationStatus {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		status, ok := state.Automation[id]
		mu.Unlock()
		if ok && status.State != "running" {
			tasks.Wait()
			return status
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("automation did not finish")
	return automationStatus{}
}

func setupAutomationFixture(t *testing.T, manualOTP bool) (*openAIMock, *atomic.Bool, *atomic.Int32) {
	t.Helper()
	setup(t)
	var bound atomic.Bool
	var callbackSubmitted atomic.Bool
	var pollCount atomic.Int32
	var action atomic.Value
	action.Store("siwc")
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"target.json","auth_index":"target-index","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			if bound.Load() {
				return json.RawMessage(`{"json":{"email":"sample@example.org","access_token":"outer-token","use_siwc":true,"siwc":{"access_token":"inner-token","refresh_token":"refresh-token","client_id":"client-id"}}}`), nil
			}
			return json.RawMessage(`{"json":{"email":"sample@example.org","access_token":"synthetic-access-token"}}`), nil
		default:
			return nil, errors.New("unexpected host call")
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing CPA auth")
		}
		switch r.URL.Path {
		case "/v0/management/plugins":
			io.WriteString(w, `{"plugins":[{"id":"better-cpa","registered":true}]}`)
		case "/v8/management/oauth/siwc/bind", "/v8/management/oauth/auth-url":
			current := "siwc"
			if r.URL.Path == "/v8/management/oauth/auth-url" {
				current = "relogin"
			}
			action.Store(current)
			stateValue := "state-123"
			payload := map[string]any{
				"status": "ok", "url": "https://auth.openai.com/oauth/authorize?state=" + stateValue + "&client_id=codex-client",
				"state": stateValue, "expires_in": 300,
			}
			if current == "siwc" {
				payload["flow"] = "siwc_bind"
			} else {
				payload["target_auth_id"] = "target.json"
			}
			json.NewEncoder(w).Encode(payload)
		case "/v8/management/oauth/callback":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("bad callback json")
			}
			if body["error"] == "automation_failed" && body["state"] == "state-123" {
				io.WriteString(w, `{"status":"ok"}`)
				return
			}
			if body["code"] != "auth-code" || body["state"] != "state-123" || body["client_id"] != "siwc-client" {
				t.Errorf("bad callback body: %#v", body)
			}
			callbackSubmitted.Store(true)
			if action.Load() == "siwc" {
				bound.Store(true)
			}
			io.WriteString(w, `{"status":"ok"}`)
		case "/v8/management/oauth/status":
			if r.URL.Query().Get("state") != "state-123" {
				t.Error("bad status state")
			}
			if pollCount.Add(1) == 1 {
				io.WriteString(w, `{"status":"wait"}`)
				return
			}
			if action.Load() == "relogin" {
				io.WriteString(w, `{"status":"ok","auth_id":"target.json","saved":true,"adopted":true}`)
			} else {
				io.WriteString(w, `{"status":"ok"}`)
			}
		case "/v8/management/credentials":
			io.WriteString(w, `{"files":[]}`)
		default:
			t.Errorf("unexpected CPA request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", "")
	linkBody := []byte(`{"accounts":[{"email":"sample@example.org","password":"synthetic-password-42","twofa":"jbsw y3dp ehpk 3pxp"}]}`)
	if r := link(managementRequest{Body: linkBody}); r.StatusCode != 200 {
		t.Fatalf("link failed: %s", r.Body)
	}
	mock := &openAIMock{t: t, email: "sample@example.org", password: "synthetic-password-42", twofa: "JBSWY3DPEHPK3PXP", state: "state-123", code: "auth-code", clientID: "siwc-client", manualOTP: manualOTP}
	mock.install(t)
	return mock, &bound, &pollCount
}

func TestAutomationSIWCAndRelogin(t *testing.T) {
	_, _, _ = setupAutomationFixture(t, false)
	for _, action := range []string{"siwc", "relogin"} {
		body, _ := json.Marshal(map[string]string{"id": "target.json", "action": action})
		if r := startAutomation(managementRequest{Body: body}); r.StatusCode != http.StatusAccepted {
			t.Fatalf("%s start: %d %s", action, r.StatusCode, r.Body)
		}
		status := waitForAutomation(t, "target.json")
		if status.State != "success" || status.Action != action {
			t.Fatalf("%s automation: %+v", action, status)
		}
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-password-42", "JBSWY3DPEHPK3PXP"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(secret)) {
			t.Fatal("state file leaked plaintext credential")
		}
	}
}

func TestBatchAutomationAPI(t *testing.T) {
	_, _, _ = setupAutomationFixture(t, false)
	body, _ := json.Marshal(map[string]any{"ids": []string{"missing.json", "target.json"}, "action": "siwc"})
	response := startAutomation(managementRequest{Body: body})
	var summary struct {
		Started int    `json:"started"`
		Skipped int    `json:"skipped"`
		Action  string `json:"action"`
	}
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(response.Body, &summary) != nil || summary.Started != 1 || summary.Skipped != 1 || summary.Action != "siwc" {
		t.Fatalf("batch siwc: %d %s", response.StatusCode, response.Body)
	}
	if status := waitForAutomation(t, "target.json"); status.State != "success" || status.Action != "siwc" {
		t.Fatalf("batch siwc status: %+v", status)
	}
	body, _ = json.Marshal(map[string]any{"ids": []string{"target.json"}, "action": "relogin"})
	response = startAutomation(managementRequest{Body: body})
	if response.StatusCode != http.StatusAccepted || json.Unmarshal(response.Body, &summary) != nil || summary.Started != 1 || summary.Skipped != 0 {
		t.Fatalf("batch relogin: %d %s", response.StatusCode, response.Body)
	}
	if status := waitForAutomation(t, "target.json"); status.State != "success" || status.Action != "relogin" {
		t.Fatalf("batch relogin status: %+v", status)
	}
	if response := startAutomation(managementRequest{Body: []byte(`{"ids":[],"action":"siwc"}`)}); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty batch accepted: %d", response.StatusCode)
	}
}

func TestAutomationManualStepFallback(t *testing.T) {
	setupAutomationFixture(t, true)
	body := []byte(`{"id":"target.json","action":"siwc"}`)
	if r := startAutomation(managementRequest{Body: body}); r.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %s", r.Body)
	}
	status := waitForAutomation(t, "target.json")
	if status.State != "failed" || !strings.Contains(status.Message, "邮箱验证码") || !strings.Contains(status.Message, "手动授权") {
		t.Fatalf("unexpected fallback status: %+v", status)
	}
}

func TestAutomationRejectsDuplicateAndCancel(t *testing.T) {
	mock, _, _ := setupAutomationFixture(t, false)
	mock.entered = make(chan struct{})
	mock.blockLogin = make(chan struct{})
	defer close(mock.blockLogin)
	body := []byte(`{"id":"target.json","action":"siwc"}`)
	if r := startAutomation(managementRequest{Body: body}); r.StatusCode != http.StatusAccepted {
		t.Fatalf("first start: %s", r.Body)
	}
	select {
	case <-mock.entered:
	case <-time.After(4 * time.Second):
		t.Fatal("automation did not reach OpenAI login")
	}
	if r := startAutomation(managementRequest{Body: body}); r.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate start: %d", r.StatusCode)
	}
	if r := cancelAutomation(managementRequest{Body: []byte(`{"id":"target.json"}`)}); r.StatusCode != http.StatusOK {
		t.Fatalf("cancel: %d", r.StatusCode)
	}
	status := waitForAutomation(t, "target.json")
	if status.State != "canceled" || !strings.Contains(status.Message, "已停止") {
		t.Fatalf("cancel status: %+v", status)
	}
}

func TestBootstrapQueryContextByFlow(t *testing.T) {
	siwc := "https://auth.openai.com/api/accounts/authorize?client_id=dynamic_agent_client&state=s&nonce=n"
	got, err := prepareBootstrapURL(siwc, "device-id")
	if err != nil || got != siwc {
		t.Fatalf("SIWC URL changed: %q, %v", got, err)
	}
	standard := "https://auth.openai.com/oauth/authorize?client_id=codex&state=s"
	got, err = prepareBootstrapURL(standard, "device-id")
	if err != nil {
		t.Fatal(err)
	}
	u := mustURL(t, got)
	q := u.Query()
	if q.Get("ext-oai-did") != "device-id" || q.Get("screen_hint") != "login_or_signup" || q.Get("state") != "s" {
		t.Fatalf("standard OAuth context missing: %q", got)
	}
	if logging := q.Get("auth_session_logging_id"); len(logging) != 36 || strings.Count(logging, "-") != 4 {
		t.Fatalf("invalid logging id: %q", logging)
	}
	for _, raw := range []string{"http://auth.openai.com/oauth/authorize?state=s", "https://evil.example/oauth/authorize?state=s"} {
		if _, err := prepareBootstrapURL(raw, "device-id"); err == nil {
			t.Fatalf("untrusted URL accepted: %s", raw)
		}
	}
}

func TestOAuthURLAndCallbackValidation(t *testing.T) {
	if !validOpenAIAuthURL("https://auth.openai.com/oauth/authorize?state=abc", "abc") {
		t.Fatal("valid URL rejected")
	}
	for _, raw := range []string{
		"http://auth.openai.com/oauth/authorize?state=abc",
		"https://auth.openai.com.evil.example/oauth/authorize?state=abc",
		"https://user@auth.openai.com/oauth/authorize?state=abc",
		"https://auth.openai.com/oauth/authorize?state=other",
	} {
		if validOpenAIAuthURL(raw, "abc") {
			t.Fatalf("unsafe URL accepted: %s", raw)
		}
	}
	u := "http://127.0.0.1:1455/auth/callback?code=c&state=s&client_id=x"
	if !isLoopbackCallback(mustURL(t, u)) || isLoopbackCallback(mustURL(t, "https://evil.example/auth/callback?code=c&state=s")) {
		t.Fatal("callback validation mismatch")
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSentinelHashAndErrorRedaction(t *testing.T) {
	if got := sentinelHash("seedabc"); got != "1d8215f2" {
		t.Fatalf("sentinel hash mismatch: %s", got)
	}
	err := openAIAuthError(openAIResponse{status: http.StatusUnauthorized, body: []byte(`{"error":{"code":"invalid_password","message":"synthetic-password-42"}}`)})
	if err == nil || strings.Contains(err.Error(), "synthetic-password-42") {
		t.Fatalf("auth error leaked server message: %v", err)
	}
}

func TestSentinelProofOfWorkOutput(t *testing.T) {
	c := &openAIAuthClient{userAgent: defaultOpenAIUA, locale: "en-US", sentinelSID: randomUUID()}
	proof, err := c.solveProofOfWork(context.Background(), "synthetic-seed", "0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(proof, "gAAAAAB") || !strings.HasSuffix(proof, "~S") {
		t.Fatalf("unexpected proof format: %q", proof)
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(proof, "gAAAAAB"), "~S")
	if _, err := base64.StdEncoding.DecodeString(encoded); err != nil {
		t.Fatal(err)
	}
	if hash := sentinelHash("synthetic-seed" + encoded); hash[0] != '0' {
		t.Fatalf("proof does not meet difficulty: %s", hash)
	}
}

func TestIsMFAStepRequiresExplicitMFAChallenge(t *testing.T) {
	// A successful TOTP response may retain factor metadata while advancing
	// to consent. It must not be treated as another MFA step and retried.
	postMFA := authStep{pageType: "sign_in_with_chatgpt_consent", continueURL: "/sign-in-with-chatgpt/consent", lower: `{"mfa_factors":[{"factor_type":"totp"}]}`}
	if isMFAStep(postMFA) {
		t.Fatal("consent page with factor metadata must not be treated as an MFA challenge")
	}
	challenge := authStep{pageType: "mfa_challenge", continueURL: "/mfa-challenge/factor-1"}
	if !isMFAStep(challenge) {
		t.Fatal("explicit MFA challenge was not recognized")
	}
}

func TestLoginHelperRejectsCallbackWithDifferentState(t *testing.T) {
	name, script := "helper.sh", "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":true,\"callback_url\":\"http://localhost:1455/auth/callback?code=code&state=wrong\"}'\n"
	if runtime.GOOS == "windows" {
		name = "helper.cmd"
		script = "@echo off\r\necho {\"ok\":true,\"callback_url\":\"http://localhost:1455/auth/callback?code=code&state=wrong\"}\r\n"
	}
	helper := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BETTER_CPA_LOGIN_HELPER", helper)
	_, enabled, err := runLoginHelper(context.Background(), "https://auth.openai.com/oauth/authorize?state=expected", "a@example.org", "synthetic", "JBSWY3DPEHPK3PXP")
	if !enabled || err == nil {
		t.Fatalf("expected helper validation failure, enabled=%v err=%v", enabled, err)
	}
}

func TestLoginHelperAcceptsMatchingCallbackWithClientID(t *testing.T) {
	name, script := "helper.sh", "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":true,\"callback_url\":\"http://localhost:1455/auth/callback?code=auth-code&state=expected&client_id=siwc-client\"}'\n"
	if runtime.GOOS == "windows" {
		name = "helper.cmd"
		script = "@echo off\r\necho {\"ok\":true,\"callback_url\":\"http://localhost:1455/auth/callback?code=auth-code&state=expected&client_id=siwc-client\"}\r\n"
	}
	helper := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BETTER_CPA_LOGIN_HELPER", helper)
	callback, enabled, err := runLoginHelper(context.Background(), "https://auth.openai.com/api/accounts/authorize?state=expected", "a@example.org", "synthetic", "JBSWY3DPEHPK3PXP")
	if !enabled || err != nil || !strings.Contains(callback, "client_id=siwc-client") {
		t.Fatalf("helper callback rejected: enabled=%v err=%v callback=%q", enabled, err, callback)
	}
}

type oauthRefreshFixture struct {
	fileJSON  atomic.Value
	saveCalls atomic.Int32
	exchanges atomic.Int32
}

func setupOAuthReloginFixture(t *testing.T, tokenStatus int, tokenBody string) *oauthRefreshFixture {
	t.Helper()
	setup(t)
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "test-key")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "dedicated-oauth-automation-key")
	const fileName = "target.json"
	fixture := &oauthRefreshFixture{}
	fixture.fileJSON.Store(`{"type":"codex","email":"sample@example.org","access_token":"synthetic-old-access","refresh_token":"synthetic-old-refresh","id_token":"synthetic-old-id","account_id":"synthetic-account","last_refresh":"2026-12-18T00:00:00Z","expired":"2026-12-19T00:00:00Z","disabled":false,"note":"keep-me"}`)
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"target.json","auth_index":"target-index","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"name":"target.json","json":` + fixture.fileJSON.Load().(string) + `}`), nil
		case "host.auth.save":
			request, ok := payload.(hostAuthSaveRequest)
			if !ok || request.Name != fileName {
				t.Fatalf("unexpected auth save request: %#v", payload)
			}
			fixture.fileJSON.Store(string(request.JSON))
			fixture.saveCalls.Add(1)
			return json.RawMessage(`{"name":"target.json"}`), nil
		default:
			return nil, errors.New("unexpected host call: " + method)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/management/plugins":
			io.WriteString(w, `{"plugins":[{"id":"better-cpa","registered":true}]}`)
		case "/v8/management/credentials":
			io.WriteString(w, `{"files":[{"id":"target.json","name":"target.json","requires_sign_in":false}]}`)
		default:
			t.Errorf("unexpected CPA request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])
	previous := openAIHTTPClientFactory
	openAIHTTPClientFactory = func() (*http.Client, error) {
		return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != openAITokenURL || r.Method != http.MethodPost {
				t.Fatalf("unexpected token refresh request: %s %s", r.Method, r.URL.String())
			}
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != openAICodexClientID ||
				r.Form.Get("refresh_token") != "synthetic-old-refresh" || r.Form.Get("scope") != oauthRefreshScopeValue {
				t.Fatalf("unexpected token refresh form: %#v", r.Form)
			}
			fixture.exchanges.Add(1)
			return &http.Response{
				StatusCode: tokenStatus,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tokenBody)),
			}, nil
		})}, nil
	}
	t.Cleanup(func() { openAIHTTPClientFactory = previous })
	if !rememberImportedCredential(fileName, "sample@example.org", accountCredential{
		Email: "sample@example.org", RefreshToken: "synthetic-old-refresh", AccessToken: "synthetic-old-access",
		IDToken: "synthetic-old-id", AccountID: "synthetic-account",
		LastRefresh: "2026-12-18T00:00:00Z", Expired: "2026-12-19T00:00:00Z",
	}) {
		t.Fatal("OAuth credential was not remembered")
	}
	return fixture
}

func TestOAuthAutoReloginRefreshesAndRotates(t *testing.T) {
	fixture := setupOAuthReloginFixture(t, http.StatusOK, `{"access_token":"synthetic-new-access","refresh_token":"synthetic-new-refresh","id_token":"synthetic-new-id","expires_in":3600,"token_type":"Bearer"}`)
	if response := startAutomation(managementRequest{Body: []byte(`{"id":"target.json","action":"relogin"}`)}); response.StatusCode != http.StatusAccepted {
		t.Fatalf("start OAuth relogin: %d %s", response.StatusCode, response.Body)
	}
	status := waitForAutomation(t, "target.json")
	if status.State != "success" || status.Action != "relogin" || !strings.Contains(status.Message, "OAuth") {
		t.Fatalf("unexpected OAuth relogin status: %+v", status)
	}
	if fixture.exchanges.Load() != 1 || fixture.saveCalls.Load() != 1 {
		t.Fatalf("unexpected exchange/save counts: %d/%d", fixture.exchanges.Load(), fixture.saveCalls.Load())
	}
	var saved map[string]any
	if err := json.Unmarshal([]byte(fixture.fileJSON.Load().(string)), &saved); err != nil {
		t.Fatal(err)
	}
	if saved["access_token"] != "synthetic-new-access" || saved["refresh_token"] != "synthetic-new-refresh" ||
		saved["id_token"] != "synthetic-new-id" || saved["account_id"] != "synthetic-account" ||
		saved["note"] != "keep-me" || saved["disabled"] != false {
		t.Fatalf("unexpected refreshed CPA auth file: %#v", saved)
	}
	mu.Lock()
	blob := state.Credentials["target.json"]
	mu.Unlock()
	opened, err := openCredential("target.json", "sample@example.org", blob)
	if err != nil || opened.RefreshToken != "synthetic-new-refresh" || opened.AccessToken != "synthetic-new-access" || opened.LastRefresh == "" {
		t.Fatalf("rotated token not saved encrypted: %+v %v", opened, err)
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-new-access", "synthetic-new-refresh", "synthetic-new-id", "synthetic-old-refresh"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("state file leaked OAuth token")
		}
	}
}

func TestOAuthAutoReloginInvalidTokenFailsSafely(t *testing.T) {
	fixture := setupOAuthReloginFixture(t, http.StatusUnauthorized, `{"error":{"message":"synthetic-provider-secret","type":"invalid_request_error","code":"refresh_token_invalidated"}}`)
	if response := startAutomation(managementRequest{Body: []byte(`{"id":"target.json","action":"relogin"}`)}); response.StatusCode != http.StatusAccepted {
		t.Fatalf("start OAuth relogin: %d %s", response.StatusCode, response.Body)
	}
	status := waitForAutomation(t, "target.json")
	if status.State != "failed" || !strings.Contains(status.Message, "刷新令牌已失效") || !strings.Contains(status.Message, "重新导入") {
		t.Fatalf("unexpected invalid OAuth status: %+v", status)
	}
	if strings.Contains(status.Message, "synthetic-provider-secret") || strings.Contains(status.Message, "synthetic-old-refresh") {
		t.Fatalf("failure status leaked credential or provider body: %+v", status)
	}
	if fixture.exchanges.Load() != 1 || fixture.saveCalls.Load() != 0 {
		t.Fatalf("invalid token should not write CPA file: %d/%d", fixture.exchanges.Load(), fixture.saveCalls.Load())
	}
	mu.Lock()
	blob := state.Credentials["target.json"]
	mu.Unlock()
	opened, err := openCredential("target.json", "sample@example.org", blob)
	if err != nil || opened.RefreshToken != "synthetic-old-refresh" {
		t.Fatalf("invalid refresh changed saved credential: %+v %v", opened, err)
	}
}
