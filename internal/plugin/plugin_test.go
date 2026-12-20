package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"better-cpa/internal/fingerprint"
)

func setup(t *testing.T) {
	t.Helper()
	t.Setenv("BETTER_CPA_STATE_FILE", filepath.Join(t.TempDir(), "state.json"))
	t.Setenv("BETTER_CPA_KEY_FILE", "")
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "test-key")
	t.Setenv("BETTER_CPA_PORT", "1")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY_FILE", "")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "")
	start()
	t.Cleanup(func() { Quiesce(); host = nil })
}

func TestImporter(t *testing.T) {
	saved := 0
	stub := func(method string, req any) (json.RawMessage, error) {
		if method != "host.auth.save" {
			t.Fatal(method)
		}
		saved++
		if saved == 2 {
			return nil, errors.New("secret-value")
		}
		return json.RawMessage(`{"name":"saved.json"}`), nil
	}
	for _, write := range []bool{false, true} {
		raw, _ := json.Marshal(splitRequest{Text: `header [{"type":"codex","access_token":"secret-value"},{"skip":1}] {"type":"codex"}`, Import: write})
		res := split(raw, stub)
		var parsed splitResult
		if json.Unmarshal(res.Body, &parsed) != nil || parsed.Count != 2 || len(parsed.Skipped) != 1 || strings.Contains(string(res.Body), "secret-value") {
			t.Fatal("invalid summary")
		}
		if !write && (saved != 0 || res.StatusCode != 200) {
			t.Fatal("preview wrote files")
		}
		if write && (res.StatusCode != 502 || parsed.FailedIndex != 3 || len(parsed.Imported) != 1) {
			t.Fatal("partial failure not reported")
		}
	}
}

func TestDecisions(t *testing.T) {
	for _, tc := range []struct {
		code string
		http int
		want string
	}{
		{"subscription_sharing_user_not_eligible", 403, "risk"},
		{"subscription_sharing_user_not_eligible", 429, "unknown"},
		{"subscription_sharing_invalid_user", 401, "unknown"},
		{"subscription_sharing_usage_limit_exceeded", 429, "unknown"},
		{"unrelated", 403, "unknown"},
	} {
		got, _ := siwc(responseBody{}, &EnvelopeError{HTTPStatus: tc.http, Message: `{"error":{"code":"` + tc.code + `"}}`})
		if got != tc.want {
			t.Fatal(tc, got)
		}
	}
	if v, _ := siwc(responseBody{}, errors.New("subscription_sharing_user_not_eligible")); v != "unknown" {
		t.Fatal(v)
	}
	p := .99
	attr := &fingerprint.Attribution{Prediction: "gpt-6-astra", Used: 3, Probability: &p}
	if v, _ := classify("gpt-6.1-sol", attr); v != "normal" {
		t.Fatal(v)
	}
	if v, _ := classify("gpt-5.4", attr); v != "risk" {
		t.Fatal(v)
	}
	p = .89
	if v, _ := classify("gpt-5.4", attr); v != "unknown" {
		t.Fatal(v)
	}
	p = 1
	attr.Used = 2
	if v, _ := classify("gpt-5.4", attr); v != "unknown" {
		t.Fatal(v)
	}
	for _, disabled := range []bool{true, false} {
		if needsChange(disabled, "unknown") || needsChange(disabled, "normal") != disabled || needsChange(disabled, "risk") == disabled {
			t.Fatal(disabled)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBothGroups(t *testing.T) {
	setup(t)
	var patches, probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("missing auth")
		}
		switch r.URL.Path {
		case "/v0/management/plugins":
			io.WriteString(w, `{"plugins":[{"id":"better-cpa","registered":true}]}`)
		case "/v0/management/auth-files/status":
			var patch struct {
				Name     string
				Disabled bool
				Index    string `json:"auth_index"`
			}
			if r.Method != "PATCH" || json.NewDecoder(r.Body).Decode(&patch) != nil || patch.Index != patch.Name || patch.Disabled != (patch.Name == "a") {
				t.Error("wrong target")
			}
			patches.Add(1)
			json.NewEncoder(w).Encode(map[string]bool{"disabled": patch.Disabled})
		case "/v8/management/credentials":
			io.WriteString(w, `{"files":[]}`)
		default:
			t.Error(r.URL.Path)
		}
	}))
	defer server.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(server.URL, ":")[2])
	prev := diagnosticClient
	defer func() { diagnosticClient = prev }()
	diagnosticClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.openai.com/v1/responses" || r.Header.Get("Authorization") != "Bearer test-inner" || patches.Load() != 1 {
			t.Error("wrong inactive route or premature change")
		}
		probes.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{}}\n"))}, nil
	})}
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"a","auth_index":"a","provider":"codex","email":"sample@example.org"},{"id":"b","auth_index":"b","type":"codex","disabled":true},{"id":"other","auth_index":"x","type":"claude"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"use_siwc":"true","access_token":"test-outer","siwc":{"access_token":"test-inner","refresh_token":"test-refresh","client_id":"test-client"}}}`), nil
		case "host.model.execute_stream":
			if payload.(map[string]any)["auth_id"] != "a" {
				t.Error("wrong account")
			}
			return nil, &EnvelopeError{HTTPStatus: 403, Message: `{"error":{"code":"subscription_sharing_user_not_eligible"}}`}
		}
		return nil, errors.New("unexpected")
	}
	if r := link(managementRequest{Body: []byte(`{"accounts":[{"email":"SAMPLE@example.org","password":"synthetic-pass","twofa":"jbsw y3dp ehpk 3pxp"},{"email":"unknown@example.org","password":"synthetic-pass","twofa":"JBSWY3DPEHPK3PXP"}]}`)}); r.StatusCode != 200 || len(state.Links) != 1 || len(state.Credentials) != 1 {
		t.Fatal(string(r.Body))
	}
	for _, g := range []string{"active", "inactive"} {
		r := run(managementRequest{Body: []byte(`{"group":"` + g + `","apply":true}`)})
		if r.StatusCode != 202 {
			t.Fatal(r.StatusCode)
		}
		tasks.Wait()
		if state.Report.Done != 1 || state.Report.Error != "" {
			t.Fatal(state.Report)
		}
	}
	if patches.Load() != 2 || probes.Load() != 1 {
		t.Fatal(state.History)
	}
	Quiesce()
	start()
	if state.History["a"][0].Action != "已停用" || state.History["b"][0].Action != "已启用" {
		t.Fatal(state.History)
	}
	raw, _ := os.ReadFile(stateFile)
	for _, data := range [][]byte{raw, view(managementRequest{}).Body} {
		if strings.Contains(string(data), "test-") || strings.Contains(string(data), "synthetic-pass") || strings.Contains(strings.ToLower(string(data)), "jbsw") {
			t.Fatal("secret disclosed")
		}
	}
}

func TestDisabledFingerprintAndMissingBinding(t *testing.T) {
	setup(t)
	mode := false
	host = func(method string, payload any) (json.RawMessage, error) {
		if mode {
			return json.RawMessage(`{"json":{"use_siwc":true}}`), nil
		}
		return json.RawMessage(`{"json":{"use_siwc":false,"access_token":"outer","siwc":{"access_token":"inner"}}}`), nil
	}
	calls := 0
	prev := diagnosticClient
	defer func() { diagnosticClient = prev }()
	diagnosticClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "chatgpt.com" || r.Header.Get("Authorization") != "Bearer outer" {
			t.Fatal("wrong route")
		}
		data := `data: {"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"` + strings.Repeat("12 150 260 ", 500) + `"}]}]}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	a := credential{Disabled: true}
	if r := inspect(context.Background(), &a, "gpt-5.4"); r.Method != "指纹" || calls != 3 {
		t.Fatal(r, calls)
	}
	mode = true
	if r := inspect(context.Background(), &a, "gpt-5.4"); r.Method != "SIWC" || r.Verdict != "unknown" || calls != 3 {
		t.Fatal(r)
	}
}

func TestExplicitDiagnosticModes(t *testing.T) {
	setup(t)
	host = func(method string, payload any) (json.RawMessage, error) {
		if method != "host.auth.get" {
			t.Fatalf("unexpected host call %s", method)
		}
		index := payload.(map[string]string)["auth_index"]
		switch index {
		case "siwc-configured":
			return json.RawMessage(`{"json":{"use_siwc":true,"access_token":"outer-fp","siwc":{"access_token":"inner-fp","refresh_token":"refresh","client_id":"client"}}}`), nil
		case "fingerprint-configured":
			return json.RawMessage(`{"json":{"use_siwc":false,"access_token":"outer","siwc":{"access_token":"inner-si","refresh_token":"refresh","client_id":"client"}}}`), nil
		default:
			return nil, errors.New("unexpected account")
		}
	}
	calls := map[string]int{}
	prev := diagnosticClient
	defer func() { diagnosticClient = prev }()
	diagnosticClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "chatgpt.com" && r.Header.Get("Authorization") == "Bearer outer-fp":
			calls["fingerprint"]++
			data := `data: {"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"` + strings.Repeat("12 150 260 ", 500) + `"}]}]}}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
		case r.URL.Host == "api.openai.com" && r.Header.Get("Authorization") == "Bearer inner-si":
			calls["siwc"]++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{}}\n"))}, nil
		default:
			t.Fatalf("unexpected diagnostic route: %s %s", r.URL.String(), r.Header.Get("Authorization"))
			return nil, errors.New("unexpected route")
		}
	})}

	fp := credential{index: "siwc-configured"}
	if r := inspectMode(context.Background(), &fp, "gpt-5.4", "fingerprint"); r.Method != "指纹" || calls["fingerprint"] != 3 {
		t.Fatalf("forced fingerprint failed: %+v calls=%v", r, calls)
	}
	siwcAccount := credential{index: "fingerprint-configured"}
	if r := inspectMode(context.Background(), &siwcAccount, "gpt-5.4", "siwc"); r.Method != "SIWC" || r.Verdict != "normal" || calls["siwc"] != 1 {
		t.Fatalf("forced SIWC failed: %+v calls=%v", r, calls)
	}
}

func TestBatchRunSelection(t *testing.T) {
	setup(t)
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"a","auth_index":"a","provider":"codex","email":"a@example.org"},{"id":"b","auth_index":"b","provider":"codex","email":"b@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"use_siwc":false,"access_token":"outer","siwc":{"access_token":"inner","refresh_token":"refresh","client_id":"client"}}}`), nil
		default:
			return nil, errors.New("unexpected host call")
		}
	}
	prev := diagnosticClient
	defer func() { diagnosticClient = prev }()
	calls := 0
	diagnosticClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.openai.com/v1/responses" || r.Header.Get("Authorization") != "Bearer inner" {
			t.Fatalf("unexpected batch route: %s", r.URL.String())
		}
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{}}\n"))}, nil
	})}
	for _, body := range []string{`{"ids":[],"mode":"siwc"}`, `{"ids":["a"],"mode":"bad"}`, `{"ids":["a"],"mode":"siwc","apply":true}`} {
		if r := run(managementRequest{Body: []byte(body)}); r.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid batch request accepted: %s %d", body, r.StatusCode)
		}
	}
	response := run(managementRequest{Body: []byte(`{"ids":["a"],"mode":"siwc"}`)})
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("batch run rejected: %d %s", response.StatusCode, response.Body)
	}
	tasks.Wait()
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || state.Report.Group != "selected" || state.Report.Mode != "siwc" || state.Report.Total != 1 || state.Report.Done != 1 || state.Report.Apply {
		t.Fatalf("unexpected batch report: calls=%d report=%+v", calls, state.Report)
	}
	if len(state.History["a"]) != 1 || state.History["a"][0].Method != "SIWC" || state.History["a"][0].Verdict != "normal" || len(state.History["b"]) != 0 {
		t.Fatalf("unexpected batch history: %+v", state.History)
	}
}

func TestTimerAndStop(t *testing.T) {
	setup(t)
	signal := make(chan struct{}, 1)
	host = func(method string, payload any) (json.RawMessage, error) {
		signal <- struct{}{}
		return json.RawMessage(`{"files":[]}`), nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"plugins":[{"id":"better-cpa","registered":true}]}`)
	}))
	defer srv.Close()
	t.Setenv("BETTER_CPA_PORT", strings.Split(srv.URL, ":")[2])
	save := schedule(managementRequest{Body: []byte(`{"active":{"on":true,"minutes":15},"inactive":{"on":true,"minutes":30},"model":"gpt-5.4"}`)})
	if save.StatusCode != 200 {
		t.Fatal(string(save.Body))
	}
	mu.Lock()
	next := state.Config.Active.Next
	state.Config.Inactive.Next = time.Now().Add(-time.Minute)
	arm()
	mu.Unlock()
	select {
	case <-signal:
	case <-time.After(4 * time.Second):
		t.Fatal("timer missed")
	}
	tasks.Wait()
	mu.Lock()
	if state.Report.Group != "inactive" || state.Config.Active.Next != next || time.Until(state.Config.Inactive.Next) < 29*time.Minute {
		t.Error("timer changed wrong group")
	}
	mu.Unlock()
	Quiesce()
	if timer != nil || stop != nil {
		t.Fatal("pending work")
	}
}

func TestImportSavesOAuthCredential(t *testing.T) {
	setup(t)
	const savedName = "codex-sample-id.json"
	host = func(method string, payload any) (json.RawMessage, error) {
		if method != "host.auth.save" {
			return nil, errors.New("unexpected host call")
		}
		request, ok := payload.(hostAuthSaveRequest)
		if !ok {
			t.Fatalf("unexpected save payload type %T", payload)
		}
		if !strings.HasSuffix(request.Name, ".json") || !strings.Contains(string(request.JSON), `"type":"codex"`) {
			t.Fatalf("unexpected save request: %+v", request)
		}
		return json.RawMessage(`{"name":"` + savedName + `"}`), nil
	}
	body, _ := json.Marshal(splitRequest{Text: `{"type":"codex","email":"Sample@example.org","access_token":"synthetic-access-token","refresh_token":"synthetic-refresh-token","id_token":"synthetic-id-token","account_id":"synthetic-account-id","last_refresh":"2026-12-19T00:00:00Z","expired":"2026-12-19T01:00:00Z","plan_type":"plus"}`, Import: true})
	response := split(body, host)
	var result splitResult
	if response.StatusCode != http.StatusOK || json.Unmarshal(response.Body, &result) != nil || result.CredentialsSaved != 1 || len(result.Imported) != 1 {
		t.Fatalf("import response: %d %s", response.StatusCode, response.Body)
	}
	if !strings.Contains(string(response.Body), `"credentials_saved":1`) {
		t.Fatalf("missing automatic credential count: %s", response.Body)
	}
	mu.Lock()
	link, linked := state.Links[savedName]
	blob, saved := state.Credentials[savedName]
	mu.Unlock()
	if !linked || link != "sample@example.org" || !saved {
		t.Fatalf("imported credential was not linked: %q %v %v", link, linked, saved)
	}
	opened, err := openCredential(savedName, "sample@example.org", blob)
	if err != nil || opened.RefreshToken != "synthetic-refresh-token" || opened.AccessToken != "synthetic-access-token" || opened.PlanType != "plus" {
		t.Fatalf("unexpected imported credential: %+v %v", opened, err)
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-access-token", "synthetic-refresh-token", "synthetic-id-token"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("state file leaked imported OAuth credential")
		}
	}
}

func TestViewSyncsExistingOAuthCredential(t *testing.T) {
	setup(t)
	t.Setenv("BETTER_CPA_MANAGEMENT_KEY", "")
	t.Setenv("BETTER_CPA_CREDENTIAL_KEY", "dedicated-sync-test-key")
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"type":"codex","email":"sample@example.org","access_token":"synthetic-sync-access","refresh_token":"synthetic-sync-refresh","id_token":"synthetic-sync-id","account_id":"synthetic-account","last_refresh":"2026-12-19T00:00:00Z","expired":"2026-12-19T01:00:00Z"}}`), nil
		default:
			return nil, errors.New("unexpected host call")
		}
	}
	response := view(managementRequest{})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("view status: %d %s", response.StatusCode, response.Body)
	}
	var parsed struct {
		Accounts []credential `json:"accounts"`
	}
	if json.Unmarshal(response.Body, &parsed) != nil || len(parsed.Accounts) != 1 || !parsed.Accounts[0].CredentialSaved {
		t.Fatalf("existing OAuth credential was not reflected in view: %s", response.Body)
	}
	for _, secret := range []string{"synthetic-sync-access", "synthetic-sync-refresh", "synthetic-sync-id"} {
		if strings.Contains(string(response.Body), secret) {
			t.Fatal("view leaked synced OAuth credential")
		}
	}
	mu.Lock()
	blob := state.Credentials["file-a"]
	link := state.Links["file-a"]
	mu.Unlock()
	opened, err := openCredential("file-a", "sample@example.org", blob)
	if err != nil || opened.RefreshToken != "synthetic-sync-refresh" || link != "sample@example.org" {
		t.Fatalf("existing OAuth credential not captured: %+v %q %v", opened, link, err)
	}
}

func TestPasswordLinkPreservesOAuthBackup(t *testing.T) {
	setup(t)
	host = func(method string, payload any) (json.RawMessage, error) {
		if method != "host.auth.list" {
			return nil, errors.New("unexpected host call")
		}
		return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org"}]}`), nil
	}
	if !rememberImportedCredential("file-a", "sample@example.org", accountCredential{
		Email: "sample@example.org", RefreshToken: "synthetic-old-refresh", AccessToken: "synthetic-old-access",
	}) {
		t.Fatal("OAuth backup was not remembered")
	}
	response := link(managementRequest{Body: []byte(`{"accounts":[{"email":"sample@example.org","password":"synthetic-password","twofa":"JBSWY3DPEHPK3PXP"}]}`)})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("password link failed: %d %s", response.StatusCode, response.Body)
	}
	mu.Lock()
	blob := state.Credentials["file-a"]
	mu.Unlock()
	opened, err := openCredential("file-a", "sample@example.org", blob)
	if err != nil || opened.Password != "synthetic-password" || opened.TwoFA != "JBSWY3DPEHPK3PXP" ||
		opened.RefreshToken != "synthetic-old-refresh" || opened.AccessToken != "synthetic-old-access" {
		t.Fatalf("password link lost OAuth backup: %+v %v", opened, err)
	}
}

func TestCorruptState(t *testing.T) {
	setup(t)
	Quiesce()
	os.WriteFile(stateFile, []byte("bad"), 0600)
	start()
	if !invalid || persist() {
		t.Fatal("corrupt file not protected")
	}
}

func TestCredentialLinkLifecycle(t *testing.T) {
	setup(t)
	host = func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case "host.auth.list":
			return json.RawMessage(`{"files":[{"id":"file-a","auth_index":"1","type":"codex","email":"sample@example.org"}]}`), nil
		case "host.auth.get":
			return json.RawMessage(`{"json":{"email":"sample@example.org","access_token":"synthetic-token"}}`), nil
		default:
			return nil, errors.New("unexpected")
		}
	}
	body := []byte(`{"accounts":[{"email":"Sample@example.org","password":"synthetic-password-42","twofa":"jbsw y3dp ehpk 3pxp"}]}`)
	if r := link(managementRequest{Body: body}); r.StatusCode != 200 || !strings.Contains(string(r.Body), `"credentials_saved":1`) {
		t.Fatal(string(r.Body))
	}
	if len(state.Links) != 1 || state.Links["file-a"] != "sample@example.org" || len(state.Credentials) != 1 {
		t.Fatalf("unexpected state: %#v", state)
	}
	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"synthetic-password-42", "JBSWY3DPEHPK3PXP", "jbsw y3dp"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(secret)) {
			t.Fatal("state file contained plaintext credential")
		}
	}
	response := view(managementRequest{})
	for _, secret := range []string{"synthetic-password-42", "JBSWY3DPEHPK3PXP", `"credentials"`} {
		if strings.Contains(strings.ToLower(string(response.Body)), strings.ToLower(secret)) {
			t.Fatal("view response leaked credential material")
		}
	}
	var parsed struct {
		Accounts []credential `json:"accounts"`
	}
	if json.Unmarshal(response.Body, &parsed) != nil || len(parsed.Accounts) != 1 || !parsed.Accounts[0].CredentialSaved {
		t.Fatal("credential_saved not exposed")
	}
	if _, err := openCredential("file-a", "sample@example.org", state.Credentials["file-a"]); err != nil {
		t.Fatal(err)
	}
	if r := link(managementRequest{Body: []byte(`{"accounts":[{"email":"sample@example.org","password":"","twofa":"JBSWY3DPEHPK3PXP"}]}`)}); r.StatusCode != 400 {
		t.Fatal("empty password accepted")
	}
	Quiesce()
	start()
	if _, err := openCredential("file-a", "sample@example.org", state.Credentials["file-a"]); err != nil {
		t.Fatal("credential did not survive restart")
	}
	if r := link(managementRequest{Body: []byte(`{"remove":"file-a"}`)}); r.StatusCode != 200 || len(state.Links) != 0 || len(state.Credentials) != 0 {
		t.Fatal("remove did not erase credential")
	}
	if r := link(managementRequest{Body: []byte(`{"emails":["sample@example.org"]}`)}); r.StatusCode != 200 || len(state.Links) != 1 || len(state.Credentials) != 0 {
		t.Fatal("legacy metadata-only link failed")
	}
}
