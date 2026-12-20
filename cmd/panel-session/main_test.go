package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const host = "panel.example.org"

func request(method, path, token string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.Host = host
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Dest", "empty")
	r.Header.Set("Origin", "https://"+host)
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "BetterCPA "+token)
	}
	return r
}

func check(t *testing.T, g *gateway, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != status || strings.Contains(w.Body.String(), "test-secret") || w.Header().Get("Location") != "" {
		t.Fatalf("%s %s: got %d, expected %d or unsafe reply", r.Method, r.URL.Path, w.Code, status)
	}
	return w
}

func TestPanelLifecycle(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Better-CPA") != "" || r.Header.Get("Authorization") != "Bearer test-secret" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/v8/management/plugins", management + "state", management + "status", management + "quota-query", management + "schedule", management + "automation", management + "automation/cancel":
			w.Write([]byte("{}"))
		case oauth + "status":
			if r.URL.RawQuery != "state=x%26y" {
				t.Error("unsafe query")
			}
			w.Write([]byte("{}"))
		case management + "links":
			http.Redirect(w, r, "https://example.org/", 302)
		default:
			t.Errorf("unexpected upstream request %s", r.URL.Path)
		}
	}))
	defer backend.Close()
	g := newGateway(host, backend.URL, "test-secret")
	list := request("GET", "/v8/management/plugins", "")
	if check(t, g, list, 401).Header().Get("Set-Cookie") != "" {
		t.Fatal("unauthorized ticket")
	}
	list.Header.Set("Authorization", "Bearer test-secret")
	resp := check(t, g, list, 200).Result()
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected one ticket")
	}
	c := cookies[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != prefix+"open" || c.MaxAge != 30 {
		t.Fatal("unsafe cookie")
	}
	open := request("POST", prefix+"open", "")
	open.Header.Set("X-Better-CPA", "open")
	check(t, g, open, 401)
	open.AddCookie(c)
	open.Header.Set("Origin", "https://other.example.org")
	check(t, g, open, 403)
	open.Header.Set("Origin", "https://"+host)
	check(t, g, request("GET", prefix+management[1:]+"state", c.Value), 401)
	var response struct{ Session string }
	if json.Unmarshal(check(t, g, open, 200).Body.Bytes(), &response) != nil || len(response.Session) != 64 {
		t.Fatal("no session")
	}
	check(t, g, open, 401)
	token := response.Session
	api := func(method, path string) *http.Request { return request(method, prefix+path[1:], token) }
	state := api("GET", management+"state")
	state.AddCookie(c)
	check(t, g, state, 200)
	check(t, g, api("POST", management+"status"), 200)
	check(t, g, api("POST", management+"quota-query"), 200)
	check(t, g, api("PUT", management+"schedule"), 200)
	check(t, g, api("POST", management+"automation"), 200)
	check(t, g, api("POST", management+"automation/cancel"), 200)
	check(t, g, api("GET", oauth+"status?state=x%26y"), 200)
	check(t, g, api("POST", management+"links"), 502)
	before := hits.Load()
	check(t, g, api("GET", "/v0/management/config"), 404)
	check(t, g, api("POST", management+"state"), 404)
	check(t, g, api("GET", management+"state?other=x"), 400)
	check(t, g, api("GET", management+"%73tate"), 403)
	state.Header.Set("Sec-Fetch-Site", "cross-site")
	check(t, g, state, 403)
	check(t, g, request("POST", prefix+"close", token), 204)
	check(t, g, api("GET", management+"state"), 401)
	if hits.Load() != before {
		t.Fatal("unexpected upstream call")
	}
}

func TestInvalidGrants(t *testing.T) {
	g := newGateway(host, "http://127.0.0.1:1", "test-secret")
	for _, ticket := range []bool{true, false} {
		id := g.issue(ticket)
		g.grants[id] = grant{time.Now().Add(-time.Second), ticket}
		if g.accept(id, ticket, false) {
			t.Fatal("expired")
		}
	}
	id := g.issue(true)
	var wins atomic.Int32
	done := make(chan bool, 16)
	for range 16 {
		go func() {
			if g.accept(id, true, true) {
				wins.Add(1)
			}
			done <- true
		}()
	}
	for range 16 {
		<-done
	}
	if wins.Load() != 1 {
		t.Fatal("ticket reuse")
	}
	page := check(t, g, request("GET", ui, ""), 200)
	if !strings.Contains(page.Body.String(), "<body data-panel-session>") || !strings.Contains(page.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Fatal("missing panel mode or CSP")
	}
}

func TestDeniedEvenWithMatchingKey(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer backend.Close()
	g := newGateway(host, backend.URL, "test-secret")
	r := request("GET", "/v0/management/plugins", "")
	r.Header.Set("Authorization", "Bearer test-secret")
	if check(t, g, r, 403).Header().Get("Set-Cookie") != "" {
		t.Fatal("ticket on failed CPA auth")
	}
}
