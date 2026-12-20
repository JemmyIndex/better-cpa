// The optional panel adapter only listens on a local Unix socket behind HTTPS.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"better-cpa/internal/plugin/web"
)

const (
	ui           = "/v0/resource/plugins/better-cpa/ui"
	prefix       = "/better-cpa-session/"
	ticketCookie = "__Secure-BetterCPA-Open"
	management   = "/v0/management/plugins/better-cpa/"
	oauth        = "/v8/management/oauth/"
)

var allowed = map[string]string{
	management + "state": "GET", management + "import": "POST", management + "links": "POST",
	management + "status":      "POST",
	management + "quota-query": "POST",
	management + "automation":  "POST", management + "automation/cancel": "POST",
	management + "schedule": "PUT", management + "run": "POST", management + "cancel": "POST",
	oauth + "auth-url": "POST", oauth + "siwc/bind": "POST", oauth + "status": "GET", oauth + "callback": "POST",
}

type grant struct {
	until  time.Time
	ticket bool
}

type gateway struct {
	host, upstream, key string
	client              *http.Client
	page                []byte
	mu                  sync.Mutex
	grants              map[string]grant
}

func newGateway(host, upstream, key string) *gateway {
	return &gateway{
		host: host, upstream: upstream, key: key, page: web.Page(true), grants: make(map[string]grant),
		client: &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// One-time tickets are never accepted as API sessions. Both live in memory only.
func (g *gateway) issue(ticket bool) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, v := range g.grants {
		if !now.Before(v.until) {
			delete(g.grants, k)
		}
	}
	if len(g.grants) >= 4096 {
		return ""
	}
	ttl := 8 * time.Hour
	if ticket {
		ttl = 30 * time.Second
	}
	var b [32]byte
	rand.Read(b[:])
	token := hex.EncodeToString(b[:])
	g.grants[token] = grant{now.Add(ttl), ticket}
	return token
}

func (g *gateway) accept(token string, ticket, remove bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.grants[token]
	if !ok || v.ticket != ticket {
		return false
	}
	if remove || ticket {
		delete(g.grants, token)
	}
	return time.Now().Before(v.until)
}

func deny(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, "{}")
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != g.host || r.URL.RawPath != "" || r.URL.IsAbs() {
		deny(w, 403)
		return
	}
	path := r.URL.Path
	if path == ui && (r.Method == "GET" || r.Method == "HEAD") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", web.CSP)
		w.Write(g.page)
		return
	}
	if r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.Header.Get("Sec-Fetch-Dest") != "empty" {
		deny(w, 403)
		return
	}
	if r.Method == "GET" && (path == "/v8/management/plugins" || path == "/v0/management/plugins") {
		g.forward(w, r, path, true)
		return
	}
	if !strings.HasPrefix(path, prefix) || (r.Method != "GET" && r.Header.Get("Origin") != "https://"+g.host) {
		deny(w, 403)
		return
	}
	if path == prefix+"open" && r.Method == "POST" && r.Header.Get("X-Better-CPA") == "open" {
		c, err := r.Cookie(ticketCookie)
		if err != nil || !g.accept(c.Value, true, true) {
			deny(w, 401)
			return
		}
		session := g.issue(false)
		if session == "" {
			deny(w, 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"session": session})
		return
	}
	closeSession := path == prefix+"close" && r.Method == "POST"
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "BetterCPA ")
	if !ok || !g.accept(token, false, closeSession) {
		deny(w, 401)
		return
	}
	if closeSession {
		w.WriteHeader(204)
		return
	}
	route := "/" + strings.TrimPrefix(path, prefix)
	if allowed[route] != r.Method {
		deny(w, 404)
		return
	}
	if route == oauth+"status" {
		state := r.URL.Query().Get("state")
		if len(state) == 0 || len(state) > 512 {
			deny(w, 400)
			return
		}
		route += "?state=" + url.QueryEscape(state)
	} else if r.URL.RawQuery != "" {
		deny(w, 400)
		return
	}
	g.forward(w, r, route, false)
}

// Never pass arbitrary URLs, browser cookies, redirect responses or session tokens to CPA.
func (g *gateway) forward(w http.ResponseWriter, r *http.Request, route string, list bool) {
	var body io.Reader
	if r.Method != "GET" {
		if r.Header.Get("Content-Type") != "application/json" {
			deny(w, 415)
			return
		}
		body = http.MaxBytesReader(w, r.Body, 16<<20)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, g.upstream+route, body)
	if err != nil {
		deny(w, 500)
		return
	}
	auth := "Bearer " + g.key
	if list {
		// The panel must pass CPA's own authentication before it gets a ticket.
		auth = r.Header.Get("Authorization")
		req.Header.Set("X-Management-Key", r.Header.Get("X-Management-Key"))
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", r.Header.Get("X-Forwarded-For"))
	resp, err := g.client.Do(req)
	if err != nil {
		deny(w, 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		deny(w, 502)
		return
	}
	if list && resp.StatusCode == 200 {
		a, b := sha256.Sum256([]byte(auth)), sha256.Sum256([]byte("Bearer "+g.key))
		if subtle.ConstantTimeCompare(a[:], b[:]) == 1 {
			if id := g.issue(true); id != "" {
				http.SetCookie(w, &http.Cookie{Name: ticketCookie, Value: id, Path: prefix + "open", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 30})
			}
		}
	}
	for _, name := range []string{"Content-Type", "X-CPA-Version", "X-CPA-Build-Date", "X-CPA-Support-Plugin", "X-CPA-Server-ID", "X-CPA-Commit"} {
		if v := resp.Header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func main() {
	host := os.Getenv("BETTER_CPA_PANEL_HOST")
	secret, err := os.ReadFile(os.Getenv("BETTER_CPA_KEY_FILE"))
	key := strings.TrimSpace(string(secret))
	if err != nil || host == "" || key == "" || strings.ContainsAny(key, "\r\n") {
		log.Fatal("invalid panel host or credential")
	}
	if os.Getenv("LISTEN_FDS") != "1" {
		log.Fatal("expected systemd socket activation")
	}
	socket := os.NewFile(3, "panel.sock")
	listener, err := net.FileListener(socket)
	socket.Close()
	if err != nil || listener.Addr().Network() != "unix" {
		log.Fatal("expected a local Unix socket")
	}
	srv := &http.Server{Handler: newGateway(host, "http://127.0.0.1:8317", key), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 45 * time.Second, WriteTimeout: 135 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}
	log.Fatal(srv.Serve(listener))
}
