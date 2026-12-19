package plugin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	randv2 "math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	openAIAuthOrigin      = "https://auth.openai.com"
	openAISentinelOrigin  = "https://sentinel.openai.com"
	defaultSentinelSV     = "20261031bd56"
	defaultOpenAIUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
	maxOpenAIRedirectHops = 15
)

// openAIHTTPClientFactory is replaced only by offline tests.
var openAIHTTPClientFactory = func() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyFromEnvironment
	if raw := strings.TrimSpace(os.Getenv("BETTER_CPA_AUTH_PROXY")); raw != "" {
		proxyURL, err := url.Parse(raw)
		if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
			return nil, errors.New("BETTER_CPA_AUTH_PROXY 必须是 http:// 或 https:// 代理地址")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{
		Jar: jar, Transport: transport, Timeout: 35 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type openAIAuthClient struct {
	http         *http.Client
	deviceID     string
	sentinelSID  string
	sessionID    string
	navigationID string
	userAgent    string
	locale       string
	authSession  map[string]any
	frameLoaded  bool
}

type openAIResponse struct {
	status int
	header http.Header
	body   []byte
}

func newOpenAIClient() (*openAIAuthClient, error) {
	client, err := openAIHTTPClientFactory()
	if err != nil {
		return nil, err
	}
	if client.Jar == nil {
		jar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			return nil, jarErr
		}
		client.Jar = jar
	}
	c := &openAIAuthClient{
		http:         client,
		deviceID:     randomUUID(),
		sentinelSID:  randomUUID(),
		sessionID:    randomUUID(),
		navigationID: randomUUID(),
		userAgent:    strings.TrimSpace(os.Getenv("BETTER_CPA_AUTH_USER_AGENT")),
		locale:       "en-US",
	}
	if c.userAgent == "" {
		c.userAgent = defaultOpenAIUA
	}
	for _, origin := range []string{openAIAuthOrigin, openAISentinelOrigin} {
		u, _ := url.Parse(origin)
		client.Jar.SetCookies(u, []*http.Cookie{
			{Name: "oai-did", Value: c.deviceID, Path: "/"},
			{Name: "oai-locale", Value: c.locale, Path: "/"},
		})
	}
	return c, nil
}

func randomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint16(b[4:6]), binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]), b[10:16])
}

func (c *openAIAuthClient) commonHeaders(req *http.Request) {
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept-Language", c.locale+",en;q=0.9")
	if strings.Contains(c.userAgent, "Chrome/154") {
		req.Header.Set("Sec-CH-UA", `"Chromium";v="154", "Not A(Brand";v="99", "Google Chrome";v="154"`)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	}
}

func (c *openAIAuthClient) navigateHeaders(req *http.Request, referer string, userInitiated bool) {
	c.commonHeaders(req)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	site := "none"
	if referer != "" {
		if strings.HasPrefix(referer, openAIAuthOrigin+"/") || referer == openAIAuthOrigin {
			site = "same-origin"
		} else if strings.HasPrefix(referer, "https://chatgpt.com") || strings.HasPrefix(referer, openAISentinelOrigin) {
			site = "cross-site"
		}
	}
	req.Header.Set("Sec-Fetch-Site", site)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Priority", "u=0, i")
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	if userInitiated {
		req.Header.Set("Sec-Fetch-User", "?1")
	}
}

func (c *openAIAuthClient) authAPIHeaders(req *http.Request, referer string) {
	c.commonHeaders(req)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", openAIAuthOrigin)
	req.Header.Set("Referer", referer)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Priority", "u=1, i")
	req.Header.Set("X-Access-Flow-Invocation-Id", randomUUID())
	req.Header.Set("X-OpenAI-Document-Navigation-Id", c.navigationID)
}

func (c *openAIAuthClient) doRequest(ctx context.Context, method, endpoint string, body []byte, headers func(*http.Request)) (openAIResponse, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return openAIResponse{}, errors.New("无法创建 OpenAI 请求")
	}
	headers(req)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return openAIResponse{}, ctx.Err()
		}
		return openAIResponse{}, errors.New("无法连接 OpenAI 认证服务")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return openAIResponse{}, errors.New("读取 OpenAI 响应失败")
	}
	c.syncDeviceID()
	c.captureAuthSession(raw)
	return openAIResponse{status: resp.StatusCode, header: resp.Header, body: raw}, nil
}

func (c *openAIAuthClient) syncDeviceID() {
	authURL, _ := url.Parse(openAIAuthOrigin)
	for _, cookie := range c.http.Jar.Cookies(authURL) {
		if cookie.Name == "oai-did" && strings.TrimSpace(cookie.Value) != "" {
			c.deviceID = cookie.Value
			break
		}
	}
	sentinelURL, _ := url.Parse(openAISentinelOrigin)
	c.http.Jar.SetCookies(sentinelURL, []*http.Cookie{{Name: "oai-did", Value: c.deviceID, Path: "/"}})
}

func (c *openAIAuthClient) getNavigate(ctx context.Context, endpoint, referer string, userInitiated bool) (openAIResponse, error) {
	return c.doRequest(ctx, http.MethodGet, endpoint, nil, func(req *http.Request) {
		c.navigateHeaders(req, referer, userInitiated)
	})
}

func (c *openAIAuthClient) postAuthJSON(ctx context.Context, path, referer string, payload any, sentinelHeader string) (openAIResponse, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return openAIResponse{}, errors.New("无法编码 OpenAI 请求")
	}
	return c.doRequest(ctx, http.MethodPost, openAIAuthOrigin+path, raw, func(req *http.Request) {
		c.authAPIHeaders(req, referer)
		if sentinelHeader != "" {
			req.Header.Set("OpenAI-Sentinel-Token", sentinelHeader)
		}
	})
}

func resolveURL(base, raw string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	next, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return baseURL.ResolveReference(next).String(), nil
}

func isLoopbackCallback(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "/auth/callback" {
		return false
	}
	if u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return false
	}
	return u.Port() == "1455"
}

func isAllowedOpenAINext(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if isLoopbackCallback(u) {
		return true
	}
	return u.Scheme == "https" && u.User == nil && (u.Host == "auth.openai.com" || u.Host == "chatgpt.com")
}

const defaultLoginHelperTimeout = 5 * time.Minute

type loginHelperRequest struct {
	AuthURL  string `json:"auth_url"`
	Email    string `json:"email"`
	Password string `json:"password"`
	TwoFA    string `json:"twofa"`
	Proxy    string `json:"proxy,omitempty"`
}

type loginHelperResponse struct {
	OK          bool   `json:"ok"`
	CallbackURL string `json:"callback_url"`
	Error       string `json:"error"`
}

// runLoginHelper delegates the full browser-like flow to an optional trusted
// local helper. The helper receives credentials only on stdin and must return
// a loopback OAuth callback for the same state. If no helper is configured the
// built-in pure-Go flow remains available.
func runLoginHelper(ctx context.Context, authURL, email, password, twofa string) (string, bool, error) {
	helper := strings.TrimSpace(os.Getenv("BETTER_CPA_LOGIN_HELPER"))
	if helper == "" {
		return "", false, nil
	}
	req := loginHelperRequest{
		AuthURL: authURL, Email: email, Password: password, TwoFA: twofa,
		Proxy: strings.TrimSpace(os.Getenv("BETTER_CPA_AUTH_PROXY")),
	}
	input, err := json.Marshal(req)
	if err != nil {
		return "", true, errors.New("无法准备自动登录请求")
	}
	defer clear(input)
	helperCtx, cancel := context.WithTimeout(ctx, defaultLoginHelperTimeout)
	defer cancel()
	cmd := exec.CommandContext(helperCtx, helper)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr // captured and deliberately never logged or returned
	runErr := cmd.Run()
	var result loginHelperResponse
	if runErr != nil && stdout.Len() == 0 {
		if ctx.Err() != nil {
			return "", true, errors.New("自动化已停止")
		}
		return "", true, errors.New("自动登录辅助程序不可用，请检查 BETTER_CPA_LOGIN_HELPER")
	}
	if json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &result) != nil {
		if ctx.Err() != nil {
			return "", true, errors.New("自动化已停止")
		}
		return "", true, errors.New("自动登录辅助程序返回无效响应")
	}
	if !result.OK {
		message := strings.TrimSpace(result.Error)
		if message == "" {
			message = "自动登录失败"
		}
		return "", true, errors.New(message)
	}
	expected, err := url.Parse(authURL)
	if err != nil {
		return "", true, errors.New("授权地址无效")
	}
	expectedState := expected.Query().Get("state")
	callback, err := url.Parse(result.CallbackURL)
	if err != nil || expectedState == "" || !isLoopbackCallback(callback) || callback.Query().Get("state") != expectedState || callback.Query().Get("code") == "" {
		return "", true, errors.New("自动登录辅助程序返回了无效的 OAuth 回调")
	}
	return callback.String(), true, nil
}

func completeOpenAILogin(ctx context.Context, authURL, email, password, twofa string) (string, error) {
	if callbackURL, enabled, err := runLoginHelper(ctx, authURL, email, password, twofa); enabled {
		return callbackURL, err
	}
	parsed, err := url.Parse(authURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "auth.openai.com" || parsed.User != nil {
		return "", errors.New("授权地址无效")
	}
	state := parsed.Query().Get("state")
	if state == "" {
		return "", errors.New("授权地址缺少 state")
	}
	c, err := newOpenAIClient()
	if err != nil {
		return "", errors.New("无法初始化 OpenAI 自动登录")
	}
	callbackURL, err := c.bootstrap(ctx, authURL)
	if err != nil {
		return "", err
	}
	if callbackURL != "" {
		return callbackURL, nil
	}

	sentinel, err := c.sentinelHeader(ctx, "authorize_continue")
	if err != nil {
		return "", err
	}
	response, err := c.postAuthJSON(ctx, "/api/accounts/authorize/continue", openAIAuthOrigin+"/log-in",
		map[string]any{"username": map[string]any{"kind": "email", "value": email}}, sentinel)
	if err != nil {
		return "", err
	}
	if response.status != http.StatusOK && response.status != http.StatusNoContent {
		return "", openAIAuthError(response)
	}
	if err := authStepError(response); err != nil {
		return "", err
	}
	step := parseAuthStep(response.body)
	if err := rejectManualAuthStep(step); err != nil {
		return "", err
	}

	if isPasswordStep(step) {
		sentinel, err = c.sentinelHeader(ctx, "password_verify")
		if err != nil {
			return "", err
		}
		response, err = c.postAuthJSON(ctx, "/api/accounts/password/verify", openAIAuthOrigin+"/log-in/password",
			map[string]any{"password": password}, sentinel)
		if err != nil {
			return "", err
		}
		if response.status != http.StatusOK {
			return "", openAIAuthError(response)
		}
		if err := authStepError(response); err != nil {
			return "", err
		}
		step = parseAuthStep(response.body)
		if isPasswordStep(step) {
			return "", errors.New("邮箱或密码错误，请更新关联凭据")
		}
		if err := rejectManualAuthStep(step); err != nil {
			return "", err
		}
	} else if !isMFAStep(step) {
		if step.continueURL == "" {
			return "", errors.New("OpenAI 登录流程未进入密码验证")
		}
	}

	if isMFAStep(step) {
		step, err = c.completeMFA(ctx, step, twofa)
		if err != nil {
			return "", err
		}
		if err := rejectManualAuthStep(step); err != nil {
			return "", err
		}
	}

	if step.continueURL != "" {
		callbackURL, err = c.followLoginContinue(ctx, step.continueURL)
		if err != nil {
			return "", err
		}
		if callbackURL != "" {
			return callbackURL, nil
		}
	}
	callbackURL, err = c.selectWorkspace(ctx)
	if err != nil {
		return "", err
	}
	if callbackURL == "" {
		return "", errors.New("自动登录未获得 OAuth 回调地址")
	}
	return callbackURL, nil
}

func prepareBootstrapURL(raw, deviceID string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "auth.openai.com" || u.User != nil {
		return "", errors.New("授权地址无效")
	}
	// The standard Codex OAuth page accepts the extra login context. SIWC's
	// dynamic-client endpoint (/api/accounts/authorize) rejects these unknown
	// parameters with invalid_authorize_request (HTTP 400), so keep it intact.
	if u.Path != "/oauth/authorize" {
		return raw, nil
	}
	query := u.Query()
	if query.Get("ext-oai-did") == "" {
		query.Set("ext-oai-did", deviceID)
	}
	if query.Get("auth_session_logging_id") == "" {
		query.Set("auth_session_logging_id", randomUUID())
	}
	if query.Get("screen_hint") == "" {
		query.Set("screen_hint", "login_or_signup")
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func (c *openAIAuthClient) bootstrap(ctx context.Context, raw string) (string, error) {
	current, err := prepareBootstrapURL(raw, c.deviceID)
	if err != nil {
		return "", err
	}
	for hop := 0; hop < maxOpenAIRedirectHops; hop++ {
		parsed, _ := url.Parse(current)
		if isLoopbackCallback(parsed) {
			return current, nil
		}
		if !isAllowedOpenAINext(current) || (parsed.Host != "auth.openai.com" && parsed.Host != "chatgpt.com") {
			return "", errors.New("OpenAI 登录重定向到了不受信任的地址")
		}
		referer := ""
		if hop > 0 {
			referer = openAIAuthOrigin + "/"
		}
		response, err := c.getNavigate(ctx, current, referer, hop == 0)
		if err != nil {
			return "", err
		}
		if response.status >= 300 && response.status < 400 {
			location := response.header.Get("Location")
			if location == "" {
				return "", errors.New("OpenAI 登录页返回了无效重定向")
			}
			next, err := resolveURL(current, location)
			if err != nil {
				return "", errors.New("OpenAI 登录重定向地址无效")
			}
			nextURL, _ := url.Parse(next)
			if isLoopbackCallback(nextURL) {
				return next, nil
			}
			if !isAllowedOpenAINext(next) {
				return "", errors.New("OpenAI 登录重定向到了不受信任的地址")
			}
			current = next
			continue
		}
		if response.status == http.StatusForbidden {
			return "", errors.New("需要人工验证：OpenAI 返回 HTTP 403（可能触发 Cloudflare 验证），请使用手动授权")
		}
		if response.status == http.StatusTooManyRequests {
			return "", errors.New("OpenAI 请求过于频繁，请稍后重试")
		}
		if response.status != http.StatusOK {
			return "", fmt.Errorf("OpenAI 登录页返回 HTTP %d", response.status)
		}
		c.captureAuthSession(response.body)
		return "", nil
	}
	return "", errors.New("OpenAI 登录重定向次数过多")
}

func (c *openAIAuthClient) followLoginContinue(ctx context.Context, raw string) (string, error) {
	current, err := resolveURL(openAIAuthOrigin+"/", raw)
	if err != nil {
		return "", errors.New("OpenAI 后续登录地址无效")
	}
	for hop := 0; hop < maxOpenAIRedirectHops; hop++ {
		u, _ := url.Parse(current)
		if isLoopbackCallback(u) {
			return current, nil
		}
		if !isAllowedOpenAINext(current) {
			return "", errors.New("OpenAI 登录重定向到了不受信任的地址")
		}
		response, err := c.getNavigate(ctx, current, openAIAuthOrigin+"/", true)
		if err != nil {
			return "", err
		}
		if response.status >= 300 && response.status < 400 {
			location := response.header.Get("Location")
			if location == "" {
				return "", errors.New("OpenAI 登录页返回了无效重定向")
			}
			next, err := resolveURL(current, location)
			if err != nil {
				return "", errors.New("OpenAI 登录重定向地址无效")
			}
			nextURL, _ := url.Parse(next)
			if isLoopbackCallback(nextURL) {
				return next, nil
			}
			current = next
			continue
		}
		if response.status == http.StatusForbidden {
			return "", errors.New("需要人工验证：OpenAI 拒绝了自动登录，请使用手动授权")
		}
		if response.status == http.StatusTooManyRequests {
			return "", errors.New("OpenAI 请求过于频繁，请稍后重试")
		}
		if response.status != http.StatusOK {
			return "", fmt.Errorf("OpenAI 后续登录返回 HTTP %d", response.status)
		}
		c.captureAuthSession(response.body)
		return "", nil
	}
	return "", errors.New("OpenAI 登录重定向次数过多")
}

func (c *openAIAuthClient) completeMFA(ctx context.Context, step authStep, twofa string) (authStep, error) {
	if step.factorID == "" {
		return step, errors.New("OpenAI 要求 2FA，但未返回因子 ID")
	}
	response, err := c.postAuthJSON(ctx, "/api/accounts/mfa/issue_challenge", openAIAuthOrigin+"/mfa-challenge",
		map[string]any{"id": step.factorID, "type": "totp", "force_fresh_challenge": false}, "")
	if err != nil {
		return step, err
	}
	if response.status != http.StatusOK {
		return step, openAIAuthError(response)
	}
	if err := authStepError(response); err != nil {
		return step, err
	}
	freshAt, err := waitForFreshTOTPWindow(ctx.Done(), time.Now)
	if err != nil {
		return step, err
	}
	code, err := totpCode(twofa, freshAt)
	if err != nil {
		return step, errors.New("无法生成 2FA 验证码，请检查关联的 2FA 密钥")
	}
	response, err = c.postAuthJSON(ctx, "/api/accounts/mfa/verify", openAIAuthOrigin+"/mfa-challenge/"+url.PathEscape(step.factorID),
		map[string]any{"id": step.factorID, "type": "totp", "code": code}, "")
	if err != nil {
		return step, err
	}
	if response.status != http.StatusOK {
		if response.status == http.StatusUnauthorized || response.status == http.StatusBadRequest {
			return step, errors.New("2FA 验证码未通过，请检查关联的 2FA 密钥或服务器时间")
		}
		return step, openAIAuthError(response)
	}
	if err := authStepError(response); err != nil {
		return step, err
	}
	next := parseAuthStep(response.body)
	if isMFAStep(next) {
		return step, errors.New("2FA 验证码未通过，请检查关联的 2FA 密钥或服务器时间")
	}
	return next, nil
}

func (c *openAIAuthClient) selectWorkspace(ctx context.Context) (string, error) {
	workspaceID, err := c.getWorkspaceID(ctx)
	if err != nil {
		return "", err
	}
	response, err := c.postAuthJSON(ctx, "/api/accounts/workspace/select", openAIAuthOrigin+"/sign-in-with-chatgpt/codex/consent",
		map[string]any{"workspace_id": workspaceID}, "")
	if err != nil {
		return "", err
	}
	if location := response.header.Get("Location"); location != "" {
		next, err := resolveURL(openAIAuthOrigin+"/", location)
		if err != nil {
			return "", errors.New("OpenAI 工作区选择重定向无效")
		}
		return c.followUntilCallback(ctx, next)
	}
	if response.status != http.StatusOK && response.status != http.StatusNoContent {
		return "", openAIAuthError(response)
	}
	if err := authStepError(response); err != nil {
		return "", err
	}
	var payload map[string]any
	_ = json.Unmarshal(response.body, &payload)
	for _, key := range []string{"redirect_url", "continue_url", "url", "next", "location"} {
		if value, ok := payload[key].(string); ok && value != "" {
			next, err := resolveURL(openAIAuthOrigin+"/", value)
			if err != nil {
				return "", errors.New("OpenAI 工作区选择重定向无效")
			}
			return c.followUntilCallback(ctx, next)
		}
	}
	return "", errors.New("需要人工处理：OpenAI 工作区选择后未返回回调地址")
}

func (c *openAIAuthClient) followUntilCallback(ctx context.Context, raw string) (string, error) {
	current, err := resolveURL(openAIAuthOrigin+"/", raw)
	if err != nil {
		return "", errors.New("OpenAI 回调重定向无效")
	}
	for hop := 0; hop < maxOpenAIRedirectHops; hop++ {
		u, _ := url.Parse(current)
		if isLoopbackCallback(u) {
			return current, nil
		}
		if !isAllowedOpenAINext(current) {
			return "", errors.New("OpenAI 回调重定向到了不受信任的地址")
		}
		response, err := c.getNavigate(ctx, current, openAIAuthOrigin+"/", true)
		if err != nil {
			return "", err
		}
		if location := response.header.Get("Location"); location != "" {
			next, err := resolveURL(current, location)
			if err != nil {
				return "", errors.New("OpenAI 回调重定向无效")
			}
			current = next
			continue
		}
		if response.status >= 300 && response.status < 400 {
			return "", errors.New("OpenAI 回调重定向无效")
		}
		return "", errors.New("需要人工处理：OpenAI 未自动跳转到本机回调地址")
	}
	return "", errors.New("OpenAI 回调重定向次数过多")
}

func (c *openAIAuthClient) getWorkspaceID(ctx context.Context) (string, error) {
	deadline := time.Now().Add(4 * time.Second)
	for {
		authURL, _ := url.Parse(openAIAuthOrigin)
		for _, cookie := range c.http.Jar.Cookies(authURL) {
			if cookie.Name != "oai-client-auth-session" {
				continue
			}
			if payload := decodeAuthSessionMetadata(cookie.Value); payload != nil {
				if id := findWorkspaceID(payload); id != "" {
					return id, nil
				}
			}
		}
		if id := findWorkspaceID(c.authSession); id != "" {
			return id, nil
		}
		if !time.Now().Before(deadline) {
			return "", errors.New("需要人工处理：无法自动获取 OpenAI 工作区，请使用手动授权")
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", errors.New("自动化已停止")
		case <-timer.C:
		}
	}
}

func (c *openAIAuthClient) captureAuthSession(body []byte) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || len(body) > 2<<20 || trimmed[0] != '{' {
		return
	}
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return
	}
	for _, key := range []string{"oai-client-auth-session", "auth_session", "authSession"} {
		if raw, ok := payload[key]; ok {
			if decoded := decodeAuthSessionMetadata(raw); decoded != nil {
				c.authSession = decoded
				return
			}
		}
	}
	if findWorkspaceID(payload) != "" {
		c.authSession = payload
	}
}

func decodeAuthSessionMetadata(raw any) map[string]any {
	if value, ok := raw.(map[string]any); ok {
		return value
	}
	value, ok := raw.(string)
	if !ok || strings.TrimSpace(value) == "" {
		return nil
	}
	value = strings.TrimSpace(value)
	if strings.HasPrefix(strings.ToLower(value), "%7b") {
		if unescaped, err := url.QueryUnescape(value); err == nil {
			value = unescaped
		}
	}
	if strings.HasPrefix(value, "{") {
		var payload map[string]any
		if json.Unmarshal([]byte(value), &payload) == nil {
			return payload
		}
	}
	first := strings.SplitN(value, ".", 2)[0]
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		decoded, err := encoding.DecodeString(first)
		if err != nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(decoded, &payload) == nil {
			return payload
		}
	}
	return nil
}

func findWorkspaceID(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	if id, ok := payload["workspace_id"].(string); ok && id != "" {
		return id
	}
	if workspaces, ok := payload["workspaces"].([]any); ok {
		for _, item := range workspaces {
			if workspace, ok := item.(map[string]any); ok {
				if id, ok := workspace["id"].(string); ok && id != "" {
					return id
				}
			}
		}
	}
	for _, value := range payload {
		if nested, ok := value.(map[string]any); ok {
			if id := findWorkspaceID(nested); id != "" {
				return id
			}
		}
	}
	return ""
}

type authStep struct {
	raw         map[string]any
	pageType    string
	continueURL string
	factorID    string
	lower       string
}

func parseAuthStep(body []byte) authStep {
	var payload map[string]any
	_ = json.Unmarshal(body, &payload)
	if payload == nil {
		return authStep{}
	}
	step := authStep{raw: payload, pageType: stringField(payload, "type")}
	if page, ok := payload["page"].(map[string]any); ok {
		if value := stringField(page, "type"); value != "" {
			step.pageType = value
		}
		step.continueURL = firstString(page, "continue_url", "external_url", "redirect_url", "url")
		if payloadValue, ok := page["payload"].(map[string]any); ok {
			step.factorID = firstString(payloadValue, "factor_id", "id")
		}
	}
	if value := firstString(payload, "continue_url", "external_url", "redirect_url", "url"); value != "" {
		step.continueURL = value
	}
	if value := firstString(payload, "factor_id", "id"); value != "" {
		step.factorID = value
	}
	if step.factorID == "" && strings.Contains(step.continueURL, "/mfa-challenge/") {
		path := strings.Split(strings.TrimRight(step.continueURL, "/"), "/")
		if len(path) > 0 {
			step.factorID = path[len(path)-1]
		}
	}
	encoded, _ := json.Marshal(payload)
	step.lower = strings.ToLower(string(encoded))
	return step
}

func stringField(m map[string]any, key string) string {
	if value, ok := m[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := stringField(m, key); value != "" {
			return value
		}
	}
	return ""
}

func isPasswordStep(step authStep) bool {
	for _, marker := range []string{"log-in/password", "login/password", "password_verify", `"page":"password"`, `"type":"password"`, `"type":"login_password"`} {
		if strings.Contains(step.lower, marker) {
			return true
		}
	}
	return step.pageType == "password" || step.pageType == "login_password"
}

func isMFAStep(step authStep) bool {
	// Auth responses after a successful TOTP can still contain mfa_factors /
	// totp metadata while the page is already the consent or workspace page.
	// Only treat an explicit MFA page or /mfa-challenge URL as an MFA step.
	path := ""
	if u, err := url.Parse(step.continueURL); err == nil {
		path = strings.ToLower(u.Path)
	}
	return step.pageType == "mfa" || step.pageType == "mfa_challenge" || strings.HasPrefix(path, "/mfa-challenge/")
}

func isEmailOTPStep(step authStep) bool {
	for _, marker := range []string{"email-verification", "email_otp", "email-otp", "email_otp_send", "email_verification"} {
		if strings.Contains(step.lower, marker) {
			return true
		}
	}
	return false
}

func isPhoneStep(step authStep) bool {
	for _, marker := range []string{"add-phone", "add_phone", "phone-verification", "phone_verification", "phone_otp"} {
		if strings.Contains(step.lower, marker) {
			return true
		}
	}
	return false
}

func rejectManualAuthStep(step authStep) error {
	if isEmailOTPStep(step) {
		return errors.New("需要人工处理：OpenAI 要求邮箱验证码，请使用手动授权")
	}
	if isPhoneStep(step) {
		return errors.New("需要人工处理：OpenAI 要求手机号验证，请使用手动授权")
	}
	return nil
}

func openAIAuthError(response openAIResponse) error {
	code := extractAuthErrorCode(response.body)
	lower := strings.ToLower(code)
	switch {
	case strings.Contains(lower, "account_deactivated") || strings.Contains(lower, "account_deleted") || strings.Contains(lower, "account_banned"):
		return errors.New("OpenAI 账号已停用或删除")
	case strings.Contains(lower, "invalid_password") || strings.Contains(lower, "invalid_credentials") || strings.Contains(lower, "incorrect_password"):
		return errors.New("邮箱或密码错误，请更新关联凭据")
	case strings.Contains(lower, "invalid_code") || strings.Contains(lower, "invalid_otp") || strings.Contains(lower, "mfa_invalid"):
		return errors.New("2FA 验证码未通过，请检查关联的 2FA 密钥或服务器时间")
	case strings.Contains(lower, "rate_limit") || strings.Contains(lower, "too_many"):
		return errors.New("OpenAI 请求过于频繁，请稍后重试")
	case response.status == http.StatusForbidden:
		return errors.New("需要人工验证：OpenAI 拒绝了自动登录（可能触发 Cloudflare 验证），请使用手动授权")
	case response.status == http.StatusTooManyRequests:
		return errors.New("OpenAI 请求过于频繁，请稍后重试")
	case response.status == http.StatusUnauthorized:
		return errors.New("OpenAI 认证失败，请检查账号密码")
	case response.status >= 500:
		return errors.New("OpenAI 服务暂时不可用，请稍后重试")
	case code != "":
		return errors.New("OpenAI 拒绝了登录请求")
	default:
		return fmt.Errorf("OpenAI 登录请求返回 HTTP %d", response.status)
	}
}

func authStepError(response openAIResponse) error {
	if extractAuthErrorCode(response.body) == "" {
		return nil
	}
	return openAIAuthError(response)
}

func extractAuthErrorCode(body []byte) string {
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return ""
	}
	code := ""
	if value, ok := payload["error"].(map[string]any); ok {
		code = stringField(value, "code")
	} else if value, ok := payload["error"].(string); ok {
		code = value
	}
	if code == "" {
		code = firstString(payload, "code", "error_code")
	}
	code = strings.ToLower(strings.TrimSpace(code))
	if len(code) > 80 {
		code = code[:80]
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return ""
		}
	}
	return code
}

func sentinelVersion() string {
	if value := strings.TrimSpace(os.Getenv("BETTER_CPA_SENTINEL_VERSION")); value != "" {
		return value
	}
	return defaultSentinelSV
}

func (c *openAIAuthClient) sentinelHeader(ctx context.Context, flow string) (string, error) {
	version := sentinelVersion()
	frameURL := openAISentinelOrigin + "/backend-api/sentinel/frame.html?sv=" + url.QueryEscape(version)
	if !c.frameLoaded {
		response, err := c.doRequest(ctx, http.MethodGet, frameURL, nil, func(req *http.Request) {
			c.commonHeaders(req)
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
			req.Header.Set("Referer", openAIAuthOrigin+"/")
			req.Header.Set("Sec-Fetch-Site", "same-site")
			req.Header.Set("Sec-Fetch-Mode", "navigate")
			req.Header.Set("Sec-Fetch-Dest", "iframe")
			req.Header.Set("Upgrade-Insecure-Requests", "1")
		})
		if err != nil {
			return "", err
		}
		if response.status == http.StatusForbidden {
			return "", errors.New("需要人工验证：OpenAI Sentinel 返回 HTTP 403，请使用手动授权")
		}
		if response.status >= 400 {
			return "", fmt.Errorf("OpenAI Sentinel 页面返回 HTTP %d", response.status)
		}
		c.frameLoaded = true
	}

	requirements := c.requirementsToken()
	payload, _ := json.Marshal(map[string]any{"p": requirements, "id": c.deviceID, "flow": flow})
	response, err := c.doRequest(ctx, http.MethodPost, openAISentinelOrigin+"/backend-api/sentinel/req", payload, func(req *http.Request) {
		c.commonHeaders(req)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
		req.Header.Set("Origin", openAISentinelOrigin)
		req.Header.Set("Referer", frameURL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Priority", "u=1, i")
	})
	if err != nil {
		return "", err
	}
	if response.status == http.StatusForbidden {
		return "", errors.New("需要人工验证：OpenAI Sentinel 拒绝了自动请求，请使用手动授权")
	}
	if response.status == http.StatusTooManyRequests {
		return "", errors.New("OpenAI Sentinel 请求过于频繁，请稍后重试")
	}
	if response.status != http.StatusOK {
		return "", fmt.Errorf("OpenAI Sentinel 返回 HTTP %d", response.status)
	}
	var challenge struct {
		Success     *bool           `json:"success"`
		Token       string          `json:"token"`
		E           json.RawMessage `json:"e"`
		Error       json.RawMessage `json:"error"`
		ProofOfWork struct {
			Required   bool   `json:"required"`
			Seed       string `json:"seed"`
			Difficulty string `json:"difficulty"`
		} `json:"proofofwork"`
		Turnstile struct {
			Required bool   `json:"required"`
			DX       string `json:"dx"`
		} `json:"turnstile"`
		SO struct {
			Required bool `json:"required"`
		} `json:"so"`
	}
	if json.Unmarshal(response.body, &challenge) != nil || challenge.Token == "" || (challenge.Success != nil && !*challenge.Success) ||
		(len(bytes.TrimSpace(challenge.E)) > 0 && string(bytes.TrimSpace(challenge.E)) != "null") ||
		(len(bytes.TrimSpace(challenge.Error)) > 0 && string(bytes.TrimSpace(challenge.Error)) != "null") {
		return "", errors.New("OpenAI Sentinel 未返回有效挑战")
	}
	if challenge.Turnstile.Required {
		return "", errors.New("需要人工验证：OpenAI 要求 Turnstile 验证，请使用手动授权")
	}
	if challenge.SO.Required {
		return "", errors.New("需要人工验证：OpenAI 要求会话行为验证，请使用手动授权")
	}
	proof := requirements
	if challenge.ProofOfWork.Required {
		proof, err = c.solveProofOfWork(ctx, challenge.ProofOfWork.Seed, challenge.ProofOfWork.Difficulty)
		if err != nil {
			return "", err
		}
	}
	header, _ := json.Marshal(map[string]any{
		"p": proof, "t": nil, "c": challenge.Token, "id": c.deviceID, "flow": flow,
	})
	return string(header), nil
}

func (c *openAIAuthClient) requirementsToken() string {
	config := c.fingerprintConfig(1, 0)
	encoded, _ := json.Marshal(config)
	return "gAAAAAC" + base64.StdEncoding.EncodeToString(encoded) + "~S"
}

func (c *openAIAuthClient) fingerprintConfig(attempt, elapsed int) []any {
	now := time.Now()
	perfNow := 15 + randv2.Float64()*45
	timeOrigin := float64(now.UnixMilli()) - perfNow
	if elapsed == 0 {
		elapsed = 1 + randv2.IntN(100)
	}
	return []any{
		3000, jsDateString(now), float64(4294967296), attempt, c.userAgent, nil, nil,
		c.locale, c.locale + ",en", elapsed, "undefined", "body", "Infinity",
		math.Round(perfNow*10000) / 10000, c.sentinelSID, "", 8,
		math.Round(timeOrigin*10) / 10, 0, 0, 0, 0, 0, 0, 0,
	}
}

func jsDateString(t time.Time) string {
	_, offset := t.Zone()
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	zone := t.Location().String()
	switch zone {
	case "Local", "":
		zone = t.Format("MST")
	case "Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin":
		zone = "China Standard Time"
	case "UTC", "Etc/UTC":
		zone = "Coordinated Universal Time"
	}
	return fmt.Sprintf("%s GMT%s%02d%02d (%s)", t.Format("Mon Jan 02 2006 15:04:05"), sign, offset/3600, (offset%3600)/60, zone)
}

func (c *openAIAuthClient) solveProofOfWork(ctx context.Context, seed, difficulty string) (string, error) {
	difficulty = strings.ToLower(strings.TrimSpace(difficulty))
	if seed == "" || difficulty == "" {
		return "", errors.New("OpenAI Sentinel Proof of Work 参数无效")
	}
	for _, r := range difficulty {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", errors.New("OpenAI Sentinel Proof of Work 参数无效")
		}
	}
	config := c.fingerprintConfig(0, 1)
	started := time.Now()
	for attempt := 0; attempt < 500000; attempt++ {
		if attempt&1023 == 0 {
			select {
			case <-ctx.Done():
				return "", errors.New("自动化已停止")
			default:
			}
		}
		config[3] = attempt
		if attempt > 0 {
			elapsed := int(time.Since(started).Milliseconds())
			if elapsed == 0 {
				elapsed = 1
			}
			config[9] = elapsed
		}
		encoded, _ := json.Marshal(config)
		value := base64.StdEncoding.EncodeToString(encoded)
		hash := sentinelHash(seed + value)
		if len(hash) >= len(difficulty) && hash[:len(difficulty)] <= difficulty {
			return "gAAAAAB" + value + "~S", nil
		}
	}
	return "", errors.New("OpenAI Sentinel Proof of Work 计算超时")
}

func sentinelHash(value string) string {
	h := uint32(2166136261)
	for i := 0; i < len(value); i++ {
		h ^= uint32(value[i])
		h *= 16777619
	}
	h ^= h >> 16
	h *= 2246822507
	h ^= h >> 13
	h *= 3266489909
	h ^= h >> 16
	return padSentinelHash(strconv.FormatUint(uint64(h), 16))
}

func padSentinelHash(hash string) string {
	for len(hash) < 8 {
		hash = "0" + hash
	}
	return hash
}
