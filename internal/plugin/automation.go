package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const automationTimeout = 6 * time.Minute

var (
	autoSlots  = make(chan struct{}, 2)
	autoActive = map[string]context.CancelFunc{}
)

type automationStatus struct {
	Action   string    `json:"action"`
	State    string    `json:"state"`
	Step     string    `json:"step,omitempty"`
	Message  string    `json:"message,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
}

func cancelAutomationLocked() {
	for _, cancel := range autoActive {
		cancel()
	}
}

func startAutomation(req managementRequest) managementResponse {
	var in struct {
		ID     string   `json:"id"`
		IDs    []string `json:"ids"`
		Action string   `json:"action"`
	}
	if len(req.Body) > 512<<10 || json.Unmarshal(req.Body, &in) != nil {
		return jsonError(400, "自动化请求无效")
	}
	if in.Action != "siwc" && in.Action != "relogin" {
		return jsonError(400, "请选择账号及自动化类型")
	}
	if len(in.IDs) > 0 {
		return startAutomationBatch(in.IDs, in.Action)
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" || len(in.ID) > 512 {
		return jsonError(400, "请选择账号及自动化类型")
	}

	mu.Lock()
	if !online {
		mu.Unlock()
		return jsonError(409, "插件尚未启动")
	}
	if invalid {
		msg := storageError
		mu.Unlock()
		return jsonError(500, msg)
	}
	if _, active := autoActive[in.ID]; active {
		mu.Unlock()
		return jsonError(409, "该账号已有自动化任务运行中")
	}
	email := state.Links[in.ID]
	blob, saved := state.Credentials[in.ID]
	mu.Unlock()
	if email == "" || !saved {
		return jsonError(400, "请先关联该账号并加密保存密码和 2FA 密钥")
	}
	credential, err := openCredential(in.ID, email, blob)
	if err != nil {
		return jsonError(409, err.Error())
	}
	if in.Action == "siwc" && !credential.canPasswordLogin() {
		return jsonError(400, "自动绑定 SIWC 需要已关联的账号密码和 2FA 密钥")
	}
	if in.Action == "relogin" && !credential.canRefreshOAuth() && !credential.canPasswordLogin() {
		return jsonError(400, "未保存可用的 OAuth 刷新令牌或账号密码，无法自动重新登录")
	}

	ctx, cancel := context.WithTimeout(context.Background(), automationTimeout)
	mu.Lock()
	if !online {
		mu.Unlock()
		cancel()
		return jsonError(409, "插件尚未启动")
	}
	if _, active := autoActive[in.ID]; active {
		mu.Unlock()
		cancel()
		return jsonError(409, "该账号已有自动化任务运行中")
	}
	currentBlob, stillSaved := state.Credentials[in.ID]
	if state.Links[in.ID] != email || !stillSaved || currentBlob.Ciphertext != blob.Ciphertext {
		mu.Unlock()
		cancel()
		return jsonError(409, "账号关联已变化，请刷新后重试")
	}
	previous, hadPrevious := state.Automation[in.ID]
	autoActive[in.ID] = cancel
	state.Automation[in.ID] = automationStatus{Action: in.Action, State: "running", Step: "准备", Started: time.Now().UTC()}
	if !persist() {
		delete(autoActive, in.ID)
		if hadPrevious {
			state.Automation[in.ID] = previous
		} else {
			delete(state.Automation, in.ID)
		}
		msg := storageError
		mu.Unlock()
		cancel()
		return jsonError(500, msg)
	}
	tasks.Add(1)
	mu.Unlock()

	go runAutomation(ctx, in.ID, email, credential, in.Action)
	return jsonResponse(202, map[string]any{"started": true, "action": in.Action})
}

// startAutomationBatch reuses the single-account validation and persistence path,
// so batch requests keep the same credential, duplicate-task and cancellation rules.
func startAutomationBatch(ids []string, action string) managementResponse {
	if len(ids) == 0 || len(ids) > 500 {
		return jsonError(400, "请选择 1 至 500 个账号")
	}
	clean := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 512 {
			return jsonError(400, "批量自动化账号无效")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		clean = append(clean, id)
	}
	started, skipped := 0, 0
	for _, id := range clean {
		body, _ := json.Marshal(map[string]string{"id": id, "action": action})
		response := startAutomation(managementRequest{Body: body})
		switch response.StatusCode {
		case http.StatusAccepted:
			started++
		case http.StatusBadRequest, http.StatusConflict:
			skipped++
		default:
			return jsonError(500, "批量启动自动化失败")
		}
	}
	return jsonResponse(http.StatusAccepted, map[string]any{"started": started, "skipped": skipped, "action": action})
}

func cancelAutomation(req managementRequest) managementResponse {
	var in struct {
		ID string `json:"id"`
	}
	if len(req.Body) > 8<<10 || (len(req.Body) > 0 && json.Unmarshal(req.Body, &in) != nil) {
		return jsonError(400, "取消请求无效")
	}
	in.ID = strings.TrimSpace(in.ID)
	mu.Lock()
	defer mu.Unlock()
	count := 0
	if in.ID != "" {
		if cancel, ok := autoActive[in.ID]; ok {
			cancel()
			count = 1
		}
	} else {
		for _, cancel := range autoActive {
			cancel()
			count++
		}
	}
	return jsonResponse(200, map[string]int{"cancelled": count})
}

func runAutomation(ctx context.Context, id, email string, credential accountCredential, action string) {
	defer tasks.Done()
	var message string
	var failure error
	defer func() {
		if recovered := recover(); recovered != nil {
			failure = errors.New("自动化内部错误")
		}
		cancelled := ctx.Err() == context.Canceled
		if ctx.Err() == context.DeadlineExceeded {
			failure = errors.New("自动化超时")
		}
		mu.Lock()
		if _, linked := state.Links[id]; !linked {
			delete(state.Automation, id)
		} else {
			status := state.Automation[id]
			status.Finished = time.Now().UTC()
			if cancelled {
				status.State = "canceled"
				status.Step = ""
				status.Message = "自动化已停止"
			} else if failure != nil {
				status.State = "failed"
				status.Step = ""
				status.Message = safeAutomationMessage(failure)
			} else {
				status.State = "success"
				status.Step = "完成"
				status.Message = message
			}
			state.Automation[id] = status
		}
		delete(autoActive, id)
		persist()
		mu.Unlock()
	}()

	select {
	case autoSlots <- struct{}{}:
		defer func() { <-autoSlots }()
	case <-ctx.Done():
		failure = errors.New("自动化已停止")
		return
	}
	message, failure = performAutomation(ctx, id, email, credential, action)
}

func safeAutomationMessage(err error) string {
	if err == nil {
		return ""
	}
	message := strings.TrimSpace(err.Error())
	if message == "" {
		return "自动化失败"
	}
	runes := []rune(message)
	if len(runes) > 240 {
		message = string(runes[:240]) + "…"
	}
	return message
}

func setAutomationStep(id, step string) {
	mu.Lock()
	defer mu.Unlock()
	status, ok := state.Automation[id]
	if !ok || status.State != "running" {
		return
	}
	status.Step = step
	state.Automation[id] = status
	persist()
}

type oauthStartResponse struct {
	Status       string `json:"status"`
	URL          string `json:"url"`
	State        string `json:"state"`
	Flow         string `json:"flow"`
	ExpiresIn    int    `json:"expires_in"`
	TargetAuthID string `json:"target_auth_id"`
}

type oauthPollResponse struct {
	Status            string `json:"status"`
	Error             string `json:"error"`
	AuthID            string `json:"auth_id"`
	Saved             *bool  `json:"saved"`
	Adopted           *bool  `json:"adopted"`
	AdoptionError     string `json:"adoption_error"`
	VerificationError string `json:"verification_error"`
	RequiresSignIn    *bool  `json:"requires_sign_in"`
}

func performAutomation(ctx context.Context, id, email string, creds accountCredential, action string) (string, error) {
	setAutomationStep(id, "核验 CPA 与账号")
	if err := verifyHost(ctx); err != nil {
		return "", safeCPAError(err)
	}
	accounts, err := list()
	if err != nil {
		return "", err
	}
	var target *credential
	for i := range accounts {
		if accounts[i].ID == id {
			target = &accounts[i]
			break
		}
	}
	if target == nil {
		return "", errors.New("目标认证文件不存在，请刷新后重试")
	}
	if target.Email == "" {
		target.read()
	}
	if target.Email != "" && emailKey(target.Email) != emailKey(email) {
		return "", errors.New("关联邮箱与认证文件不一致，请重新关联")
	}

	if action == "relogin" && creds.canRefreshOAuth() {
		setAutomationStep(id, "刷新 OAuth 令牌")
		updated, refreshErr := refreshImportedOAuth(ctx, *target, creds)
		if refreshErr == nil {
			setAutomationStep(id, "复核目标账号")
			if err := verifyAutomationTarget(ctx, id, action); err != nil {
				return "", err
			}
			return "OAuth 凭据自动续期完成", nil
		}
		// Fall back to account credentials only when no token rotation happened.
		if updated.RefreshToken != creds.RefreshToken || !creds.canPasswordLogin() {
			return "", refreshErr
		}
	}
	if action == "siwc" && !creds.canPasswordLogin() {
		return "", errors.New("自动绑定 SIWC 需要账号密码和 2FA 密钥")
	}
	if action == "relogin" && !creds.canPasswordLogin() {
		return "", errors.New("未保存可用的 OAuth 刷新令牌或账号密码，无法自动重新登录")
	}

	setAutomationStep(id, "创建 OAuth 会话")
	start, err := beginCPAOAuth(ctx, id, action)
	if err != nil {
		return "", err
	}

	setAutomationStep(id, "自动登录 OpenAI")
	callbackURL, err := completeOpenAILogin(ctx, start.URL, email, creds.Password, creds.TwoFA)
	if err != nil {
		abandonCPAOAuth(start.State)
		return "", err
	}

	setAutomationStep(id, "提交 OAuth 回调")
	callbackErr := submitCPACallback(ctx, callbackURL, start.State, action == "siwc")
	if callbackErr != nil {
		// A retry may race with CPA's own callback waiter. Accept the result only
		// when CPA independently reports a completed session below.
		if _, pollErr := pollCPAStatus(ctx, start.State, 3*time.Second); pollErr != nil {
			abandonCPAOAuth(start.State)
			return "", callbackErr
		}
	}

	setAutomationStep(id, "等待 CPA 保存凭据")
	status, err := pollCPAStatus(ctx, start.State, 2*time.Minute)
	if err != nil {
		return "", err
	}
	if action == "relogin" {
		if status.AuthID != "" && status.AuthID != id {
			return "", errors.New("CPA 将凭据保存到了其他认证文件")
		}
		if status.Saved != nil && !*status.Saved {
			return "", errors.New("CPA 未确认凭据已保存")
		}
		if status.Adopted != nil && !*status.Adopted {
			return "", errors.New("凭据已保存，但 CPA 运行态未采用新凭据")
		}
		if status.AdoptionError != "" {
			return "", errors.New("凭据已保存，但 CPA 运行态未采用新凭据")
		}
		if status.VerificationError != "" {
			return "", errors.New("凭据已更新，但 CPA 模型验证未通过")
		}
		if status.RequiresSignIn != nil && *status.RequiresSignIn {
			return "", errors.New("新凭据仍要求重新登录")
		}
	}

	setAutomationStep(id, "复核目标账号")
	if err := verifyAutomationTarget(ctx, id, action); err != nil {
		return "", err
	}
	if action == "siwc" {
		return "SIWC 自动绑定完成", nil
	}
	return "自动重新登录完成", nil
}

func beginCPAOAuth(ctx context.Context, id, action string) (oauthStartResponse, error) {
	endpoint := "/v8/management/oauth/auth-url"
	body := map[string]any{"provider": "codex", "name": id}
	if action == "siwc" {
		endpoint = "/v8/management/oauth/siwc/bind"
		body = map[string]any{"name": id}
	}
	var start oauthStartResponse
	if err := managementAt(ctx, http.MethodPost, endpoint, body, &start); err != nil {
		return start, safeCPAError(err)
	}
	if start.Status != "" && start.Status != "ok" {
		return start, errors.New("CPA 未创建 OAuth 会话")
	}
	if start.State == "" || !validOpenAIAuthURL(start.URL, start.State) {
		return start, errors.New("CPA 返回的授权地址或状态校验失败")
	}
	if action == "siwc" && start.Flow != "siwc_bind" {
		return start, errors.New("CPA 返回的 SIWC 授权流程不匹配")
	}
	if action == "relogin" && start.TargetAuthID != id {
		return start, errors.New("CPA 返回的重新登录目标账号不匹配")
	}
	return start, nil
}

func validOpenAIAuthURL(raw, state string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "auth.openai.com" || u.User != nil {
		return false
	}
	return state != "" && u.Query().Get("state") == state
}

func submitCPACallback(ctx context.Context, raw, expectedState string, siwc bool) error {
	u, err := url.Parse(raw)
	if err != nil || !isLoopbackCallback(u) || u.Fragment != "" {
		return errors.New("自动登录返回的回调地址无效")
	}
	query := u.Query()
	if query.Get("error") != "" {
		return errors.New("OpenAI 拒绝了授权请求")
	}
	code, state, clientID := query.Get("code"), query.Get("state"), query.Get("client_id")
	if code == "" || state == "" || state != expectedState {
		return errors.New("OAuth 回调缺少授权码或状态不匹配")
	}
	if siwc && clientID == "" {
		return errors.New("SIWC 回调缺少 client_id")
	}
	body := map[string]any{
		"provider": "codex", "state": state, "code": code, "redirect_url": raw,
	}
	if clientID != "" {
		body["client_id"] = clientID
	}
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.New("自动化已停止")
			case <-timer.C:
			}
		}
		err = managementAt(ctx, http.MethodPost, "/v8/management/oauth/callback", body, nil)
		if err == nil {
			return nil
		}
		var responseErr *managementError
		if !errors.As(err, &responseErr) || (responseErr.Status != 409 && responseErr.Status != 429 && responseErr.Status < 500) {
			return safeCPAError(err)
		}
		last = err
	}
	return safeCPAError(last)
}

func pollCPAStatus(ctx context.Context, state string, timeout time.Duration) (oauthPollResponse, error) {
	deadline := time.Now().Add(timeout)
	endpoint := "/v8/management/oauth/status?state=" + url.QueryEscape(state)
	for {
		var result oauthPollResponse
		if err := managementAt(ctx, http.MethodGet, endpoint, nil, &result); err != nil {
			return result, safeCPAError(err)
		}
		switch result.Status {
		case "ok":
			return result, nil
		case "wait", "":
		case "error":
			return result, errors.New(safeOAuthStatusError(result.Error))
		default:
			return result, errors.New("CPA 返回了未知授权状态")
		}
		if !time.Now().Before(deadline) {
			return result, errors.New("等待 CPA 保存凭据超时")
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, errors.New("自动化已停止")
		case <-timer.C:
		}
	}
}

func safeOAuthStatusError(message string) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "timeout"):
		return "等待 OAuth 回调超时"
	case strings.Contains(lower, "state"):
		return "OAuth 状态校验失败"
	case strings.Contains(lower, "target") || strings.Contains(lower, "match"):
		return "登录账号与目标认证文件不匹配"
	case strings.Contains(lower, "exchange") || strings.Contains(lower, "token"):
		return "CPA 未能交换授权令牌"
	case strings.Contains(lower, "save"):
		return "CPA 未能保存新凭据"
	default:
		return "CPA 报告授权失败"
	}
}

func safeCPAError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return errors.New("自动化已停止")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("自动化超时")
	}
	var responseErr *managementError
	if errors.As(err, &responseErr) {
		switch {
		case responseErr.Status == http.StatusUnauthorized || responseErr.Status == http.StatusForbidden:
			return errors.New("CPA 管理认证失败，请检查管理密钥")
		case responseErr.Status == http.StatusNotFound:
			return errors.New("CPA 管理接口或目标账号不存在")
		case responseErr.Status == http.StatusConflict:
			return errors.New("CPA 授权会话状态冲突，请稍后重试")
		case responseErr.Status == http.StatusTooManyRequests:
			return errors.New("CPA 请求过于频繁，请稍后重试")
		case responseErr.Status >= 500:
			return errors.New("CPA 内部错误，请稍后重试")
		default:
			return errors.New("CPA 拒绝了请求，请检查账号与授权状态")
		}
	}
	return errors.New("无法连接本机 CPA 或响应无效")
}

func verifyAutomationTarget(ctx context.Context, id, action string) error {
	var last error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.New("自动化已停止")
			case <-timer.C:
			}
		}
		accounts, err := list()
		if err != nil {
			last = err
			continue
		}
		if action == "relogin" {
			refreshSignInState(accounts)
		}
		found := false
		for i := range accounts {
			if accounts[i].ID != id {
				continue
			}
			found = true
			accounts[i].read()
			if !accounts[i].Known {
				last = errors.New("无法读取更新后的认证文件")
				break
			}
			if action == "siwc" && !accounts[i].Bound {
				last = errors.New("CPA 报告完成，但 SIWC 仍未绑定")
				break
			}
			if action == "relogin" && accounts[i].RequiresSignIn {
				last = errors.New("新凭据仍要求重新登录")
				break
			}
			return nil
		}
		if !found {
			last = errors.New("授权后目标认证文件不存在")
		}
	}
	if last == nil {
		last = errors.New("无法确认授权结果")
	}
	return last
}

// abandonCPAOAuth releases a pending CPA OAuth session after a pre-callback
// failure so the user can retry immediately instead of waiting for its TTL.
func abandonCPAOAuth(state string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = managementAt(ctx, http.MethodPost, "/v8/management/oauth/callback", map[string]any{
		"provider": "codex", "state": state, "error": "automation_failed",
	}, nil)
}
