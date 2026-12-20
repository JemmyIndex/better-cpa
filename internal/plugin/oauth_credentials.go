package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"better-cpa/internal/credentials"
)

const (
	openAITokenURL         = "https://auth.openai.com/oauth/token"
	openAICodexClientID    = "app_EMoamEEZ73f0CkXaXp7hrann"
	openAIRefreshTimeout   = 35 * time.Second
	maxOAuthResponseBytes  = 128 << 10
	oauthTokenFieldLimit   = 32 << 10
	oauthRefreshScopeValue = "openid profile email"
)

type oauthRefreshResult struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	AccountID    string
	Email        string
	PlanType     string
	ExpiresIn    int64
}

// importedCredential extracts the token material that CPA saved. It never
// returns the record itself or any provider message to the browser.
func importedCredential(r credentials.Record) (accountCredential, bool) {
	if !strings.EqualFold(r.Provider(), "codex") {
		return accountCredential{}, false
	}
	var out accountCredential
	out.Password = recordString(r.Data, "password")
	out.TwoFA = recordString(r.Data, "twofa", "two_factor_secret")
	out.RefreshToken = recordString(r.Data, "refresh_token", "refreshToken")
	out.AccessToken = recordString(r.Data, "access_token", "accessToken")
	out.IDToken = recordString(r.Data, "id_token", "idToken")
	out.AccountID = recordString(r.Data, "account_id", "accountId")
	out.LastRefresh = recordString(r.Data, "last_refresh", "lastRefresh")
	out.Expired = recordString(r.Data, "expired")
	out.PlanType = recordString(r.Data, "plan_type", "planType")
	out.Email = emailKey(recordString(r.Data, "email"))
	if out.Email == "" {
		out.Email = emailFromTokens(out.IDToken, out.AccessToken)
	}
	if out.AccountID == "" {
		out.AccountID = accountIDFromTokens(out.IDToken, out.AccessToken)
	}
	if out.PlanType == "" {
		out.PlanType = planTypeFromTokens(out.IDToken, out.AccessToken)
	}
	if !validEmail(out.Email) || (!out.hasOAuthMaterial() && !out.canPasswordLogin()) {
		return accountCredential{}, false
	}
	if err := normalizeOAuthCredential(&out); err != nil {
		return accountCredential{}, false
	}
	return out, true
}

func observedOAuthCredential(m metadata, email string) accountCredential {
	out := accountCredential{
		Email:        emailKey(email),
		RefreshToken: m.Refresh,
		AccessToken:  m.Access,
		IDToken:      m.IDToken,
		AccountID:    m.AccountID,
		LastRefresh:  m.LastRefresh,
		Expired:      m.Expired,
		PlanType:     m.PlanType,
	}
	if out.Email == "" {
		out.Email = emailKey(m.Email)
	}
	if out.Email == "" {
		out.Email = emailFromTokens(out.IDToken, out.AccessToken)
	}
	if out.AccountID == "" {
		out.AccountID = accountIDFromTokens(out.IDToken, out.AccessToken)
	}
	if out.PlanType == "" {
		out.PlanType = planTypeFromTokens(out.IDToken, out.AccessToken)
	}
	return out
}

func recordString(data map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := data[key]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) == nil {
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return ""
}

func decodeJWTClaims(token string) map[string]any {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	return claims
}

func nestedClaimString(claims map[string]any, keys ...string) string {
	var value any = claims
	for _, key := range keys {
		object, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		value = object[key]
	}
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func tokenClaims(token string) (email, accountID, planType string) {
	claims := decodeJWTClaims(token)
	if claims == nil {
		return "", "", ""
	}
	email = firstNonEmpty(
		nestedClaimString(claims, "email"),
		nestedClaimString(claims, "https://api.openai.com/profile", "email"),
		nestedClaimString(claims, "https://api.openai.com/auth", "email"),
	)
	accountID = firstNonEmpty(
		nestedClaimString(claims, "https://api.openai.com/auth", "chatgpt_account_id"),
		nestedClaimString(claims, "https://api.openai.com/auth", "account_id"),
	)
	planType = firstNonEmpty(
		nestedClaimString(claims, "https://api.openai.com/auth", "chatgpt_plan_type"),
		nestedClaimString(claims, "plan_type"),
	)
	return emailKey(email), accountID, planType
}

func emailFromTokens(tokens ...string) string {
	for _, token := range tokens {
		if email, _, _ := tokenClaims(token); email != "" {
			return email
		}
	}
	return ""
}

func accountIDFromTokens(tokens ...string) string {
	for _, token := range tokens {
		if _, accountID, _ := tokenClaims(token); accountID != "" {
			return accountID
		}
	}
	return ""
}

func planTypeFromTokens(tokens ...string) string {
	for _, token := range tokens {
		if _, _, planType := tokenClaims(token); planType != "" {
			return planType
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func rememberImportedCredential(id, email string, credential accountCredential) bool {
	email = emailKey(email)
	if id == "" || !validEmail(email) {
		return false
	}
	blob, err := sealCredential(id, email, credential)
	if err != nil {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if !online || invalid {
		return false
	}
	if _, active := autoActive[id]; active {
		return false
	}
	oldLink, hadLink := state.Links[id]
	oldCredential, hadCredential := state.Credentials[id]
	oldAutomation, hadAutomation := state.Automation[id]
	if oldLink != "" && emailKey(oldLink) != email {
		delete(state.Automation, id)
	}
	state.Links[id] = email
	state.Credentials[id] = blob
	if !persist() {
		if hadLink {
			state.Links[id] = oldLink
		} else {
			delete(state.Links, id)
		}
		if hadCredential {
			state.Credentials[id] = oldCredential
		} else {
			delete(state.Credentials, id)
		}
		if hadAutomation {
			state.Automation[id] = oldAutomation
		} else {
			delete(state.Automation, id)
		}
		return false
	}
	return true
}

func mergeOAuthCredential(dst *accountCredential, src accountCredential) {
	if src.RefreshToken != "" {
		dst.RefreshToken = src.RefreshToken
	}
	if src.AccessToken != "" {
		dst.AccessToken = src.AccessToken
	}
	if src.IDToken != "" {
		dst.IDToken = src.IDToken
	}
	if src.AccountID != "" {
		dst.AccountID = src.AccountID
	}
	if src.LastRefresh != "" {
		dst.LastRefresh = src.LastRefresh
	}
	if src.Expired != "" {
		dst.Expired = src.Expired
	}
	if src.PlanType != "" {
		dst.PlanType = src.PlanType
	}
}

func credentialTime(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02T15:04:05"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

// syncObservedOAuthCredentials keeps an encrypted copy of already imported
// Codex credentials. It is intentionally passive: it does not refresh or
// replace CPA's credential, and only updates a newer observed token when CPA
// has rotated it outside this plugin.
func syncObservedOAuthCredentials(accounts []credential, observed []metadata) {
	if len(accounts) == 0 || len(observed) != len(accounts) {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if !online || invalid {
		return
	}
	oldLinks := cloneStringMap(state.Links)
	oldCredentials := cloneCredentialMap(state.Credentials)
	changed := false
	for i := range accounts {
		id := accounts[i].ID
		m := observed[i]
		email := emailKey(accounts[i].Email)
		if email == "" {
			email = emailKey(m.Email)
		}
		if !validEmail(email) || strings.TrimSpace(m.Refresh) == "" {
			continue
		}
		if link := emailKey(state.Links[id]); link != "" && link != email {
			continue
		}
		current := observedOAuthCredential(m, email)
		if current.RefreshToken == "" {
			continue
		}
		existingBlob, hasBlob := state.Credentials[id]
		if hasBlob {
			existing, err := openCredential(id, email, existingBlob)
			if err != nil {
				continue
			}
			if existing.RefreshToken == current.RefreshToken && (current.AccessToken == "" || existing.AccessToken == current.AccessToken) &&
				(current.IDToken == "" || existing.IDToken == current.IDToken) {
				continue
			}
			if existing.RefreshToken != "" && existing.LastRefresh != "" {
				oldTime, oldOK := credentialTime(existing.LastRefresh)
				newTime, newOK := credentialTime(current.LastRefresh)
				if oldOK && newOK && !newTime.After(oldTime) {
					continue
				}
			}
			mergeOAuthCredential(&existing, current)
			blob, err := sealCredential(id, email, existing)
			if err != nil {
				continue
			}
			state.Credentials[id] = blob
		} else {
			blob, err := sealCredential(id, email, current)
			if err != nil {
				continue
			}
			state.Credentials[id] = blob
		}
		state.Links[id] = email
		changed = true
	}
	if changed && !persist() {
		state.Links = oldLinks
		state.Credentials = oldCredentials
	}
}

func cloneStringMap(source map[string]string) map[string]string {
	out := make(map[string]string, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func cloneCredentialMap(source map[string]encryptedCredential) map[string]encryptedCredential {
	out := make(map[string]encryptedCredential, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func readAuthFileJSON(index string) (map[string]any, error) {
	raw, err := host("host.auth.get", map[string]string{"auth_index": index})
	if err != nil {
		return nil, errors.New("无法读取目标认证文件")
	}
	var response struct {
		JSON map[string]any `json:"json"`
	}
	if json.Unmarshal(raw, &response) != nil || len(response.JSON) == 0 {
		return nil, errors.New("无法读取目标认证文件")
	}
	return response.JSON, nil
}

func authJSONString(data map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := data[key].(string); ok {
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return ""
}

func selectOAuthRefreshToken(saved accountCredential, current map[string]any) string {
	currentToken := authJSONString(current, "refresh_token", "refreshToken")
	savedToken := strings.TrimSpace(saved.RefreshToken)
	if savedToken == "" {
		return currentToken
	}
	if currentToken == "" || currentToken == savedToken {
		return savedToken
	}
	// If CPA rotated the token independently, prefer the newer known copy.
	savedTime, savedOK := credentialTime(saved.LastRefresh)
	currentTime, currentOK := credentialTime(authJSONString(current, "last_refresh", "lastRefresh"))
	if savedOK && currentOK {
		if savedTime.After(currentTime) {
			return savedToken
		}
		return currentToken
	}
	return savedToken
}

func oauthProviderErrorCode(body []byte) string {
	var object struct {
		Code  string          `json:"code"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &object) != nil {
		return ""
	}
	if object.Code != "" {
		return object.Code
	}
	if len(object.Error) == 0 || string(object.Error) == "null" {
		return ""
	}
	var text string
	if json.Unmarshal(object.Error, &text) == nil {
		return text
	}
	var inner struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(object.Error, &inner) == nil {
		return inner.Code
	}
	return ""
}

func safeOAuthRefreshError(status int, code string) error {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "refresh_token_invalidated", "refresh_token_expired", "refresh_token_reused", "token_revoked", "invalid_grant":
		return errors.New("保存的 OAuth 刷新令牌已失效或已被使用，请重新导入最新凭证或使用手动授权")
	case "invalid_client", "unauthorized_client":
		return errors.New("OAuth 客户端配置无效，无法自动刷新凭证")
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return errors.New("OpenAI 拒绝了 OAuth 刷新凭证，请重新导入有效凭证或使用手动授权")
	case status == http.StatusTooManyRequests:
		return errors.New("OpenAI 令牌服务限流，请稍后重试")
	case status >= 500:
		return errors.New("OpenAI 令牌服务暂时不可用，请稍后重试")
	default:
		return errors.New("OpenAI 拒绝了 OAuth 刷新请求")
	}
}

func exchangeOpenAIRefreshToken(ctx context.Context, refreshToken string) (oauthRefreshResult, error) {
	var result oauthRefreshResult
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" || len(refreshToken) > oauthTokenFieldLimit {
		return result, errors.New("OAuth 刷新令牌为空或过长")
	}
	client, err := openAIHTTPClientFactory()
	if err != nil {
		return result, errors.New("无法初始化 OAuth 刷新客户端")
	}
	refreshCtx, cancel := context.WithTimeout(ctx, openAIRefreshTimeout)
	defer cancel()
	form := url.Values{
		"client_id":     {openAICodexClientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"scope":         {oauthRefreshScopeValue},
	}
	req, err := http.NewRequestWithContext(refreshCtx, http.MethodPost, openAITokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return result, errors.New("无法创建 OAuth 刷新请求")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "better-cpa/"+pluginVersion)
	resp, err := client.Do(req)
	if err != nil {
		if refreshCtx.Err() != nil {
			return result, errors.New("OAuth 刷新请求超时或已取消")
		}
		return result, errors.New("无法连接 OpenAI 刷新 OAuth 令牌")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthResponseBytes+1))
	if err != nil || len(body) > maxOAuthResponseBytes {
		return result, errors.New("OpenAI 返回的 OAuth 刷新结果无效")
	}
	if resp.StatusCode != http.StatusOK {
		return result, safeOAuthRefreshError(resp.StatusCode, oauthProviderErrorCode(body))
	}
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		ExpiresIn    int64  `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if json.Unmarshal(body, &payload) != nil || strings.TrimSpace(payload.AccessToken) == "" || strings.TrimSpace(payload.RefreshToken) == "" {
		return result, errors.New("OpenAI 返回的 OAuth 刷新结果无效")
	}
	result.AccessToken = strings.TrimSpace(payload.AccessToken)
	result.RefreshToken = strings.TrimSpace(payload.RefreshToken)
	result.IDToken = strings.TrimSpace(payload.IDToken)
	result.ExpiresIn = payload.ExpiresIn
	if result.ExpiresIn <= 0 {
		result.ExpiresIn = 3600
	}
	if result.Email, result.AccountID, result.PlanType = tokenClaims(result.IDToken); result.Email == "" || result.AccountID == "" {
		accessEmail, accessAccount, accessPlan := tokenClaims(result.AccessToken)
		if result.Email == "" {
			result.Email = accessEmail
		}
		if result.AccountID == "" {
			result.AccountID = accessAccount
		}
		if result.PlanType == "" {
			result.PlanType = accessPlan
		}
	}
	return result, nil
}

func authFileNameForCredential(target credential) string {
	for _, candidate := range []string{target.ID, target.Name} {
		if candidate = strings.TrimSpace(candidate); strings.HasSuffix(strings.ToLower(candidate), ".json") {
			return candidate
		}
	}
	return ""
}

func replaceStoredCredential(id string, updated accountCredential) error {
	blob, err := sealCredential(id, updated.Email, updated)
	if err != nil {
		return errors.New("无法加密保存刷新后的 OAuth 凭证")
	}
	mu.Lock()
	defer mu.Unlock()
	if !online || invalid {
		return errors.New("无法保存刷新后的 OAuth 凭证")
	}
	oldLink, hadLink := state.Links[id]
	oldCredential, hadCredential := state.Credentials[id]
	if oldLink != "" && emailKey(oldLink) != emailKey(updated.Email) {
		return errors.New("账号关联已变化，请刷新后重试")
	}
	state.Links[id] = emailKey(updated.Email)
	state.Credentials[id] = blob
	if !persist() {
		if hadLink {
			state.Links[id] = oldLink
		} else {
			delete(state.Links, id)
		}
		if hadCredential {
			state.Credentials[id] = oldCredential
		} else {
			delete(state.Credentials, id)
		}
		return errors.New("无法保存刷新后的 OAuth 凭证")
	}
	return nil
}

// refreshImportedOAuth exchanges a saved OpenAI refresh token and writes the
// rotated token bundle back to both encrypted plugin state and CPA's physical
// auth file. It deliberately never returns provider response bodies.
func refreshImportedOAuth(ctx context.Context, target credential, saved accountCredential) (accountCredential, error) {
	if target.index == "" {
		return saved, errors.New("无法定位目标认证文件")
	}
	fileName := authFileNameForCredential(target)
	if fileName == "" {
		return saved, errors.New("目标认证文件名无效，无法写回凭据")
	}
	current, err := readAuthFileJSON(target.index)
	if err != nil {
		return saved, err
	}
	email := emailKey(saved.Email)
	if email == "" {
		email = emailKey(target.Email)
	}
	if currentEmail := emailKey(authJSONString(current, "email")); currentEmail != "" && email != "" && currentEmail != email {
		return saved, errors.New("账号关联邮箱与认证文件不一致，请重新关联")
	}
	refreshToken := selectOAuthRefreshToken(saved, current)
	if refreshToken == "" {
		return saved, errors.New("未保存可用的 OAuth 刷新令牌")
	}
	setAutomationStep(target.ID, "刷新 OAuth 令牌")
	result, err := exchangeOpenAIRefreshToken(ctx, refreshToken)
	if err != nil {
		return saved, err
	}
	if ctx.Err() != nil {
		return saved, errors.New("自动化已停止")
	}
	if result.Email != "" && email != "" && emailKey(result.Email) != email {
		return saved, errors.New("OAuth 刷新返回的账号与目标账号不一致")
	}
	expectedAccount := firstNonEmpty(saved.AccountID, authJSONString(current, "account_id"))
	if result.AccountID != "" && expectedAccount != "" && result.AccountID != expectedAccount {
		return saved, errors.New("OAuth 刷新返回的账号与目标账号不一致")
	}
	updated := saved
	updated.Email = email
	updated.RefreshToken = result.RefreshToken
	updated.AccessToken = result.AccessToken
	if result.IDToken != "" {
		updated.IDToken = result.IDToken
	}
	if result.AccountID != "" {
		updated.AccountID = result.AccountID
	}
	if result.PlanType != "" {
		updated.PlanType = result.PlanType
	}
	now := time.Now().UTC()
	updated.LastRefresh = now.Format(time.RFC3339)
	updated.Expired = now.Add(time.Duration(result.ExpiresIn) * time.Second).Format(time.RFC3339)
	if err := replaceStoredCredential(target.ID, updated); err != nil {
		return saved, err
	}
	current["access_token"] = updated.AccessToken
	current["refresh_token"] = updated.RefreshToken
	if updated.IDToken != "" {
		current["id_token"] = updated.IDToken
	}
	if updated.AccountID != "" {
		current["account_id"] = updated.AccountID
	}
	if updated.PlanType != "" {
		current["plan_type"] = updated.PlanType
	}
	current["expired"] = updated.Expired
	current["last_refresh"] = updated.LastRefresh
	if authJSONString(current, "type") == "" {
		current["type"] = "codex"
	}
	if authJSONString(current, "email") == "" {
		current["email"] = updated.Email
	}
	setAutomationStep(target.ID, "写回 CPA 认证文件")
	raw, err := json.Marshal(current)
	if err != nil {
		return updated, errors.New("无法编码刷新后的 OAuth 凭证")
	}
	if _, err := host("host.auth.save", hostAuthSaveRequest{Name: fileName, JSON: raw}); err != nil {
		return updated, errors.New("OAuth 已刷新，但无法写回 CPA 认证文件；刷新后的凭据已加密保留")
	}
	return updated, nil
}
