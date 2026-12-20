package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	codexUsageURL          = "https://chatgpt.com/backend-api/wham/usage"
	codexSubscriptionsURL  = "https://chatgpt.com/backend-api/subscriptions"
	codexQuotaUserAgent    = "codex-tui/0.149.1 (Mac OS 26.5.2; arm64) iTerm.app/3.6.11 (codex-tui; 0.149.1)"
	quotaQueryTimeout      = 45 * time.Second
	quotaWindowFiveHours   = int64(5 * 60 * 60)
	quotaWindowWeekly      = int64(7 * 24 * 60 * 60)
	quotaWindowMonthMin    = int64(28 * 24 * 60 * 60)
	quotaWindowMonthMax    = int64(31 * 24 * 60 * 60)
	quotaUsedPercentMax    = 100.0
	quotaMinimumWindowSize = int64(60)
)

type quotaWindow struct {
	ID                 string     `json:"id"`
	Label              string     `json:"label"`
	UsedPercent        *float64   `json:"used_percent,omitempty"`
	RemainingPercent   *float64   `json:"remaining_percent,omitempty"`
	ResetAt            *time.Time `json:"reset_at,omitempty"`
	ResetAfterSeconds  *int64     `json:"reset_after_seconds,omitempty"`
	LimitWindowSeconds *int64     `json:"limit_window_seconds,omitempty"`
	LimitReached       bool       `json:"limit_reached,omitempty"`
}

type quotaResult struct {
	PlanType                string        `json:"plan_type,omitempty"`
	SubscriptionActiveUntil *time.Time    `json:"subscription_active_until,omitempty"`
	CreditBalance           string        `json:"credit_balance,omitempty"`
	CreditsUnlimited        bool          `json:"credits_unlimited,omitempty"`
	ResetCreditsAvailable   *int          `json:"reset_credits_available,omitempty"`
	ResetCreditsApplicable  *int          `json:"reset_credits_applicable,omitempty"`
	Windows                 []quotaWindow `json:"windows"`
	FetchedAt               time.Time     `json:"fetched_at"`
}

type quotaError struct {
	status  int
	message string
}

func (e *quotaError) Error() string { return e.message }

type codexQuotaWindowRaw struct {
	UsedPercent        *float64 `json:"used_percent"`
	LimitWindowSeconds *int64   `json:"limit_window_seconds"`
	ResetAt            *int64   `json:"reset_at"`
	ResetAfterSeconds  *int64   `json:"reset_after_seconds"`
	LimitReached       *bool    `json:"limit_reached"`
}

type codexQuotaRaw struct {
	PlanType  string `json:"plan_type"`
	RateLimit *struct {
		Allowed         *bool                `json:"allowed"`
		LimitReached    *bool                `json:"limit_reached"`
		PrimaryWindow   *codexQuotaWindowRaw `json:"primary_window"`
		SecondaryWindow *codexQuotaWindowRaw `json:"secondary_window"`
	} `json:"rate_limit"`
	Credits *struct {
		Balance   string `json:"balance"`
		Unlimited bool   `json:"unlimited"`
	} `json:"credits"`
	ResetCredits *struct {
		AvailableCount           *int `json:"available_count"`
		ApplicableAvailableCount *int `json:"applicable_available_count"`
	} `json:"rate_limit_reset_credits"`
}

func queryAccountQuota(req managementRequest) managementResponse {
	var in struct {
		ID string `json:"id"`
	}
	if len(req.Body) > 16<<10 || json.Unmarshal(req.Body, &in) != nil {
		return jsonError(http.StatusBadRequest, "额度查询请求无效")
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" || len(in.ID) > 512 {
		return jsonError(http.StatusBadRequest, "请选择要查询额度的账号")
	}
	if key() == "" {
		return jsonError(http.StatusBadRequest, "未配置本机 CPA 管理密钥，无法查询额度")
	}
	mu.Lock()
	onlineNow := online
	invalidNow := invalid
	mu.Unlock()
	if !onlineNow {
		return jsonError(http.StatusConflict, "插件尚未启动")
	}
	if invalidNow {
		return jsonError(http.StatusInternalServerError, storageError)
	}
	ctx, cancel := context.WithTimeout(context.Background(), quotaQueryTimeout)
	defer cancel()
	accounts, err := list()
	if err != nil {
		return jsonError(http.StatusBadGateway, "读取 CPA 认证文件列表失败")
	}
	var target *credential
	for i := range accounts {
		if accounts[i].ID == in.ID {
			target = &accounts[i]
			break
		}
	}
	if target == nil {
		return jsonError(http.StatusNotFound, "目标认证文件不存在，请刷新后重试")
	}
	m := target.read()
	if !target.Known {
		return jsonError(http.StatusConflict, "无法确认目标认证文件")
	}
	result, err := fetchCodexQuota(ctx, *target, m)
	if err != nil {
		var quotaErr *quotaError
		if errors.As(err, &quotaErr) {
			return jsonError(quotaErr.status, quotaErr.message)
		}
		return jsonError(http.StatusBadGateway, "额度查询失败，请稍后重试")
	}
	return jsonResponse(http.StatusOK, result)
}

func fetchCodexQuota(ctx context.Context, target credential, m metadata) (quotaResult, error) {
	var result quotaResult
	if target.index == "" {
		return result, &quotaError{http.StatusConflict, "目标认证文件缺少查询索引"}
	}
	accountID := firstNonEmpty(target.accountID, m.AccountID, accountIDFromTokens(m.IDToken, m.Access))
	headers := map[string]string{
		"Authorization": "Bearer $TOKEN$",
		"Content-Type":  "application/json",
		"User-Agent":    codexQuotaUserAgent,
	}
	if accountID != "" {
		headers["Chatgpt-Account-Id"] = accountID
	}
	status, body, err := codexAPICall(ctx, target, http.MethodGet, codexUsageURL, headers, "")
	if err != nil {
		return result, &quotaError{http.StatusBadGateway, "无法连接本机 CPA 查询额度"}
	}
	if status != http.StatusOK {
		return result, safeQuotaUpstreamError(status)
	}
	var usage codexQuotaRaw
	if json.Unmarshal(body, &usage) != nil {
		return result, &quotaError{http.StatusBadGateway, "额度接口返回了无效数据"}
	}
	result.PlanType = strings.TrimSpace(usage.PlanType)
	result.Windows = normalizeCodexQuotaWindows(usage)
	if usage.Credits != nil {
		result.CreditBalance = strings.TrimSpace(usage.Credits.Balance)
		result.CreditsUnlimited = usage.Credits.Unlimited
	}
	if usage.ResetCredits != nil {
		result.ResetCreditsAvailable = usage.ResetCredits.AvailableCount
		result.ResetCreditsApplicable = usage.ResetCredits.ApplicableAvailableCount
	}
	if result.PlanType == "" && len(result.Windows) == 0 && result.CreditBalance == "" && !result.CreditsUnlimited {
		return result, &quotaError{http.StatusBadGateway, "额度接口未返回可用额度数据"}
	}
	if accountID != "" {
		// This endpoint is optional in CPAMC; an unavailable subscription
		// response must not hide the usage windows we already obtained.
		subURL := codexSubscriptionsURL + "?account_id=" + url.QueryEscape(accountID)
		subStatus, subBody, subErr := codexAPICall(ctx, target, http.MethodGet, subURL, headers, "")
		if subErr == nil && subStatus == http.StatusOK {
			var subscription map[string]any
			if json.Unmarshal(subBody, &subscription) == nil {
				result.SubscriptionActiveUntil = parseQuotaTime(firstAny(subscription["active_until"], subscription["activeUntil"]))
			}
		}
	}
	result.FetchedAt = time.Now().UTC()
	return result, nil
}

func codexAPICall(ctx context.Context, target credential, method, rawURL string, headers map[string]string, data string) (int, []byte, error) {
	body := map[string]any{
		"auth_index": target.index,
		"method":     method,
		"url":        rawURL,
		"header":     headers,
	}
	if data != "" {
		body["data"] = data
	}
	var response struct {
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
	}
	if err := managementAt(ctx, http.MethodPost, "/v8/management/requests/api-call", body, &response); err != nil {
		return 0, nil, err
	}
	return response.StatusCode, []byte(response.Body), nil
}

func normalizeCodexQuotaWindows(usage codexQuotaRaw) []quotaWindow {
	windows := make([]quotaWindow, 0, 2)
	if usage.RateLimit == nil {
		return windows
	}
	limitReached := false
	if usage.RateLimit.LimitReached != nil {
		limitReached = *usage.RateLimit.LimitReached
	}
	appendWindow := func(id, fallbackLabel string, raw *codexQuotaWindowRaw) {
		if raw == nil {
			return
		}
		item := quotaWindow{ID: id, Label: quotaWindowLabel(raw.LimitWindowSeconds, fallbackLabel), LimitWindowSeconds: raw.LimitWindowSeconds}
		if raw.UsedPercent != nil && !math.IsNaN(*raw.UsedPercent) && !math.IsInf(*raw.UsedPercent, 0) {
			used := math.Max(0, math.Min(quotaUsedPercentMax, *raw.UsedPercent))
			remaining := quotaUsedPercentMax - used
			item.UsedPercent = &used
			item.RemainingPercent = &remaining
		}
		if raw.ResetAt != nil && *raw.ResetAt > 0 {
			reset := time.Unix(*raw.ResetAt, 0).UTC()
			item.ResetAt = &reset
		}
		item.ResetAfterSeconds = raw.ResetAfterSeconds
		item.LimitReached = limitReached
		if raw.LimitReached != nil {
			item.LimitReached = *raw.LimitReached
		}
		windows = append(windows, item)
	}
	appendWindow("five-hour", "5 小时限额", usage.RateLimit.PrimaryWindow)
	appendWindow("weekly", "周限额", usage.RateLimit.SecondaryWindow)
	return windows
}

func quotaWindowLabel(seconds *int64, fallback string) string {
	if seconds == nil || *seconds < quotaMinimumWindowSize {
		return fallback
	}
	switch {
	case *seconds == quotaWindowFiveHours:
		return "5 小时限额"
	case *seconds == quotaWindowWeekly:
		return "周限额"
	case *seconds >= quotaWindowMonthMin && *seconds <= quotaWindowMonthMax:
		return "月度限额"
	case *seconds%3600 == 0:
		return fmt.Sprintf("%d 小时限额", *seconds/3600)
	default:
		return fallback
	}
}

func safeQuotaUpstreamError(status int) error {
	message := "额度查询失败"
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		message = "账号令牌无效或需要重新登录，无法查询额度"
	case status == http.StatusNotFound:
		message = "当前 CPA 或账号不支持额度查询"
	case status == http.StatusTooManyRequests:
		message = "额度接口限流，请稍后重试"
	case status >= http.StatusInternalServerError:
		message = "额度接口暂时不可用，请稍后重试"
	default:
		message = fmt.Sprintf("额度查询失败（上游 HTTP %d）", status)
	}
	return &quotaError{status: http.StatusBadGateway, message: message}
}

func parseQuotaTime(value any) *time.Time {
	var text string
	switch v := value.(type) {
	case string:
		text = strings.TrimSpace(v)
	case float64:
		text = fmt.Sprintf("%.0f", v)
		if v <= 0 {
			return nil
		}
	case json.Number:
		text = v.String()
	default:
		return nil
	}
	if text == "" || text == "0" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, text); err == nil {
			return &parsed
		}
	}
	var numeric float64
	if _, err := fmt.Sscan(text, &numeric); err == nil && numeric > 0 && !math.IsNaN(numeric) && !math.IsInf(numeric, 0) {
		if numeric < 1e11 {
			numeric *= 1000
		}
		parsed := time.Unix(int64(numeric/1000), 0).UTC()
		return &parsed
	}
	return nil
}

func firstAny(values ...any) any {
	for _, value := range values {
		if value != nil {
			if text, ok := value.(string); ok && strings.TrimSpace(text) == "" {
				continue
			}
			return value
		}
	}
	return nil
}
