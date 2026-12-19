package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"better-cpa/internal/fingerprint"
)

type finding struct {
	Method  string    `json:"method"`
	Verdict string    `json:"verdict"`
	Detail  string    `json:"detail"`
	Action  string    `json:"action"`
	At      time.Time `json:"at"`
	Model   string    `json:"model"`
}

func modelID(model string) string {
	switch model {
	case "gpt-6.1-sol":
		return "gpt-6-astra"
	case "deepseek-flash":
		return "deepseek-v4.1-flash-1017"
	}
	return model
}

func classify(model string, attr *fingerprint.Attribution) (string, string) {
	if attr == nil || attr.Used != fingerprint.ChallengeCount || attr.Prediction == "" || attr.Probability == nil {
		return "unknown", "指纹样本不足或无法归因"
	}
	detail := fmt.Sprintf("%s · %.1f%%", attr.Prediction, 100*(*attr.Probability))
	if *attr.Probability < 0.90 {
		return "unknown", "置信度不足 · " + detail
	}
	if modelID(attr.Prediction) == modelID(model) {
		return "normal", "指纹一致 · " + detail
	}
	return "risk", "指纹不一致 · " + detail
}

// Match only structured upstream error codes. Never store a provider message.
func errorCode(raw string) string {
	for range 4 {
		i := strings.IndexByte(raw, '{')
		if i < 0 {
			break
		}
		var obj struct {
			Code  string          `json:"code"`
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(raw[i:]), &obj) != nil {
			break
		}
		if len(obj.Error) == 0 || string(obj.Error) == "null" {
			return obj.Code
		}
		raw = string(obj.Error)
	}
	return ""
}

func siwc(out responseBody, err error) (string, string) {
	if err == nil && out.completed() {
		return "normal", "SIWC 可用"
	}
	code := errorCode(string(out.Error))
	var env *EnvelopeError
	if errors.As(err, &env) {
		code = errorCode(env.Message)
		if code == "" {
			code = env.Code
		}
		if env.HTTPStatus >= 500 {
			return "unknown", "上游服务异常"
		}
		if env.HTTPStatus == 401 || env.HTTPStatus == 429 {
			return "unknown", fmt.Sprintf("认证异常或限流 · HTTP %d", env.HTTPStatus)
		}
	}
	switch code {
	case "subscription_sharing_user_not_eligible":
		return "risk", "订阅共享受限"
	case "subscription_sharing_usage_limit_exceeded":
		return "unknown", "订阅共享额度受限"
	case "subscription_sharing_invalid_user":
		return "unknown", "SIWC 认证异常"
	}
	return "unknown", "SIWC 请求失败或结果不完整"
}

// Inactive accounts stay out of CPA's normal traffic. No redirects, imported
// base URLs, custom headers, token refreshes or intermediate token storage.
var diagnosticClient = &http.Client{
	Transport:     &http.Transport{MaxIdleConnsPerHost: 2},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func request(ctx context.Context, a credential, m metadata, model, instructions, prompt string) (responseBody, error) {
	mode := "fingerprint"
	if a.UseSIWC {
		mode = "siwc"
	}
	return requestMode(ctx, a, m, model, instructions, prompt, mode)
}

// requestMode keeps automatic inspections on CPA's normal route while allowing
// explicit fingerprint or SIWC diagnostics for accounts whose configured mode differs.
func requestMode(ctx context.Context, a credential, m metadata, model, instructions, prompt, mode string) (responseBody, error) {
	var out responseBody
	limit := 3 * time.Minute
	if mode == "siwc" {
		limit = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	body := map[string]any{"model": model, "store": false, "stream": true, "input": []map[string]string{{"role": "user", "content": prompt}}}
	if mode != "siwc" {
		body["instructions"] = instructions
	}
	headers := http.Header{"Content-Type": {"application/json"}, "Accept": {"text/event-stream"}, "User-Agent": {"better-cpa/" + pluginVersion}}
	configuredMode := "fingerprint"
	if a.UseSIWC {
		configuredMode = "siwc"
	}
	if !a.Disabled && mode == configuredMode {
		return executeResponse(ctx, a, model, body, headers)
	}
	endpoint, token := "https://chatgpt.com/backend-api/codex/responses", m.Access
	if mode == "siwc" {
		endpoint, token = "https://api.openai.com/v1/responses", m.SIWC.Access
	} else if m.AccountID != "" {
		headers.Set("Chatgpt-Account-Id", m.AccountID)
	}
	if token == "" {
		return out, errors.New("missing access token")
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(raw))
	if err != nil {
		return out, err
	}
	req.Header = headers
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := diagnosticClient.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		return out, errors.New("invalid response")
	}
	if resp.StatusCode != 200 {
		return out, &EnvelopeError{HTTPStatus: resp.StatusCode, Message: string(data)}
	}
	return parseResponseEvents(data)
}

func inspect(ctx context.Context, a *credential, model string) finding {
	return inspectMode(ctx, a, model, "")
}

func inspectMode(ctx context.Context, a *credential, model, mode string) finding {
	r := finding{Method: "—", Verdict: "unknown", Model: model, Action: "保持原状", At: time.Now().UTC()}
	m := a.read()
	if !a.Known {
		r.Detail = "无法确认 SIWC 配置"
		return r
	}
	if mode == "" {
		if a.UseSIWC {
			mode = "siwc"
		} else {
			mode = "fingerprint"
		}
	}
	if mode != "siwc" && mode != "fingerprint" {
		r.Detail = "测试类型无效"
		return r
	}
	r.Method = "指纹"
	if mode == "siwc" {
		r.Method = "SIWC"
	}
	if a.cooldown {
		r.Detail = "账号冷却中"
		return r
	}
	if a.Disabled && m.Proxy != "" && m.Proxy != "direct" && m.Proxy != "none" {
		r.Detail = "停用账号配置了单独代理，已跳过"
		return r
	}
	if mode == "siwc" {
		if !a.Bound {
			r.Detail = "SIWC 绑定不完整"
			return r
		}
		r.Verdict, r.Detail = siwc(requestMode(ctx, *a, m, model, "", "Reply with OK.", "siwc"))
		return r
	}
	replies := make([]fingerprint.Reply, 0, fingerprint.ChallengeCount)
	for _, c := range fingerprint.Challenges() {
		out, err := requestMode(ctx, *a, m, model, c.Instructions, c.Prompt, "fingerprint")
		if err != nil || !out.completed() {
			r.Detail = "指纹请求失败或未完成"
			return r
		}
		var answer strings.Builder
		for _, item := range out.Output {
			if item.Type == "message" {
				for _, part := range item.Content {
					if part.Type == "output_text" || part.Type == "text" {
						answer.WriteString(part.Text)
					}
				}
			}
		}
		if answer.Len() > 64000 {
			r.Detail = "指纹回答过长"
			return r
		}
		reply := fingerprint.Prepare(answer.String(), c.ExpectedCount)
		if !reply.Valid() {
			r.Detail = "无效的指纹样本"
			return r
		}
		replies = append(replies, reply)
	}
	r.Verdict, r.Detail = classify(model, fingerprint.Analyze(replies))
	return r
}
