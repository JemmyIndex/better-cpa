package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Only this projection is exposed to the browser.
type credential struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Provider        string    `json:"provider"`
	Email           string    `json:"email"`
	Disabled        bool      `json:"disabled"`
	UseSIWC         bool      `json:"use_siwc"`
	Bound           bool      `json:"bound"`
	RequiresSignIn  bool      `json:"requires_sign_in"`
	Known           bool      `json:"known"`
	CredentialSaved bool      `json:"credential_saved"`
	Size            int64     `json:"size,omitempty"`
	ModTime         time.Time `json:"modtime,omitzero"`
	Priority        int       `json:"priority,omitempty"`
	Note            string    `json:"note,omitempty"`
	index           string
	cooldown        bool
	accountID       string
	grant           [32]byte
}

type metadata struct {
	AccountID   string          `json:"account_id"`
	Email       string          `json:"email"`
	UseSIWC     json.RawMessage `json:"use_siwc"`
	Access      string          `json:"access_token"`
	Refresh     string          `json:"refresh_token"`
	IDToken     string          `json:"id_token"`
	LastRefresh string          `json:"last_refresh"`
	Expired     string          `json:"expired"`
	PlanType    string          `json:"plan_type"`
	Proxy       string          `json:"proxy_url"`
	SIWC        struct {
		Access   string `json:"access_token"`
		Refresh  string `json:"refresh_token"`
		ClientID string `json:"client_id"`
	} `json:"siwc"`
}

func list() ([]credential, error) {
	raw, err := host("host.auth.list", map[string]any{})
	var resp struct {
		Files []struct {
			credential
			Type        string    `json:"type"`
			Index       string    `json:"auth_index"`
			Runtime     bool      `json:"runtime_only"`
			Source      string    `json:"source"`
			Path        string    `json:"path"`
			Unavailable bool      `json:"unavailable"`
			Retry       time.Time `json:"next_retry_after"`
		} `json:"files"`
	}
	if err != nil || json.Unmarshal(raw, &resp) != nil || resp.Files == nil {
		return nil, errors.New("读取 CPA 认证文件列表失败")
	}
	out := []credential{}
	for _, f := range resp.Files {
		a := f.credential
		if a.Provider == "" {
			a.Provider = f.Type
		}
		if !strings.EqualFold(a.Provider, "codex") || f.Runtime || strings.HasPrefix(f.Source, "config") || (f.Source == "memory" && f.Path == "") || a.ID == "" || f.Index == "" {
			continue
		}
		a.Provider = "codex"
		if a.Name == "" {
			a.Name = a.ID
		}
		a.index = f.Index
		a.cooldown = !a.Disabled && f.Unavailable && (f.Retry.IsZero() || f.Retry.After(time.Now()))
		out = append(out, a)
	}
	return out, nil
}

func (a *credential) read() metadata {
	a.Known = false
	var res struct {
		JSON *metadata `json:"json"`
	}
	raw, err := host("host.auth.get", map[string]string{"auth_index": a.index})
	if err != nil || json.Unmarshal(raw, &res) != nil || res.JSON == nil {
		return metadata{}
	}
	m := *res.JSON
	flag := false
	if len(m.UseSIWC) > 0 {
		var err error
		flag, err = strconv.ParseBool(strings.TrimSpace(strings.Trim(string(m.UseSIWC), "\"")))
		if err != nil {
			return metadata{}
		}
	}
	if a.Email == "" {
		a.Email = m.Email
	}
	a.accountID = m.AccountID
	a.UseSIWC = flag
	token := m.Access
	if flag {
		token = m.SIWC.Access
	}
	a.grant = sha256.Sum256([]byte(token))
	a.Bound = m.SIWC.Access != "" && m.SIWC.Refresh != "" && m.SIWC.ClientID != ""
	a.Known = true
	return m
}

var managementClient = &http.Client{
	Transport: &http.Transport{MaxIdleConnsPerHost: 2},
	Timeout:   15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func key() string {
	if path := os.Getenv("BETTER_CPA_KEY_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		return string(bytes.TrimSpace(b))
	}
	return strings.TrimSpace(os.Getenv("BETTER_CPA_MANAGEMENT_KEY"))
}

type managementError struct {
	Status int
	Detail string
}

func (e *managementError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("本机管理接口返回 HTTP %d：%s", e.Status, e.Detail)
	}
	return fmt.Sprintf("本机管理接口返回 HTTP %d", e.Status)
}

func management(ctx context.Context, method, path string, data, result any) error {
	return managementAt(ctx, method, "/v0/management/"+strings.TrimLeft(path, "/"), data, result)
}

func managementAt(ctx context.Context, method, endpoint string, data, result any) error {
	port := os.Getenv("BETTER_CPA_PORT")
	if port == "" {
		port = "8317"
	}
	p, err := strconv.ParseUint(port, 10, 16)
	secret := key()
	if err != nil || p == 0 || secret == "" {
		return errors.New("请配置本机 CPA 管理密钥和端口")
	}
	if !strings.HasPrefix(endpoint, "/") {
		endpoint = "/" + endpoint
	}
	var body io.Reader
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", p, endpoint), body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := managementClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("无法连接本机 CPA")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var payload struct {
			Error json.RawMessage `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload)
		detail := ""
		var text string
		if json.Unmarshal(payload.Error, &text) == nil && text != "" && len(text) <= 120 {
			detail = text
		} else {
			var object struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(payload.Error, &object) == nil && object.Code != "" && len(object.Code) <= 80 {
				detail = object.Code
			}
		}
		return &managementError{Status: resp.StatusCode, Detail: detail}
	}
	if result == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
		return nil
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(result) != nil {
		return errors.New("本机管理接口响应无法解析")
	}
	return nil
}

func verifyHost(ctx context.Context) error {
	var result struct {
		Plugins []struct {
			ID         string `json:"id"`
			Registered bool   `json:"registered"`
		} `json:"plugins"`
	}
	if err := management(ctx, "GET", "plugins", nil, &result); err != nil {
		return err
	}
	for _, p := range result.Plugins {
		if p.ID == pluginID && p.Registered {
			return nil
		}
	}
	return errors.New("本机 CPA 未注册 better-cpa，请检查端口")
}

// patchCredentialStatus verifies that the target still matches the snapshot
// before changing CPA's status. A human may edit or replace the file while a
// model is answering, so the re-read is intentionally strict.
func patchCredentialStatus(ctx context.Context, a credential, disabled bool) error {
	auths, err := list()
	if err != nil {
		return errors.New("未能复核凭证，未修改")
	}
	for _, b := range auths {
		if b.ID != a.ID || b.index != a.index {
			continue
		}
		b.read()
		if !b.Known || b.Disabled != a.Disabled || b.accountID != a.accountID || b.Email != a.Email || b.UseSIWC != a.UseSIWC || b.Bound != a.Bound || b.grant != a.grant {
			return errors.New("凭证已变化，未修改")
		}
		var result struct {
			Disabled *bool `json:"disabled"`
		}
		data := map[string]any{"name": a.ID, "auth_index": a.index, "disabled": disabled}
		if err := management(ctx, "PATCH", "auth-files/status", data, &result); err != nil {
			return err
		}
		if result.Disabled == nil || *result.Disabled != disabled {
			return errors.New("状态更新未确认")
		}
		return nil
	}
	return errors.New("未能复核凭证，未修改")
}

// change is used by scheduled/manual inspections to flip the verified current state.
func change(ctx context.Context, a credential) string {
	if err := patchCredentialStatus(ctx, a, !a.Disabled); err != nil {
		return err.Error()
	}
	if a.Disabled {
		return "已启用"
	}
	return "已停用"
}
