package plugin

import (
	"encoding/json"
	"strings"

	"better-cpa/internal/plugin/web"
)

var uiHTML = web.Page(false)

var routes = []route{
	{"GET", "/state", "账户与巡检记录", view},
	{"POST", "/import", "拆分与导入 JSON", func(r managementRequest) managementResponse { return split(r.Body, host) }},
	{"POST", "/links", "加密保存账号关联与凭据", link},
	{"POST", "/status", "启用或停用单个账号", setAccountStatus},
	{"POST", "/quota-query", "查询账号额度", queryAccountQuota},
	{"POST", "/automation", "自动绑定 SIWC 或重新登录", startAutomation},
	{"POST", "/automation/cancel", "停止自动化任务", cancelAutomation},
	{"PUT", "/schedule", "保存巡检计划", schedule},
	{"POST", "/run", "立即巡检", run},
	{"POST", "/cancel", "停止巡检", func(managementRequest) managementResponse {
		mu.Lock()
		defer mu.Unlock()
		if stop != nil {
			stop()
		}
		return jsonResponse(200, map[string]bool{"ok": true})
	}},
}

func view(req managementRequest) managementResponse {
	accounts, err := list()
	if err != nil {
		return jsonError(502, err.Error())
	}
	observed := make([]metadata, len(accounts))
	for i := range accounts {
		observed[i] = accounts[i].read()
	}
	syncObservedOAuthCredentials(accounts, observed)
	refreshSignInState(accounts)
	ready := key() != ""
	mu.Lock()
	defer mu.Unlock()
	public := state
	public.Credentials = nil
	for i := range accounts {
		blob, saved := state.Credentials[accounts[i].ID]
		accounts[i].CredentialSaved = saved && blob.Ciphertext != "" && state.Links[accounts[i].ID] != ""
	}
	return jsonResponse(200, map[string]any{
		"accounts": accounts, "state": public, "models": models, "running": stop != nil,
		"ready": ready, "storage_error": storageError,
	})
}

func emailKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

type linkAccountInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	TwoFA    string `json:"twofa"`
}

// link resolves unique email matches on the server, then encrypts each supplied
// password and TOTP secret before writing the state file. Secrets are never
// echoed back to the browser.
func link(req managementRequest) managementResponse {
	var in struct {
		Accounts []linkAccountInput `json:"accounts"`
		Emails   []string           `json:"emails"`
		Remove   string             `json:"remove"`
	}
	if len(req.Body) > 256<<10 || json.Unmarshal(req.Body, &in) != nil || len(in.Accounts) > 500 || len(in.Emails) > 500 || len(in.Accounts)+len(in.Emails) > 500 {
		return jsonError(400, "账号关联数据无效")
	}
	type preparedCredential struct {
		email    string
		password string
		twofa    string
	}
	prepared := make([]preparedCredential, 0, len(in.Accounts))
	seen := map[string]bool{}
	for _, a := range in.Accounts {
		email := emailKey(a.Email)
		if !validEmail(email) {
			return jsonError(400, "账号邮箱格式无效")
		}
		if seen[email] {
			return jsonError(400, "账号邮箱重复")
		}
		if a.Password == "" || len(a.Password) > 4096 {
			return jsonError(400, "密码为空或过长")
		}
		secret, err := normalizeTOTPSecret(a.TwoFA)
		if err != nil {
			return jsonError(400, err.Error())
		}
		if _, err := decodeTOTPSecret(secret); err != nil {
			return jsonError(400, err.Error())
		}
		seen[email] = true
		prepared = append(prepared, preparedCredential{email: email, password: a.Password, twofa: secret})
	}

	legacy := make([]string, 0, len(in.Emails))
	for _, email := range in.Emails {
		k := emailKey(email)
		if validEmail(k) {
			legacy = append(legacy, k)
		}
	}

	pendingLinks := map[string]string{}
	pendingPasswords := map[string]preparedCredential{}
	if len(prepared) > 0 || len(legacy) > 0 {
		accounts, err := list()
		if err != nil {
			return jsonError(502, err.Error())
		}
		index := map[string][]string{}
		for _, a := range accounts {
			if a.Email == "" {
				a.read()
			}
			k := emailKey(a.Email)
			if k != "" {
				index[k] = append(index[k], a.ID)
			}
		}
		for _, email := range legacy {
			if ids := index[email]; len(ids) == 1 {
				pendingLinks[ids[0]] = email
			}
		}
		for _, c := range prepared {
			if ids := index[c.email]; len(ids) == 1 {
				id := ids[0]
				pendingLinks[id] = c.email
				pendingPasswords[id] = c
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for id := range pendingPasswords {
		if _, active := autoActive[id]; active {
			return jsonError(409, "该账号有自动化任务运行中，请先停止或等待完成")
		}
	}
	pendingCredentials := map[string]encryptedCredential{}
	for id, c := range pendingPasswords {
		credential := accountCredential{Email: c.email, Password: c.password, TwoFA: c.twofa}
		if oldBlob, ok := state.Credentials[id]; ok {
			// A password link must not erase an OAuth backup captured at import time.
			if existing, err := openCredential(id, c.email, oldBlob); err == nil {
				mergeOAuthCredential(&credential, existing)
			}
		}
		blob, err := sealCredential(id, c.email, credential)
		if err != nil {
			return jsonError(409, err.Error())
		}
		pendingCredentials[id] = blob
	}
	if in.Remove != "" {
		if cancel, active := autoActive[in.Remove]; active {
			cancel()
		}
	}
	oldLinks, oldCredentials, oldAutomation := state.Links, state.Credentials, state.Automation
	nextLinks := make(map[string]string, len(oldLinks)+len(pendingLinks))
	nextCredentials := make(map[string]encryptedCredential, len(oldCredentials)+len(pendingCredentials))
	nextAutomation := make(map[string]automationStatus, len(oldAutomation))
	for id, email := range oldLinks {
		if id != in.Remove {
			nextLinks[id] = email
		}
	}
	for id, blob := range oldCredentials {
		if id != in.Remove {
			nextCredentials[id] = blob
		}
	}
	for id, status := range oldAutomation {
		if id != in.Remove {
			nextAutomation[id] = status
		}
	}
	for id, email := range pendingLinks {
		if previous, ok := oldLinks[id]; ok && previous != email {
			delete(nextCredentials, id)
			delete(nextAutomation, id)
		}
		nextLinks[id] = email
	}
	for id, blob := range pendingCredentials {
		nextCredentials[id] = blob
	}
	state.Links, state.Credentials, state.Automation = nextLinks, nextCredentials, nextAutomation
	if !persist() {
		state.Links, state.Credentials, state.Automation = oldLinks, oldCredentials, oldAutomation
		return jsonError(500, storageError)
	}
	return jsonResponse(200, map[string]int{"linked": len(pendingLinks), "credentials_saved": len(pendingCredentials)})
}
