package plugin

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed web/ui.html
var html []byte

//go:embed web/app.js
var js []byte

//go:embed web/parse.js
var parser []byte

//go:embed web/style.css
var css []byte
var uiHTML = bytes.ReplaceAll(bytes.ReplaceAll(bytes.ReplaceAll(html, []byte("/*CSS*/"), css), []byte("/*PARSE*/"), parser), []byte("/*JS*/"), js)

var routes = []route{
	{"GET", "/state", "账户与巡检记录", view},
	{"POST", "/import", "拆分与导入 JSON", func(r managementRequest) managementResponse { return split(r.Body, host) }},
	{"POST", "/links", "匹配 OAuth 文件", link},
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
	for i := range accounts {
		accounts[i].read()
	}
	ready := key() != ""
	mu.Lock()
	defer mu.Unlock()
	return jsonResponse(200, map[string]any{"accounts": accounts, "state": state, "models": models, "running": stop != nil, "ready": ready, "storage_error": storageError})
}

func emailKey(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Persist identifiers only. Resolve unique emails again on the server.
func link(req managementRequest) managementResponse {
	var in struct {
		Emails []string `json:"emails"`
		Remove string   `json:"remove"`
	}
	if len(req.Body) > 128<<10 || json.Unmarshal(req.Body, &in) != nil || len(in.Emails) > 500 {
		return jsonError(400, "邮箱列表无效")
	}
	pending := map[string]string{}
	if len(in.Emails) > 0 {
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
			index[k] = append(index[k], a.ID)
		}
		for _, email := range in.Emails {
			k := emailKey(email)
			if ids := index[k]; len(ids) == 1 && strings.Count(k, "@") == 1 && len(k) <= 254 {
				pending[ids[0]] = k
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	old := state.Links
	next := map[string]string{}
	for id, email := range old {
		if id != in.Remove {
			next[id] = email
		}
	}
	for id, email := range pending {
		next[id] = email
	}
	state.Links = next
	if !persist() {
		state.Links = old
		return jsonError(500, storageError)
	}
	return jsonResponse(200, map[string]int{"linked": len(pending)})
}
