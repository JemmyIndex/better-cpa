// Package plugin implements model evaluation and attribution tests for CPA credentials.
package plugin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const (
	pluginID      = "better-cpa"
	pluginVersion = "0.1.0"
	ABIVersion    = 1
	// rpcSchemaVersion is the version of CPA's plugin RPC contract, not of the state file.
	rpcSchemaVersion = 6
	managementBase   = "/v0/management/plugins/" + pluginID
	uiPath           = "/v0/resource/plugins/" + pluginID + "/ui"
)

var host hostCall

func SetHostCall(call func(string, any) (json.RawMessage, error)) {
	host = call
}

type Envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *EnvelopeError  `json:"error,omitempty"`
}

type EnvelopeError struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

func (e *EnvelopeError) Error() string { return e.Code + ": " + e.Message }

type managementRequest struct {
	Method string     `json:"Method"`
	Path   string     `json:"Path"`
	Query  url.Values `json:"Query"`
	Body   []byte     `json:"Body"`
}

type managementResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers,omitempty"`
	Body       []byte      `json:"Body,omitempty"`
}

func HandleMethod(method string, request []byte) (response []byte) {
	defer func() {
		if recovered := recover(); recovered != nil {
			response = errorEnvelope("plugin_panic", "internal error", http.StatusInternalServerError)
		}
	}()
	switch method {
	case "plugin.register", "plugin.reconfigure":
		start()
		return okEnvelope(map[string]any{
			"schema_version": rpcSchemaVersion,
			"metadata": map[string]any{
				"Name":             pluginID,
				"Version":          pluginVersion,
				"Author":           "Better CPA",
				"GitHubRepository": "https://github.com/JemmyIndex/better-cpa",
				"ConfigFields":     []any{},
			},
			"capabilities": map[string]bool{"management_api": true},
		})
	case "management.register":
		registered := make([]map[string]string, len(routes))
		for i, r := range routes {
			registered[i] = map[string]string{"Method": r.method, "Path": managementBase + r.path, "Description": r.description}
		}
		return okEnvelope(map[string]any{
			"routes":    registered,
			"resources": []map[string]string{{"Path": uiPath, "Menu": "Better CPA", "Description": "凭证导入、账号关联与定时巡检"}},
		})
	case "management.handle":
		var req managementRequest
		if err := json.Unmarshal(request, &req); err != nil {
			return errorEnvelope("invalid_request", err.Error(), http.StatusBadRequest)
		}
		return okEnvelope(handleManagement(req))
	case "plugin.quiesce":
		Quiesce()
		return okEnvelope(map[string]any{})
	default:
		return errorEnvelope("unknown_method", "Unsupported plugin method: "+method, http.StatusNotFound)
	}
}

// route is a management endpoint below managementBase, registered with CPA and served by handleManagement.
type route struct {
	method, path, description string
	handle                    func(managementRequest) managementResponse
}

func handleManagement(req managementRequest) managementResponse {
	path := strings.TrimRight(req.Path, "/")
	if req.Method == http.MethodGet && path == uiPath {
		return managementResponse{
			StatusCode: http.StatusOK,
			Headers: http.Header{
				"Content-Type":            {"text/html; charset=utf-8"},
				"Cache-Control":           {"no-store"},
				"X-Content-Type-Options":  {"nosniff"},
				"Content-Security-Policy": {"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"},
			},
			Body: uiHTML,
		}
	}
	for _, r := range routes {
		if req.Method == r.method && path == managementBase+r.path {
			return r.handle(req)
		}
	}
	return jsonError(http.StatusNotFound, "Route not found: "+req.Method+" "+req.Path)
}

func okEnvelope(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return errorEnvelope("encode_failed", err.Error(), http.StatusInternalServerError)
	}
	data, _ := json.Marshal(Envelope{OK: true, Result: raw})
	return data
}

func errorEnvelope(code, message string, status int) []byte {
	data, _ := json.Marshal(Envelope{Error: &EnvelopeError{Code: code, Message: message, HTTPStatus: status}})
	return data
}

func jsonResponse(status int, v any) managementResponse {
	body, err := json.Marshal(v)
	if err != nil {
		return jsonError(http.StatusInternalServerError, "编码响应失败："+err.Error())
	}
	return managementResponse{StatusCode: status, Headers: http.Header{"Content-Type": {"application/json; charset=utf-8"}, "Cache-Control": {"no-store"}}, Body: body}
}

func jsonError(status int, message string) managementResponse {
	return jsonResponse(status, map[string]any{"error": message})
}
