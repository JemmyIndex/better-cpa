package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// setAccountStatus changes exactly one CPA credential after verifying that the
// caller's target still matches the current credential and CPA registration.
func setAccountStatus(req managementRequest) managementResponse {
	var in struct {
		ID       string `json:"id"`
		Disabled *bool  `json:"disabled"`
	}
	if len(req.Body) > 16<<10 || json.Unmarshal(req.Body, &in) != nil {
		return jsonError(http.StatusBadRequest, "账号状态请求无效")
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" || len(in.ID) > 512 || in.Disabled == nil {
		return jsonError(http.StatusBadRequest, "请选择账号和启用或停用状态")
	}
	if key() == "" {
		return jsonError(http.StatusBadRequest, "未配置本机 CPA 管理密钥，无法修改账号状态")
	}
	mu.Lock()
	if !online {
		mu.Unlock()
		return jsonError(http.StatusConflict, "插件尚未启动")
	}
	if stop != nil {
		mu.Unlock()
		return jsonError(http.StatusConflict, "巡检进行中，请先结束或停止本轮后再修改账号状态")
	}
	if _, active := autoActive[in.ID]; active {
		mu.Unlock()
		return jsonError(http.StatusConflict, "该账号有自动化任务运行中，请先停止或等待完成")
	}
	mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := verifyHost(ctx); err != nil {
		return jsonError(http.StatusBadGateway, "无法核验本机 CPA 注册状态")
	}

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
	target.read()
	if !target.Known {
		return jsonError(http.StatusConflict, "无法确认目标认证文件")
	}
	if target.Disabled == *in.Disabled {
		return jsonResponse(http.StatusOK, map[string]any{
			"ok": true, "id": in.ID, "disabled": target.Disabled, "changed": false,
		})
	}
	if err := patchCredentialStatus(ctx, *target, *in.Disabled); err != nil {
		var managementErr *managementError
		if errors.As(err, &managementErr) {
			return jsonError(http.StatusBadGateway, safeCPAError(err).Error())
		}
		return jsonError(http.StatusConflict, err.Error())
	}
	return jsonResponse(http.StatusOK, map[string]any{
		"ok": true, "id": in.ID, "disabled": *in.Disabled, "changed": true,
	})
}
