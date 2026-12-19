package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"better-cpa/internal/fingerprint"
)

type plan struct {
	On      bool      `json:"on"`
	Minutes int       `json:"minutes"`
	Next    time.Time `json:"next,omitzero"`
}
type config struct {
	Model    string `json:"model"`
	Active   plan   `json:"active"`
	Inactive plan   `json:"inactive"`
}

var models = append(fingerprint.ModelIDs(), "gpt-6.1-sol", "deepseek-flash")

func (c config) valid() bool {
	return slices.Contains(models, c.Model) && c.Active.Minutes >= 1 && c.Active.Minutes <= 10080 && c.Inactive.Minutes >= 1 && c.Inactive.Minutes <= 10080
}

type report struct {
	Group    string    `json:"group"`
	Mode     string    `json:"mode,omitempty"`
	Apply    bool      `json:"apply"`
	Done     int       `json:"done"`
	Total    int       `json:"total"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	Error    string    `json:"error,omitempty"`
}

type sweepSpec struct {
	group     string
	mode      string
	apply     bool
	scheduled bool
	ids       map[string]bool
}
type snapshot struct {
	Config      config                         `json:"config"`
	History     map[string][]finding           `json:"history"`
	Links       map[string]string              `json:"links"`
	Credentials map[string]encryptedCredential `json:"credentials,omitempty"`
	Automation  map[string]automationStatus    `json:"automation,omitempty"`
	Report      report                         `json:"report"`
}

var (
	mu              sync.Mutex
	lifecycle       sync.Mutex
	tasks           sync.WaitGroup
	timer           *time.Timer
	stop            context.CancelFunc
	online, invalid bool
	storageError    string
	stateFile       = "plugins/better-cpa-state.json"
	state           snapshot
)

func start() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if online {
		return
	}
	stateFile = "plugins/better-cpa-state.json"
	if path := os.Getenv("BETTER_CPA_STATE_FILE"); path != "" {
		stateFile = path
	}
	online = true
	state = snapshot{
		Config:      config{Model: "gpt-5.4", Active: plan{Minutes: 60}, Inactive: plan{Minutes: 240}},
		History:     map[string][]finding{},
		Links:       map[string]string{},
		Credentials: map[string]encryptedCredential{},
		Automation:  map[string]automationStatus{},
	}
	data, err := os.ReadFile(stateFile)
	invalid = false
	storageError = ""
	if !errors.Is(err, os.ErrNotExist) {
		var s snapshot
		if err != nil || json.Unmarshal(data, &s) != nil || !s.Config.valid() || s.History == nil || s.Links == nil {
			invalid = true
			storageError = "无法读取状态文件，已暂停定时任务和写入"
			return
		}
		if s.Credentials == nil {
			s.Credentials = map[string]encryptedCredential{}
		}
		if s.Automation == nil {
			s.Automation = map[string]automationStatus{}
		}
		for id, status := range s.Automation {
			if status.State == "running" {
				status.State = "failed"
				status.Message = "上次自动化任务中断"
				status.Finished = time.Now().UTC()
				s.Automation[id] = status
			}
		}
		state = s
		if !s.Report.Started.IsZero() && s.Report.Finished.IsZero() {
			state.Report.Error = "上次巡检中断"
			state.Report.Finished = time.Now().UTC()
		}
	}
	arm()
}

func Quiesce() {
	lifecycle.Lock()
	defer lifecycle.Unlock()
	mu.Lock()
	online = false
	disarm()
	if stop != nil {
		stop()
	}
	cancelAutomationLocked()
	mu.Unlock()
	tasks.Wait()
}

func persist() bool {
	if invalid {
		return false
	}
	storageError = "无法保存状态，请检查目录权限"
	dir := filepath.Dir(stateFile)
	if os.MkdirAll(dir, 0700) != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".better-*.tmp")
	if err != nil {
		return false
	}
	defer os.Remove(f.Name())
	if f.Chmod(0600) != nil {
		f.Close()
		return false
	}
	encoder := json.NewEncoder(f)
	encoder.SetEscapeHTML(false)
	err = encoder.Encode(state)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || os.Rename(f.Name(), stateFile) != nil {
		return false
	}
	_ = os.Chmod(stateFile, 0600)
	storageError = ""
	return true
}

func disarm() {
	if timer != nil {
		timer.Stop()
		timer = nil
	}
}

// One timer selects the earlier deadline. Only the group just completed
// advances its own deadline, so a slow sweep cannot starve the other group.
func arm() {
	disarm()
	if !online || invalid || stop != nil {
		return
	}
	c := state.Config
	group, p := "active", c.Active
	if c.Inactive.On && (!p.On || c.Inactive.Next.Before(p.Next)) {
		group, p = "inactive", c.Inactive
	}
	if !p.On {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(max(time.Second, time.Until(p.Next)), func() {
		mu.Lock()
		defer mu.Unlock()
		if timer == t && online && stop == nil {
			queue(group, true, true)
		}
	})
	timer = t
}

func schedule(req managementRequest) managementResponse {
	var c config
	if json.Unmarshal(req.Body, &c) != nil || !c.valid() {
		return jsonError(400, "请设置参考模型和 1 至 10080 分钟的间隔")
	}
	if c.Active.On || c.Inactive.On {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := verifyHost(ctx); err != nil {
			return jsonError(400, err.Error())
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !online || stop != nil {
		return jsonError(409, "请先结束当前巡检")
	}
	old := state.Config
	next := func(p, prev plan) time.Time {
		if !p.On {
			return time.Time{}
		}
		if prev.On && p.Minutes == prev.Minutes {
			return prev.Next
		}
		return time.Now().UTC().Add(time.Duration(p.Minutes) * time.Minute)
	}
	c.Active.Next = next(c.Active, old.Active)
	c.Inactive.Next = next(c.Inactive, old.Inactive)
	state.Config = c
	if !persist() {
		state.Config = old
		return jsonError(500, storageError)
	}
	arm()
	return jsonResponse(200, c)
}

func run(req managementRequest) managementResponse {
	var r struct {
		Group string   `json:"group"`
		Apply bool     `json:"apply"`
		IDs   []string `json:"ids"`
		Mode  string   `json:"mode"`
	}
	if len(req.Body) > 512<<10 || json.Unmarshal(req.Body, &r) != nil {
		return jsonError(400, "巡检请求无效")
	}
	if len(r.IDs) > 0 {
		selected, err := normalizeSelection(r.IDs)
		if err != nil || (r.Mode != "fingerprint" && r.Mode != "siwc") || r.Apply {
			return jsonError(400, "无效批量测试请求")
		}
		mu.Lock()
		defer mu.Unlock()
		if !online || stop != nil {
			return jsonError(409, "无法重复启动巡检")
		}
		if invalid {
			return jsonError(500, storageError)
		}
		queueSelection(selected, r.Mode)
		return jsonResponse(202, map[string]any{"started": true, "count": len(selected), "mode": r.Mode})
	}
	if r.Group != "active" && r.Group != "inactive" {
		return jsonError(400, "无效巡检组")
	}
	mu.Lock()
	defer mu.Unlock()
	if !online || stop != nil {
		return jsonError(409, "无法重复启动巡检")
	}
	if invalid {
		return jsonError(500, storageError)
	}
	queue(r.Group, r.Apply, false)
	return jsonResponse(202, map[string]bool{"started": true})
}

func normalizeSelection(ids []string) ([]string, error) {
	if len(ids) == 0 || len(ids) > 500 {
		return nil, errors.New("请选择 1 至 500 个账号")
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 512 {
			return nil, errors.New("账号选择无效")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

func queue(group string, apply, scheduled bool) {
	queueSweep(sweepSpec{group: group, apply: apply, scheduled: scheduled})
}

func queueSelection(ids []string, mode string) {
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	queueSweep(sweepSpec{group: "selected", mode: mode, ids: selected})
}

func queueSweep(spec sweepSpec) {
	disarm()
	ctx, cancel := context.WithCancel(context.Background())
	stop = cancel
	state.Report = report{Group: spec.group, Mode: spec.mode, Apply: spec.apply, Started: time.Now().UTC()}
	tasks.Add(1)
	go sweep(ctx, spec, state.Config.Model)
}

func needsChange(disabled bool, verdict string) bool {
	return disabled && verdict == "normal" || !disabled && verdict == "risk"
}

func sweep(ctx context.Context, spec sweepSpec, model string) {
	defer tasks.Done()
	failure := ""
	defer func() {
		if recover() != nil {
			failure = "巡检内部错误"
		}
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil {
			failure = "巡检已停止"
		}
		stop()
		stop = nil
		now := time.Now().UTC()
		state.Report.Finished = now
		state.Report.Error = failure
		if spec.scheduled {
			p := &state.Config.Active
			if spec.group == "inactive" {
				p = &state.Config.Inactive
			}
			p.Next = now.Add(time.Duration(p.Minutes) * time.Minute)
		}
		persist()
		arm()
	}()
	if spec.apply {
		if err := verifyHost(ctx); err != nil {
			failure = err.Error()
			return
		}
	}
	auths, err := list()
	if err != nil {
		failure = err.Error()
		return
	}
	selected := auths
	if spec.ids != nil {
		selected = slices.DeleteFunc(auths, func(a credential) bool { return !spec.ids[a.ID] })
	} else {
		selected = slices.DeleteFunc(auths, func(a credential) bool { return a.Disabled != (spec.group == "inactive") })
	}
	mu.Lock()
	state.Report.Total = len(selected)
	ready := persist()
	mu.Unlock()
	if !ready {
		failure = "无法保存巡检记录"
		return
	}
	for _, a := range selected {
		if ctx.Err() != nil {
			return
		}
		r := inspectMode(ctx, &a, model, spec.mode)
		if ctx.Err() != nil {
			return
		}
		if needsChange(a.Disabled, r.Verdict) {
			r.Action = "仅检测"
			if spec.apply {
				r.Action = change(ctx, a)
			}
		}
		mu.Lock()
		hist := append(state.History[a.ID], r)
		state.History[a.ID] = hist[max(0, len(hist)-20):]
		state.Report.Done++
		ok := persist()
		mu.Unlock()
		if !ok {
			failure = "无法写入记录，已终止后续巡检"
			return
		}
	}
}
