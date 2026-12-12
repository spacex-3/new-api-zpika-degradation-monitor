package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Recovery reads provenance only. This endpoint never probes or moves an account.
func (a *App) probeOrigin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, 400, map[string]any{"error": "账号 ID 无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	cfg, err := a.store.RemediationConfig()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "管理配置读取失败"})
		return
	}
	c := a.runner.remediationClient(cfg)
	if err = c.login(ctx); err != nil {
		writeJSON(w, 502, map[string]any{"error": "Sub2API 管理连接失败"})
		return
	}
	// Serialize with monitor movements so incomplete writes never acquire provenance.
	a.runner.remediationMu.Lock()
	defer a.runner.remediationMu.Unlock()
	account, err := c.probeAccount(ctx, id)
	if err != nil || account.ID != id {
		writeJSON(w, 502, map[string]any{"error": "账号状态读取失败"})
		return
	}
	writeJSON(w, 200, a.runner.probes.origin(account))
}

type ProbeOrigin struct {
	AccountID      int64   `json:"account_id"`
	CurrentGroups  []int64 `json:"current_groups"`
	OriginalGroups []int64 `json:"original_groups"`
	DegradedGroup  int64   `json:"degraded_group"`
	Plan           string  `json:"plan"`
	Status         string  `json:"status"`
	Provenance     string  `json:"provenance"`
}

func (p *AccountProber) origin(account probeAccount) ProbeOrigin {
	cfg := p.store.Config()
	out := ProbeOrigin{AccountID: account.ID, CurrentGroups: account.GroupIDs, DegradedGroup: cfg.DegradedGroup, Plan: strings.ToLower(strings.TrimSpace(probePlan(account))), Status: "blocked"}
	if !supportedProbeAccount(account) || !slices.Contains(account.GroupIDs, cfg.DegradedGroup) {
		return out
	}
	p.runner.store.mu.RLock()
	uncertain := slices.ContainsFunc(p.runner.store.state.Remediations, func(e RemediationEvent) bool {
		return e.AccountID == account.ID && (e.State == "migrating" || e.State == "uncertain")
	})
	p.runner.store.mu.RUnlock()
	if uncertain {
		return out
	}
	var movement ProbeMovement
	err := p.store.read(fmt.Sprintf("movements/%d", account.ID), &movement)
	if err == nil {
		if movement.AccountID != account.ID || movement.State != "moved" || movement.DegradedGroup != cfg.DegradedGroup || !sameGroupIDs(movement.After, account.GroupIDs) {
			return out
		}
		for _, id := range movement.Before {
			if id != cfg.DegradedGroup && !slices.Contains(movement.After, id) {
				out.OriginalGroups = append(out.OriginalGroups, id)
			}
		}
		if len(out.OriginalGroups) > 0 {
			out.Status, out.Provenance = "ready", "movement"
		}
		return out
	}
	if !errors.Is(err, os.ErrNotExist) {
		return out
	}
	if slices.ContainsFunc(cfg.SourceGroups, func(id int64) bool { return slices.Contains(account.GroupIDs, id) }) {
		return out
	}
	out.Status = "unknown"
	policy := cfg.AccountPolicy
	if policy != nil && policy.LegacyRestore && slices.Contains([]string{"plus", "business", "team"}, out.Plan) {
		email := probeAccountEmail(account)
		if email != "" {
			dest := policy.DefaultGroup
			if slices.Contains(policy.Emails, email) {
				dest = policy.ListGroup
			}
			if dest > 0 && slices.Contains(cfg.SourceGroups, dest) {
				out.OriginalGroups = []int64{dest}
				out.Status, out.Provenance = "ready", "administrator_email_policy"
			}
		}
	}
	return out
}

func (a *App) probeStatus(w http.ResponseWriter, r *http.Request) {
	p := a.runner.probes
	c := p.store.Config()
	configured := c.RecoveryURL != "" && c.RecoveryUser != "" && c.RecoveryPassword != ""
	c.RecoveryURL = ""
	c.RecoveryUser = ""
	c.RecoveryPassword = ""
	rounds, err := p.store.rounds()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "内部历史读取失败"})
		return
	}
	if len(rounds) > 30 {
		rounds = rounds[:30]
	}
	for i := range rounds {
		rounds[i].AccountIDs = nil
	}
	writeJSON(w, 200, map[string]any{"config": c, "recovery_configured": configured, "active": p.status(), "rounds": rounds, "watchdog_status": p.watchdogStatus()})
}
func (a *App) updateProbes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ProbeConfig
		AdminToken string `json:"admin_token"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if !a.auth.allowLogin(r) {
		writeJSON(w, 429, map[string]any{"error": "验证尝试过多"})
		return
	}
	if !a.auth.validAdminToken(input.AdminToken) {
		writeJSON(w, 401, map[string]any{"error": "请重新输入检测后台管理员口令"})
		return
	}
	a.auth.clearAttempts(r)
	watchdog := input.ProbeConfig.watchdog()
	if watchdog.Enabled || watchdog.LowEnabled {
		if _, ok := a.store.BarkURL(); !ok {
			writeJSON(w, 400, map[string]any{"error": "请先配置 Bark 地址"})
			return
		}
	}
	p := a.runner.probes
	if !p.watchdogMu.TryLock() {
		writeJSON(w, 409, map[string]any{"error": "错误监控正在运行，请稍后保存"})
		return
	}
	defer p.watchdogMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != "" {
		writeJSON(w, 409, map[string]any{"error": "请先停止本轮，再修改检测或恢复策略"})
		return
	}
	if err := p.store.setConfig(input.ProbeConfig); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
func (a *App) testProbes(w http.ResponseWriter, r *http.Request) {
	// This checks saved read connections only. No paid probe or mutation occurs.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cfg, err := a.store.RemediationConfig()
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "管理配置读取失败"})
		return
	}
	c := a.runner.remediationClient(cfg)
	if err = c.login(ctx); err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	groups, err := c.probeGroups(ctx)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	conf := a.runner.probes.store.Config()
	recoveryOK := false
	message := "Sub2API 读取连接正常；未发起真实检测，quality-probe 需正式新镜像上线后单账号验收"
	if conf.RecoveryURL != "" {
		_, err = newRecoveryClient(ctx, conf, a.runner.client)
		if err != nil {
			message += "；" + err.Error()
		} else {
			recoveryOK = true
			message += "；恢复服务登录正常"
		}
	}
	writeJSON(w, 200, map[string]any{"groups": groups, "recovery_ok": recoveryOK, "message": message})
}
func (a *App) runProbes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		AccountID int64 `json:"account_id"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if input.AccountID < 0 {
		writeJSON(w, 400, map[string]any{"error": "账号 ID 无效"})
		return
	}
	id, err := a.runner.probes.startAccount(context.Background(), false, input.AccountID)
	if err != nil {
		writeJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 202, map[string]any{"id": id})
}
func (a *App) stopProbes(w http.ResponseWriter, r *http.Request) {
	a.runner.probes.stop()
	writeJSON(w, 200, map[string]any{"ok": true})
}
func (a *App) probeRound(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !roundIDPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	p := a.runner.probes
	var round ProbeRound
	if err := p.store.read("rounds/"+id+"/summary", &round); err != nil {
		http.NotFound(w, r)
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(1, page)
	if page > 10000 {
		writeJSON(w, 400, map[string]any{"error": "页码无效"})
		return
	}
	records := []ProbeRecord{}
	offset := min((page-1)*50, len(round.AccountIDs))
	for _, accountID := range round.AccountIDs[offset:min(offset+50, len(round.AccountIDs))] {
		var rec ProbeRecord
		err := p.store.read(fmt.Sprintf("rounds/%s/%d", id, accountID), &rec)
		if errors.Is(err, os.ErrNotExist) {
			rec = ProbeRecord{AccountID: accountID, Outcome: "pending"}
			if round.State != "running" {
				rec.Outcome = "not_tested"
			}
		} else if err != nil {
			writeJSON(w, 500, map[string]any{"error": "账号证据读取失败"})
			return
		}
		records = append(records, rec)
	}
	round.AccountIDs = nil
	writeJSON(w, 200, map[string]any{"round": round, "items": records, "page": page, "page_size": 50})
}

// Called with Runner.remediationMu held, sharing the same journal with candy.
func (p *AccountProber) trackExternalMove(ctx context.Context, c *remediationClient, event RemediationEvent, before, after []int64, degraded int64) error {
	config := p.store.Config()
	if config.RecoveryURL != "" {
		recovery, err := newRecoveryClient(ctx, config, p.runner.client)
		if err != nil {
			return err
		}
		idle, err := recovery.idle(ctx, event.AccountID)
		if err != nil {
			return err
		}
		if !idle {
			return errors.New("账号正在恢复或状态未确认，本轮不迁移")
		}
	}
	path := fmt.Sprintf("movements/%d", event.AccountID)
	var previous ProbeMovement
	err := p.store.read(path, &previous)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("原分组记录读取失败")
	}
	if err == nil && slices.Contains([]string{"migrating", "restoring", "uncertain"}, previous.State) {
		return errors.New("账号存在未确认移组记录")
	}
	groups, groupErr := c.probeGroups(ctx)
	if groupErr != nil {
		return errors.New("变动记录分组名称读取失败")
	}
	eventID, auditErr := p.store.beginChange(event.AccountID, event.AccountName, event.ResultID, "鹈鹕检测降智", before, after, groups)
	if auditErr != nil {
		return errors.New("分组变动记录无法保存")
	}
	movement := ProbeMovement{EventID: eventID, AccountID: event.AccountID, EvidenceID: event.ResultID, Before: slices.Clone(before), After: slices.Clone(after), State: "migrating", DegradedGroup: degraded, UpdatedAt: time.Now().UTC()}
	if err = p.store.write(path, movement); err != nil {
		return errors.New("原分组记录保存失败，停止迁移")
	}
	return nil
}
func (p *AccountProber) finishExternalMove(id int64, state string) error {
	path := fmt.Sprintf("movements/%d", id)
	var m ProbeMovement
	if err := p.store.read(path, &m); err != nil {
		return err
	}
	m.State = state
	m.UpdatedAt = time.Now().UTC()
	if err := p.store.write(path, m); err != nil {
		return err
	}
	return p.store.finishChange(m.EventID, state)
}

func (a *App) probeGroups(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	cfg, err := a.store.RemediationConfig()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "管理配置读取失败"})
		return
	}
	c := a.runner.remediationClient(cfg)
	if err = c.login(ctx); err != nil {
		writeJSON(w, 502, map[string]any{"error": "Sub2API 管理连接失败"})
		return
	}
	groups, err := c.probeGroups(ctx)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "分组读取失败"})
		return
	}
	writeJSON(w, 200, map[string]any{"groups": groups})
}
