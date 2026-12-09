package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AccountProber struct {
	runner *Runner
	store  *ProbeStore
	mu     sync.Mutex
	cancel context.CancelFunc
	active string
	delay  time.Duration
}

func newAccountProber(r *Runner) (*AccountProber, error) {
	s, err := newProbeStore(r.store)
	if err != nil {
		return nil, err
	}
	return &AccountProber{runner: r, store: s, delay: 5 * time.Second}, nil
}
func (p *AccountProber) status() string { p.mu.Lock(); defer p.mu.Unlock(); return p.active }
func (p *AccountProber) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		p.cancel()
	}
}
func (p *AccountProber) start(parent context.Context, scheduled bool) (string, error) {
	return p.startAccount(parent, scheduled, 0)
}

func (p *AccountProber) startAccount(parent context.Context, scheduled bool, accountID int64) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if scheduled {
		claimed, err := p.store.claim(time.Now().UTC(), p.active != "")
		if err != nil {
			return "", err
		}
		if !claimed {
			return "", nil
		}
	}
	if p.active != "" {
		return "", errors.New("上一轮尚未结束")
	}
	config := p.store.Config()
	if len(config.SourceGroups) == 0 || config.DegradedGroup <= 0 || config.RecoveryURL == "" || config.RecoveryUser == "" || config.RecoveryPassword == "" {
		return "", errors.New("请先配置分组和恢复服务连接")
	}
	id, err := randomID("round_")
	if err != nil {
		return "", err
	}
	round := ProbeRound{ID: id, StartedAt: time.Now().UTC(), State: "running", Model: config.Model, Benchmark: candyVersion, Counts: map[string]int{}, Notification: "none"}
	if err = p.store.write("rounds/"+id+"/summary", round); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(parent, 55*time.Minute)
	p.active = id
	p.cancel = cancel
	go func() {
		defer func() { cancel(); p.mu.Lock(); p.active = ""; p.cancel = nil; p.mu.Unlock() }()
		p.run(ctx, config, round, accountID)
	}()
	return id, nil
}
func probeWait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
func (p *AccountProber) clients(ctx context.Context, config ProbeConfig) (*remediationClient, *recoveryClient, error) {
	cfg, err := p.runner.store.RemediationConfig()
	if err != nil {
		return nil, nil, err
	}
	if cfg.SubURL == "" {
		return nil, nil, errors.New("尚未配置 Sub2API 管理连接")
	}
	c := p.runner.remediationClient(cfg)
	if err = c.login(ctx); err != nil {
		return nil, nil, err
	}
	recovery, err := newRecoveryClient(ctx, config, p.runner.client)
	return c, recovery, err
}
func (c *remediationClient) probeGroups(ctx context.Context) ([]subGroup, error) {
	var data []subGroup
	if err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/groups/all", nil, &data); err != nil {
		return nil, err
	}
	out := []subGroup{}
	for _, g := range data {
		if g.Platform == "openai" {
			out = append(out, g)
		}
	}
	return out, nil
}
func validateProbeGroups(config ProbeConfig, groups []subGroup) error {
	ids := append(slices.Clone(config.SourceGroups), config.DegradedGroup)
	for _, id := range ids {
		if !slices.ContainsFunc(groups, func(g subGroup) bool { return g.ID == id }) {
			return errors.New("所选分组不存在或不属于 OpenAI")
		}
	}
	return nil
}
func (p *AccountProber) run(ctx context.Context, config ProbeConfig, round ProbeRound, accountID int64) {
	var runErr error
	var client *remediationClient
	moved := false
	defer func() {
		round.FinishedAt = time.Now().UTC()
		round.State = "completed"
		if runErr != nil {
			round.State = "failed"
			round.Message = runErr.Error()
		}
		if ctx.Err() != nil {
			round.State = "interrupted"
			round.Message = "本轮停止或达到 55 分钟上限；未完成账号下一轮重新评估"
		}
		if moved && ctx.Err() == nil {
			round.Rechecks = p.recheckGroups(ctx)
		}
		round.Notification = "none"
		if config.NotifyAll || round.State != "completed" || round.Counts["confirmed_incorrect"] > 0 || round.Counts["mixed"] > 0 || round.Counts["unknown"] > 0 || moved {
			round.Notification = "pending"
			if err := p.store.write("rounds/"+round.ID+"/summary", round); err != nil {
				slog.Error("probe summary save failed")
				return
			}
			msg := fmt.Sprintf("北京时间 %s\n本轮 %d/%d：通过 %d，确认降智 %d，混合 %d，未知 %d，跳过 %d\n%s", round.FinishedAt.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("2006-01-02 15:04"), round.Completed, round.Total, round.Counts["pass"], round.Counts["confirmed_incorrect"], round.Counts["mixed"], round.Counts["unknown"], round.Counts["skipped"], round.Message)
			if len(round.Rechecks) > 0 {
				msg += "\n" + strings.Join(round.Rechecks, "\n")
			}
			if client != nil && ctx.Err() == nil {
				msg += "\n" + p.groupStats(ctx, client, config)
			}
			if err := p.runner.notify("糖果账号检测汇总", msg); err != nil {
				round.Notification = "failed"
			} else {
				round.Notification = "sent"
			}
		}
		if err := p.store.write("rounds/"+round.ID+"/summary", round); err != nil {
			slog.Error("probe round save failed")
		}
		if err := p.store.cleanup(config.RetainDays); err != nil {
			slog.Warn("probe history cleanup failed")
		}
	}()
	var recovery *recoveryClient
	client, recovery, runErr = p.clients(ctx, config)
	if runErr != nil {
		return
	}
	var groups []subGroup
	groups, runErr = client.probeGroups(ctx)
	if runErr != nil {
		return
	}
	if runErr = validateProbeGroups(config, groups); runErr != nil {
		return
	}
	groupIDs := slices.Clone(config.SourceGroups)
	if config.TestDegraded {
		groupIDs = append(groupIDs, config.DegradedGroup)
	}
	var accounts []probeAccount
	accounts, runErr = client.probeAccounts(ctx, groupIDs)
	if runErr != nil {
		return
	}
	if accountID > 0 {
		accounts = slices.DeleteFunc(accounts, func(a probeAccount) bool { return a.ID != accountID })
		if len(accounts) != 1 {
			runErr = errors.New("指定账号不在已配置的检测分组中")
			return
		}
	}
	round.Total = len(accounts)
	for _, a := range accounts {
		round.AccountIDs = append(round.AccountIDs, a.ID)
	}
	if runErr = p.store.write("rounds/"+round.ID+"/summary", round); runErr != nil {
		return
	}
	for offset := 0; offset < len(accounts); offset += config.Concurrency {
		if ctx.Err() != nil {
			return
		}
		batch := accounts[offset:min(offset+config.Concurrency, len(accounts))]
		type completed struct {
			record ProbeRecord
			err    error
		}
		results := make(chan completed, len(batch))
		var wg sync.WaitGroup
		for _, a := range batch {
			wg.Add(1)
			go func(a probeAccount) {
				defer wg.Done()
				record, err := p.inspect(ctx, client, recovery, config, round.ID, a)
				results <- completed{record, err}
			}(a)
		}
		wg.Wait()
		close(results)
		infraFailures := 0
		for result := range results {
			record := result.record
			if result.err != nil {
				runErr = result.err
			}
			round.Completed++
			round.Counts[record.Outcome]++
			if record.Action == "moved" || record.Action == "restored" {
				moved = true
			}
			if record.Outcome == "unknown" {
				infraFailures++
			}
			for _, a := range record.Attempts {
				if a.fatal() {
					runErr = errors.New("接口权限、版本或并发服务异常，本轮已停止")
				}
			}
		}
		if runErr = persistRoundError(p.store, round, runErr); runErr != nil {
			return
		}
		if infraFailures >= 3 && infraFailures*2 >= len(batch) {
			runErr = errors.New("本批多数账号请求未知，暂停后续批次，下一小时再检查")
			return
		}
		if offset+len(batch) < len(accounts) && !probeWait(ctx, p.delay) {
			return
		}
	}
}
func persistRoundError(s *ProbeStore, r ProbeRound, prior error) error {
	if err := s.write("rounds/"+r.ID+"/summary", r); err != nil {
		return errors.New("批次进度保存失败，已停止")
	}
	return prior
}
func eligibleProbe(a probeAccount, c ProbeConfig) string {
	if a.Platform != "openai" || a.Type != "oauth" {
		return "unsupported_account"
	}
	if len(c.Plans) > 0 {
		if a.Credentials.Plan == "" {
			return "plan_unknown"
		}
		if !slices.Contains(c.Plans, a.Credentials.Plan) {
			return "plan_filtered"
		}
	}
	if a.Status != "active" || !a.Schedulable {
		return "account_unavailable"
	}
	now := time.Now()
	if a.ExpiresAt != nil && *a.ExpiresAt <= now.Unix() {
		return "account_expired"
	}
	if a.RateLimitResetAt != nil && a.RateLimitResetAt.After(now) {
		return "rate_limited"
	}
	if a.OverloadUntil != nil && a.OverloadUntil.After(now) || a.TempUnschedulableUntil != nil && a.TempUnschedulableUntil.After(now) {
		return "account_cooling"
	}
	if c.TestDegraded && slices.Contains(a.GroupIDs, c.DegradedGroup) {
		return ""
	}
	if slices.ContainsFunc(c.SourceGroups, func(id int64) bool { return slices.Contains(a.GroupIDs, id) }) {
		return ""
	}
	return "group_changed"
}
func (p *AccountProber) inspect(ctx context.Context, c *remediationClient, recovery *recoveryClient, config ProbeConfig, roundID string, snapshot probeAccount) (record ProbeRecord, err error) {
	record = ProbeRecord{AccountID: snapshot.ID, Name: snapshot.Name, Groups: slices.Clone(snapshot.GroupIDs), Outcome: "skipped", Attempts: []ProbeAttempt{}}
	path := fmt.Sprintf("rounds/%s/%d", roundID, snapshot.ID)
	save := func() error { return p.store.write(path, record) }
	defer func() {
		record.FinishedAt = time.Now().UTC()
		if saveErr := save(); saveErr != nil {
			err = errors.New("账号证据保存失败")
		}
	}()
	account, readErr := c.probeAccount(ctx, snapshot.ID)
	if readErr != nil {
		record.Outcome = "unknown"
		record.Reason = "account_read_failed"
		return
	}
	record.Name = safeAccountName(account.Name)
	record.Groups = slices.Clone(account.GroupIDs)
	record.Plan = account.Credentials.Plan
	if reason := eligibleProbe(account, config); reason != "" {
		record.Reason = reason
		return
	}
	idle, readErr := recovery.idle(ctx, account.ID)
	if readErr != nil {
		record.Reason = "recovery_status_unavailable"
		err = readErr
		return
	}
	if !idle {
		record.Reason = "recovery_busy_or_unknown"
		return
	}
	// Take a durable account snapshot before sending any paid model request.
	if err = save(); err != nil {
		return
	}
	attempt := func() ProbeAttempt {
		fresh, freshErr := c.probeAccount(ctx, account.ID)
		if freshErr != nil {
			return ProbeAttempt{Grade: "unknown", Category: "account_read_failed"}
		}
		if reason := eligibleProbe(fresh, config); reason != "" || !sameGroupIDs(fresh.GroupIDs, account.GroupIDs) {
			return ProbeAttempt{Grade: "unknown", Category: "account_changed"}
		}
		idle, checkErr := recovery.idle(ctx, account.ID)
		if checkErr != nil || !idle {
			return ProbeAttempt{Grade: "unknown", Category: "recovery_busy_or_unknown"}
		}
		a := c.probe(ctx, account.ID, config.Model, config.Effort)
		record.Attempts = append(record.Attempts, a)
		if saveErr := save(); saveErr != nil {
			err = saveErr
		}
		return a
	}
	first := attempt()
	for i := 1; i < 3 && first.retryable() && err == nil; i++ {
		if !probeWait(ctx, time.Duration(i)*time.Second) {
			break
		}
		first = attempt()
	}
	if err != nil {
		return
	}
	record.Outcome = first.Grade
	record.Reason = first.Category
	if first.Category == "busy" || first.Category == "account_changed" || first.Category == "recovery_busy_or_unknown" {
		record.Outcome = "skipped"
		return
	}
	degraded := slices.Contains(account.GroupIDs, config.DegradedGroup)
	if first.Grade == "incorrect" {
		allWrong := true
		for range 2 {
			if !probeWait(ctx, p.delay) {
				allWrong = false
				break
			}
			a := attempt()
			if a.Grade != "incorrect" {
				allWrong = false
			}
			if err != nil {
				return
			}
		}
		record.Outcome = "mixed"
		if allWrong {
			record.Outcome = "confirmed_incorrect"
		}
	} else if first.Grade == "pass" && degraded && config.AutoRestore {
		for i := 1; i < config.RestorePasses; i++ {
			if !probeWait(ctx, p.delay) {
				record.Outcome = "mixed"
				break
			}
			a := attempt()
			if a.Grade != "pass" {
				record.Outcome = "mixed"
			}
			if err != nil {
				return
			}
		}
	}
	if err = save(); err != nil {
		return
	}
	if record.Outcome == "confirmed_incorrect" && !degraded && config.AutoMigrate || record.Outcome == "pass" && degraded && config.AutoRestore {
		p.runner.remediationMu.Lock()
		record.Action, record.ActionMessage = p.move(ctx, c, recovery, config, roundID, account, record.Outcome == "pass")
		p.runner.remediationMu.Unlock()
	}
	if err = save(); err != nil {
		return
	}
	if record.Outcome == "confirmed_incorrect" || slices.Contains([]string{"moved", "restored", "uncertain"}, record.Action) {
		msg := fmt.Sprintf("北京时间 %s\n账号：%s（ID #%d）\n模型：%s · 套餐：%s\n分组：%v\n结果：%s\n%s", time.Now().In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("2006-01-02 15:04"), record.Name, record.AccountID, config.Model, record.Plan, record.Groups, record.Outcome, record.ActionMessage)
		for i, a := range record.Attempts {
			answer := []rune(sanitizeFailureDetail(a.Answer, c.config.SubURL, c.config.SubPassword, c.config.SubAdminKey, c.config.NewToken, config.RecoveryPassword))
			if len(answer) > 100 {
				answer = append(answer[:100], '…')
			}
			msg += fmt.Sprintf("\n第%d次：%s · %s", i+1, a.Grade, string(answer))
		}
		notifyErr := p.runner.notify("糖果账号检测处理", msg)
		if notifyErr != nil {
			record.ActionMessage += "；Bark 发送失败（不会重做迁移）"
		}
	}
	return
}
func safeAccountName(name string) string {
	name = strings.Join(strings.Fields(name), " ")
	r := []rune(name)
	if len(r) > 100 {
		return string(r[:100]) + "…"
	}
	return name
}
func (p *AccountProber) move(ctx context.Context, c *remediationClient, recovery *recoveryClient, cfg ProbeConfig, evidence string, tested probeAccount, restore bool) (string, string) {
	idle, err := recovery.idle(ctx, tested.ID)
	if err != nil || !idle {
		return "skipped", "恢复状态不确定或正在恢复，本轮不移组"
	}
	current, err := c.probeAccount(ctx, tested.ID)
	if err != nil {
		return "skipped", "迁移前账号读取失败"
	}
	if eligibleProbe(current, cfg) != "" || !sameGroupIDs(current.GroupIDs, tested.GroupIDs) || (!tested.UpdatedAt.IsZero() && !current.UpdatedAt.Equal(tested.UpdatedAt)) {
		return "skipped", "账号套餐、状态或分组已变化，本轮不移组"
	}
	p.runner.store.mu.RLock()
	blocked := slices.ContainsFunc(p.runner.store.state.Remediations, func(e RemediationEvent) bool {
		return e.AccountID == tested.ID && (e.State == "migrating" || e.State == "uncertain")
	})
	p.runner.store.mu.RUnlock()
	if blocked {
		return "skipped", "该账号已有未确认迁移，请管理员核对"
	}
	path := fmt.Sprintf("movements/%d", tested.ID)
	var previous ProbeMovement
	err = p.store.read(path, &previous)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "skipped", "无法读取迁移审计"
	}
	if err == nil && slices.Contains([]string{"migrating", "uncertain", "restoring"}, previous.State) {
		return "skipped", "该账号有未确认迁移，禁止重复写入"
	}
	after := slices.Clone(current.GroupIDs)
	state := "migrating"
	movement := ProbeMovement{AccountID: current.ID, EvidenceID: evidence, Before: slices.Clone(current.GroupIDs), DegradedGroup: cfg.DegradedGroup, UpdatedAt: time.Now().UTC()}
	if restore {
		if err != nil || previous.State != "moved" || previous.DegradedGroup != cfg.DegradedGroup || !sameGroupIDs(previous.After, current.GroupIDs) {
			return "skipped", "缺少可信原分组记录或分组被手动调整，不自动恢复"
		}
		after = slices.Clone(previous.Before)
		state = "restoring"
		movement = previous
		movement.EvidenceID = evidence
	} else {
		if slices.Contains(after, cfg.DegradedGroup) {
			return "skipped", "已在降智分组"
		}
		after = slices.DeleteFunc(after, func(id int64) bool { return slices.Contains(cfg.SourceGroups, id) })
		if len(after) == len(current.GroupIDs) {
			return "skipped", "已离开来源分组"
		}
		after = append(after, cfg.DegradedGroup)
		movement.After = slices.Clone(after)
	}
	groups, err := c.probeGroups(ctx)
	if err != nil {
		return "skipped", "分组状态读取失败"
	}
	for _, id := range after {
		if !slices.ContainsFunc(groups, func(g subGroup) bool { return g.ID == id }) {
			return "skipped", "原分组已删除或无权访问，不执行写入"
		}
	}
	movement.State = state
	movement.UpdatedAt = time.Now().UTC()
	if err = p.store.write(path, movement); err != nil {
		return "skipped", "迁移意图无法持久化，未写入"
	}
	// The last recovery/status read above is a point-in-time check, not a shared
	// atomic lock with the recovery service. Do not change credentials or status.
	_ = c.request(ctx, true, http.MethodPut, "/api/v1/admin/accounts/"+strconv.FormatInt(current.ID, 10), map[string]any{"group_ids": after}, nil)
	verified, err := c.probeAccount(ctx, current.ID)
	movement.State = "uncertain"
	action := "uncertain"
	message := "分组写入结果未确认，禁止自动重试，请管理员核对"
	if err == nil && sameGroupIDs(verified.GroupIDs, after) {
		action = "moved"
		if restore {
			action = "restored"
		}
		movement.State = action
		names := func(ids []int64) string {
			out := []string{}
			for _, id := range ids {
				for _, g := range groups {
					if g.ID == id {
						out = append(out, fmt.Sprintf("%s(#%d)", g.Name, g.ID))
					}
				}
			}
			return strings.Join(out, ", ")
		}
		message = fmt.Sprintf("%s → %s；已核验", names(current.GroupIDs), names(after))
	}
	if err = p.store.write(path, movement); err != nil {
		return "uncertain", "写后审计保存失败，请核对；不会自动重试"
	}
	return action, message
}
func (p *AccountProber) groupStats(ctx context.Context, c *remediationClient, config ProbeConfig) string {
	groups, err := c.probeGroups(ctx)
	if err != nil {
		return "分组统计读取失败"
	}
	lines := []string{}
	for _, g := range groups {
		if slices.Contains(config.SourceGroups, g.ID) || g.ID == config.DegradedGroup {
			stats, err := c.teamStats(ctx, g.ID)
			if err != nil {
				lines = append(lines, g.Name+"分组：统计读取失败")
			} else {
				lines = append(lines, stats.groupSummary(g.Name))
			}
		}
	}
	return strings.Join(lines, "\n")
}
func (p *AccountProber) recheckGroups(ctx context.Context) []string {
	p.runner.store.mu.RLock()
	targets := slices.Clone(p.runner.store.state.Targets)
	p.runner.store.mu.RUnlock()
	messages := []string{}
	for _, target := range targets {
		if !target.Enabled || !separatePublicSchedule(target.Name) {
			continue
		}
		r := p.runner
		r.mu.Lock()
		if r.running[target.ID] {
			r.mu.Unlock()
			messages = append(messages, target.Name+"：已有检测运行，本轮不重复复检")
			continue
		}
		r.running[target.ID] = true
		r.mu.Unlock()
		result, err := r.runDetection(ctx, target.ID, detectionOptions{})
		r.mu.Lock()
		delete(r.running, target.ID)
		r.mu.Unlock()
		text := target.Name + "：分组复检 " + result.Quality
		if err != nil {
			text = target.Name + "：分组复检请求失败"
		}
		messages = append(messages, text)
	}
	return messages
}
