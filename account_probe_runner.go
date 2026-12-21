package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AccountProber struct {
	runner        *Runner
	store         *ProbeStore
	mu            sync.Mutex
	watchdogMu    sync.Mutex
	overloadCache map[int64]overloadDetailCache
	cancel        context.CancelFunc
	active        string
	delay         time.Duration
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
	if policy := config.AccountPolicy; policy != nil {
		if policy.LegacyRestore {
			ids = append(ids, policy.ListGroup, policy.DefaultGroup)
		}
		if policy.AutoFree {
			ids = append(ids, policy.FreeGroup)
		}
	}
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
	var recovery *recoveryClient
	var groups []subGroup
	moved := false
	pendingAlerts := []ProbeRecord{}
	alertFailed := false
	defer func() {
		round.ChecksFinishedAt = time.Now().UTC()
		batch := newRecoveryBatch(round, pendingAlerts)
		if len(pendingAlerts) > 0 {
			batch.refresh(ctx, recovery)
			if err := p.sendProbeAlerts(round.ID, pendingAlerts, groups, &batch); err != nil {
				alertFailed = true
			}
			if batch.pending() {
				if err := p.store.write(followupDir+round.ID, batch); err != nil {
					slog.Warn("recovery follow-up save failed")
				}
				go p.followRecovery(context.Background(), batch, recovery)
			}
		}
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
			if ctx.Err() != nil {
				round.State = "interrupted"
				round.Message = "分组复检中止或超过本轮时限"
			}
		}
		round.FinishedAt = time.Now().UTC()
		round.Notification = "none"
		if alertFailed {
			round.Notification = "failed"
		}
		if config.NotifyAll || round.State != "completed" || round.Counts["confirmed_incorrect"] > 0 || round.Counts["mixed"] > 0 || round.Counts["unknown"] > 0 || moved || alertFailed {
			round.Notification = "pending"
			if err := p.store.write("rounds/"+round.ID+"/summary", round); err != nil {
				slog.Error("probe summary save failed")
				return
			}
			msg := fmt.Sprintf("%s · %d/%d\n正常 %d · 降智 %d · 隔离异常 %d · 混合 %d · 失败 %d · 跳过 %d\n耗时 %s", round.FinishedAt.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("01-02 15:04"), round.Completed, round.Total, round.Counts["pass"], round.Counts["confirmed_incorrect"], round.Counts["overload"], round.Counts["mixed"], round.Counts["unknown"], round.Counts["skipped"], round.FinishedAt.Sub(round.StartedAt).Round(time.Second))
			if len(batch.Items) > 0 {
				msg += fmt.Sprintf("\n%s 批次有 %d 个 401，凭证恢复结果见同批通知", round.StartedAt.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("15:04"), len(batch.Items))
			}
			if round.Message != "" {
				msg += "\n" + round.Message
			}
			if alertFailed {
				msg += "\n部分账号通知发送失败，请查看后台"
			}
			if len(round.Rechecks) > 0 {
				msg += "\n" + strings.Join(round.Rechecks, "；")
			}
			if client != nil && ctx.Err() == nil {
				msg += "\n" + p.groupStats(ctx, client, config)
			}

			if err := p.runner.notify("糖果账号检测汇总", msg); err != nil {
				round.Notification = "failed"
			} else {
				round.Notification = "sent"
				if alertFailed {
					round.Notification = "failed"
				}
			}
		}
		round.FinishedAt = time.Now().UTC()
		if err := p.store.write("rounds/"+round.ID+"/summary", round); err != nil {
			slog.Error("probe round save failed")
		}
		if err := p.store.cleanup(config.RetainDays); err != nil {
			slog.Warn("probe history cleanup failed")
		}
	}()
	client, recovery, runErr = p.clients(ctx, config)
	if runErr != nil {
		return
	}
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
			if probeNeedsAlert(record) {
				pendingAlerts = append(pendingAlerts, record)
			}
			if result.err != nil {
				runErr = result.err
			}
			round.Completed++
			round.Counts[record.Outcome]++
			if record.Action == "moved" || record.Action == "restored" || record.Action == "moved_free" {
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
func probeScope(a probeAccount, c ProbeConfig) string {
	if !supportedProbeAccount(a) {
		return "unsupported_account"
	}
	if !(c.TestDegraded && slices.Contains(a.GroupIDs, c.DegradedGroup)) && !slices.ContainsFunc(c.SourceGroups, func(id int64) bool { return slices.Contains(a.GroupIDs, id) }) {
		return "group_changed"
	}
	legacyPaid := c.AccountPolicy != nil && c.AccountPolicy.LegacyRestore && c.TestDegraded && slices.Contains(a.GroupIDs, c.DegradedGroup) && slices.Contains([]string{"plus", "business", "team"}, probePlan(a))
	if len(c.Plans) > 0 && !legacyPaid {
		if probePlan(a) == "" {
			return "plan_unknown"
		}
		if !slices.Contains(c.Plans, probePlan(a)) {
			return "plan_filtered"
		}
	}
	return ""
}
func eligibleProbe(a probeAccount, c ProbeConfig) string {
	if reason := probeScope(a, c); reason != "" {
		return reason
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
	return ""
}
func (p *AccountProber) inspect(ctx context.Context, c *remediationClient, recovery *recoveryClient, config ProbeConfig, roundID string, snapshot probeAccount) (record ProbeRecord, err error) {
	record = ProbeRecord{AccountID: snapshot.ID, Name: snapshot.Name, Groups: slices.Clone(snapshot.GroupIDs), Outcome: "skipped", Attempts: []ProbeAttempt{}}
	path := fmt.Sprintf("rounds/%s/%d", roundID, snapshot.ID)
	needsCredentialCheck := false
	save := func() error { return p.store.write(path, record) }
	defer func() {
		if needsCredentialCheck && ctx.Err() == nil && err == nil && !slices.Contains([]string{"confirmed_incorrect", "pass", "skipped"}, record.Outcome) {
			// Persist intent before sending; interrupted rounds never replay the POST.
			record.CredentialCheck = &ProbeCredentialCheck{AccountID: snapshot.ID, Status: "pending"}
			if saveErr := save(); saveErr != nil {
				err = errors.New("凭证复核记录保存失败")
				return
			}
			record.credentialStarted = time.Now().UTC()
			check := recovery.checkCredentials(ctx, snapshot.ID, roundID, record.Groups)
			record.CredentialCheck = &check
			record.ActionMessage = check.message()
		}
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
	record.Plan = probePlan(account)
	// Respect group/plan/type filters, but don't silently discard auth-error accounts.
	// Free-plan observation below retains its existing broader plan coverage.
	if scope := probeScope(account, config); scope == "unsupported_account" || scope == "group_changed" {
		record.Reason = scope
		return
	}
	recoveryState, recoveryErr := recovery.accountState(ctx, account.ID)
	if recoveryErr != nil {
		record.Reason = "recovery_status_unavailable"
		err = recoveryErr
		return
	}
	if recoveryState != "healthy" && recoveryState != "rate_limited" {
		needsCredentialCheck = probeScope(account, config) == "" && slices.Contains([]string{"auth_failed", "account_error", "observed", "unknown", "automation_blocked"}, recoveryState)
		record.Reason = "recovery_busy_or_unknown"
		if needsCredentialCheck {
			record.Outcome, record.Reason = "unknown", "credential_review_required"
		}
		return
	}
	if config.AccountPolicy != nil && config.AccountPolicy.AutoFree && supportedProbeAccount(account) && account.Status == "active" {
		idle, checkErr := recovery.idleForPlan(ctx, account.ID, true)
		if checkErr != nil || !idle {
			record.Reason = "recovery_busy_or_unknown"
			return
		}
		if checkErr = c.observeProbePlan(ctx, &account); checkErr != nil {
			record.Outcome = "unknown"
			record.Reason = "plan_lookup_failed"
			needsCredentialCheck = probeScope(account, config) == ""
			return
		}
		record.Plan = probePlan(account)
		record.PlanCheckedAt = account.PlanCheckedAt
		if record.Plan == "free" {
			record.Outcome = "free"
			if err = save(); err != nil {
				return
			}
			p.runner.remediationMu.Lock()
			record.Action, record.ActionMessage = p.move(ctx, c, recovery, config, roundID, account, false)
			p.runner.remediationMu.Unlock()
			if err = save(); err != nil {
				return
			}
			return
		}
	}
	if reason := eligibleProbe(account, config); reason != "" {
		record.Reason = reason
		needsCredentialCheck = reason == "account_unavailable" && slices.Contains([]string{"error", "active"}, account.Status)
		if needsCredentialCheck {
			record.Outcome = "unknown"
		}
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
	if slices.Contains(account.GroupIDs, config.DegradedGroup) {
		p.runner.remediationMu.Lock()
		var movement ProbeMovement
		movementErr := p.store.read(fmt.Sprintf("movements/%d", account.ID), &movement)
		p.runner.remediationMu.Unlock()
		if movementErr != nil && !errors.Is(movementErr, os.ErrNotExist) {
			record.Reason = "movement_read_failed"
			return
		}
		if movement.State == "moved" && movement.RestoreNotBefore.After(time.Now()) {
			record.Reason = "isolation_cooling"
			return
		}
	}
	record.Outcome = "running"
	// Take a durable account snapshot before sending any paid model request.
	if err = save(); err != nil {
		return
	}
	attempt := func() ProbeAttempt {
		fresh, freshErr := c.probeAccount(ctx, account.ID)
		if freshErr != nil {
			return ProbeAttempt{Grade: "unknown", Category: "account_read_failed"}
		}
		fresh.ObservedPlan = account.ObservedPlan
		if !sameGroupIDs(fresh.GroupIDs, account.GroupIDs) || fresh.Credentials.Plan != account.Credentials.Plan {
			return ProbeAttempt{Grade: "unknown", Category: "account_changed"}
		}
		if reason := eligibleProbe(fresh, config); reason != "" {
			if reason == "account_unavailable" && fresh.Status == "error" {
				needsCredentialCheck = true
				return ProbeAttempt{Grade: "unknown", Category: "credential_review_required"}
			}
			return ProbeAttempt{Grade: "unknown", Category: "account_changed"}
		}
		state, checkErr := recovery.accountState(ctx, account.ID)
		if checkErr != nil || state != "healthy" {
			if checkErr == nil && slices.Contains([]string{"auth_failed", "account_error", "observed", "unknown", "automation_blocked"}, state) {
				needsCredentialCheck = true
				return ProbeAttempt{Grade: "unknown", Category: "credential_review_required"}
			}
			return ProbeAttempt{Grade: "unknown", Category: "recovery_busy_or_unknown"}
		}
		a := c.probe(ctx, account.ID, config.Model, config.Effort)
		if !a.Complete && !slices.Contains([]string{"busy", "cancelled", "concurrency_unavailable", "identity_mismatch", "unsupported_account"}, a.Category) {
			needsCredentialCheck = true
		}
		record.Attempts = append(record.Attempts, a)
		if saveErr := save(); saveErr != nil {
			err = saveErr
		}
		return a
	}
	degraded := slices.Contains(account.GroupIDs, config.DegradedGroup)
	requiredPasses := 1
	if degraded && config.AutoRestore {
		requiredPasses = config.RestorePasses
	}
	consecutivePasses, wrong, correct := 0, 0, 0
	hadFailure := false
	for i := 0; i < 3; i++ {
		if i > 0 {
			record.Outcome = "retesting"
			if err = save(); err != nil {
				return
			}
			if !probeWait(ctx, p.delay*time.Duration(i)) {
				record.Outcome = "unknown"
				record.Reason = "cancelled"
				return
			}
		}
		result := attempt()
		if err != nil {
			return
		}
		record.Reason = result.Category
		if !result.Complete {
			hadFailure = true
		}
		if reason := result.isolationReason(config.watchdog()); reason != "" {
			record.Outcome, record.Reason = "overload", reason
			needsCredentialCheck = false
			// Generic stream failures may conceal OAuth errors. Preserve the existing
			// credential-review handoff before applying optional broad isolation.
			if result.Category == "error" || result.Category == "failed" {
				record.CredentialCheck = &ProbeCredentialCheck{AccountID: account.ID, Status: "pending"}
				if err = save(); err != nil {
					return
				}
				record.credentialStarted = time.Now().UTC()
				check := recovery.checkCredentials(ctx, account.ID, roundID, record.Groups)
				record.CredentialCheck = &check
				if !slices.Contains([]string{"healthy", "non_auth_error"}, check.Status) {
					record.Outcome = "unknown"
					record.ActionMessage = check.message()
					return
				}
			}
			if err = save(); err != nil {
				return
			}
			if !degraded && config.AutoMigrate {
				p.runner.remediationMu.Lock()
				record.Action, record.ActionMessage = p.moveWithReason(ctx, c, recovery, config, roundID, account, false, reason)
				p.runner.remediationMu.Unlock()
			}
			return
		}
		if result.Category == "busy" || result.Category == "account_changed" || result.Category == "recovery_busy_or_unknown" {
			record.Outcome = "skipped"
			return
		}
		if result.Grade == "pass" {
			consecutivePasses++
			correct++
		} else {
			consecutivePasses = 0
		}
		if result.Grade == "incorrect" {
			wrong++
		}
		if result.fatal() || slices.Contains([]string{"upstream_auth", "credential_expired", "credential_unavailable", "credential_review_required"}, result.Category) {
			record.Outcome = "unknown"
			return
		}
		if wrong == 0 && consecutivePasses >= requiredPasses && !(degraded && hadFailure) {
			record.Outcome = "pass"
			break
		}
		if wrong == 3 {
			record.Outcome = "confirmed_incorrect"
			break
		}
		record.Outcome = "unknown"
		if wrong > 0 || result.Grade == "pass" {
			record.Outcome = "mixed"
		}
		if wrong == 0 && result.Grade == "unknown" && !result.retryable() {
			break
		}
	}
	if wrong > 0 && correct == 0 && record.Outcome != "skipped" && ctx.Err() == nil {
		record.Outcome = "confirmed_incorrect"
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
	return p.moveWithReason(ctx, c, recovery, cfg, evidence, tested, restore, "")
}

// All writers hold remediationMu and share the same durable movement journal.
func (p *AccountProber) moveWithReason(ctx context.Context, c *remediationClient, recovery *recoveryClient, cfg ProbeConfig, evidence string, tested probeAccount, restore bool, isolationReason string) (string, string) {
	isolation := isolationReason != "" && !restore
	toFree := !isolation && cfg.AccountPolicy != nil && cfg.AccountPolicy.AutoFree && probePlan(tested) == "free" && !tested.PlanCheckedAt.IsZero()
	idle, err := recovery.idleForPlan(ctx, tested.ID, toFree || isolation)
	if err != nil || !idle {
		return "skipped", "恢复状态不确定或正在恢复，本轮不移组"
	}
	current, err := c.probeAccount(ctx, tested.ID)
	if err != nil {
		return "skipped", "迁移前账号读取失败"
	}
	if !isolation && cfg.AccountPolicy != nil && cfg.AccountPolicy.AutoFree {
		if err = c.observeProbePlan(ctx, &current); err != nil || probePlan(current) != probePlan(tested) {
			return "skipped", "套餐查询失败或套餐发生变化，本轮不移组"
		}
	}
	eligible := eligibleProbe(current, cfg) == ""
	if isolation {
		eligible = supportedProbeAccount(current) && current.Status == "active" && slices.ContainsFunc(cfg.SourceGroups, func(id int64) bool { return slices.Contains(current.GroupIDs, id) })
	}
	if toFree {
		eligible = supportedProbeAccount(current) && current.Status == "active" && (slices.Contains(current.GroupIDs, cfg.DegradedGroup) || slices.ContainsFunc(cfg.SourceGroups, func(id int64) bool { return slices.Contains(current.GroupIDs, id) }))
	}
	if !eligible || current.Credentials.Plan != tested.Credentials.Plan || !sameGroupIDs(current.GroupIDs, tested.GroupIDs) || (!tested.UpdatedAt.IsZero() && !current.UpdatedAt.Equal(tested.UpdatedAt)) {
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
	if toFree {
		after = slices.DeleteFunc(after, func(id int64) bool { return id == cfg.DegradedGroup || slices.Contains(cfg.SourceGroups, id) })
		if !slices.Contains(after, cfg.AccountPolicy.FreeGroup) {
			after = append(after, cfg.AccountPolicy.FreeGroup)
		}
		movement.After = slices.Clone(after)
		movement.Provenance = "verified_free_plan"
	} else if restore {
		if errors.Is(err, os.ErrNotExist) && cfg.AccountPolicy != nil && cfg.AccountPolicy.LegacyRestore && slices.Contains([]string{"plus", "business", "team"}, probePlan(current)) {
			email := probeAccountEmail(current)
			if email == "" {
				return "skipped", "账号缺少可确认的邮箱，无法匹配历史归属"
			}
			if slices.ContainsFunc(cfg.SourceGroups, func(id int64) bool { return slices.Contains(current.GroupIDs, id) }) {
				return "skipped", "历史账号已含来源组，请管理员核对"
			}
			dest := cfg.AccountPolicy.DefaultGroup
			if slices.Contains(cfg.AccountPolicy.Emails, email) {
				dest = cfg.AccountPolicy.ListGroup
			}
			original := slices.DeleteFunc(slices.Clone(current.GroupIDs), func(id int64) bool { return id == cfg.DegradedGroup })
			original = append(original, dest)
			previous = ProbeMovement{AccountID: current.ID, Before: original, After: slices.Clone(current.GroupIDs), State: "moved", DegradedGroup: cfg.DegradedGroup, Provenance: "administrator_email_policy"}
			err = nil
		}
		if err != nil || previous.AccountID != current.ID || previous.State != "moved" || previous.DegradedGroup != cfg.DegradedGroup || !sameGroupIDs(previous.After, current.GroupIDs) {
			return "skipped", "缺少可信原分组记录或分组被手动调整，不自动恢复"
		}
		if previous.RestoreNotBefore.After(time.Now()) {
			return "skipped", "隔离冷却尚未结束，待下轮通过后恢复"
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
	// The plan query can take time. Re-read state immediately before the write.
	latest, readErr := c.probeAccount(ctx, current.ID)
	idle, recoveryErr := recovery.idleForPlan(ctx, current.ID, toFree || isolation)
	if readErr != nil || recoveryErr != nil || !idle || !sameGroupIDs(latest.GroupIDs, current.GroupIDs) || latest.Status != current.Status || latest.Schedulable != current.Schedulable || latest.Credentials.Plan != current.Credentials.Plan || (!current.UpdatedAt.IsZero() && !latest.UpdatedAt.Equal(current.UpdatedAt)) {
		return "skipped", "写入前账号或恢复状态已变化，本轮不移组"
	}
	reason := "存在完整错答且本轮没有正确答案"
	if isolation {
		reason = isolationReason
		movement.Provenance = "overload_isolation"
		movement.RestoreNotBefore = time.Now().UTC().Add(time.Duration(cfg.watchdog().CooldownMinutes) * time.Minute)
	}
	if restore {
		reason = "连续正确答案达到恢复条件"
		if movement.Provenance == "administrator_email_policy" {
			reason += "；按管理员历史归属清单恢复"
		}
	}
	if toFree {
		reason = "实时套餐确认变为 Free"
	}
	eventID, auditErr := p.store.beginChange(current.ID, current.Name, evidence, reason, current.GroupIDs, after, groups)
	if auditErr != nil {
		return "skipped", "分组变动记录无法保存，未写入"
	}
	movement.EventID = eventID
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
		if toFree {
			action = "moved_free"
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
		_ = p.store.finishChange(eventID, "uncertain")
		return "uncertain", "写后审计保存失败，请核对；不会自动重试"
	}
	if err = p.store.finishChange(eventID, action); err != nil {
		return "uncertain", "分组写入后变动记录未完成，请核对"
	}
	return action, message
}
func (p *AccountProber) groupStats(ctx context.Context, c *remediationClient, config ProbeConfig) string {
	groups, err := c.probeGroups(ctx)
	if err != nil {
		return "分组统计读取失败"
	}
	type groupCount struct {
		group subGroup
		stats teamStats
		err   error
	}
	counts := []groupCount{}
	for _, g := range groups {
		if !slices.Contains(config.SourceGroups, g.ID) && !(config.TestDegraded && g.ID == config.DegradedGroup) {
			continue
		}
		if config.AccountPolicy != nil && g.ID == config.AccountPolicy.FreeGroup {
			continue
		}
		stats, err := c.teamStats(ctx, g.ID)
		counts = append(counts, groupCount{g, stats, err})
	}
	// Keep the requested named groups stable; additional source groups use size order.
	rank := func(g subGroup) int {
		switch strings.ReplaceAll(g.Name, " ", "") {
		case "0刀team":
			return 0
		case "team":
			return 1
		}
		if g.ID == config.DegradedGroup {
			return 3
		}
		return 2
	}
	slices.SortFunc(counts, func(a, b groupCount) int {
		if diff := rank(a.group) - rank(b.group); diff != 0 {
			return diff
		}
		if a.stats.Total != b.stats.Total {
			return b.stats.Total - a.stats.Total
		}
		return strings.Compare(a.group.Name, b.group.Name)
	})
	lines := []string{}
	for _, item := range counts {
		if item.err != nil {
			lines = append(lines, item.group.Name+"：统计读取失败")
		} else {
			lines = append(lines, fmt.Sprintf("%s：可用 %d / 限流 %d / 总计 %d", item.group.Name, item.stats.Available, item.stats.RateLimited, item.stats.Total))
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

// Credentials email is preferred; a bare email name is accepted for legacy imports.
func probeAccountEmail(a probeAccount) string {
	value := strings.ToLower(strings.TrimSpace(a.Credentials.Email))
	if value == "" {
		value = strings.ToLower(strings.TrimSpace(a.Name))
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return ""
	}
	return value
}

func supportedProbeAccount(a probeAccount) bool {
	if a.Platform != "openai" || a.Type != "oauth" || a.ParentAccountID != nil || a.Extra.Synthetic {
		return false
	}
	for _, mode := range []string{a.Credentials.AuthMode, a.Credentials.LegacyAuthMode} {
		if slices.Contains([]string{"agent_identity", "personalaccesstoken", "personal_access_token"}, strings.ToLower(strings.TrimSpace(mode))) {
			return false
		}
	}
	return true
}
