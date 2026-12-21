package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Only persist the fields needed to resume a pending notification. The task
// list also contains private logs and account data which must not reach Bark.
type recoveryTask struct {
	ID        string    `json:"id"`
	AccountID int64     `json:"sub2api_account_id"`
	Trigger   string    `json:"trigger"`
	Status    string    `json:"status"`
	Stage     string    `json:"stage"`
	Created   time.Time `json:"created_at"`
}

type recoveryItem struct {
	AccountID      int64
	Label          string
	From, Until    time.Time
	TaskID, Result string
}

type recoveryBatch struct {
	RoundID           string
	Started, Deadline time.Time
	Items             []recoveryItem
}

const (
	recoveryWindow   = 15 * time.Minute
	recoveryInterval = time.Minute
	recoveryPending  = "⏳ 恢复中"
	recoveryUnknown  = "❔ 结果待确认"
	recoveryOK       = "✅ 恢复成功"
)

func (it recoveryItem) pending() bool {
	return it.Result == recoveryPending || it.Result == recoveryUnknown
}

func (b recoveryBatch) pending() bool {
	return slices.ContainsFunc(b.Items, recoveryItem.pending)
}

func (b recoveryBatch) summary() string {
	counts := map[string]int{}
	var labels []string
	for _, it := range b.Items {
		if counts[it.Result] == 0 {
			labels = append(labels, it.Result)
		}
		counts[it.Result]++
	}
	parts := []string{fmt.Sprintf("401 恢复 %d 个", len(b.Items))}
	for _, label := range labels {
		parts = append(parts, fmt.Sprintf("%s %d", label, counts[label]))
	}
	return b.Started.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("01-02 15:04") + " 批次\n" + strings.Join(parts, " · ")
}

func newRecoveryBatch(round ProbeRound, records []ProbeRecord) recoveryBatch {
	b := recoveryBatch{RoundID: round.ID, Started: round.StartedAt, Deadline: round.ChecksFinishedAt.Add(recoveryWindow)}
	for _, rec := range records {
		check := rec.CredentialCheck
		if check == nil || check.AccountID != rec.AccountID || (check.Status != "queued" && check.Status != "already_queued") {
			continue
		}
		// Recovery stores UTC whole seconds and returns no task ID on enqueue.
		// Never infer success from an account's current health or email address.
		b.Items = append(b.Items, recoveryItem{AccountID: rec.AccountID, From: rec.credentialStarted.Truncate(time.Second), Until: rec.FinishedAt, Result: recoveryUnknown})
	}
	return b
}

func (it *recoveryItem) match(tasks []recoveryTask) {
	var match recoveryTask
	for _, t := range tasks {
		if t.AccountID != it.AccountID || t.Trigger != "degradation-credential-check" || t.ID == "" || it.From.IsZero() || t.Created.Before(it.From) || t.Created.After(it.Until) {
			continue
		}
		if it.TaskID != "" && t.ID != it.TaskID {
			continue
		}
		if match.ID != "" {
			return // ambiguous, never pick the newest job by default
		}
		match = t
	}
	if match.ID == "" {
		return
	}
	it.TaskID = match.ID
	switch match.Status {
	case "queued", "running":
		it.Result = recoveryPending
	case "succeeded":
		it.Result = recoveryOK
		if match.Stage == "account_replaced" {
			it.Result = "🔄 账号已替换"
		}
	case "manual_required":
		it.Result = "⚠️ 需人工处理"
	case "failed", "skipped", "cancelled":
		switch match.Stage {
		case "account_disabled":
			it.Result = "🚫 账号已停用"
		case "automation_blocked":
			it.Result = "⚠️ 需人工处理"
		default:
			it.Result = "❌ 恢复失败"
			if match.Status != "failed" {
				it.Result = "⚠️ 未执行恢复"
			}
		}
	}
}

// One read per batch in the common case. Expand only when recent jobs
// don't cover the earliest outstanding credential check.
func (b *recoveryBatch) refresh(ctx context.Context, c *recoveryClient) {
	var earliest time.Time
	for i := range b.Items {
		it := &b.Items[i]
		if it.pending() {
			it.Result = recoveryUnknown
			if earliest.IsZero() || it.From.Before(earliest) {
				earliest = it.From
			}
		}
	}
	if earliest.IsZero() || c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, limit := range []int{50, 500} {
		var list struct {
			Items []recoveryTask `json:"items"`
		}
		_, err := c.request(ctx, http.MethodGet, fmt.Sprintf("/api/v1/tasks?limit=%d", limit), nil, &list)
		if err != nil {
			slog.Warn("recovery task list unavailable")
			return
		}
		if len(list.Items) == limit && !list.Items[limit-1].Created.Before(earliest) && limit == 50 {
			continue
		}
		for i := range b.Items {
			it := &b.Items[i]
			if it.pending() {
				if len(list.Items) == limit && !list.Items[limit-1].Created.Before(it.From) && it.TaskID == "" {
					continue
				}
				it.match(list.Items)
			}
		}
		return
	}
}

func (b recoveryBatch) report() (string, string) {
	title := "糖果检测 · 401 恢复结果"
	if b.pending() {
		title = "糖果检测 · 401 恢复进度（15 分钟）"
	} else if !slices.ContainsFunc(b.Items, func(it recoveryItem) bool { return it.Result != recoveryOK }) {
		title = "糖果检测 · 401 全部恢复成功"
	}
	lines := []string{b.summary()}
	for _, it := range b.Items {
		label := it.Label
		if label == "" {
			label = fmt.Sprintf("#%d", it.AccountID)
		}
		lines = append(lines, label+"："+it.Result)
	}
	if b.pending() {
		lines = append(lines, "未确认的账号请查看 401 Recovery 后续通知或任务记录")
	}
	return title, strings.Join(lines, "\n")
}

const followupDir = "recovery-alerts/"

// A follow-up has its own lifetime. Never hold the probe slot, resubmit
// credentials, change groups or replay a model request while tracking a job.
func (p *AccountProber) followRecovery(ctx context.Context, b recoveryBatch, c *recoveryClient) {
	path := followupDir + b.RoundID
	next := b.Deadline.Add(-recoveryWindow + recoveryInterval)
	for {
		now := time.Now().UTC()
		if now.Before(next) && !probeWait(ctx, next.Sub(now)) {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if b.pending() {
			if c == nil {
				c, _ = newRecoveryClient(ctx, p.store.Config(), p.runner.client)
			}
			b.refresh(ctx, c)
			if ctx.Err() != nil {
				return
			}
			if err := p.store.write(path, b); err != nil {
				slog.Warn("recovery progress save failed")
			}
			if time.Now().Before(b.Deadline) && b.pending() {
				for !next.After(time.Now()) && next.Before(b.Deadline) {
					next = next.Add(recoveryInterval)
				}
				continue
			}
		}
		title, body := b.report()
		sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := p.runner.notifyContext(sendCtx, title, body)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("recovery follow-up delivery failed")
			if time.Now().Before(b.Deadline.Add(2 * time.Minute)) {
				next = time.Now().Add(time.Minute)
				continue
			}
		}
		if err := os.Remove(filepath.Join(p.store.dir, path+".enc")); err != nil {
			slog.Warn("recovery follow-up cleanup failed")
		}
		return
	}
}

func (p *AccountProber) resumeRecoveryAlerts(ctx context.Context) {
	entries, err := os.ReadDir(filepath.Join(p.store.dir, followupDir))
	if err != nil && !os.IsNotExist(err) {
		slog.Warn("recovery follow-up directory unavailable")
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".enc")
		if !ok || !roundIDPattern.MatchString(id) {
			continue
		}
		var b recoveryBatch
		if p.store.read(followupDir+id, &b) != nil || b.RoundID != id {
			slog.Warn("recovery follow-up unreadable")
			continue
		}
		go p.followRecovery(ctx, b, nil)
	}
}
