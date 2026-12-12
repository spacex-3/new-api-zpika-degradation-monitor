package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Optional, backwards-compatible encrypted configuration. Polling is independent
// of daytime candy schedules. No provider requests are made by the watchdog.
type WatchdogConfig struct {
	Enabled          bool `json:"enabled"`
	LowEnabled       bool `json:"low_enabled"`
	IntervalMinutes  int  `json:"interval_minutes"`
	WindowMinutes    int  `json:"window_minutes"`
	Exceeds          int  `json:"exceeds"`
	CooldownMinutes  int  `json:"cooldown_minutes"`
	ReminderMinutes  int  `json:"reminder_minutes"`
	TeamMinimum      int  `json:"team_minimum"`
	ZeroTeamMinimum  int  `json:"zero_team_minimum"`
	CandyOverload    bool `json:"candy_overload"`
	CandyStreamError bool `json:"candy_stream_error"`
}

func (c ProbeConfig) watchdog() WatchdogConfig {
	if c.Watchdog != nil {
		return *c.Watchdog
	}
	return WatchdogConfig{IntervalMinutes: 5, WindowMinutes: 30, Exceeds: 3, CooldownMinutes: 30, ReminderMinutes: 60, TeamMinimum: 15, ZeroTeamMinimum: 15, CandyOverload: true}
}
func (c WatchdogConfig) validate() error {
	if c.IntervalMinutes < 1 || c.IntervalMinutes > 60 || c.WindowMinutes < c.IntervalMinutes || c.WindowMinutes > 1440 || c.Exceeds < 0 || c.Exceeds > 1000 || c.CooldownMinutes < 0 || c.CooldownMinutes > 1440 || c.ReminderMinutes < 5 || c.ReminderMinutes > 1440 || c.TeamMinimum < 0 || c.TeamMinimum > 10000 || c.ZeroTeamMinimum < 0 || c.ZeroTeamMinimum > 10000 {
		return errors.New("监控间隔 1–60 分钟；窗口不少于间隔且最多 1440 分钟；触发次数 1–1001；冷却 0–1440 分钟；提醒间隔 5–1440 分钟；数量阈值 0–10000")
	}
	return nil
}
func (a ProbeAttempt) isolationReason(c WatchdogConfig) string {
	if a.HTTPStatus != 200 || a.Complete || a.fatal() {
		return ""
	}
	if c.CandyOverload && (a.UpstreamStatus == 529 || a.Category == "upstream_overload" || a.Category == "server_is_overloaded") {
		return "糖果检测明确过载，按策略隔离"
	}
	if c.CandyStreamError && a.UpstreamStatus == 200 && (a.Category == "error" || a.Category == "failed") {
		return "糖果流内 error/failed，具体错误码不可见，按策略隔离"
	}
	return ""
}

type WatchdogLowState struct {
	Low       bool      `json:"low"`
	LastAlert time.Time `json:"last_alert"`
}
type WatchdogState struct {
	LastAttempt    time.Time                  `json:"last_attempt"`
	LastSuccess    time.Time                  `json:"last_success"`
	LastErrorAlert time.Time                  `json:"last_error_alert"`
	LastError      string                     `json:"last_error"`
	Notification   string                     `json:"notification"`
	LastMessage    string                     `json:"last_message"`
	Low            map[int64]WatchdogLowState `json:"low"`
}

func (p *AccountProber) watchdogStatus() WatchdogState {
	var s WatchdogState
	if err := p.store.read("watchdog-state", &s); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.LastError = "监控状态读取失败，未执行"
	}
	if s.Low == nil {
		s.Low = map[int64]WatchdogLowState{}
	}
	return s
}

// Scheduler ticks carry small sub-second jitter. Compare wall-clock seconds so
// the configured interval does not accidentally acquire another 30-second tick.
func (w WatchdogConfig) due(last, now time.Time) bool {
	return !now.Truncate(time.Second).Before(last.Truncate(time.Second).Add(time.Duration(w.IntervalMinutes) * time.Minute))
}

func (p *AccountProber) scheduleWatchdog(ctx context.Context) {
	if !p.watchdogMu.TryLock() {
		return
	}
	cfg := p.store.Config()
	w := cfg.watchdog()
	state := p.watchdogStatus()
	if (!w.Enabled && !w.LowEnabled) || state.LastError == "监控状态读取失败，未执行" || !w.due(state.LastAttempt, time.Now()) {
		p.watchdogMu.Unlock()
		return
	}
	state.LastAttempt = time.Now().UTC()
	if p.store.write("watchdog-state", state) != nil {
		slog.Error("watchdog state save failed; poll not started")
		p.watchdogMu.Unlock()
		return
	}
	go func() {
		defer p.watchdogMu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		p.runWatchdog(ctx, cfg, state)
	}()
}

// Only decode required fields. Never retain request bodies, credentials, or raw
// upstream messages in the watchdog state or public responses.
type overloadLog struct {
	ID        int64     `json:"id"`
	AccountID int64     `json:"account_id"`
	GroupID   int64     `json:"group_id"`
	RequestID string    `json:"request_id"`
	CreatedAt time.Time `json:"created_at"`
	Message   string    `json:"message"`
}

var overloadWord = regexp.MustCompile(`(?i)\b(?:overload(?:ed)?|server_is_overloaded)\b`)

func (c *remediationClient) overloadLogs(ctx context.Context, groups []int64, start, end time.Time) ([]overloadLog, error) {
	logs := []overloadLog{}
	// A bounded rolling window avoids an unbounded catch-up after restarts. The
	// server applies group/time filters; repeated reads cannot inflate counts.
	pagesRead := 0
	for _, group := range groups {
		seen := map[int64]bool{}
		expected := -1
		for page := 1; ; page++ {
			pagesRead++
			if pagesRead > 10 {
				return nil, errors.New("过载日志超过本轮 10 页上限，未执行迁组；请缩短窗口或排查错误洪峰")
			}
			query := url.Values{"q": {"overload"}, "platform": {"openai"}, "group_id": {strconv.FormatInt(group, 10)}, "start_time": {start.Format(time.RFC3339Nano)}, "end_time": {end.Format(time.RFC3339Nano)}, "page": {strconv.Itoa(page)}, "page_size": {"500"}}
			var response struct {
				Items []overloadLog `json:"items"`
				Total *int          `json:"total"`
			}
			if err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/ops/upstream-errors?"+query.Encode(), nil, &response); err != nil {
				return nil, err
			}
			if response.Total == nil || *response.Total < 0 || response.Items == nil || (expected >= 0 && expected != *response.Total) {
				return nil, errors.New("过载日志分页不完整或已变化，本轮不迁组")
			}
			expected = *response.Total
			for _, row := range response.Items {
				if row.ID <= 0 || seen[row.ID] {
					return nil, errors.New("过载日志分页重复，本轮不迁组")
				}
				seen[row.ID] = true
				if row.AccountID > 0 && row.GroupID == group && !row.CreatedAt.Before(start) && !row.CreatedAt.After(end) && overloadWord.MatchString(row.Message) {
					row.Message = "" // Keep identity/time evidence only.
					logs = append(logs, row)
				}
			}
			if len(seen) == expected {
				break
			}
			if len(response.Items) == 0 || len(seen) > expected {
				return nil, errors.New("过载日志分页缺失，本轮不迁组")
			}
		}
	}
	return logs, nil
}
func overloadCounts(logs []overloadLog, restored map[int64]time.Time) map[int64]int {
	counts := map[int64]int{}
	seen := map[string]bool{}
	for _, row := range logs {
		if !row.CreatedAt.After(restored[row.AccountID]) {
			continue
		}
		key := fmt.Sprintf("%d:request:%s", row.AccountID, row.RequestID)
		if row.RequestID == "" {
			key = fmt.Sprintf("%d:log:%d", row.AccountID, row.ID)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		counts[row.AccountID]++
	}
	return counts
}

func (p *AccountProber) runWatchdog(ctx context.Context, cfg ProbeConfig, state WatchdogState) {
	w := cfg.watchdog()
	now := time.Now().UTC()
	lines := []string{}
	var runErr error
	var credentials RemediationConfig
	defer func() {
		state.LastError = ""
		if runErr != nil {
			state.LastError = runErr.Error()
			if time.Since(state.LastErrorAlert) >= time.Duration(w.ReminderMinutes)*time.Minute {
				lines = append(lines, "监控异常："+state.LastError)
				state.LastErrorAlert = now
			}
		} else {
			state.LastSuccess = now
		}
		if len(lines) > 0 {
			for i, line := range lines {
				// The state remains private, and notification text must not echo a
				// configured management secret even if it occurs in an account name.
				for _, secret := range []string{cfg.RecoveryPassword, credentials.SubURL, credentials.SubPassword, credentials.SubAdminKey, credentials.NewToken} {
					if secret != "" {
						line = strings.ReplaceAll(line, secret, "[已隐藏]")
					}
				}
				lines[i] = line
			}
			state.LastMessage = now.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("01-02 15:04") + "\n" + strings.Join(lines, "\n")
			state.Notification = "pending"
			// Journal before sending; an interrupted send is not replayed on restart.
			if p.store.write("watchdog-state", state) != nil {
				slog.Error("watchdog notification journal save failed")
				return
			}
			state.Notification = "sent"
			notifyCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			if err := p.runner.notifyContext(notifyCtx, "Sub2API 账号监控", state.LastMessage); err != nil {
				state.Notification = "failed"
			}
			cancel()
		}
		if p.store.write("watchdog-state", state) != nil {
			slog.Error("watchdog result save failed")
		}
	}()
	var err error
	credentials, err = p.runner.store.RemediationConfig()
	if err != nil {
		runErr = errors.New("管理配置读取失败")
		return
	}
	// Ops endpoints require the configured administrator login. Never retry with
	// a customer's key or broaden a scoped key on a rejected request.
	if credentials.SubEmail != "" && credentials.SubPassword != "" {
		credentials.SubAdminKey = ""
	}
	c := p.runner.remediationClient(credentials)
	c.http.Timeout = 10 * time.Second
	if runErr = c.login(ctx); runErr != nil {
		return
	}
	groups, err := c.probeGroups(ctx)
	if err != nil {
		runErr = err
		return
	}
	if w.Enabled {
		if runErr = validateProbeGroups(cfg, groups); runErr != nil {
			return
		}
	}
	if w.Enabled {
		logCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
		logs, err := c.overloadLogs(logCtx, cfg.SourceGroups, now.Add(-time.Duration(w.WindowMinutes)*time.Minute), now)
		cancel()
		if err != nil {
			runErr = err
		} else {
			recovery, recoveryErr := newRecoveryClient(ctx, cfg, p.runner.client)
			if recoveryErr != nil {
				runErr = recoveryErr
			} else {
				// Serialize with candy / pelican movements. Re-read provenance under the
				// same lock to prevent an old log from immediately re-isolating a restore.
				p.runner.remediationMu.Lock()
				restored := map[int64]time.Time{}
				for _, row := range logs {
					if _, ok := restored[row.AccountID]; ok {
						continue
					}
					var m ProbeMovement
					e := p.store.read(fmt.Sprintf("movements/%d", row.AccountID), &m)
					if e != nil && !errors.Is(e, os.ErrNotExist) {
						runErr = errors.New("原分组记录读取失败，停止迁组")
						break
					}
					restored[row.AccountID] = time.Time{}
					if e == nil && m.State == "restored" {
						restored[row.AccountID] = m.UpdatedAt
					}
				}
				if runErr == nil {
					counts := overloadCounts(logs, restored)
					ids := []int64{}
					for id, count := range counts {
						if count > w.Exceeds {
							ids = append(ids, id)
						}
					}
					slices.Sort(ids)
					for _, id := range ids {
						if ctx.Err() != nil {
							runErr = errors.New("本轮监控超时，剩余账号待下轮处理")
							break
						}
						a, err := c.probeAccount(ctx, id)
						if err != nil {
							runErr = err
							break
						}
						if slices.Contains(a.GroupIDs, cfg.DegradedGroup) || probeScope(a, cfg) != "" {
							continue
						}
						evidence := fmt.Sprintf("overload_%d_%d", now.UnixNano(), id)
						reason := fmt.Sprintf("最近 %d 分钟累计 %d 次 overload（超过 %d 次），过载隔离", w.WindowMinutes, counts[id], w.Exceeds)
						action, msg := p.moveWithReason(ctx, c, recovery, cfg, evidence, a, false, reason)
						if action == "moved" || action == "uncertain" {
							label := "已移至降智"
							if action == "uncertain" {
								label = "移组结果待核对"
							}
							lines = append(lines, fmt.Sprintf("【%s】%s #%d：%d 次 overload，%s", probeGroupNames(a.GroupIDs, groups), safeAccountName(a.Name), id, counts[id], label))
						} else if action == "skipped" {
							runErr = fmt.Errorf("账号 #%d 暂未迁组：%s", id, msg)
						}
					}
				}
				p.runner.remediationMu.Unlock()
			}
		}
	}
	if w.LowEnabled {
		for _, target := range []struct {
			name    string
			minimum int
		}{{"0刀team", w.ZeroTeamMinimum}, {"team", w.TeamMinimum}} {
			if target.minimum == 0 {
				continue
			}
			matches := []subGroup{}
			for _, g := range groups {
				if strings.ReplaceAll(g.Name, " ", "") == target.name {
					matches = append(matches, g)
				}
			}
			if len(matches) != 1 {
				runErr = fmt.Errorf("%s 分组无法唯一确认，未判断数量", target.name)
				continue
			}
			g := matches[0]
			stats, err := c.teamStats(ctx, g.ID)
			if err != nil {
				runErr = fmt.Errorf("%s 统计读取失败，未按零账号告警", target.name)
				continue
			}
			if line := updateWatchdogLow(&state, g, stats, target.minimum, w.ReminderMinutes, now); line != "" {
				lines = append(lines, line)
			}
		}
	}
}
func updateWatchdogLow(state *WatchdogState, g subGroup, stats teamStats, minimum, reminder int, now time.Time) string {
	if state.Low == nil {
		state.Low = map[int64]WatchdogLowState{}
	}
	before := state.Low[g.ID]
	low := stats.Available < minimum
	line := ""
	if low && (!before.Low || now.Sub(before.LastAlert) >= time.Duration(reminder)*time.Minute) {
		line = fmt.Sprintf("⚠️ %s：可用 %d / 总计 %d，低于 %d", g.Name, stats.Available, stats.Total, minimum)
		before.LastAlert = now
	} else if !low && before.Low {
		line = fmt.Sprintf("✅ %s：可用已恢复至 %d / 总计 %d", g.Name, stats.Available, stats.Total)
	}
	before.Low = low
	state.Low[g.ID] = before
	return line
}
