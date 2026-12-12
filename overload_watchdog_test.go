package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCandyIsolationKeepsAuthAndInfrastructureDistinct(t *testing.T) {
	cfg := defaultProbeConfig().watchdog()
	cfg.CandyStreamError = true
	for _, tc := range []struct {
		name, category string
		http, upstream int
		isolate        bool
	}{
		{"explicit overload", "upstream_overload", 200, 503, true},
		{"upstream 529", "upstream_error", 200, 529, true},
		{"generic stream policy", "error", 200, 200, true},
		{"ambiguous 503", "upstream_error", 200, 503, false},
		{"auth", "upstream_auth", 200, 401, false},
		{"management error", "gateway_error", 503, 0, false},
		{"local concurrency", "concurrency_unavailable", 503, 0, false},
		{"network", "transport_error", 200, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := ProbeAttempt{HTTPStatus: tc.http, UpstreamStatus: tc.upstream, Category: tc.category}
			assert.Equal(t, tc.isolate, attempt.isolationReason(cfg) != "")
		})
	}
	cfg.CandyStreamError = false
	assert.Empty(t, (ProbeAttempt{HTTPStatus: 200, UpstreamStatus: 200, Category: "error"}).isolationReason(cfg))
}

func TestCandyIsolationAndCleanRecovery(t *testing.T) {
	for _, review := range []string{"healthy", "queued"} {
		t.Run(review, func(t *testing.T) {
			p, f, c, recovery, cfg := probeHarness(t)
			w := cfg.watchdog()
			w.CandyStreamError = true
			cfg.Watchdog = &w
			a := f.add(1, "business", 19, 7)
			f.answers[1] = []string{"stream_error"}
			f.checkResult = review
			record, err := p.inspect(context.Background(), c, recovery, cfg, "round_ab", a)
			require.NoError(t, err)
			assert.Equal(t, 1, f.calls[1])
			assert.Equal(t, 1, f.credentialChecks[1])
			if review == "queued" {
				assert.Empty(t, record.Action)
				assert.Equal(t, 0, f.putCount)
				return
			}
			assert.Equal(t, "moved", record.Action)
			assert.ElementsMatch(t, []int64{18, 7}, f.accounts[1].GroupIDs)
			var movement ProbeMovement
			require.NoError(t, p.store.read("movements/1", &movement))
			assert.ElementsMatch(t, []int64{19, 7}, movement.Before)
			assert.True(t, movement.RestoreNotBefore.After(time.Now()))
			record, err = p.inspect(context.Background(), c, recovery, cfg, "round_ac", f.accounts[1])
			require.NoError(t, err)
			assert.Equal(t, "isolation_cooling", record.Reason)
			assert.Equal(t, 1, f.calls[1])
			movement.RestoreNotBefore = time.Now().Add(-time.Minute)
			require.NoError(t, p.store.write("movements/1", movement))
			w.CandyStreamError = false
			f.calls[1] = 0
			f.answers[1] = []string{"stream_error", "21", "21"}
			record, err = p.inspect(context.Background(), c, recovery, cfg, "round_ad", f.accounts[1])
			require.NoError(t, err)
			assert.NotEqual(t, "restored", record.Action)
			assert.ElementsMatch(t, []int64{18, 7}, f.accounts[1].GroupIDs)
			f.calls[1] = 0
			f.answers[1] = []string{"21"}
			record, err = p.inspect(context.Background(), c, recovery, cfg, "round_ae", f.accounts[1])
			require.NoError(t, err)
			assert.Equal(t, "restored", record.Action)
			assert.Equal(t, 2, f.calls[1])
			assert.ElementsMatch(t, []int64{19, 7}, f.accounts[1].GroupIDs)
		})
	}
}

func TestOverloadPollingScopeDedupAndLimits(t *testing.T) {
	now := time.Now().UTC()
	for _, mode := range []string{"normal", "changing", "excessive", "denied"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, "/api/v1/admin/ops/upstream-errors", r.URL.Path)
				assert.Equal(t, "overload", r.URL.Query().Get("q"))
				assert.Equal(t, "19", r.URL.Query().Get("group_id"))
				assert.Equal(t, "500", r.URL.Query().Get("page_size"))
				assert.Equal(t, now.Format(time.RFC3339Nano), r.URL.Query().Get("end_time"))
				if mode == "denied" {
					w.WriteHeader(403)
					return
				}
				rows := []overloadLog{
					{ID: 1, AccountID: 10, GroupID: 19, RequestID: "same", CreatedAt: now.Add(-time.Minute), Message: "server_is_overloaded"},
					{ID: 2, AccountID: 10, GroupID: 19, RequestID: "same", CreatedAt: now.Add(-time.Minute), Message: "overload"},
					{ID: 3, AccountID: 10, GroupID: 19, CreatedAt: now.Add(-time.Minute), Message: "503 other failure"},
					{ID: 4, AccountID: 10, GroupID: 15, CreatedAt: now.Add(-time.Minute), Message: "overload"},
					{ID: 5, AccountID: 10, GroupID: 19, CreatedAt: now.Add(-time.Hour), Message: "overload"},
					{ID: 6, AccountID: 10, GroupID: 19, CreatedAt: now.Add(-time.Minute), Message: "account overloaded"},
				}
				total := len(rows)
				if mode == "changing" {
					total = 10 + calls
					rows = rows[:1]
					rows[0].ID = int64(calls)
				}
				if mode == "excessive" {
					total = 100
					rows = rows[:1]
					rows[0].ID = int64(calls)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"items": rows, "total": total}})
			}))
			defer server.Close()
			c := &remediationClient{config: RemediationConfig{SubURL: server.URL}, http: server.Client()}
			rows, err := c.overloadLogs(context.Background(), []int64{19}, now.Add(-30*time.Minute), now)
			if mode != "normal" {
				require.Error(t, err)
				assert.Nil(t, rows)
				assert.LessOrEqual(t, calls, 10)
				return
			}
			require.NoError(t, err)
			assert.Len(t, rows, 3)
			assert.Equal(t, 2, overloadCounts(rows, nil)[10])
			assert.Empty(t, overloadCounts(rows, map[int64]time.Time{10: now}))
			for _, row := range rows {
				assert.Empty(t, row.Message)
			}
		})
	}
}

func TestWatchdogMigrationNotificationAndRestart(t *testing.T) {
	for _, threshold := range []int{3, 0} {
		t.Run(fmt.Sprintf("exceeds_%d", threshold), func(t *testing.T) {
			p, f, _, _, cfg := probeHarness(t)
			w := cfg.watchdog()
			w.Enabled = true
			w.Exceeds = threshold
			require.NoError(t, w.validate())
			w.LowEnabled = true
			w.CooldownMinutes = 0
			cfg.Watchdog = &w
			f.add(1, "business", 19, 7)
			f.add(2, "business", 15)
			f.add(3, "business", 15)
			now := time.Now().Add(-time.Minute).UTC()
			notifications := []string{}
			logs := []overloadLog{}
			for id, count := range map[int64]int{1: threshold + 1, 2: threshold, 3: threshold + 1} {
				group := int64(15)
				if id == 1 {
					group = 19
				}
				for i := range count {
					logs = append(logs, overloadLog{ID: id*100 + int64(i), AccountID: id, GroupID: group, RequestID: fmt.Sprintf("request-%d-%d", id, i), CreatedAt: now, Message: "server_is_overloaded"})
				}
			}
			f.recovering[3] = true
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/device" {
					var msg struct {
						Body string `json:"body"`
					}
					require.NoError(t, json.NewDecoder(r.Body).Decode(&msg))
					notifications = append(notifications, msg.Body)
					fmt.Fprint(w, `{"code":200}`)
					return
				}
				if r.URL.Path == "/api/v1/admin/ops/upstream-errors" {
					group, _ := strconv.ParseInt(r.URL.Query().Get("group_id"), 10, 64)
					rows := []overloadLog{}
					for _, row := range logs {
						if row.GroupID == group {
							rows = append(rows, row)
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"items": rows, "total": len(rows)}})
					return
				}
				f.server.Config.Handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			p.runner.client = server.Client()
			cfg.RecoveryURL = server.URL
			require.NoError(t, p.runner.store.SetRemediationConfig(RemediationConfig{SubURL: server.URL, SubEmail: "admin@example.invalid", SubPassword: "test-admin-password", SubAdminKey: "scoped-key"}))
			require.NoError(t, p.runner.store.SetBarkURL(server.URL+"/device"))
			state := WatchdogState{Low: map[int64]WatchdogLowState{}}
			p.runWatchdog(context.Background(), cfg, state)
			assert.Equal(t, 1, f.putCount)
			assert.ElementsMatch(t, []int64{18, 7}, f.accounts[1].GroupIDs)
			assert.Equal(t, []int64{15}, f.accounts[2].GroupIDs) // a count equal to the exclusive threshold does not trigger
			assert.Equal(t, []int64{15}, f.accounts[3].GroupIDs) // recovery lock wins
			require.Len(t, notifications, 1)
			assert.Contains(t, notifications[0], fmt.Sprintf("%d 次 overload，已移至降智", threshold+1))
			assert.Contains(t, notifications[0], "0刀team")
			assert.Contains(t, notifications[0], "低于 15")
			assert.NotContains(t, notifications[0], "test-admin-password")
			events, err := p.store.changes()
			require.NoError(t, err)
			require.Len(t, events, 1)
			assert.Contains(t, events[0].Reason, fmt.Sprintf("累计 %d 次 overload", threshold+1))
			// Simulate a successful candy restore; a new process must not replay old errors.
			m := ProbeMovement{}
			require.NoError(t, p.store.read("movements/1", &m))
			m.State = "restored"
			m.UpdatedAt = time.Now().UTC()
			require.NoError(t, p.store.write("movements/1", m))
			a := f.accounts[1]
			a.GroupIDs = []int64{19, 7}
			f.accounts[1] = a
			restarted, err := newAccountProber(p.runner)
			require.NoError(t, err)
			restarted.runWatchdog(context.Background(), cfg, restarted.watchdogStatus())
			assert.Equal(t, 1, f.putCount)
			assert.Len(t, notifications, 1) // same low-account / blocked-recovery condition doesn't spam
		})
	}
}

func TestWatchdogLowThresholdTransitions(t *testing.T) {
	s := WatchdogState{}
	now := time.Now().UTC()
	g := subGroup{ID: 15, Name: "team"}
	assert.Empty(t, updateWatchdogLow(&s, g, teamStats{Available: 15, Total: 18}, 15, 60, now))
	assert.Contains(t, updateWatchdogLow(&s, g, teamStats{Available: 14, Total: 18}, 15, 60, now), "低于 15")
	assert.Empty(t, updateWatchdogLow(&s, g, teamStats{Available: 13, Total: 18}, 15, 60, now.Add(5*time.Minute)))
	assert.NotEmpty(t, updateWatchdogLow(&s, g, teamStats{Available: 13, Total: 18}, 15, 60, now.Add(time.Hour)))
	assert.Contains(t, updateWatchdogLow(&s, g, teamStats{Available: 15, Total: 18}, 15, 60, now.Add(65*time.Minute)), "已恢复")
	assert.Empty(t, updateWatchdogLow(&s, g, teamStats{Available: 16, Total: 18}, 15, 60, now.Add(70*time.Minute)))
}

func TestWatchdogConfigurationBackwardCompatible(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	cfg.RecoveryURL = "https://recovery.example.invalid"
	require.NoError(t, p.store.setConfig(cfg))
	saved := p.store.Config()
	require.NotNil(t, saved.Watchdog)
	assert.Equal(t, 5, saved.Watchdog.IntervalMinutes)
	assert.False(t, saved.Watchdog.Enabled)
	assert.False(t, saved.Watchdog.CandyStreamError)
	saved.Watchdog.Enabled = true
	require.NoError(t, p.store.setConfig(saved))
	saved.Watchdog = nil // old clients preserve settings
	require.NoError(t, p.store.setConfig(saved))
	assert.True(t, p.store.Config().Watchdog.Enabled)
	invalid := p.store.Config()
	invalid.Watchdog.WindowMinutes = 1
	assert.Error(t, p.store.setConfig(invalid))
	raw, err := json.Marshal(p.store.Config())
	require.NoError(t, err)
	assert.True(t, strings.Contains(string(raw), `"watchdog"`))
}

func TestWatchdogIntervalIgnoresSubsecondTickJitter(t *testing.T) {
	w := WatchdogConfig{IntervalMinutes: 2}
	last := time.Date(2026, 12, 12, 15, 55, 38, 224907648, time.UTC)
	assert.False(t, w.due(last, last.Add(119*time.Second)))
	assert.True(t, w.due(last, time.Date(2026, 12, 12, 15, 57, 38, 221222404, time.UTC)))
	assert.True(t, w.due(time.Time{}, last))
	assert.False(t, w.due(last.Add(time.Minute), last))
}
