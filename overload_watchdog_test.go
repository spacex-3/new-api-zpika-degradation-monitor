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
				if strings.HasPrefix(r.URL.Path, "/api/v1/admin/ops/upstream-errors/") {
					calls--
					var id int64
					fmt.Sscanf(r.URL.Path, "/api/v1/admin/ops/upstream-errors/%d", &id)
					req := "same"
					if id > 2 {
						req = ""
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": overloadLog{ID: id, GroupID: 19, RequestID: req, CreatedAt: now.Add(-time.Minute)}})
					return
				}
				assert.Equal(t, "/api/v1/admin/ops/upstream-errors", r.URL.Path)
				assert.Empty(t, r.URL.Query().Get("q"))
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
			rows, err := c.overloadLogs(context.Background(), map[int64]overloadDetailCache{}, []int64{19}, now.Add(-30*time.Minute), now)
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
				if r.URL.Path == "/api/v1/admin/ops/request-errors" {
					fmt.Fprint(w, `{"code":0,"data":{"items":[],"total":0}}`)
					return
				}
				if strings.HasPrefix(r.URL.Path, "/api/v1/admin/ops/upstream-errors/") {
					for _, row := range logs {
						if strings.HasSuffix(r.URL.Path, fmt.Sprintf("/%d", row.ID)) {
							_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": row})
							return
						}
					}
				}
				if strings.HasSuffix(r.URL.Path, "/test") {
					assert.Equal(t, "/api/v1/admin/accounts/1/test", r.URL.Path)
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: {\"type\":\"error\",\"error\":\"API returned 503: server_is_overloaded\"}\n\n")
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

func TestPolicyWatchdogMatchesStreamingBlocksAndRetriesBark(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	now := time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC)
	at := now.Add(-time.Minute)
	var sends, lookups int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/api/v1/admin/ops/request-errors":
			assert.Equal(t, "all", q.Get("view"))
			assert.Equal(t, "cyber", q.Get("category"))
			assert.Equal(t, "openai", q.Get("platform"))
			fmt.Fprintf(w, `{"code":0,"data":{"total":3,"items":[
				{"id":1,"group_id":15,"type":"cyber_policy","phase":"request","stream":true,"status_code":200,"model":"m","message":"private","created_at":%q},
				{"id":2,"group_id":19,"type":"cyber_policy","phase":"request","request_id":"trusted","stream":true,"model":"m","created_at":%q},
				{"id":3,"group_id":15,"type":"quota","message":"cyber_policy","phase":"request","created_at":%q}]}}`, at.Format(time.RFC3339), at.Format(time.RFC3339), at.Format(time.RFC3339))
		case "/api/log/":
			lookups++
			assert.Equal(t, "Bearer test-credential", r.Header.Get("Authorization"))
			assert.Equal(t, strconv.FormatInt(at.Unix()-2, 10), q.Get("start_timestamp"))
			channel, _ := strconv.ParseInt(q.Get("channel"), 10, 64)
			assert.Contains(t, []int64{23, 143}, channel)
			row := policyCandidate{ID: 101, UserID: 71, Username: "alice+tag@example.invalid", Type: 2, Channel: channel, ChannelName: "demo_pro", CreatedAt: at.Unix() + 1, Model: "m", Stream: true}
			other := row
			other.ID, other.UserID, other.Username = 102, 72, "bob"
			if channel == 23 {
				other.Stream = false
			} else {
				other.UpstreamID = "trusted"
				other.ChannelName = "demo_pro_0 刀"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"total": 2, "items": []policyCandidate{row, other}}})
		case "/device":
			sends++
			var msg map[string]string
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&msg))
			assert.Equal(t, "cyber_policy 拦截 · 2 次", msg["title"])
			assert.Equal(t, "降智检测", msg["group"])
			assert.Contains(t, msg["body"], "18:29:00")
			assert.Contains(t, msg["body"], "客户：alice+tag@example.invalid（#71）\n渠道：#23 demo_pro\n日志：#101 · 时间匹配")
			assert.Contains(t, msg["body"], "客户：bob（#72）\n渠道：#143 demo_pro_0 刀\n日志：#102 · 请求 ID 匹配")
			assert.NotContains(t, msg["body"], "private")
			assert.NotContains(t, msg["body"], "test-credential")
			if sends == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			fmt.Fprint(w, `{"code":200}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	p.runner.client = server.Client()
	require.NoError(t, p.runner.store.SetBarkURL(server.URL+"/device"))
	c := p.runner.remediationClient(RemediationConfig{SubURL: server.URL, NewURL: server.URL, NewUserID: 1, NewToken: "test-credential"})
	groups := []subGroup{{ID: 15, Name: "team"}, {ID: 19, Name: "0 刀 team"}}
	poll := func(prober *AccountProber) error {
		return prober.pollCyberPolicy(context.Background(), c, groups, cfg.watchdog(), now)
	}
	require.ErrorContains(t, poll(p), "通知发送失败")
	require.NoError(t, poll(p))
	restarted, err := newAccountProber(p.runner)
	require.NoError(t, err)
	require.NoError(t, poll(restarted))
	assert.Equal(t, 2, sends)
	assert.Equal(t, 4, lookups)
}

func TestPolicyCustomerRejectsAmbiguousOrIncompleteData(t *testing.T) {
	at := time.Now().UTC()
	e := policyEvent{CreatedAt: at, Model: "m", RequestID: "r"}
	row := policyCandidate{ID: 1, UserID: 7, Username: "alice", Type: 5, Channel: 23, Model: "m", CreatedAt: at.Unix()}
	other := row
	other.ID, other.UserID = 2, 8
	conflict := row
	conflict.UpstreamID = "wrong"
	for _, tc := range []struct {
		rows  []policyCandidate
		total int
		want  string
	}{
		{[]policyCandidate{row, other}, 2, "多条候选"},
		{[]policyCandidate{row}, 2, "日志不完整"},
		{[]policyCandidate{conflict}, 1, "客户未匹配"},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"total": tc.total, "items": tc.rows}})
		}))
		c := &remediationClient{config: RemediationConfig{NewURL: server.URL, NewUserID: 1, NewToken: "test"}, http: server.Client()}
		got := c.policyCustomer(context.Background(), e, 23)
		server.Close()
		assert.Contains(t, got, tc.want)
		assert.NotContains(t, got, "alice")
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

func TestOverloadRetryDetails(t *testing.T) {
	now := time.Now().UTC()
	row := overloadLog{ID: 1, AccountID: 3, RequestID: "r", GroupID: 19, Model: "gpt-6.1-sol", CreatedAt: now, Message: "429"}
	attempts := `[{"account_id":1,"message":"overloaded"},{"account_id":1,"detail":"server_is_overloaded"},{"account_id":2,"detail":"overload"},{"account_id":3,"message":"usage limit","upstream_status_code":429}]`
	details := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any = map[string]any{"items": []overloadLog{row}, "total": 1}
		if strings.HasSuffix(r.URL.Path, "/1") {
			details++
			data = struct {
				overloadLog
				Attempts string `json:"upstream_errors"`
			}{row, attempts}
		}
		json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
	}))
	defer server.Close()
	c := &remediationClient{config: RemediationConfig{SubURL: server.URL}, http: server.Client()}
	cache := map[int64]overloadDetailCache{}
	for range 2 {
		logs, err := c.overloadLogs(context.Background(), cache, []int64{19}, now.Add(-time.Minute), now)
		require.NoError(t, err)
		assert.Equal(t, map[int64]int{1: 1, 2: 1}, overloadCounts(logs, nil))
	}
	assert.Equal(t, 1, details)
}

func TestOverloadReviewOnce(t *testing.T) {
	for _, tc := range []struct {
		msg, result string
		http        int
	}{
		{"", "ok", 200}, {"API returned 401: token_revoked", "auth", 200}, {"API returned 429: usage limit", "limited", 200}, {"API returned 503: unknown", "error", 200}, {"overloaded", "admin_error", 401},
	} {
		t.Run(tc.result, func(t *testing.T) {
			p, f, c, recovery, cfg := probeHarness(t)
			f.add(1, "business", 19)
			f.checkResult = "queued"
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/test") {
					f.server.Config.Handler.ServeHTTP(w, r)
					return
				}
				calls++
				var body map[string]string
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				assert.Equal(t, "gpt-6.2-sol", body["model_id"])
				assert.Equal(t, "hi", body["prompt"])
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(tc.http)
				if tc.msg == "" {
					fmt.Fprint(w, "data: {\"type\":\"test_complete\",\"success\":true}\n\n")
					return
				}
				fmt.Fprintf(w, "data: {\"type\":\"error\",\"error\":%q}\n\n", tc.msg)
			}))
			defer server.Close()
			c.config.SubURL = server.URL
			row := overloadLog{ID: 1, AccountID: 1, GroupID: 19, CreatedAt: time.Now().UTC(), Model: "gpt-6.1-sol"}
			_, err := p.reviewOverload(context.Background(), c, recovery, cfg, nil, row, 1)
			if tc.http != 200 {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			var review overloadReview
			require.NoError(t, p.store.read("overload-reviews/1", &review))
			assert.Equal(t, tc.result, review.Result)
			restarted, err := newAccountProber(p.runner)
			require.NoError(t, err)
			row.CreatedAt = time.Now().UTC()
			_, err = restarted.reviewOverload(context.Background(), c, recovery, cfg, nil, row, 1)
			require.NoError(t, err)
			assert.Equal(t, 1, calls)
			assert.Equal(t, tc.result == "auth", f.credentialChecks[1] == 1)
			assert.Zero(t, f.putCount)
		})
	}
	assert.Equal(t, "gpt-6.1-sol", alternateModel("gpt-6.2-sol"))
	assert.Equal(t, "gpt-6.1-sol", alternateModel("another"))
}
