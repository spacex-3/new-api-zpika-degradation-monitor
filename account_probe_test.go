package main

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCandyBenchmarkContract(t *testing.T) {
	for _, answer := range []string{"21", "答案是21个糖果。", "二十一颗糖果", "The answer is 21.", "**２１**", "最少取出21个", "至少21粒糖"} {
		assert.True(t, candyCorrect(answer), answer)
	}
	for _, answer := range []string{"121", "21或22", "不是21", "21.5", "2 1", "2*1", "-21", "21\n22", "I think 21 but maybe 22", "", "答案是20"} {
		assert.False(t, candyCorrect(answer), answer)
	}
}
func probeStream(id int64, answer string) string {
	return fmt.Sprintf("data: {\"type\":\"probe_start\",\"account_id\":%d,\"requested_model\":\"gpt-6.1-sol\",\"mapped_model\":\"gpt-6.1-sol\"}\n\n", id) +
		fmt.Sprintf("data: {\"type\":\"content\",\"account_id\":%d,\"requested_model\":\"gpt-6.1-sol\",\"text\":%q}\n\n", id, answer) +
		fmt.Sprintf("data: {\"type\":\"probe_complete\",\"account_id\":%d,\"requested_model\":\"gpt-6.1-sol\",\"complete\":true,\"status\":\"completed\",\"upstream_status\":200,\"usage\":{\"output_tokens\":9}}\n\n", id)
}
func TestProbeSSEAndAuthentication(t *testing.T) {
	good := probeStream(10, "21")
	cases := []struct {
		name, body, contentType string
		http                    int
		grade, category         string
	}{
		{"complete", good, "text/event-stream", 200, "pass", ""},
		{"wrong", probeStream(10, "29"), "text/event-stream", 200, "incorrect", ""},
		{"no terminal", strings.Split(good, "data: {\"type\":\"probe_complete\"")[0], "text/event-stream", 200, "unknown", "missing_completion"},
		{"unframed terminal", strings.TrimRight(good, "\n"), "text/event-stream", 200, "unknown", "missing_completion"},
		{"identity", probeStream(11, "21"), "text/event-stream", 200, "unknown", "identity_mismatch"},
		{"html", "<html>21</html>", "text/html", 200, "unknown", "invalid_content_type"},
		{"busy", `{"code":"busy"}`, "application/json", 409, "unknown", "busy"},
		{"service", `{"code":"concurrency_unavailable"}`, "application/json", 503, "unknown", "concurrency_unavailable"},
		{"expired", `{}`, "application/json", 401, "unknown", "gateway_error"},
		{"failed", "data: {\"type\":\"probe_complete\",\"account_id\":10,\"requested_model\":\"gpt-6.1-sol\",\"complete\":false,\"status\":\"failed\",\"category\":\"upstream_auth\",\"upstream_status\":401}\n\n", "text/event-stream", 200, "unknown", "upstream_auth"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/api/v1/admin/accounts/10/quality-probe", r.URL.Path)
				assert.Equal(t, "synthetic-admin-key", r.Header.Get("x-api-key"))
				assert.Empty(t, r.Header.Get("Authorization"))
				var body map[string]string
				require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				assert.Equal(t, map[string]string{"model_id": "gpt-6.1-sol", "prompt": candyPrompt, "reasoning_effort": "high"}, body)
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.http)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			c := &remediationClient{config: RemediationConfig{SubURL: server.URL, SubAdminKey: "synthetic-admin-key"}, http: server.Client()}
			a := c.probe(context.Background(), 10, "gpt-6.1-sol", "high")
			assert.Equal(t, tc.grade, a.Grade)
			assert.Equal(t, tc.category, a.Category)
			if tc.grade == "pass" {
				require.NotNil(t, a.Usage)
				assert.Nil(t, a.Usage.Input)
				require.NotNil(t, a.Usage.Output)
				assert.EqualValues(t, 9, *a.Usage.Output)
			}
		})
	}
}

type probeFixture struct {
	mu               sync.Mutex
	server           *httptest.Server
	accounts         map[int64]probeAccount
	answers          map[int64][]string
	calls            map[int64]int
	recovering       map[int64]bool
	putCount         int
	failedPUT        bool
	quotaPlans       map[int64]string
	quotaCalls       map[int64]int
	recoveryStates   map[int64]string
	credentialChecks map[int64]int
	checkResult      string
}

func newProbeFixture(t *testing.T) *probeFixture {
	f := &probeFixture{accounts: map[int64]probeAccount{}, answers: map[int64][]string{}, calls: map[int64]int{}, recovering: map[int64]bool{}, quotaPlans: map[int64]string{}, quotaCalls: map[int64]int{}, recoveryStates: map[int64]string{}, credentialChecks: map[int64]int{}, checkResult: "healthy"}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		wrap := func(value any) { _ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": value}) }
		if r.URL.Path == "/api/v1/auth/login" {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["username"] != "" {
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "recovery-session"})
			} else {
				wrap(map[string]string{"access_token": "sub-session"})
			}
			return
		}
		if r.URL.Path == "/api/v1/admin/groups/all" {
			wrap([]subGroup{{ID: 15, Name: "team", Platform: "openai"}, {ID: 19, Name: "0刀team", Platform: "openai"}, {ID: 18, Name: "降智", Platform: "openai"}, {ID: 7, Name: "other", Platform: "openai"}, {ID: 6, Name: "free", Platform: "openai"}})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/accounts/") {
			var id int64
			_, _ = fmt.Sscanf(r.URL.Path, "/api/v1/accounts/%d", &id)
			if strings.HasSuffix(r.URL.Path, "/credential-check") {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.Equal(t, "Bearer recovery-session", r.Header.Get("Authorization"))
				var input struct {
					Evidence string  `json:"evidence_id"`
					Groups   []int64 `json:"expected_group_ids"`
				}
				require.NoError(t, json.NewDecoder(r.Body).Decode(&input))
				assert.True(t, strings.HasPrefix(input.Evidence, "round_"))
				assert.ElementsMatch(t, f.accounts[id].GroupIDs, input.Groups)
				f.credentialChecks[id]++
				_ = json.NewEncoder(w).Encode(ProbeCredentialCheck{AccountID: id, Status: f.checkResult})
				return
			}
			state := f.recoveryStates[id]
			if state == "" {
				state = "healthy"
			}
			if f.recovering[id] {
				state = "recovering"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sub2api_account_id": id, "status": state})
			return
		}
		if r.URL.Path == "/api/v1/admin/accounts" {
			var group int64
			_, _ = fmt.Sscan(r.URL.Query().Get("group"), &group)
			list := []probeAccount{}
			for _, a := range f.accounts {
				if slices.Contains(a.GroupIDs, group) {
					list = append(list, a)
				}
			}
			wrap(map[string]any{"items": list, "total": len(list), "page_size": 100})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/admin/openai/accounts/") {
			var id int64
			_, _ = fmt.Sscanf(r.URL.Path, "/api/v1/admin/openai/accounts/%d/quota", &id)
			f.quotaCalls[id]++
			plan := f.quotaPlans[id]
			if plan == "" {
				plan = f.accounts[id].Credentials.Plan
			}
			if plan == "fail" {
				w.WriteHeader(502)
				return
			}
			email := probeAccountEmail(f.accounts[id])
			stamp := time.Now().Unix()
			if plan == "mismatch" {
				email = "other@example.invalid"
				plan = "free"
			}
			if plan == "stale" {
				stamp -= 3600
				plan = "free"
			}
			wrap(map[string]any{"plan_type": plan, "email": email, "fetched_at": stamp})
			return
		}
		var id int64
		_, _ = fmt.Sscanf(r.URL.Path, "/api/v1/admin/accounts/%d", &id)
		account, ok := f.accounts[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/quality-probe") {
			index := f.calls[id]
			f.calls[id]++
			answer := "21"
			if values := f.answers[id]; len(values) > 0 {
				answer = values[min(index, len(values)-1)]
			}
			w.Header().Set("Content-Type", "text/event-stream")
			if answer == "stream_error" || answer == "auth_error" {
				category, status := "error", 200
				if answer == "auth_error" {
					category = "upstream_auth"
					status = 401
				}
				fmt.Fprintf(w, "data: {\"type\":\"probe_complete\",\"account_id\":%d,\"requested_model\":\"gpt-6.1-sol\",\"complete\":false,\"status\":\"failed\",\"category\":%q,\"upstream_status\":%d}\n\n", id, category, status)
			} else if answer == "unknown" {
				fmt.Fprintf(w, "data: {\"type\":\"probe_complete\",\"account_id\":%d,\"requested_model\":\"gpt-6.1-sol\",\"complete\":false,\"status\":\"failed\",\"category\":\"transport_error\"}\n\n", id)
			} else {
				fmt.Fprint(w, probeStream(id, answer))
			}
			return
		}
		if r.Method == http.MethodPut {
			f.putCount++
			if f.failedPUT {
				w.WriteHeader(500)
				return
			}
			var input struct {
				Groups []int64 `json:"group_ids"`
			}
			_ = json.NewDecoder(r.Body).Decode(&input)
			account.GroupIDs = input.Groups
			f.accounts[id] = account
		}
		wrap(account)
	}))
	t.Cleanup(f.server.Close)
	return f
}
func (f *probeFixture) add(id int64, plan string, groups ...int64) probeAccount {
	a := probeAccount{subAccount: subAccount{ID: id, Name: fmt.Sprintf("synthetic-%d", id), Platform: "openai", GroupIDs: groups, Status: "active", Schedulable: true}, Type: "oauth"}
	a.Credentials.Plan = plan
	f.accounts[id] = a
	return a
}
func probeHarness(t *testing.T) (*AccountProber, *probeFixture, *remediationClient, *recoveryClient, ProbeConfig) {
	r := NewRunner(testStore(t), "")
	p, err := newAccountProber(r)
	require.NoError(t, err)
	r.probes = p
	p.delay = 0
	f := newProbeFixture(t)
	c := &remediationClient{config: RemediationConfig{SubURL: f.server.URL}, http: f.server.Client(), subToken: "sub-session"}
	recovery := &recoveryClient{base: f.server.URL, token: "recovery-session", http: f.server.Client()}
	cfg := defaultProbeConfig()
	cfg.SourceGroups = []int64{15, 19}
	cfg.DegradedGroup = 18
	cfg.AutoMigrate = true
	cfg.AutoRestore = true
	cfg.RecoveryURL = f.server.URL
	cfg.RecoveryUser = "test"
	cfg.RecoveryPassword = "test"
	return p, f, c, recovery, cfg
}
func TestProbeSkipsRecoveryAndPlanFilters(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	cases := []struct {
		id     int64
		plan   string
		busy   bool
		reason string
	}{
		{1, "business", true, "recovery_busy_or_unknown"}, {2, "plus", false, "plan_filtered"}, {3, "", false, "plan_unknown"},
	}
	for _, tc := range cases {
		a := f.add(tc.id, tc.plan, 15)
		f.recovering[tc.id] = tc.busy
		record, err := p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
		require.NoError(t, err)
		assert.Equal(t, "skipped", record.Outcome)
		assert.Equal(t, tc.reason, record.Reason)
		assert.Zero(t, f.calls[tc.id])
	}
	assert.Zero(t, f.putCount)
	cfg.Plans = nil
	a := f.add(4, "plus", 15)
	rec, err := p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	assert.Equal(t, "pass", rec.Outcome)
}
func TestProbeWrongMixedMigrationAndRestore(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	a := f.add(1, "business", 15, 19, 7)
	f.answers[1] = []string{"29", "29", "29"}
	rec, err := p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	assert.Equal(t, "confirmed_incorrect", rec.Outcome)
	assert.Equal(t, "moved", rec.Action)
	assert.Equal(t, 3, f.calls[1])
	assert.ElementsMatch(t, []int64{7, 18}, f.accounts[1].GroupIDs)
	var movement ProbeMovement
	require.NoError(t, p.store.read("movements/1", &movement))
	assert.ElementsMatch(t, []int64{15, 19, 7}, movement.Before)
	// A fresh pass is certified twice before restoration, preserving all original groups.
	f.answers[1] = []string{"21"}
	f.calls[1] = 0
	rec, err = p.inspect(context.Background(), c, recovery, cfg, "round_bb", f.accounts[1])
	require.NoError(t, err)
	assert.Equal(t, "restored", rec.Action)
	assert.Equal(t, 2, f.calls[1])
	assert.ElementsMatch(t, []int64{15, 19, 7}, f.accounts[1].GroupIDs)
	assert.Equal(t, 2, f.putCount)
	a = f.add(2, "business", 15)
	f.answers[2] = []string{"29", "unknown", "unknown"}
	rec, err = p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	assert.Equal(t, "confirmed_incorrect", rec.Outcome)
	assert.Equal(t, "moved", rec.Action)
	assert.Equal(t, 3, f.putCount)
	// Existing degraded accounts have no guessed provenance.
	a = f.add(3, "business", 18)
	rec, err = p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	assert.Equal(t, "skipped", rec.Action)
	assert.Contains(t, rec.ActionMessage, "缺少可信")
	assert.Equal(t, 3, f.putCount)
}
func TestProbeProtectsManualChangesAndUncertainWrites(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	a := f.add(1, "business", 18, 7)
	require.NoError(t, p.store.write("movements/1", ProbeMovement{AccountID: 1, Before: []int64{15}, After: []int64{18}, State: "moved", DegradedGroup: 18}))
	action, _ := p.move(context.Background(), c, recovery, cfg, "round_aa", a, true)
	assert.Equal(t, "skipped", action)
	assert.Zero(t, f.putCount)
	a = f.add(2, "business", 15)
	f.failedPUT = true
	action, _ = p.move(context.Background(), c, recovery, cfg, "round_aa", a, false)
	assert.Equal(t, "uncertain", action)
	assert.Equal(t, 1, f.putCount)
	f.failedPUT = false
	action, _ = p.move(context.Background(), c, recovery, cfg, "round_bb", a, false)
	assert.Equal(t, "skipped", action)
	assert.Equal(t, 1, f.putCount, "uncertain writes cannot be replayed")
	f.recovering[3] = true
	a = f.add(3, "business", 15)
	action, _ = p.move(context.Background(), c, recovery, cfg, "round_cc", a, false)
	assert.Equal(t, "skipped", action)
	assert.Equal(t, 1, f.putCount)
}
func TestProbeEncryptedStoreRestartAndPublicHistory(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	// Public historical results retain their old meaning, including weekends.
	target, err := p.runner.store.AddTarget(TargetInput{Name: "codex-不降智", Benchmark: "pelican", Model: "gpt-6.1-sol", ReasoningEffort: "high", CronExpression: "*/10 8-19 * * *; 0 20 * * *", RetainCount: 6, APIKey: "synthetic", Enabled: true})
	require.NoError(t, err)
	at, _ := time.Parse(time.RFC3339, "2026-12-05T10:00:00+08:00")
	for i := range 6 {
		require.NoError(t, p.runner.store.AddResult(Result{ID: fmt.Sprintf("result_history_%d", i), TargetID: target.ID, TargetName: target.Name, Status: "succeeded", StartedAt: at.Add(time.Duration(i) * 2 * time.Hour), FinishedAt: at.Add(time.Duration(i)*2*time.Hour + time.Minute)}, "<html>history</html>"))
	}
	before := p.runner.store.PublicState(nil)
	require.NoError(t, p.store.write("rounds/round_aa/summary", ProbeRound{ID: "round_aa", State: "running", StartedAt: time.Now(), Counts: map[string]int{}}))
	require.NoError(t, p.store.write("rounds/round_aa/1", ProbeRecord{AccountID: 1, Name: "private-account-name"}))
	cfg.RecoveryURL = "https://recovery.example.invalid"
	require.NoError(t, p.store.setConfig(cfg))
	raw, err := os.ReadFile(filepath.Join(p.store.dir, "config.enc"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), cfg.RecoveryURL)
	assert.NotContains(t, string(raw), cfg.RecoveryPassword)
	require.NoError(t, p.runner.store.applyPublicCadence())
	reopened, err := NewStore(p.runner.store.dataDir, p.runner.store.key)
	require.NoError(t, err)
	after := reopened.PublicState(nil)
	assert.Equal(t, before["results"], after["results"])
	assert.Equal(t, before["history"], after["history"])
	newStore, err := newProbeStore(reopened)
	require.NoError(t, err)
	var round ProbeRound
	require.NoError(t, newStore.read("rounds/round_aa/summary", &round))
	assert.Equal(t, "interrupted", round.State)
	assert.Equal(t, defaultDetectionCron, reopened.state.Targets[0].CronExpression)
	publicJSON, err := json.Marshal(after)
	require.NoError(t, err)
	assert.NotContains(t, string(publicJSON), "private-account-name")
	assert.NotContains(t, string(publicJSON), "round_aa")
	// A later administrator edit is not reset at every restart.
	reopened.state.Targets[0].CronExpression = "0 12 * * *"
	require.NoError(t, reopened.persistLocked())
	require.NoError(t, reopened.applyPublicCadence())
	assert.Equal(t, "0 12 * * *", reopened.state.Targets[0].CronExpression)
}
func TestProbeDiscoveryDeduplicatesAndCron(t *testing.T) {
	_, f, c, _, cfg := probeHarness(t)
	f.add(1, "business", 15, 19)
	f.add(2, "business", 18)
	accounts, err := c.probeAccounts(context.Background(), []int64{15, 19, 18})
	require.NoError(t, err)
	assert.Len(t, accounts, 2)
	after, _ := time.Parse(time.RFC3339, "2026-12-11T20:00:00+08:00")
	next, err := nextCronRun(cfg.Cron, after)
	require.NoError(t, err)
	assert.Equal(t, "2026-12-14T08:00:00+08:00", next.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format(time.RFC3339))
	weekend, _ := time.Parse(time.RFC3339, "2026-12-12T10:00:00+08:00")
	assert.False(t, publicMonitorSlot(weekend))
	assert.True(t, publicMonitorSlot(weekend.Add(2*time.Hour)))
}
func TestProbeAdminRoutesAndAssetPrivacy(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	cfg.RecoveryURL = "https://recovery.example.invalid"
	require.NoError(t, p.store.setConfig(cfg))
	hash := sha256.Sum256([]byte("test-admin"))
	auth, err := NewAuth(hex.EncodeToString(hash[:]), make([]byte, 32), "https://monitor.example.invalid", false)
	require.NoError(t, err)
	app := &App{store: p.runner.store, runner: p.runner, auth: auth}
	for _, path := range []string{"/api/admin/account-probes", "/api/admin/account-probes/groups", "/api/admin/account-probes/changes.csv", "/api/admin/account-probes/rounds/round_aa"} {
		response := httptest.NewRecorder()
		app.routes().ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		assert.Equal(t, 401, response.Code)
	}
	response := httptest.NewRecorder()
	app.probeStatus(response, httptest.NewRequest("GET", "/", nil))
	assert.Equal(t, 200, response.Code)
	assert.NotContains(t, response.Body.String(), cfg.RecoveryURL)
	assert.NotContains(t, response.Body.String(), `"recovery_password"`)
	response = httptest.NewRecorder()
	app.serveAdmin(response, httptest.NewRequest("GET", "/admin", nil))
	assert.Equal(t, 200, response.Code)
	assert.Contains(t, response.Body.String(), "/assets/probe-admin.js?v=")
	assert.NotContains(t, response.Body.String(), "{{probe-admin.js}}")
	session := httptest.NewRecorder()
	claims, err := auth.issueSession(session)
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "/api/admin/account-probes/run", strings.NewReader("{}"))
	req.AddCookie(session.Result().Cookies()[0])
	req.Header.Set("Origin", "https://monitor.example.invalid")
	response = httptest.NewRecorder()
	app.routes().ServeHTTP(response, req)
	assert.Equal(t, 403, response.Code, "a session alone must not authorize a mutation")
	_ = claims
}

func TestProbeBatchConcurrencyAndNoOverlappingRounds(t *testing.T) {
	p, f, _, _, cfg := probeHarness(t)
	cfg.Concurrency = 20
	cfg.AutoMigrate = false
	cfg.AutoRestore = false
	p.store.config = cfg
	credentialJSON, err := json.Marshal(RemediationConfig{SubURL: f.server.URL, SubEmail: "test@example.invalid", SubPassword: "synthetic"})
	require.NoError(t, err)
	sealed, err := p.runner.store.seal("settings:remediation", string(credentialJSON))
	require.NoError(t, err)
	p.runner.store.state.Settings.EncryptedRemediation = sealed
	for id := int64(1); id <= 41; id++ {
		f.add(id, "business", 15)
	}
	original := f.server.Config.Handler
	started := make(chan int64, 41)
	release := make(chan struct{}, 41)
	var mu sync.Mutex
	active, peak := 0, 0
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/quality-probe") {
			var id int64
			_, _ = fmt.Sscanf(r.URL.Path, "/api/v1/admin/accounts/%d/quality-probe", &id)
			mu.Lock()
			active++
			peak = max(peak, active)
			mu.Unlock()
			started <- id
			select {
			case <-release:
			case <-r.Context().Done():
			}
			defer func() { mu.Lock(); active--; mu.Unlock() }()
		}
		original.ServeHTTP(w, r)
	})
	id, err := p.start(context.Background(), false)
	require.NoError(t, err)
	require.NotEmpty(t, id)
	for _, count := range []int{20, 20, 1} {
		for range count {
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("batch did not reach its work slots")
			}
		}
		_, err = p.start(context.Background(), false)
		assert.ErrorContains(t, err, "上一轮")
		for range count {
			release <- struct{}{}
		}
	}
	require.Eventually(t, func() bool { return p.status() == "" }, 5*time.Second, 10*time.Millisecond)
	mu.Lock()
	assert.Equal(t, 20, peak)
	assert.Zero(t, active)
	mu.Unlock()
	var round ProbeRound
	require.NoError(t, p.store.read("rounds/"+id+"/summary", &round))
	assert.Equal(t, "completed", round.State)
	assert.Equal(t, 41, round.Completed)
	assert.Equal(t, 41, round.Counts["pass"])
	f.mu.Lock()
	for accountID, calls := range f.calls {
		assert.Equal(t, 1, calls, "account %d", accountID)
	}
	f.mu.Unlock()
}

func TestProbeMissedSlotAndBusySlotAreNotReplayed(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	now, _ := time.Parse(time.RFC3339, "2026-12-10T22:30:00+08:00")
	cfg.Enabled = true
	cfg.NextRunAt = now.Add(-time.Hour)
	p.store.config = cfg
	claimed, err := p.store.claim(now, false)
	require.NoError(t, err)
	assert.False(t, claimed)
	assert.True(t, p.store.Config().NextRunAt.After(now))
	assert.Equal(t, now, p.store.Config().LastSkippedAt)
	p.store.config.NextRunAt = now
	claimed, err = p.store.claim(now, true)
	require.NoError(t, err)
	assert.False(t, claimed)
	claimed, err = p.store.claim(now, false)
	require.NoError(t, err)
	assert.False(t, claimed)
}

func TestExternalMigrationJournalCanRestoreButCannotReplay(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	a := f.add(1, "business", 15, 7)
	event := RemediationEvent{AccountID: 1, ResultID: "public_evidence"}
	require.NoError(t, p.trackExternalMove(context.Background(), c, event, a.GroupIDs, []int64{18, 7}, 18))
	require.Error(t, p.trackExternalMove(context.Background(), c, event, a.GroupIDs, []int64{18, 7}, 18))
	f.accounts[1] = func() probeAccount { b := a; b.GroupIDs = []int64{18, 7}; return b }()
	require.NoError(t, p.finishExternalMove(1, "moved"))
	action, _ := p.move(context.Background(), c, recovery, cfg, "round_aa", f.accounts[1], true)
	assert.Equal(t, "restored", action)
	assert.ElementsMatch(t, []int64{15, 7}, f.accounts[1].GroupIDs)
}

func TestProbeRetriesStreamErrorsWithSingleBudget(t *testing.T) {
	cases := []struct {
		name    string
		answers []string
		outcome string
		calls   int
	}{
		{"transient", []string{"stream_error", "21"}, "pass", 2},
		{"persistent", []string{"stream_error"}, "unknown", 3},
		{"single wrong", []string{"29", "stream_error", "stream_error"}, "confirmed_incorrect", 3},
		{"correct veto", []string{"29", "21", "stream_error"}, "mixed", 3},
		{"auth", []string{"auth_error", "21"}, "unknown", 1},
		{"wrong then auth", []string{"29", "auth_error"}, "unknown", 2},
		{"error then wrong", []string{"stream_error", "29", "29"}, "confirmed_incorrect", 3},
		{"wrong then error", []string{"29", "stream_error", "29"}, "confirmed_incorrect", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, f, c, rec, cfg := probeHarness(t)
			a := f.add(1, "business", 15)
			f.answers[1] = tc.answers
			got, err := p.inspect(context.Background(), c, rec, cfg, "round_aa", a)
			require.NoError(t, err)
			assert.Equal(t, tc.outcome, got.Outcome)
			assert.Len(t, got.Attempts, tc.calls)
			assert.Equal(t, tc.calls, f.calls[1])
			if tc.outcome == "confirmed_incorrect" {
				assert.Equal(t, 1, f.putCount)
				assert.Equal(t, "moved", got.Action)
			} else {
				assert.Zero(t, f.putCount)
			}
		})
	}
}
func TestProbeLegacyEmailPolicyAndOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, email, plan string
		dest              int64
		prior             string
	}{
		{"listed", "listed@example.invalid", "business", 19, ""},
		{"plus outside list", "outside@example.invalid", "plus", 15, ""},
		{"owned takes precedence", "listed@example.invalid", "business", 15, "owned"},
		{"manual edit is not overridden", "listed@example.invalid", "business", 0, "changed"},
		{"uncertain is not overridden", "listed@example.invalid", "business", 0, "uncertain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f, c, rec, cfg := probeHarness(t)
			cfg.AccountPolicy = &ProbeAccountPolicy{LegacyRestore: true, ListGroup: 19, DefaultGroup: 15, Emails: []string{"listed@example.invalid"}}
			a := f.add(1, tc.plan, 18, 7)
			a.Credentials.Email = tc.email
			f.accounts[1] = a
			if tc.prior != "" {
				previous := ProbeMovement{AccountID: 1, State: "moved", Before: []int64{15, 7}, After: []int64{18, 7}, DegradedGroup: 18}
				if tc.prior == "changed" {
					previous.After = []int64{18}
				}
				if tc.prior == "uncertain" {
					previous.State = "uncertain"
				}
				require.NoError(t, p.store.write("movements/1", previous))
			}
			got, err := p.inspect(context.Background(), c, rec, cfg, "round_aa", a)
			require.NoError(t, err)
			assert.Equal(t, "pass", got.Outcome)
			assert.Len(t, got.Attempts, 2)
			if tc.dest == 0 {
				assert.Equal(t, "skipped", got.Action)
				assert.Zero(t, f.putCount)
			} else {
				assert.Equal(t, "restored", got.Action)
				assert.ElementsMatch(t, []int64{tc.dest, 7}, f.accounts[1].GroupIDs)
			}
		})
	}
}
func TestProbeFreeMigrationRequiresLiveIdentityAndHealthyState(t *testing.T) {
	for _, tc := range []struct {
		name, stored, observed, status string
		recovering                     bool
		move                           bool
	}{
		{"expired plus", "plus", "free", "active", false, true},
		{"free already", "free", "free", "active", false, true},
		{"stale cached free", "free", "business", "active", false, false},
		{"lookup failed", "plus", "fail", "active", false, false},
		{"wrong identity", "plus", "mismatch", "active", false, false},
		{"old snapshot", "plus", "stale", "active", false, false},
		{"auth error", "free", "free", "error", false, false},
		{"recovering", "free", "free", "active", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f, c, rec, cfg := probeHarness(t)
			cfg.AutoRestore = false
			cfg.AccountPolicy = &ProbeAccountPolicy{AutoFree: true, FreeGroup: 6}
			a := f.add(1, tc.stored, 18, 7)
			a.Credentials.Email = "free-check@example.invalid"
			a.Status = tc.status
			f.accounts[1] = a
			f.quotaPlans[1] = tc.observed
			f.recovering[1] = tc.recovering
			got, err := p.inspect(context.Background(), c, rec, cfg, "round_aa", a)
			require.NoError(t, err)
			if tc.move {
				assert.Equal(t, "moved_free", got.Action)
				assert.Empty(t, got.Attempts)
				assert.Zero(t, f.calls[1])
				assert.Equal(t, 2, f.quotaCalls[1])
				assert.ElementsMatch(t, []int64{6, 7}, f.accounts[1].GroupIDs)
			} else {
				assert.Zero(t, f.putCount)
			}
		})
	}
}
func TestProbePolicyEncryptedAndValidated(t *testing.T) {
	p, _, _, _, cfg := probeHarness(t)
	cfg.RecoveryURL = "https://recovery.example.invalid"
	cfg.AccountPolicy = &ProbeAccountPolicy{LegacyRestore: true, ListGroup: 19, DefaultGroup: 15, Emails: []string{" Listed@example.invalid ", "listed@example.invalid"}, AutoFree: true, FreeGroup: 6}
	require.NoError(t, p.store.setConfig(cfg))
	assert.Equal(t, []string{"listed@example.invalid"}, p.store.Config().AccountPolicy.Emails)
	data, err := os.ReadFile(filepath.Join(p.store.dir, "config.enc"))
	require.NoError(t, err)
	assert.NotContains(t, string(data), "listed@example.invalid")
	snapshot := p.store.Config()
	snapshot.AccountPolicy.Emails[0] = "different@example.invalid"
	assert.Equal(t, "listed@example.invalid", p.store.Config().AccountPolicy.Emails[0])
	cfg.AccountPolicy.Emails = []string{"bad"}
	require.Error(t, p.store.setConfig(cfg))
	cfg.AccountPolicy.Emails = nil
	cfg.AccountPolicy.FreeGroup = 18
	require.Error(t, p.store.setConfig(cfg))
}

func TestProbeProgressAndFailedNotificationPersist(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	a := f.add(1, "business", 15)
	f.answers[1] = []string{"stream_error"}
	original := f.server.Config.Handler
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/quality-probe") {
			var record ProbeRecord
			require.NoError(t, p.store.read("rounds/round_aa/1", &record))
			assert.Contains(t, []string{"running", "retesting"}, record.Outcome)
		}
		original.ServeHTTP(w, r)
	})
	bark := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = readBarkMessage(t, r)
		w.WriteHeader(502)
	}))
	defer bark.Close()
	p.runner.client = bark.Client()
	require.NoError(t, p.runner.store.SetBarkURL(bark.URL+"/synthetic-device"))
	got, err := p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	require.Error(t, p.sendProbeAlerts("round_aa", []ProbeRecord{got}, nil, &recoveryBatch{}))
	var saved ProbeRecord
	require.NoError(t, p.store.read("rounds/round_aa/1", &saved))
	assert.Equal(t, "failed", saved.Notification)
	assert.Len(t, saved.Attempts, 3)
}

func TestProbeFreeMoveDoesNotOverwriteConcurrentGroupChange(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	cfg.AccountPolicy = &ProbeAccountPolicy{AutoFree: true, FreeGroup: 6}
	a := f.add(1, "plus", 18)
	a.Credentials.Email = "free@example.invalid"
	f.accounts[1] = a
	f.quotaPlans[1] = "free"
	original := f.server.Config.Handler
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original.ServeHTTP(w, r)
		if strings.HasSuffix(r.URL.Path, "/quota") {
			f.mu.Lock()
			if f.quotaCalls[1] == 2 {
				changed := f.accounts[1]
				changed.GroupIDs = []int64{18, 7}
				f.accounts[1] = changed
			}
			f.mu.Unlock()
		}
	})
	got, err := p.inspect(context.Background(), c, recovery, cfg, "round_aa", a)
	require.NoError(t, err)
	assert.Equal(t, "skipped", got.Action)
	assert.Zero(t, f.putCount)
	assert.ElementsMatch(t, []int64{18, 7}, f.accounts[1].GroupIDs)
}

func TestProbeSendsOneWholeRoundAlert(t *testing.T) {
	p, f, _, _, cfg := probeHarness(t)
	cfg.Concurrency = 1
	cfg.AutoMigrate = false
	cfg.AutoRestore = false
	raw, err := json.Marshal(RemediationConfig{SubURL: f.server.URL, SubEmail: "test@example.invalid", SubPassword: "synthetic"})
	require.NoError(t, err)
	sealed, err := p.runner.store.seal("settings:remediation", string(raw))
	require.NoError(t, err)
	p.runner.store.state.Settings.EncryptedRemediation = sealed
	for id := int64(1); id <= 23; id++ {
		f.add(id, "business", 15)
		f.answers[id] = []string{"unknown"}
	}
	batches := []int{}
	summaries := 0
	bark := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		message := readBarkMessage(t, r)
		if strings.Contains(message["title"], "糖果检测 ·") {
			batches = append(batches, strings.Count(message["body"], "：请求失败"))
			assert.NotContains(t, message["body"], "第1次")
			assert.Equal(t, 23, strings.Count(message["body"], "【team】"))
			assert.Contains(t, message["body"], "#23：请求失败")
		} else if strings.Contains(message["title"], "糖果账号检测汇总") {
			summaries++
		}
		_, _ = w.Write([]byte(`{"code":200}`))
	}))
	defer bark.Close()
	p.runner.client = bark.Client()
	require.NoError(t, p.runner.store.SetBarkURL(bark.URL+"/synthetic"))
	p.run(context.Background(), cfg, ProbeRound{ID: "round_ab", State: "running", StartedAt: time.Now(), Counts: map[string]int{}}, 0)
	assert.Equal(t, []int{23}, batches)
	assert.Equal(t, 1, summaries)
	for id := int64(1); id <= 23; id++ {
		var rec ProbeRecord
		require.NoError(t, p.store.read(fmt.Sprintf("rounds/round_ab/%d", id), &rec))
		assert.Equal(t, "sent", rec.Notification)
	}
	var round ProbeRound
	require.NoError(t, p.store.read("rounds/round_ab/summary", &round))
	assert.Equal(t, "sent", round.Notification)
	assert.Equal(t, 23, round.Completed)
}

func TestProbeChangeCSVPreservesMoveRestoreAndEscapesCells(t *testing.T) {
	p, f, c, rec, cfg := probeHarness(t)
	a := f.add(1, "business", 15, 7)
	a.Name = "=unsafe,\"cell\""
	f.accounts[1] = a
	action, _ := p.move(context.Background(), c, rec, cfg, "round_aa", a, false)
	require.Equal(t, "moved", action)
	action, _ = p.move(context.Background(), c, rec, cfg, "round_bb", f.accounts[1], true)
	require.Equal(t, "restored", action)
	events, err := p.store.changes()
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, "restored", events[0].State)
	assert.ElementsMatch(t, []int64{18, 7}, events[0].Before)
	assert.ElementsMatch(t, []int64{15, 7}, events[0].After)
	assert.Contains(t, events[0].BeforeNames, "降智(#18)")
	assert.Contains(t, events[0].AfterNames, "team(#15)")
	// Overwritten current movement must not lose the earlier separate event.
	require.NoError(t, p.store.cleanup(1))
	events, err = p.store.changes()
	require.NoError(t, err)
	assert.Len(t, events, 2)
	app := &App{runner: p.runner}
	w := httptest.NewRecorder()
	app.exportProbeChanges(w, httptest.NewRequest("GET", "/", nil))
	require.Equal(t, 200, w.Code)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Header().Get("Content-Disposition"), "attachment")
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\xef\xbb\xbf"))).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	assert.Equal(t, "'=unsafe,\"cell\"", rows[1][2])
	assert.Contains(t, rows[1][3], "降智")
	assert.Contains(t, rows[1][4], "team")
	require.NoError(t, p.store.write("movements/2", ProbeMovement{AccountID: 2, EvidenceID: "round_cc", Before: []int64{19}, After: []int64{18}, State: "restored", UpdatedAt: time.Now()}))
	events, err = p.store.changes()
	require.NoError(t, err)
	require.Len(t, events, 3)
	assert.Contains(t, events[0].Reason, "历史")
	assert.Equal(t, []int64{18}, events[0].Before)
}

func TestProbeAlertSelection(t *testing.T) {
	for _, tc := range []struct {
		outcome, action string
		want            bool
	}{
		{"pass", "", false}, {"confirmed_incorrect", "", false},
		{"confirmed_incorrect", "skipped", false}, {"mixed", "", false},
		{"skipped", "", false}, {"unknown", "", true},
		{"confirmed_incorrect", "moved", true}, {"pass", "restored", true},
		{"free", "moved_free", true}, {"confirmed_incorrect", "uncertain", true},
	} {
		assert.Equal(t, tc.want, probeNeedsAlert(ProbeRecord{Outcome: tc.outcome, Action: tc.action}), "%s/%s", tc.outcome, tc.action)
	}
}

func TestProbeSummaryOnlyTestedGroupsInRequestedOrder(t *testing.T) {
	p, f, c, _, cfg := probeHarness(t)
	cfg.AccountPolicy = &ProbeAccountPolicy{AutoFree: true, FreeGroup: 6}
	f.add(1, "business", 15)
	f.add(2, "business", 19)
	f.add(3, "business", 19)
	f.add(4, "business", 18)
	f.add(5, "free", 6)
	summary := p.groupStats(context.Background(), c, cfg)
	assert.Equal(t, "0刀team：可用 2 / 限流 0 / 总计 2\nteam：可用 1 / 限流 0 / 总计 1\n降智：可用 1 / 限流 0 / 总计 1", summary)
	cfg.TestDegraded = false
	assert.NotContains(t, p.groupStats(context.Background(), c, cfg), "降智")
}

func TestProbeAlertGroupTransitions(t *testing.T) {
	p, f, c, recovery, cfg := probeHarness(t)
	groups, err := c.probeGroups(context.Background())
	require.NoError(t, err)
	a := f.add(1, "business", 15, 7)
	assert.Equal(t, "team、other", p.alertGroups("round_aa", ProbeRecord{AccountID: 1, Groups: a.GroupIDs, Outcome: "unknown"}, groups))
	action, _ := p.move(context.Background(), c, recovery, cfg, "round_aa", a, false)
	require.Equal(t, "moved", action)
	rec := ProbeRecord{AccountID: 1, Groups: a.GroupIDs, Action: action}
	assert.Equal(t, "team、other → other、降智", p.alertGroups("round_aa", rec, groups))
	assert.Equal(t, "team、other", p.alertGroups("round_bb", rec, groups), "stale movement must not be used")
	a = f.accounts[1]
	action, _ = p.move(context.Background(), c, recovery, cfg, "round_bb", a, true)
	require.Equal(t, "restored", action)
	rec = ProbeRecord{AccountID: 1, Groups: a.GroupIDs, Action: action}
	assert.Equal(t, "other、降智 → team、other", p.alertGroups("round_bb", rec, groups))
	rec.Action = "uncertain"
	assert.Equal(t, "other、降智", p.alertGroups("round_bb", rec, groups), "unconfirmed destination must not be presented as current")
	assert.Equal(t, "#999", p.alertGroups("round_bb", ProbeRecord{Groups: []int64{999}}, groups))
	assert.Equal(t, "分组未知", p.alertGroups("round_bb", ProbeRecord{}, groups))
}

func TestRecoveryOriginUsesOwnedMovementAndLegacyPolicy(t *testing.T) {
	p, f, _, _, cfg := probeHarness(t)
	cfg.AccountPolicy = &ProbeAccountPolicy{LegacyRestore: true, ListGroup: 19, DefaultGroup: 15, Emails: []string{"listed+tag@example.com"}}
	p.store.config = cfg
	account := f.add(41, "business", 18, 72)
	account.Credentials.Email = "listed+tag@example.com"
	inferred := p.origin(account)
	require.Equal(t, "ready", inferred.Status)
	assert.Equal(t, []int64{19}, inferred.OriginalGroups)
	account.Credentials.Email = "listed tag@example.com"
	assert.Equal(t, "unknown", p.origin(account).Status)
	account.Credentials.Email = "other@example.com"
	assert.Equal(t, []int64{15}, p.origin(account).OriginalGroups)
	movement := ProbeMovement{AccountID: 41, Before: []int64{19, 72}, After: []int64{18, 72}, State: "moved", DegradedGroup: 18}
	require.NoError(t, p.store.write("movements/41", movement))
	actual := p.origin(account)
	assert.Equal(t, []int64{19}, actual.OriginalGroups)
	assert.Equal(t, "movement", actual.Provenance)
	for _, state := range []string{"migrating", "uncertain", "restoring", "restored"} {
		movement.State = state
		require.NoError(t, p.store.write("movements/41", movement))
		assert.Equal(t, "blocked", p.origin(account).Status, state)
	}
	movement.State = "moved"
	require.NoError(t, p.store.write("movements/41", movement))
	account.GroupIDs = []int64{18}
	assert.Equal(t, "blocked", p.origin(account).Status, "manual changes must not use legacy fallback")
	account.GroupIDs = []int64{18, 72}
	require.NoError(t, os.WriteFile(filepath.Join(p.store.dir, "movements/41.enc"), []byte("corrupt"), 0600))
	assert.Equal(t, "blocked", p.origin(account).Status)
}

func TestRecoveryOriginEndpointIsAuthenticatedAndReadOnly(t *testing.T) {
	p, f, _, _, cfg := probeHarness(t)
	p.store.config = cfg
	account := f.add(41, "plus", 18)
	account.Credentials.Email = "secret-person@example.com"
	f.accounts[41] = account
	require.NoError(t, p.store.write("movements/41", ProbeMovement{AccountID: 41, Before: []int64{19}, After: []int64{18}, State: "moved", DegradedGroup: 18}))
	raw, err := json.Marshal(RemediationConfig{SubURL: f.server.URL, SubEmail: "test@example.invalid", SubPassword: "synthetic"})
	require.NoError(t, err)
	encrypted, err := p.runner.store.seal("settings:remediation", string(raw))
	require.NoError(t, err)
	p.runner.store.state.Settings.EncryptedRemediation = encrypted
	hash := sha256.Sum256([]byte("synthetic-admin-token"))
	auth, err := NewAuth(hex.EncodeToString(hash[:]), make([]byte, 32), "https://monitor.example.invalid", false)
	require.NoError(t, err)
	app := &App{store: p.runner.store, runner: p.runner, auth: auth}
	handler := app.routes()
	path := "https://monitor.example.invalid/api/admin/account-probes/origins/41"
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
	assert.Equal(t, http.StatusUnauthorized, unauthenticated.Code)
	cookies := httptest.NewRecorder()
	_, err = auth.issueSession(cookies)
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(cookies.Result().Cookies()[0])
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))
	var result ProbeOrigin
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	assert.Equal(t, []int64{19}, result.OriginalGroups)
	assert.Equal(t, "plus", result.Plan)
	assert.NotContains(t, response.Body.String(), "secret-person")
	assert.NotContains(t, response.Body.String(), "synthetic")
	assert.Equal(t, []int64{18}, f.accounts[41].GroupIDs)
}

func TestProbeCredentialReview(t *testing.T) {
	for _, tc := range []struct {
		name, state, upstreamStatus, plan, checkStatus string
		answers                                        []string
		checks, probes, moves                          int
	}{
		{name: "three errors one check", answers: []string{"stream_error"}, checks: 1, probes: 3},
		{name: "auth hands off", answers: []string{"auth_error"}, checkStatus: "queued", checks: 1, probes: 1},
		{name: "wrong then auth no move", answers: []string{"29", "auth_error"}, checks: 1, probes: 2},
		{name: "wrong generic error still degraded", answers: []string{"29", "stream_error"}, probes: 3, moves: 1},
		{name: "eventual pass needs no check", answers: []string{"stream_error", "21"}, probes: 2},
		{name: "mixed errors need review", answers: []string{"29", "21", "stream_error"}, checks: 1, probes: 3},
		{name: "preexisting auth", state: "auth_failed", checks: 1},
		{name: "preexisting error", upstreamStatus: "error", checks: 1},
		{name: "recovery underway", state: "recovering"},
		{name: "disabled", state: "account_disabled"},
		{name: "unmapped", state: "not_observed"},
		{name: "filtered plan", state: "auth_failed", plan: "free"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f, c, recovery, cfg := probeHarness(t)
			plan := tc.plan
			if plan == "" {
				plan = "business"
			}
			a := f.add(10, plan, 15)
			if tc.upstreamStatus != "" {
				a.Status = tc.upstreamStatus
				f.accounts[10] = a
			}
			f.recoveryStates[10] = tc.state
			f.answers[10] = tc.answers
			if tc.checkStatus != "" {
				f.checkResult = tc.checkStatus
			}
			record, err := p.inspect(context.Background(), c, recovery, cfg, "round_cafe", a)
			require.NoError(t, err)
			assert.Equal(t, tc.checks, f.credentialChecks[10])
			assert.Equal(t, tc.probes, f.calls[10])
			assert.Equal(t, tc.moves, f.putCount)
			if tc.checks > 0 {
				require.NotNil(t, record.CredentialCheck)
				assert.Equal(t, f.checkResult, record.CredentialCheck.Status)
				assert.Contains(t, record.ActionMessage, "凭证")
				assert.True(t, probeNeedsAlert(record))
				var saved ProbeRecord
				require.NoError(t, p.store.read("rounds/round_cafe/10", &saved))
				assert.Equal(t, record.CredentialCheck, saved.CredentialCheck)
			} else {
				assert.Nil(t, record.CredentialCheck)
			}
		})
	}
}

func TestCredentialReviewClientRejectsInvalidResults(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"wrong account", `{"account_id":11,"status":"queued"}`, 200},
		{"missing account", `{"status":"queued"}`, 200},
		{"unknown status", `{"account_id":10,"status":"arbitrary secret"}`, 200},
		{"admin 401", `{"secret":"must not leak"}`, 401},
		{"bad json", `{`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			c := &recoveryClient{base: s.URL, token: "test", http: s.Client()}
			result := c.checkCredentials(context.Background(), 10, "round_ca", []int64{15})
			assert.Equal(t, ProbeCredentialCheck{AccountID: 10, Status: "check_failed"}, result)
		})
	}
}

func TestCandyRecoveryAlerts(t *testing.T) {
	for _, mode := range []string{"all done", "mixed then done", "timeout", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			p, _, _, _, cfg := probeHarness(t)
			now := time.Now().UTC().Truncate(time.Second)
			round := ProbeRound{ID: "round_ab", StartedAt: now.Add(-8 * time.Minute), ChecksFinishedAt: now}
			var records []ProbeRecord
			for _, id := range []int64{1, 2, 3} {
				status := map[int64]string{1: "queued", 2: "already_queued", 3: "non_auth_error"}[id]
				records = append(records, ProbeRecord{AccountID: id, Name: "same+alias@example.invalid", Groups: []int64{15}, Outcome: "unknown", credentialStarted: now.Add(-time.Minute), FinishedAt: now.Add(-59 * time.Second), CredentialCheck: &ProbeCredentialCheck{AccountID: id, Status: status}})
			}
			b := newRecoveryBatch(round, records)
			require.Equal(t, now.Add(15*time.Minute), b.Deadline)
			require.Len(t, b.Items, 2)
			var messages []map[string]string
			reads := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/auth/login":
					fmt.Fprint(w, `{"access_token":"session"}`)
				case "/api/v1/tasks":
					assert.Equal(t, http.MethodGet, r.Method)
					assert.Equal(t, "Bearer session", r.Header.Get("Authorization"))
					reads++
					if mode == "unavailable" {
						w.WriteHeader(503)
						return
					}
					status := "running"
					if mode == "all done" || (mode == "mixed then done" && reads > 1) {
						status = "succeeded"
					}
					first := recoveryTask{ID: "a", AccountID: 1, Trigger: "degradation-credential-check", Status: "succeeded", Created: now.Add(-time.Minute)}
					second := first
					second.ID, second.AccountID, second.Status = "b", 2, status
					tasks := []recoveryTask{first, second}
					if reads > 1 {
						// A second task cannot supersede the one we pinned.
						wrong := second
						wrong.ID, wrong.Status, wrong.Stage = "other", "failed", "account_disabled"
						tasks = append(tasks, wrong)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"items": tasks})
				case "/device":
					messages = append(messages, readBarkMessage(t, r))
					fmt.Fprint(w, `{"code":200}`)
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
				}
			}))
			defer server.Close()
			p.runner.client = server.Client()
			cfg.RecoveryURL = server.URL
			require.NoError(t, p.store.setConfig(cfg))
			require.NoError(t, p.runner.store.SetBarkURL(server.URL+"/device"))
			client, err := newRecoveryClient(t.Context(), cfg, p.runner.client)
			require.NoError(t, err)
			b.refresh(t.Context(), client)
			require.NoError(t, p.sendProbeAlerts(round.ID, records, []subGroup{{ID: 15, Name: "team"}}, &b))
			require.Len(t, messages, 1)
			first := messages[0]["body"]
			assert.Contains(t, first, "#3：请求失败，复核为非认证错误")
			assert.Contains(t, first, "401 恢复 2 个")
			if mode == "all done" {
				assert.False(t, b.pending())
				assert.NotContains(t, first, "15 分钟")
				assert.Contains(t, first, "恢复成功 2")
				return
			}
			require.True(t, b.pending())
			assert.Contains(t, first, "15 分钟内反馈")
			if mode != "unavailable" {
				assert.Contains(t, first, "【team】same+alias@example.invalid #1：✅ 恢复成功")
				assert.Contains(t, first, "#2：⏳ 恢复中")
			}
			// Simulate a restart before the next poll, without wall-clock sleeps.
			b.Deadline = time.Now().Add(-time.Second)
			if mode == "mixed then done" {
				b.Deadline = time.Now().Add(12 * time.Minute)
			}
			path := followupDir + round.ID
			require.NoError(t, p.store.write(path, b))
			require.NoError(t, p.store.write("rounds/"+round.ID+"/summary", round))
			restarted, err := newAccountProber(p.runner)
			require.NoError(t, err)
			var saved recoveryBatch
			require.NoError(t, restarted.store.read(path, &saved))
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			restarted.followRecovery(ctx, saved, nil)
			require.Len(t, messages, 2)
			assert.Equal(t, 2, reads)
			assert.ErrorIs(t, restarted.store.read(path, &saved), os.ErrNotExist)
			final := messages[1]
			assert.NotContains(t, final["body"], "#3")
			assert.NotContains(t, final["body"], "账号已停用")
			switch mode {
			case "mixed then done":
				assert.Contains(t, final["title"], "全部恢复成功")
				assert.Contains(t, final["body"], "#2：✅ 恢复成功")
			case "timeout":
				assert.Contains(t, final["title"], "15 分钟")
				assert.Contains(t, final["body"], "#2：⏳ 恢复中")
			case "unavailable":
				assert.Contains(t, final["body"], "结果待确认 2")
				assert.NotContains(t, final["body"], "恢复成功")
			}
		})
	}
}

func TestRecoveryTaskIdentityAndTerminalStates(t *testing.T) {
	at := time.Now().UTC().Truncate(time.Second)
	task := recoveryTask{ID: "one", AccountID: 7, Trigger: "degradation-credential-check", Status: "succeeded", Created: at}
	other := task
	other.ID = "two"
	item := recoveryItem{AccountID: 7, From: at, Until: at.Add(time.Second), Result: recoveryUnknown}
	item.match([]recoveryTask{task, other})
	assert.Empty(t, item.TaskID)
	other.Created = at.Add(-time.Minute)
	item.match([]recoveryTask{other})
	assert.Empty(t, item.TaskID)
	other.Created, other.Trigger = at, "manual"
	item.match([]recoveryTask{other})
	assert.Empty(t, item.TaskID)
	for _, tc := range []struct{ status, stage, want string }{
		{"failed", "account_disabled", "账号已停用"},
		{"failed", "other", "恢复失败"},
		{"manual_required", "reauthorization", "需人工处理"},
		{"skipped", "automation_blocked", "需人工处理"},
		{"succeeded", "account_replaced", "账号已替换"},
		{"queued", "queued", "恢复中"},
	} {
		task.Status, task.Stage = tc.status, tc.stage
		it := item
		it.match([]recoveryTask{task})
		assert.Contains(t, it.Result, tc.want)
	}
}

func TestCandyRoundReadsFinishedRecoveryBeforeBark(t *testing.T) {
	p, f, _, _, cfg := probeHarness(t)
	f.add(1, "business", 15)
	f.answers[1] = []string{"auth_error"}
	f.checkResult = "queued"
	var created time.Time
	var messages []map[string]string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/accounts/1/credential-check":
			created = time.Now().UTC().Truncate(time.Second)
		case "/api/v1/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []recoveryTask{{ID: "task", AccountID: 1, Trigger: "degradation-credential-check", Created: created, Status: "succeeded"}}})
			return
		case "/device":
			messages = append(messages, readBarkMessage(t, r))
			fmt.Fprint(w, `{"code":200}`)
			return
		}
		f.server.Config.Handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	p.runner.client = server.Client()
	cfg.RecoveryURL = server.URL
	require.NoError(t, p.runner.store.SetRemediationConfig(RemediationConfig{SubURL: server.URL, SubEmail: "admin@example.invalid", SubPassword: "synthetic"}))
	require.NoError(t, p.runner.store.SetBarkURL(server.URL+"/device"))
	p.run(t.Context(), cfg, ProbeRound{ID: "round_fe", State: "running", StartedAt: time.Now(), Counts: map[string]int{}}, 0)
	require.Len(t, messages, 2)
	assert.Contains(t, messages[0]["body"], "#1：✅ 恢复成功")
	assert.NotContains(t, messages[0]["body"], "已交恢复")
	assert.Contains(t, messages[1]["title"], "糖果账号检测汇总")
	assert.Equal(t, 1, f.credentialChecks[1])
	assert.Equal(t, 1, f.calls[1])
	assert.Zero(t, f.putCount)
	assert.NoFileExists(t, filepath.Join(p.store.dir, followupDir, "round_fe.enc"))
}

func TestCandyReplacementBarkUsesPinnedTaskDetails(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		old    int64
		target string
		routed bool
		want   string
	}{
		{"moved", 7, "free", true, "→ #42 · team → free · 已入【free】"},
		{"not verified", 7, "free", false, "→ #42 · team → free · 分组待核对"},
		{"wrong account", 8, "team", true, "🔄 账号已替换，分组待核对"},
		{"unsafe group", 7, "private", true, "分组待核对"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := recoveryTask{ID: "job-1", AccountID: 7, Trigger: "degradation-credential-check", Status: "succeeded", Stage: "account_replaced", Created: now}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "GET", r.Method)
				switch r.URL.Path {
				case "/api/v1/tasks":
					_ = json.NewEncoder(w).Encode(map[string]any{"items": []recoveryTask{task}})
				case "/api/v1/tasks/job-1":
					_ = json.NewEncoder(w).Encode(struct {
						recoveryTask
						Logs []any `json:"logs"`
					}{task, []any{
						map[string]any{"stage": "replacement_groups", "message": "private", "detail": map[string]any{"old_id": tc.old, "new_id": 42, "old_plan": "team", "new_plan": "free", "target": tc.target, "routed": tc.routed}},
					}})
				default:
					t.Error("unexpected path")
				}
			}))
			defer server.Close()
			c := &recoveryClient{base: server.URL, http: server.Client()}
			b := recoveryBatch{Items: []recoveryItem{{AccountID: 7, From: now, Until: now, Result: recoveryUnknown}}}
			b.refresh(t.Context(), c)
			_, body := b.report()
			assert.Contains(t, body, tc.want)
			assert.NotContains(t, body, "private")
			assert.Contains(t, b.summary(), "账号已替换 1")
			assert.NotContains(t, b.summary(), "#42")
		})
	}
}
