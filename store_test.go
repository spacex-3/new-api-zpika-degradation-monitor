package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := NewStore(t.TempDir(), bytes.Repeat([]byte{0x2a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestStaticPagesReferenceCurrentAssetContent(t *testing.T) {
	app := &App{}
	for _, page := range []struct {
		name   string
		script string
	}{{"index.html", "app.js"}, {"admin.html", "admin.js"}} {
		t.Run(page.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			app.serveStaticFile(response, httptest.NewRequest(http.MethodGet, "/", nil), page.name)
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected static page response: status=%d headers=%v", response.Code, response.Header())
			}
			body := response.Body.String()
			for _, asset := range []string{"styles.css", page.script} {
				content, err := webFiles.ReadFile("web/" + asset)
				if err != nil {
					t.Fatal(err)
				}
				version := sha256.Sum256(content)
				if !strings.Contains(body, fmt.Sprintf("/assets/%s?v=%x", asset, version[:8])) {
					t.Fatalf("page does not reference current %s content", asset)
				}
			}
			if strings.Contains(body, "{{") {
				t.Fatal("unresolved asset placeholder in rendered page")
			}
		})
	}
}

func TestStoreEncryptsCredentialsAndPublicStateOmitsThem(t *testing.T) {
	store := testStore(t)
	baseURL := "https://private-upstream.example/v1"
	apiKey := "sk-private-monitor-key"
	barkURL := "https://bark.example/device-token"
	if err := store.SetBaseURL(baseURL); err != nil {
		t.Fatal(err)
	}
	if err := store.SetBarkURL(barkURL); err != nil {
		t.Fatal(err)
	}
	openedBarkURL, configured := store.BarkURL()
	if !configured || openedBarkURL != barkURL {
		t.Fatal("encrypted Bark URL did not round-trip")
	}
	target, err := store.AddTarget(TargetInput{
		Name: "VIP", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", IntervalMinutes: 120, RetainCount: 6,
		Enabled: true, APIKey: apiKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	stateData, err := os.ReadFile(store.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stateData, []byte(baseURL)) || bytes.Contains(stateData, []byte(apiKey)) || bytes.Contains(stateData, []byte(barkURL)) {
		t.Fatal("state file contains plaintext credentials")
	}
	publicData, err := json.Marshal(store.PublicState(nil))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(publicData, []byte(baseURL)) || bytes.Contains(publicData, []byte(apiKey)) || bytes.Contains(publicData, []byte(target.EncryptedAPIKey)) {
		t.Fatal("public state exposes credential material")
	}
	_, openedURL, openedKey, err := store.TargetSecrets(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if openedURL != baseURL || openedKey != apiKey {
		t.Fatalf("decrypted values do not match")
	}
}

func TestHiddenTargetIsExcludedFromEveryPublicEndpoint(t *testing.T) {
	store := testStore(t)
	publicVisible := false
	target, err := store.AddTarget(TargetInput{
		Name: "Internal", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", CronExpression: "0 8-22/2 * * *", RetainCount: 6,
		Enabled: true, PublicVisible: &publicVisible, APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Result{ID: "result_hidden", TargetID: target.ID, TargetName: target.Name, Status: "succeeded", FinishedAt: time.Now().UTC()}
	if err := store.AddResult(result, "<html>hidden</html>"); err != nil {
		t.Fatal(err)
	}
	state := store.PublicState(nil)
	if len(state["targets"].([]map[string]any)) != 0 || len(state["results"].([]Result)) != 0 || len(state["history"].([]HistoryEntry)) != 0 {
		t.Fatalf("hidden target leaked through public state: %#v", state)
	}
	if _, ok := store.PublicResult(result.ID); ok {
		t.Fatal("hidden target result was publicly addressable")
	}
	if _, ok := store.Result(result.ID); !ok {
		t.Fatal("hidden target result disappeared from the admin store")
	}
}

func TestLegacyTargetsUseDefaultDisplayOrderAndCanBeMoved(t *testing.T) {
	dataDir := t.TempDir()
	key := bytes.Repeat([]byte{0x2a}, 32)
	store, err := NewStore(dataDir, key)
	if err != nil {
		t.Fatal(err)
	}
	store.state.Targets = []Target{
		{ID: "discount", Name: "codex-特惠", Enabled: true},
		{ID: "normal", Name: "codex-不降智", Enabled: true},
		{ID: "official", Name: "gpt-官key", Enabled: true},
		{ID: "full", Name: "codex-满血不降智", Enabled: true},
	}
	if err := store.persistLocked(); err != nil {
		t.Fatal(err)
	}
	store, err = NewStore(dataDir, key)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"official", "full", "normal", "discount"}
	for i, target := range store.state.Targets {
		if target.ID != want[i] || target.DisplayOrder != i+1 {
			t.Fatalf("target %d = %#v, want id %q at order %d", i, target, want[i], i+1)
		}
	}
	if err := store.MoveTarget("normal", -1); err != nil {
		t.Fatal(err)
	}
	want = []string{"official", "normal", "full", "discount"}
	publicTargets := store.PublicState(nil)["targets"].([]map[string]any)
	for i, target := range publicTargets {
		if target["id"] != want[i] {
			t.Fatalf("public target %d = %#v, want id %q", i, target, want[i])
		}
	}
	reloaded, err := NewStore(dataDir, key)
	if err != nil {
		t.Fatal(err)
	}
	for i, target := range reloaded.state.Targets {
		if target.ID != want[i] || target.DisplayOrder != i+1 {
			t.Fatalf("reloaded target %d = %#v, want id %q at order %d", i, target, want[i], i+1)
		}
	}
}

func TestEmbedSecurityHeadersAllowOnlyConfiguredParents(t *testing.T) {
	origins, err := parseEmbedParentOrigins("https://api.example.com, https://vip.example.com")
	if err != nil {
		t.Fatal(err)
	}
	app := &App{allowedHost: "monitor.example.com", embedParentOrigins: origins}
	handler := app.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))

	embedResponse := httptest.NewRecorder()
	embedRequest := httptest.NewRequest(http.MethodGet, "https://monitor.example.com/embed", nil)
	handler.ServeHTTP(embedResponse, embedRequest)
	if embedResponse.Header().Get("X-Frame-Options") != "" || !strings.Contains(embedResponse.Header().Get("Content-Security-Policy"), "frame-ancestors https://api.example.com https://vip.example.com") {
		t.Fatalf("unexpected embed headers: %#v", embedResponse.Header())
	}

	adminResponse := httptest.NewRecorder()
	adminRequest := httptest.NewRequest(http.MethodGet, "https://monitor.example.com/admin", nil)
	handler.ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Header().Get("X-Frame-Options") != "SAMEORIGIN" || !strings.Contains(adminResponse.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Fatalf("unexpected admin headers: %#v", adminResponse.Header())
	}

	if _, err := parseEmbedParentOrigins("http://insecure.example.com"); err == nil {
		t.Fatal("insecure embed origin was accepted")
	}
}

func TestArtifactSecurityHeadersAllowConfiguredEmbeddingChain(t *testing.T) {
	store := testStore(t)
	target, err := store.AddTarget(TargetInput{
		Name: "Visible", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", CronExpression: "0 8-22/2 * * *", RetainCount: 6,
		Enabled: true, APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Result{ID: "result_visible", TargetID: target.ID, TargetName: target.Name, Status: "succeeded", FinishedAt: time.Now().UTC()}
	if err := store.AddResult(result, "<html>visible artifact</html>"); err != nil {
		t.Fatal(err)
	}

	app := &App{
		store:              store,
		allowedHost:        "monitor.example.com",
		embedParentOrigins: []string{"https://console.example.com"},
	}
	handler := app.securityHeaders(http.HandlerFunc(app.publicArtifact))
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "https://monitor.example.com/api/public/results/result_visible/artifact", nil)
	request.SetPathValue("id", result.ID)
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("artifact status = %d, want %d", response.Code, http.StatusOK)
	}
	if response.Header().Get("X-Frame-Options") != "" {
		t.Fatalf("artifact must not use X-Frame-Options: %#v", response.Header())
	}
	wantAncestors := "frame-ancestors 'self' https://console.example.com"
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), wantAncestors) {
		t.Fatalf("artifact CSP does not allow the configured embedding chain: %#v", response.Header())
	}
}

func TestCronScheduleUsesShanghaiWallClock(t *testing.T) {
	after := time.Date(2026, 11, 16, 7, 5, 8, 0, time.UTC)
	next, err := nextCronRun("0 */2 * * *", after)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next run = %s, want %s", next, want)
	}
	if legacyCronExpression(120) != "0 */2 * * *" || legacyCronExpression(30) != "*/30 * * * *" {
		t.Fatal("legacy intervals did not map to stable wall-clock cron expressions")
	}
	if _, err := normalizeCronExpression("*/5 * * * *", 0); err == nil {
		t.Fatal("cron interval below 10 minutes was accepted")
	}
	night, err := nextCronRun("0 8-20/2 * * 1-5", time.Date(2026, 11, 16, 14, 48, 0, 0, time.UTC))
	if err != nil || !night.Equal(time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("nighttime next run = %s, error = %v", night, err)
	}
	input, err := normalizeTargetInput(TargetInput{
		Name: "Cron Group", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", CronExpression: "*/30 * * * *", RetainCount: 6,
		APIKey: "test-key",
	}, true)
	if err != nil || input.IntervalMinutes != 30 {
		t.Fatalf("legacy interval hint = %d, error = %v", input.IntervalMinutes, err)
	}
}

func TestDetectionWeekdayWeekendSchedule(t *testing.T) {
	for _, tc := range []struct{ after, want string }{
		{"2026-11-20T07:59:00+08:00", "2026-11-20T08:00:00+08:00"},
		{"2026-11-20T08:00:00+08:00", "2026-11-20T10:00:00+08:00"},
		{"2026-11-20T20:00:00+08:00", "2026-11-21T08:00:00+08:00"},
		{"2026-11-21T08:00:00+08:00", "2026-11-21T12:00:00+08:00"},
		{"2026-11-21T12:00:00+08:00", "2026-11-21T16:00:00+08:00"},
		{"2026-11-21T16:00:00+08:00", "2026-11-21T20:00:00+08:00"},
		{"2026-11-21T20:00:00+08:00", "2026-11-22T08:00:00+08:00"},
		{"2026-11-22T08:00:00+08:00", "2026-11-22T12:00:00+08:00"},
		{"2026-11-22T20:00:00+08:00", "2026-11-23T08:00:00+08:00"},
		{"2026-11-23T08:00:00+08:00", "2026-11-23T10:00:00+08:00"},
	} {
		after, _ := time.Parse(time.RFC3339, tc.after)
		want, _ := time.Parse(time.RFC3339, tc.want)
		next, err := nextCronRun(defaultDetectionCron, after)
		if err != nil || !next.Equal(want) {
			t.Fatalf("after %s: got %s, want %s (%v)", tc.after, next, want, err)
		}
	}
	normalized, err := normalizeCronExpression(" 0 8-20/2 * * 1-5 ;0 8-20/4 * * 0,6 ", 0)
	if err != nil || normalized != defaultDetectionCron {
		t.Fatal("combined rule normalization failed", err)
	}
	for _, invalid := range []string{"0 8 * * *;", ";0 8 * * *", "0 8 * * *; invalid", "0 8 * * *;*/5 * * * *", strings.Repeat("0 8 * * *;", 7) + "0 8 * * *"} {
		if _, err := normalizeCronExpression(invalid, 0); err == nil {
			t.Fatalf("accepted invalid combined rule: %s", invalid)
		}
	}
	after, _ := time.Parse(time.RFC3339, "2026-11-21T08:00:00+08:00")
	next, err := nextCronRun("0 8,12,16,20 * * *; 0 8,12,16,20 * * 0,6", after)
	if err != nil || !next.Equal(after.Add(4*time.Hour)) {
		t.Fatal("overlapping rules generated duplicate execution")
	}
	store := testStore(t)
	target, err := store.AddTarget(TargetInput{Name: "Combined cron", Benchmark: "pelican", Model: "gpt-6.1-sol", ReasoningEffort: "low", CronExpression: defaultDetectionCron, RetainCount: 6, APIKey: "test-key", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ScheduleNext(target.ID, after); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewStore(store.dataDir, store.key)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.state.Targets[0].CronExpression != defaultDetectionCron || !reopened.state.Targets[0].NextRunAt.Equal(after.Add(4*time.Hour)) {
		t.Fatal("combined schedule lost across restart")
	}
}

func TestTargetsAcceptUpstreamModelSelection(t *testing.T) {
	input, err := normalizeTargetInput(TargetInput{
		Name: "Sol Group", Benchmark: "pelican", Model: "gpt-6.1-sol",
		ReasoningEffort: "low", CronExpression: "0 8-20/2 * * 1-5", RetainCount: 6,
		APIKey: "test-key",
	}, true)
	if err != nil || input.Model != "gpt-6.1-sol" {
		t.Fatalf("custom upstream model was rejected: model=%q error=%v", input.Model, err)
	}
	input.Model = ""
	input, err = normalizeTargetInput(input, true)
	if err != nil || input.Model != "gpt-6-astra" {
		t.Fatalf("empty model did not use the default: model=%q error=%v", input.Model, err)
	}
	input.Model = "invalid\nmodel"
	if _, err := normalizeTargetInput(input, true); err == nil {
		t.Fatal("model containing a control character was accepted")
	}
}

func TestRunnerListsModelsWithStoredOrSuppliedKey(t *testing.T) {
	store := testStore(t)
	var authorizations []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":"gpt-6.1-sol"},{"id":"gpt-6-astra"},{"id":"gpt-6.1-sol"},{"id":""}]}`)
	}))
	defer server.Close()
	if err := store.SetBaseURL(server.URL + "/v1"); err != nil {
		t.Fatal(err)
	}
	target, err := store.AddTarget(TargetInput{
		Name: "Existing", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", CronExpression: "0 8-20/2 * * 1-5", RetainCount: 6,
		Enabled: true, APIKey: "stored-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, "https://detector.example")
	runner.client = server.Client()
	models, err := runner.ListModels(t.Context(), target.ID, "")
	if err != nil || strings.Join(models, ",") != "gpt-6-astra,gpt-6.1-sol" {
		t.Fatalf("stored-key models = %v, error = %v", models, err)
	}
	models, err = runner.ListModels(t.Context(), "", "new-key")
	if err != nil || strings.Join(models, ",") != "gpt-6-astra,gpt-6.1-sol" {
		t.Fatalf("supplied-key models = %v, error = %v", models, err)
	}
	wantAuthorizations := "Bearer stored-key,Bearer new-key"
	if strings.Join(authorizations, ",") != wantAuthorizations {
		t.Fatalf("authorization headers = %v, want %s", authorizations, wantAuthorizations)
	}
}

func TestHistoryKeepsLatestSixtyAcrossTargets(t *testing.T) {
	store := testStore(t)
	for i := range 4 {
		store.state.Targets = append(store.state.Targets, Target{
			ID: fmt.Sprintf("target_%d", i), Name: fmt.Sprintf("Group %d", i), Enabled: true,
		})
	}
	for i := range 65 {
		result := Result{
			ID: fmt.Sprintf("result_%02d", i), TargetID: fmt.Sprintf("target_%d", i%4),
			TargetName: fmt.Sprintf("Group %d", i%4), Status: "succeeded", Quality: "normal",
			DurationMS: int64(i * 1000), InputTokens: int64(i * 10), OutputTokens: int64(i * 20), AttemptCount: 1,
			FinishedAt: time.Date(2026, 11, 16, 0, i, 0, 0, time.UTC),
		}
		if i == 63 {
			result.Quality = "degraded"
			result.Label = "疑似降智"
		}
		if i == 64 {
			result.Status = "failed"
			result.Quality = ""
		}
		if err := store.AddResult(result, ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(store.state.History) != 60 || store.state.History[0].ID != "result_05" || store.state.History[59].ID != "result_64" {
		t.Fatalf("unexpected retained history: first=%s last=%s length=%d", store.state.History[0].ID, store.state.History[59].ID, len(store.state.History))
	}
	publicHistory, ok := store.PublicState(nil)["history"].([]HistoryEntry)
	if !ok || len(publicHistory) != 60 || publicHistory[0].ID != "result_64" || publicHistory[0].OutputTokens != 1280 || publicHistory[1].Quality != "degraded" {
		t.Fatalf("unexpected public history: %#v", publicHistory)
	}
}

func TestRunnerRetriesThreeTimesAndRestrictsFailureDetail(t *testing.T) {
	store := testStore(t)
	baseURL := "https://private-gateway.example/v1"
	apiKey := "private-key-without-standard-prefix"
	if err := store.SetBaseURL(baseURL); err != nil {
		t.Fatal(err)
	}
	target, err := store.AddTarget(TargetInput{
		Name: "Retry Group", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", IntervalMinutes: 120, RetainCount: 6,
		Enabled: true, APIKey: apiKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	posts := 0
	notifications := 0
	notificationPath := ""
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tests":
			posts++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "job_" + string(rune('0'+posts)), "status": "running"})
		case strings.HasPrefix(r.URL.Path, "/api/v1/tests/job_"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "failed", "phase": "complete",
				"error": "request to " + baseURL + " failed with api_key=" + apiKey,
			})
		case r.URL.Path == "/device":
			notifications++
			notificationPath = readBarkMessage(t, r)["body"]
			_, _ = io.WriteString(w, `{"code":200}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	if err := store.SetBarkURL(server.URL + "/device"); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, server.URL)
	runner.client = server.Client()
	runner.pollInterval = time.Millisecond
	runner.retryDelay = time.Millisecond
	if err := runner.run(t.Context(), target.ID, true); err == nil {
		t.Fatal("three failed attempts should return an error")
	}
	if posts != 3 || notifications != 1 {
		t.Fatalf("posts=%d notifications=%d, want 3 and 1", posts, notifications)
	}
	if strings.Contains(notificationPath, baseURL) || strings.Contains(notificationPath, apiKey) {
		t.Fatal("Bark notification contains credentials")
	}
	if len(store.state.Results) != 1 {
		t.Fatalf("stored %d results, want one final result", len(store.state.Results))
	}
	result := store.state.Results[0]
	if result.Status != "failed" || result.AttemptCount != 3 {
		t.Fatalf("unexpected final result: %#v", result)
	}
	if strings.Contains(result.FailureDetail, baseURL) || strings.Contains(result.FailureDetail, apiKey) {
		t.Fatal("stored failure detail contains credentials")
	}
	publicData, _ := json.Marshal(store.PublicState(nil))
	if bytes.Contains(publicData, []byte("failure_detail")) || !bytes.Contains(publicData, []byte(`"error":"请求失败"`)) {
		t.Fatalf("public state did not redact the failure: %s", publicData)
	}
	adminData, _ := json.Marshal(store.AdminState(nil))
	if !bytes.Contains(adminData, []byte("failure_detail")) || bytes.Contains(adminData, []byte(baseURL)) || bytes.Contains(adminData, []byte(apiKey)) {
		t.Fatalf("admin state has an invalid failure detail: %s", adminData)
	}
}

func TestRunnerRetriesThenNotifiesDegradedResult(t *testing.T) {
	store := testStore(t)
	if err := store.SetBaseURL("https://gateway.example/v1"); err != nil {
		t.Fatal(err)
	}
	target, err := store.AddTarget(TargetInput{
		Name: "Degraded Group", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", IntervalMinutes: 120, RetainCount: 6,
		Enabled: true, APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	posts := 0
	notifications := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tests":
			posts++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "job_" + string(rune('0'+posts)), "status": "running"})
		case strings.HasPrefix(r.URL.Path, "/api/v1/tests/job_") && posts < 3:
			_, _ = io.WriteString(w, `{"status":"failed","phase":"complete","error":"temporary failure"}`)
		case strings.HasPrefix(r.URL.Path, "/api/v1/tests/job_"):
			_, _ = io.WriteString(w, `{"status":"succeeded","phase":"complete","result":{"html":"<!doctype html>"},"assessment":{"quality":"degraded","label":"疑似降智","reason":"quality changed"}}`)
		case r.URL.Path == "/device":
			notifications++
			_, _ = io.WriteString(w, `{"code":200}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	if err := store.SetBarkURL(server.URL + "/device"); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, server.URL)
	runner.client = server.Client()
	runner.pollInterval = time.Millisecond
	runner.retryDelay = time.Millisecond
	if err := runner.run(t.Context(), target.ID, true); err != nil {
		t.Fatal(err)
	}
	if posts != 3 || notifications != 1 {
		t.Fatalf("posts=%d notifications=%d, want 3 and 1", posts, notifications)
	}
	result := store.state.Results[0]
	if result.Status != "succeeded" || result.Quality != "degraded" || result.AttemptCount != 3 {
		t.Fatalf("unexpected recovered result: %#v", result)
	}
}

func TestBarkTestAndNotifyAllMode(t *testing.T) {
	store := testStore(t)
	notifications := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notifications++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"code":200}`)
	}))
	defer server.Close()
	if err := store.SetBarkURL(server.URL + "/device"); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, server.URL)
	runner.client = server.Client()
	if err := runner.TestNotification(); err != nil {
		t.Fatal(err)
	}
	response := testResponse{}
	response.Assessment.Quality = "normal"
	response.Assessment.Label = "正常"
	runner.notifyResult(Result{TargetName: "Normal Group", Benchmark: "pelican"}, response)
	if notifications != 1 {
		t.Fatalf("normal result was sent in alerts-only mode: %d notifications", notifications)
	}
	if err := store.SetNotifyAll(true); err != nil {
		t.Fatal(err)
	}
	runner.notifyResult(Result{TargetName: "Normal Group", Benchmark: "pelican"}, response)
	if notifications != 2 {
		t.Fatalf("normal result was not sent in notify-all mode: %d notifications", notifications)
	}
	if notifyAll, ok := store.AdminState(nil)["notify_all"].(bool); !ok || !notifyAll {
		t.Fatal("notify-all mode was not exposed to the admin state")
	}
}

func TestRunnerArchivesSuccessfulPelicanResult(t *testing.T) {
	store := testStore(t)
	if err := store.SetBaseURL("https://gateway.example/v1"); err != nil {
		t.Fatal(err)
	}
	target, err := store.AddTarget(TargetInput{
		Name: "Group A", Benchmark: "pelican", Model: "gpt-6-astra",
		ReasoningEffort: "low", IntervalMinutes: 120, RetainCount: 2,
		Enabled: true, APIKey: "sk-test-only",
	})
	if err != nil {
		t.Fatal(err)
	}
	var submitted map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &submitted)
			_, _ = io.WriteString(w, `{"id":"job_1","status":"running","phase":"generating"}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"job_1","benchmark":"pelican","status":"succeeded","phase":"complete","model":"gpt-6-astra","reasoning_effort":"low","result":{"html":"<!doctype html><title>safe artifact</title>","duration_ms":1234,"input_tokens":10,"output_tokens":20},"assessment":{"quality":"normal","label":"正常","reason":"分类结果为正常"}}`)
	}))
	defer server.Close()
	runner := NewRunner(store, server.URL)
	runner.pollInterval = time.Millisecond
	if err := runner.run(t.Context(), target.ID, true); err != nil {
		t.Fatal(err)
	}
	if submitted["base_url"] != "https://gateway.example/v1" || submitted["api_key"] != "sk-test-only" {
		t.Fatal("runner did not send decrypted server-side credentials")
	}
	result, ok := store.Result(store.state.Results[0].ID)
	if !ok || result.Quality != "normal" || result.ArtifactFile == "" {
		t.Fatalf("unexpected stored result: %#v", result)
	}
	artifact, err := store.Artifact(result)
	if err != nil || !strings.Contains(string(artifact), "safe artifact") {
		t.Fatalf("artifact was not archived: %v", err)
	}
	manual, err := store.AddTarget(TargetInput{Name: "codex-不降智", Benchmark: "pelican", Model: "gpt-6.1-sol", ReasoningEffort: "low", IntervalMinutes: 10, RetainCount: 2, Enabled: true, APIKey: "test-key"})
	require.NoError(t, err)
	require.NoError(t, runner.run(t.Context(), manual.ID, false))
	internal := store.state.Results[0]
	_, published := store.PublicResult(internal.ID)
	assert.False(t, published, "manual run must stay internal even when invoked on a public cron slot")
	_, exists := store.Result(internal.ID)
	assert.True(t, exists)
	recheck, err := runner.runDetection(t.Context(), manual.ID, detectionOptions{})
	require.NoError(t, err)
	_, published = store.PublicResult(recheck.ID)
	assert.False(t, published, "migration recheck must stay internal")
}

func TestAuthRequiresValidSessionAndCSRF(t *testing.T) {
	adminToken := "test-admin-token-with-high-entropy-placeholder"
	hash := sha256.Sum256([]byte(adminToken))
	auth, err := NewAuth(hex.EncodeToString(hash[:]), bytes.Repeat([]byte{0x31}, 32), "https://monitor.example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	claims, err := auth.issueSession(recorder)
	if err != nil {
		t.Fatal(err)
	}
	cookie := recorder.Result().Cookies()[0]
	called := false
	handler := auth.requireSession(func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(http.StatusNoContent) })

	request := httptest.NewRequest(http.MethodPost, "https://monitor.example.com/api/admin/settings", strings.NewReader(`{}`))
	request.AddCookie(cookie)
	request.Header.Set("Origin", "https://monitor.example.com")
	request.Header.Set("X-CSRF-Token", claims.CSRF)
	handler(httptest.NewRecorder(), request)
	if !called {
		t.Fatal("valid authenticated request was rejected")
	}

	called = false
	request = httptest.NewRequest(http.MethodPost, "https://monitor.example.com/api/admin/settings", strings.NewReader(`{}`))
	request.AddCookie(cookie)
	request.Header.Set("Origin", "https://monitor.example.com")
	rejected := httptest.NewRecorder()
	handler(rejected, request)
	if called || rejected.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token was not rejected: %d", rejected.Code)
	}
}

func TestPublicCadenceKeepsCardsAndArtifactsAcrossInternalChecks(t *testing.T) {
	for _, name := range []string{"codex-满血不降智", "codex-不降智"} {
		t.Run(name, func(t *testing.T) {
			store := testStore(t)
			target, err := store.AddTarget(TargetInput{Name: name, Benchmark: "pelican", Model: "gpt-6.1-sol", ReasoningEffort: "low", CronExpression: "*/10 8-19 * * *; 0 20 * * *", IntervalMinutes: 10, RetainCount: 2, Enabled: true, APIKey: "test-key"})
			require.NoError(t, err)
			at := func(hour, minute int) time.Time {
				return time.Date(2026, 12, 9, hour, minute, 30, 0, time.FixedZone("Asia/Shanghai", 8*3600))
			}
			for _, row := range []struct {
				id           string
				hour, minute int
				quality      string
			}{
				{"result_legacy_public", 8, 0, "normal"},
				{"public_after_retry", 10, 10, "degraded"},
				{"internal_a", 10, 10, "normal"},
				{"internal_b", 10, 20, "degraded"},
				{"internal_c", 10, 30, "normal"},
				{"internal_manual_on_public_slot", 16, 0, "degraded"},
			} {
				require.NoError(t, store.AddResult(Result{ID: row.id, TargetID: target.ID, TargetName: name, Status: "succeeded", Quality: row.quality, StartedAt: at(row.hour, row.minute), FinishedAt: at(row.hour, row.minute).Add(time.Minute)}, "<html>artifact</html>"))
			}
			pub := store.PublicState(map[string]bool{target.ID: true})
			results := pub["results"].([]Result)
			require.Len(t, results, 2)
			assert.Equal(t, "public_after_retry", results[0].ID)
			assert.Equal(t, "degraded", results[0].Quality, "publication must not depend on quality")
			assert.Len(t, store.state.Results, 4, "public and internal records have separate retention budgets")
			assert.Len(t, pub["history"].([]HistoryEntry), 2, "internal checks cannot evict public timeline")
			for _, id := range []string{"result_legacy_public", "public_after_retry"} {
				r, ok := store.PublicResult(id)
				require.True(t, ok)
				html, err := store.Artifact(r)
				require.NoError(t, err)
				assert.Contains(t, string(html), "artifact")
			}
			for _, id := range []string{"internal_c", "internal_manual_on_public_slot"} {
				_, ok := store.PublicResult(id)
				assert.False(t, ok)
				_, ok = store.Result(id)
				assert.True(t, ok, "internal audit remains available")
				for _, handler := range []http.HandlerFunc{(&App{store: store}).publicResult, (&App{store: store}).publicArtifact} {
					req := httptest.NewRequest("GET", "/", nil)
					req.SetPathValue("id", id)
					rec := httptest.NewRecorder()
					handler(rec, req)
					assert.Equal(t, 404, rec.Code)
				}
			}
			_, err = os.Stat(store.artifactDir + "/internal_a.html")
			assert.ErrorIs(t, err, os.ErrNotExist)
			require.NoError(t, store.ScheduleNext(target.ID, at(18, 10)))
			pub = store.PublicState(map[string]bool{target.ID: true})
			view := pub["targets"].([]map[string]any)[0]
			assert.Equal(t, 120, view["interval_minutes"])
			assert.Equal(t, publicMonitorCron, view["cron_expression"])
			assert.Equal(t, false, view["running"], "internal checks must not flash a public running indicator")
			next := view["next_run_at"].(time.Time)
			local := next.In(time.FixedZone("Asia/Shanghai", 8*3600))
			assert.Equal(t, 0, local.Minute())
			assert.Equal(t, 0, local.Hour()%2)
			admin := store.AdminState(nil)["targets"].([]map[string]any)[0]
			assert.Equal(t, 10, admin["interval_minutes"])
			assert.Equal(t, "*/10 8-19 * * *; 0 20 * * *", admin["cron_expression"])
			reopened, err := NewStore(store.dataDir, store.key)
			require.NoError(t, err)
			assert.Len(t, reopened.PublicState(nil)["results"].([]Result), 2)
			require.NoError(t, reopened.AddResult(Result{ID: "public_failed", TargetID: target.ID, TargetName: name, Status: "failed", StartedAt: at(18, 0), FinishedAt: at(18, 5)}, ""))
			results = reopened.PublicState(nil)["results"].([]Result)
			require.Len(t, results, 2)
			assert.Equal(t, "failed", results[0].Status)
			_, err = os.Stat(store.artifactDir + "/result_legacy_public.html")
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestLegacyPublicHistoryHidesExtraChecksAfterRestart(t *testing.T) {
	store := testStore(t)
	at := func(hour, minute int) time.Time {
		return time.Date(2026, 12, 9, hour, minute, 30, 0, time.FixedZone("Asia/Shanghai", 8*3600))
	}
	store.state.Targets = []Target{{ID: "protected", Name: "codex-不降智", Enabled: true, CronExpression: "*/10 * * * *"}, {ID: "other", Name: "codex-特惠", Enabled: true, CronExpression: defaultDetectionCron}}
	for _, row := range []struct {
		id, target, name string
		hour, minute     int
	}{
		{"result_public", "protected", "codex-不降智", 18, 0},
		{"result_extra", "protected", "codex-不降智", 18, 11},
		{"result_recheck", "protected", "codex-不降智", 20, 0},
		{"result_other_manual", "other", "codex-特惠", 18, 13},
	} {
		r := Result{ID: row.id, TargetID: row.target, TargetName: row.name, StartedAt: at(row.hour, row.minute), FinishedAt: at(row.hour, row.minute).Add(2 * time.Minute), DurationMS: 120000}
		store.state.Results = append(store.state.Results, r)
		store.state.History = append(store.state.History, historyEntry(r))
	}
	store.state.Remediations = []RemediationEvent{{ResultID: "source", RecheckID: "result_recheck", State: "completed"}}
	store.state.History = append(store.state.History, HistoryEntry{ID: "pruned_public_detail", TargetID: "protected", TargetName: "codex-不降智", FinishedAt: at(16, 2), DurationMS: 120000})
	require.NoError(t, store.persistLocked())
	reopened, err := NewStore(store.dataDir, store.key)
	require.NoError(t, err)
	public := reopened.PublicState(nil)
	assert.Len(t, public["results"].([]Result), 2)
	assert.Len(t, public["history"].([]HistoryEntry), 3)
	_, ok := reopened.Result("result_extra")
	assert.True(t, ok, "existing private results must not be deleted")
	_, ok = reopened.PublicResult("result_extra")
	assert.False(t, ok)
	_, ok = reopened.PublicResult("result_recheck")
	assert.False(t, ok)
	before, err := os.ReadFile(store.statePath)
	require.NoError(t, err)
	_, err = NewStore(store.dataDir, store.key)
	require.NoError(t, err)
	after, err := os.ReadFile(store.statePath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "history normalization must be idempotent")
}

// Decode the actual Bark JSON contract rather than reconstructing URL payloads.
func readBarkMessage(t *testing.T, r *http.Request) map[string]string {
	t.Helper()
	assert.Equal(t, http.MethodPost, r.Method)
	assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
	var message map[string]string
	require.NoError(t, json.NewDecoder(r.Body).Decode(&message))
	assert.Equal(t, "降智检测", message["group"])
	assert.Equal(t, "1", message["isArchive"])
	return message
}

func TestBarkJSONPreservesPlusAndLongAccountList(t *testing.T) {
	store := testStore(t)
	body := strings.Repeat("member+tag@example.invalid #42：已恢复原组\n", 30)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/prefix/device", r.URL.Path)
		message := readBarkMessage(t, r)
		assert.Equal(t, strings.TrimSpace(body)+"\n[敏感信息已隐藏]", message["body"])
		assert.NotContains(t, r.RequestURI, "member")
		_, _ = io.WriteString(w, `{"code":200}`)
	}))
	defer server.Close()
	require.NoError(t, store.SetBarkURL(server.URL+"/prefix/device"))
	runner := NewRunner(store, server.URL)
	runner.client = server.Client()
	require.NoError(t, runner.notify("账号处理", body+"https://private.example.invalid/secret"))
}
