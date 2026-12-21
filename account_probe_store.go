package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultProbeCron = "0 8-20 * * 1-5"

type ProbeAccountPolicy struct {
	LegacyRestore bool     `json:"legacy_restore"`
	ListGroup     int64    `json:"list_group"`
	DefaultGroup  int64    `json:"default_group"`
	Emails        []string `json:"emails"`
	AutoFree      bool     `json:"auto_free"`
	FreeGroup     int64    `json:"free_group"`
}

type ProbeConfig struct {
	Watchdog         *WatchdogConfig     `json:"watchdog,omitempty"`
	AccountPolicy    *ProbeAccountPolicy `json:"account_policy,omitempty"`
	Enabled          bool                `json:"enabled"`
	AutoMigrate      bool                `json:"auto_migrate"`
	TestDegraded     bool                `json:"test_degraded"`
	AutoRestore      bool                `json:"auto_restore"`
	RestorePasses    int                 `json:"restore_passes"`
	SourceGroups     []int64             `json:"source_groups"`
	DegradedGroup    int64               `json:"degraded_group"`
	Plans            []string            `json:"plans"` // empty means all plans, including unknown
	Cron             string              `json:"cron_expression"`
	Model            string              `json:"model"`
	Effort           string              `json:"reasoning_effort"`
	Concurrency      int                 `json:"concurrency"`
	RetainDays       int                 `json:"retain_days"`
	NotifyAll        bool                `json:"notify_all"`
	RecoveryURL      string              `json:"recovery_url,omitempty"`
	RecoveryUser     string              `json:"recovery_user,omitempty"`
	RecoveryPassword string              `json:"recovery_password,omitempty"`
	NextRunAt        time.Time           `json:"next_run_at"`
	LastSkippedAt    time.Time           `json:"last_skipped_at"`
}
type ProbeRound struct {
	ChecksFinishedAt time.Time      `json:"checks_finished_at"`
	ID               string         `json:"id"`
	StartedAt        time.Time      `json:"started_at"`
	FinishedAt       time.Time      `json:"finished_at"`
	State            string         `json:"state"`
	Message          string         `json:"message"`
	Model            string         `json:"model"`
	Benchmark        string         `json:"benchmark"`
	AccountIDs       []int64        `json:"account_ids,omitempty"`
	Counts           map[string]int `json:"counts"`
	Total            int            `json:"total"`
	Completed        int            `json:"completed"`
	Notification     string         `json:"notification"`
	Rechecks         []string       `json:"rechecks,omitempty"`
}
type ProbeRecord struct {
	credentialStarted time.Time // Local start of this round's credential check.

	CredentialCheck *ProbeCredentialCheck `json:"credential_check,omitempty"`
	AccountID       int64                 `json:"account_id"`
	Name            string                `json:"name"`
	PlanCheckedAt   time.Time             `json:"plan_checked_at,omitempty"`
	Notification    string                `json:"notification,omitempty"`
	Plan            string                `json:"plan"`
	Groups          []int64               `json:"groups"`
	Outcome         string                `json:"outcome"`
	Reason          string                `json:"reason,omitempty"`
	Attempts        []ProbeAttempt        `json:"attempts"`
	Action          string                `json:"action,omitempty"`
	ActionMessage   string                `json:"action_message,omitempty"`
	FinishedAt      time.Time             `json:"finished_at"`
}

// The latest owned movement is kept separately from expiring probe history.
// It takes precedence over the optional administrator email policy for legacy
// accounts. Manual changes and uncertain writes never acquire inferred provenance.
type ProbeMovement struct {
	RestoreNotBefore time.Time `json:"restore_not_before,omitempty"`
	EventID          string    `json:"event_id,omitempty"`
	AccountID        int64     `json:"account_id"`
	EvidenceID       string    `json:"evidence_id"`
	Provenance       string    `json:"provenance,omitempty"`
	Before           []int64   `json:"before"`
	After            []int64   `json:"after"`
	State            string    `json:"state"`
	DegradedGroup    int64     `json:"degraded_group"`
	UpdatedAt        time.Time `json:"updated_at"`
}
type ProbeStore struct {
	mu     sync.Mutex
	base   *Store
	dir    string
	config ProbeConfig
}

var probePlanPattern = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)
var roundIDPattern = regexp.MustCompile(`^round_[a-f0-9]+$`)

func defaultProbeConfig() ProbeConfig {
	return ProbeConfig{TestDegraded: true, RestorePasses: 2, Plans: []string{"business"}, Cron: defaultProbeCron, Model: "gpt-6.1-sol", Effort: "high", Concurrency: 10, RetainDays: 7, SourceGroups: []int64{}}
}
func newProbeStore(s *Store) (*ProbeStore, error) {
	p := &ProbeStore{base: s, dir: filepath.Join(s.dataDir, "account-probes"), config: defaultProbeConfig()}
	for _, dir := range []string{p.dir, filepath.Join(p.dir, "rounds"), filepath.Join(p.dir, "movements")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	if err := p.read("config", &p.config); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Never replay half-finished model requests or external mutations on restart.
	rounds, err := p.rounds()
	if err != nil {
		return nil, err
	}
	for _, round := range rounds {
		if round.State == "running" {
			round.State = "interrupted"
			round.Message = "服务重启，本轮中断，未完成请求不重放"
			round.FinishedAt = time.Now().UTC()
			if err := p.write("rounds/"+round.ID+"/summary", round); err != nil {
				return nil, err
			}
		}
	}
	return p, nil
}
func (p *ProbeStore) read(name string, out any) error {
	raw, err := os.ReadFile(filepath.Join(p.dir, name+".enc"))
	if err != nil {
		return err
	}
	plain, err := p.base.open("account-probes:"+name, string(raw))
	if err != nil {
		return errors.New("账号检测数据无法解密")
	}
	if json.Unmarshal([]byte(plain), out) != nil {
		return errors.New("账号检测数据无效")
	}
	return nil
}
func (p *ProbeStore) write(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	sealed, err := p.base.seal("account-probes:"+name, string(raw))
	if err != nil {
		return err
	}
	path := filepath.Join(p.dir, name+".enc")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".probe-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(sealed); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (p *ProbeStore) Config() ProbeConfig {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.config
	w := c.watchdog()
	c.Watchdog = &w
	c.SourceGroups = slices.Clone(c.SourceGroups)
	c.Plans = slices.Clone(c.Plans)
	if c.AccountPolicy != nil {
		policy := *c.AccountPolicy
		policy.Emails = slices.Clone(policy.Emails)
		c.AccountPolicy = &policy
	}
	return c
}
func (p *ProbeStore) setConfig(input ProbeConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if input.Watchdog == nil {
		input.Watchdog = p.config.Watchdog
	}
	w := input.watchdog()
	if err := w.validate(); err != nil {
		return err
	}
	input.Watchdog = &w
	if input.AccountPolicy == nil {
		input.AccountPolicy = p.config.AccountPolicy
	}
	if input.AccountPolicy != nil {
		policy := *input.AccountPolicy
		policy.Emails = slices.Clone(policy.Emails)
		if len(policy.Emails) > 5000 {
			return errors.New("历史归属清单最多 5000 个邮箱")
		}
		for i, email := range policy.Emails {
			email = strings.ToLower(strings.TrimSpace(email))
			address, err := mail.ParseAddress(email)
			if err != nil || address.Address != email || len(email) > 254 {
				return errors.New("历史归属清单包含无效邮箱")
			}
			policy.Emails[i] = email
		}
		slices.Sort(policy.Emails)
		policy.Emails = slices.Compact(policy.Emails)
		if policy.LegacyRestore && (policy.ListGroup <= 0 || policy.DefaultGroup <= 0 || policy.ListGroup == policy.DefaultGroup || !slices.Contains(input.SourceGroups, policy.ListGroup) || !slices.Contains(input.SourceGroups, policy.DefaultGroup)) {
			return errors.New("历史恢复目标必须是两个不同的来源分组")
		}
		if policy.AutoFree && (policy.FreeGroup <= 0 || policy.FreeGroup == input.DegradedGroup || slices.Contains(input.SourceGroups, policy.FreeGroup) || policy.FreeGroup == policy.ListGroup || policy.FreeGroup == policy.DefaultGroup) {
			return errors.New("Free 目标必须独立于来源组和降智组")
		}
		input.AccountPolicy = &policy
	}
	input.RecoveryURL = firstNonEmpty(strings.TrimSpace(input.RecoveryURL), p.config.RecoveryURL)
	input.RecoveryUser = firstNonEmpty(strings.TrimSpace(input.RecoveryUser), p.config.RecoveryUser)
	input.RecoveryPassword = firstNonEmpty(input.RecoveryPassword, p.config.RecoveryPassword)
	if input.RecoveryURL != "" {
		normalized, err := validateAdminURL(input.RecoveryURL)
		if err != nil {
			return err
		}
		input.RecoveryURL = normalized
	}
	if len(input.RecoveryUser) > 254 || len(input.RecoveryPassword) > 4096 {
		return errors.New("恢复服务凭据过长")
	}
	if input.Concurrency < 1 || input.Concurrency > 20 || input.RestorePasses < 1 || input.RestorePasses > 3 || input.RetainDays < 1 || input.RetainDays > 30 {
		return errors.New("并发 1–20，恢复通过次数 1–3，保留 1–30 天")
	}
	if !probeModelPattern.MatchString(input.Model) || !slices.Contains([]string{"low", "medium", "high", "xhigh"}, input.Effort) {
		return errors.New("模型或推理强度无效")
	}
	cron, err := normalizeCronExpression(input.Cron, 0)
	if err != nil {
		return err
	}
	input.Cron = cron
	if len(input.SourceGroups) > 30 || len(input.Plans) > 20 {
		return errors.New("分组或套餐选择过多")
	}
	slices.Sort(input.SourceGroups)
	input.SourceGroups = slices.Compact(input.SourceGroups)
	for _, id := range input.SourceGroups {
		if id <= 0 || id == input.DegradedGroup {
			return errors.New("来源组无效或包含降智目标组")
		}
	}
	for i, plan := range input.Plans {
		input.Plans[i] = strings.ToLower(strings.TrimSpace(plan))
		if !probePlanPattern.MatchString(input.Plans[i]) {
			return errors.New("套餐名称无效")
		}
	}
	if input.AutoRestore && !input.TestDegraded {
		return errors.New("自动恢复需开启降智组检测")
	}
	if (input.Enabled || w.Enabled) && (len(input.SourceGroups) == 0 || input.DegradedGroup <= 0 || input.RecoveryURL == "" || input.RecoveryUser == "" || input.RecoveryPassword == "") {
		return errors.New("启用前请选择来源/降智分组并配置恢复服务，以跳过恢复中的账号")
	}
	input.NextRunAt = p.config.NextRunAt
	input.LastSkippedAt = p.config.LastSkippedAt
	if input.Cron != p.config.Cron || input.Enabled != p.config.Enabled || input.NextRunAt.IsZero() {
		input.NextRunAt, err = nextCronRun(input.Cron, time.Now().UTC())
		if err != nil {
			return err
		}
	}
	if err = p.write("config", input); err != nil {
		return err
	}
	p.config = input
	return nil
}
func (p *ProbeStore) claim(now time.Time, busy bool) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.config.Enabled || p.config.NextRunAt.After(now) {
		return false, nil
	}
	c := p.config
	var err error
	c.NextRunAt, err = nextCronRun(c.Cron, now)
	if err != nil {
		return false, err
	}
	if busy || now.Sub(p.config.NextRunAt) > time.Minute {
		c.LastSkippedAt = now
		busy = true
	}
	if err = p.write("config", c); err != nil {
		return false, err
	}
	p.config = c
	return !busy, nil
}
func (p *ProbeStore) rounds() ([]ProbeRound, error) {
	entries, err := os.ReadDir(filepath.Join(p.dir, "rounds"))
	if err != nil {
		return nil, err
	}
	out := []ProbeRound{}
	for _, entry := range entries {
		if !entry.IsDir() || !roundIDPattern.MatchString(entry.Name()) {
			continue
		}
		var r ProbeRound
		if err = p.read("rounds/"+entry.Name()+"/summary", &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b ProbeRound) int { return b.StartedAt.Compare(a.StartedAt) })
	return out, nil
}
func (p *ProbeStore) cleanup(days int) error {
	rounds, err := p.rounds()
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	for _, r := range rounds {
		if r.FinishedAt.IsZero() || r.FinishedAt.After(cutoff) || r.State == "running" || r.Notification == "pending" {
			continue
		}
		blocked := false
		for _, id := range r.AccountIDs {
			var m ProbeMovement
			err := p.read(fmt.Sprintf("movements/%d", id), &m)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err == nil && (m.State == "migrating" || m.State == "uncertain" || m.State == "restoring") {
				blocked = true
				break
			}
		}
		if !blocked {
			if err := os.RemoveAll(filepath.Join(p.dir, "rounds", r.ID)); err != nil {
				return err
			}
		}
	}
	return nil
}
