package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Each operation has its own encrypted journal, independent of expiring rounds.
// Pending/uncertain writes remain visible; an image restart never replays them.
type ProbeChange struct {
	ID          string    `json:"id"`
	AccountID   int64     `json:"account_id"`
	Name        string    `json:"name"`
	EvidenceID  string    `json:"evidence_id"`
	Before      []int64   `json:"before"`
	After       []int64   `json:"after"`
	BeforeNames string    `json:"before_names"`
	AfterNames  string    `json:"after_names"`
	Reason      string    `json:"reason"`
	State       string    `json:"state"`
	At          time.Time `json:"at"`
}

func probeGroupNames(ids []int64, groups []subGroup) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		label := fmt.Sprintf("#%d", id)
		for _, g := range groups {
			if g.ID == id {
				label = fmt.Sprintf("%s(#%d)", g.Name, id)
				break
			}
		}
		names = append(names, label)
	}
	return strings.Join(names, "; ")
}
func (p *ProbeStore) beginChange(accountID int64, name, evidence, reason string, before, after []int64, groups []subGroup) (string, error) {
	id, err := randomID("change_")
	if err != nil {
		return "", err
	}
	event := ProbeChange{ID: id, AccountID: accountID, Name: safeAccountName(name), EvidenceID: evidence, Before: slices.Clone(before), After: slices.Clone(after), BeforeNames: probeGroupNames(before, groups), AfterNames: probeGroupNames(after, groups), Reason: reason, State: "pending", At: time.Now().UTC()}
	if err = p.write("changes/"+id, event); err != nil {
		return "", err
	}
	return id, nil
}
func (p *ProbeStore) finishChange(id, state string) error {
	if id == "" {
		return nil
	} // Legacy movement predating operation journals.
	var event ProbeChange
	if err := p.read("changes/"+id, &event); err != nil {
		return err
	}
	event.State = state
	event.At = time.Now().UTC()
	return p.write("changes/"+id, event)
}
func (p *ProbeStore) changes() ([]ProbeChange, error) {
	out := []ProbeChange{}
	seen := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join(p.dir, "changes"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".enc") {
			continue
		}
		var event ProbeChange
		if err = p.read("changes/"+strings.TrimSuffix(entry.Name(), ".enc"), &event); err != nil {
			return nil, err
		}
		out = append(out, event)
		seen[fmt.Sprintf("%d:%s", event.AccountID, event.EvidenceID)] = true
	}
	// Older binaries kept only the latest owned movement. Export it honestly as
	// a historical snapshot; never invent overwritten earlier changes.
	entries, err = os.ReadDir(filepath.Join(p.dir, "movements"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".enc") {
			continue
		}
		var m ProbeMovement
		if err = p.read("movements/"+strings.TrimSuffix(entry.Name(), ".enc"), &m); err != nil {
			return nil, err
		}
		if seen[fmt.Sprintf("%d:%s", m.AccountID, m.EvidenceID)] {
			continue
		}
		before, after := m.Before, m.After
		if m.State == "restored" || m.State == "restoring" {
			before, after = after, before
		}
		event := ProbeChange{ID: "legacy_" + strconv.FormatInt(m.AccountID, 10), AccountID: m.AccountID, EvidenceID: m.EvidenceID, Before: before, After: after, BeforeNames: probeGroupNames(before, nil), AfterNames: probeGroupNames(after, nil), Reason: "历史最新迁移快照（更早变动可能未保留）", State: m.State, At: m.UpdatedAt}
		if roundIDPattern.MatchString(m.EvidenceID) {
			var rec ProbeRecord
			if p.read(fmt.Sprintf("rounds/%s/%d", m.EvidenceID, m.AccountID), &rec) == nil {
				event.Name = rec.Name
				if rec.ActionMessage != "" {
					event.Reason += "；" + rec.ActionMessage
				}
			}
		}
		out = append(out, event)
	}
	slices.SortFunc(out, func(a, b ProbeChange) int { return b.At.Compare(a.At) })
	return out, nil
}
func csvSafe(value string) string {
	value = strings.ReplaceAll(value, "\x00", "")
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" && strings.ContainsAny(trimmed[:1], "=+-@") {
		return "'" + value
	}
	return value
}
func (a *App) exportProbeChanges(w http.ResponseWriter, r *http.Request) {
	// Serialize with account writes so export never mixes a half-updated journal.
	a.runner.remediationMu.Lock()
	events, err := a.runner.probes.store.changes()
	a.runner.remediationMu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "分组变动记录读取失败"})
		return
	}
	var body bytes.Buffer
	body.WriteString("\xef\xbb\xbf")
	writer := csv.NewWriter(&body)
	_ = writer.Write([]string{"时间（北京时间）", "账号ID", "账号", "原分组", "目标分组", "变动原因", "结果", "检测记录"})
	labels := map[string]string{"pending": "待确认", "migrating": "待确认", "restoring": "待确认", "uncertain": "写入未确认", "moved": "已移至降智", "restored": "已恢复", "moved_free": "已移至Free"}
	for _, e := range events {
		state := labels[e.State]
		if state == "" {
			state = e.State
		}
		row := []string{e.At.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("2006-01-02 15:04:05"), strconv.FormatInt(e.AccountID, 10), e.Name, e.BeforeNames, e.AfterNames, e.Reason, state, e.EvidenceID}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		_ = writer.Write(row)
	}
	writer.Flush()
	if writer.Error() != nil {
		writeJSON(w, 500, map[string]any{"error": "CSV 生成失败"})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="account-group-changes.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body.Bytes())
}

func probeNeedsAlert(record ProbeRecord) bool {
	return record.Outcome == "overload" || record.Outcome == "unknown" || record.CredentialCheck != nil || slices.Contains([]string{"moved", "restored", "moved_free", "uncertain"}, record.Action)
}
func (p *AccountProber) sendProbeAlerts(roundID string, records []ProbeRecord, groups []subGroup, batch *recoveryBatch) error {
	if len(records) == 0 {
		return nil
	}
	slices.SortFunc(records, func(a, b ProbeRecord) int { return strings.Compare(a.Name, b.Name) })
	// Persist the delivery attempt before sending; a restart does not resend it.
	for i := range records {
		records[i].Notification = "pending"
		if err := p.store.write(fmt.Sprintf("rounds/%s/%d", roundID, records[i].AccountID), records[i]); err != nil {
			return err
		}
	}
	lines := []string{time.Now().In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("01-02 15:04")}
	tracked := make(map[int64]*recoveryItem)
	if len(batch.Items) > 0 {
		lines[0] = batch.summary()
		if batch.pending() {
			lines = append(lines, "待确认账号已交 401 恢复，检测结束后 15 分钟内反馈")
		}
		for i := range batch.Items {
			tracked[batch.Items[i].AccountID] = &batch.Items[i]
		}
	}
	cfg, err := p.runner.store.RemediationConfig()
	if err != nil {
		return err
	}
	policy := p.store.Config()
	for _, rec := range records {
		label := map[string]string{"confirmed_incorrect": "降智", "unknown": "请求失败", "mixed": "结果混合", "overload": "过载/流错误隔离"}[rec.Outcome]
		switch rec.Action {
		case "moved":
			label = "降智，已移组"
			if rec.Outcome == "overload" {
				label = "过载，已移组"
				if strings.Contains(rec.Reason, "具体错误码不可见") {
					label = "流错误，已移组"
				}
			}
		case "restored":
			label = "已恢复原组"
		case "moved_free":
			label = "已移至Free"
		case "uncertain":
			label = "移组待核对"
		case "skipped":
			label += "，未移组"
		}
		if rec.CredentialCheck != nil {
			label += "，" + rec.CredentialCheck.message()
		}
		name := safeAccountName(rec.Name)
		name = sanitizeFailureDetail(name, cfg.SubURL, cfg.SubPassword, cfg.SubAdminKey, cfg.NewToken, policy.RecoveryPassword)
		groupLabel := p.alertGroups(roundID, rec, groups)
		groupLabel = sanitizeFailureDetail(groupLabel, cfg.SubURL, cfg.SubPassword, cfg.SubAdminKey, cfg.NewToken, policy.RecoveryPassword)
		identity := fmt.Sprintf("【%s】%s #%d", groupLabel, name, rec.AccountID)
		if it := tracked[rec.AccountID]; it != nil {
			it.Label = identity
			label = it.displayResult()
		}
		lines = append(lines, identity+"："+label)
	}
	notifyErr := p.runner.notify(fmt.Sprintf("糖果检测 · %d 个账号", len(records)), strings.Join(lines, "\n"))
	state := "sent"
	if notifyErr != nil {
		state = "failed"
	}
	var saveErr error
	for i := range records {
		records[i].Notification = state
		if err := p.store.write(fmt.Sprintf("rounds/%s/%d", roundID, records[i].AccountID), records[i]); err != nil {
			saveErr = err
		}
	}
	if saveErr != nil {
		return saveErr
	}
	return notifyErr
}

// Use this round's recorded membership, not a later live account lookup.
func (p *AccountProber) alertGroups(roundID string, rec ProbeRecord, groups []subGroup) string {
	names := func(ids []int64) string {
		labels := make([]string, 0, len(ids))
		for _, id := range ids {
			label := fmt.Sprintf("#%d", id)
			for _, group := range groups {
				if group.ID == id && strings.TrimSpace(group.Name) != "" {
					label = safeAccountName(group.Name)
					break
				}
			}
			labels = append(labels, label)
		}
		if len(labels) == 0 {
			return "分组未知"
		}
		return strings.Join(labels, "、")
	}
	label := names(rec.Groups)
	if !slices.Contains([]string{"moved", "restored", "moved_free"}, rec.Action) {
		return label
	}
	var movement ProbeMovement
	if p.store.read(fmt.Sprintf("movements/%d", rec.AccountID), &movement) != nil || movement.AccountID != rec.AccountID || movement.EvidenceID != roundID || movement.State != rec.Action {
		return label
	}
	after := movement.After
	if rec.Action == "restored" {
		after = movement.Before
	}
	return label + " → " + names(after)
}
