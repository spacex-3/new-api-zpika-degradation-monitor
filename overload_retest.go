package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Only retain normalized hits for the current rolling window, never the detail payload.
type overloadDetailCache struct {
	origin  string
	created time.Time
	group   int64
	request string
	hits    []overloadLog
}

func (c *remediationClient) overloadAttempts(ctx context.Context, row overloadLog) ([]overloadLog, error) {
	var d struct {
		overloadLog
		Attempts json.RawMessage `json:"upstream_errors"`
	}
	if err := c.request(ctx, true, http.MethodGet, fmt.Sprintf("/api/v1/admin/ops/upstream-errors/%d", row.ID), nil, &d); err != nil {
		return nil, err
	}
	if d.ID != row.ID || d.GroupID != row.GroupID || d.RequestID != row.RequestID || !d.CreatedAt.Equal(row.CreatedAt) {
		return nil, errors.New("过载日志详情身份不符")
	}
	raw := d.Attempts
	if len(raw) > 0 && raw[0] == '"' {
		var encoded string
		if json.Unmarshal(raw, &encoded) != nil {
			return nil, errors.New("过载明细格式无效")
		}
		raw = []byte(encoded)
	}
	var attempts []struct {
		AccountID int64  `json:"account_id"`
		Platform  string `json:"platform"`
		At        int64  `json:"at_unix_ms"`
		Message   string `json:"message"`
		Detail    string `json:"detail"`
		Status    int    `json:"upstream_status_code"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &attempts) != nil {
		return nil, errors.New("过载明细解析失败")
	}
	hits := []overloadLog{}
	if row.UpstreamModel != "" {
		row.Model = row.UpstreamModel
	}
	if len(attempts) == 0 && row.AccountID > 0 && overloadWord.MatchString(row.Message) {
		row.Message = ""
		return []overloadLog{row}, nil
	}
	for _, a := range attempts {
		if a.AccountID <= 0 || (a.Platform != "" && a.Platform != "openai") || a.Status == 401 || a.Status == 403 || a.Status == 429 || !(overloadWord.MatchString(a.Message) || overloadWord.MatchString(a.Detail)) {
			continue
		}
		hit := row
		hit.AccountID = a.AccountID
		hit.Message = ""
		if a.At > 0 {
			hit.CreatedAt = time.UnixMilli(a.At).UTC()
		}
		hits = append(hits, hit)
	}
	return hits, nil
}

func alternateModel(model string) string {
	if strings.Contains(strings.ToLower(model), "6.1-sol") {
		return "gpt-6.2-sol"
	}
	return "gpt-6.1-sol"
}

var testHTTPCode = regexp.MustCompile(`(?i)^API returned ([0-9]{3})\b`)

func (c *remediationClient) testConnection(ctx context.Context, id int64, model string) string {
	body, _ := json.Marshal(map[string]string{"model_id": model, "mode": "default", "prompt": "hi"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/api/v1/admin/accounts/%d/test", c.config.SubURL, id), bytes.NewReader(body))
	if err != nil {
		return "error"
	}
	c.authorizeSub(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	client := *c.http
	client.Timeout = 25 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return "transport_error"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
		return "admin_error"
	}
	scanner := bufio.NewScanner(io.LimitReader(res.Body, 1<<20))
	for scanner.Scan() {
		data, ok := strings.CutPrefix(scanner.Text(), "data:")
		if !ok {
			continue
		}
		var event struct {
			Type, Error, Message, Model string
			Success                     bool
		}
		if json.Unmarshal([]byte(data), &event) != nil {
			return "incomplete"
		}
		switch event.Type {
		case "test_start":
			if event.Model != "" && !strings.EqualFold(event.Model, model) {
				return "model_mismatch"
			}
		case "test_complete":
			if event.Success {
				return "ok"
			}
			return "incomplete"
		case "error":
			msg := strings.TrimSpace(event.Error + " " + event.Message)
			if m := testHTTPCode.FindStringSubmatch(msg); m != nil {
				switch m[1] {
				case "401":
					return "auth"
				case "429":
					return "limited"
				case "503", "529":
				default:
					return "error"
				}
			}
			if overloadWord.MatchString(msg) {
				return "overload"
			}
			return "error"
		}
	}
	return "incomplete"
}

type overloadReview struct {
	At     time.Time `json:"at"`
	Model  string    `json:"model"`
	Result string    `json:"result"`
	Action string    `json:"action,omitempty"`
}

func (p *AccountProber) confirmOverloads(ctx context.Context, c *remediationClient, recovery *recoveryClient, cfg ProbeConfig, groups []subGroup, logs []overloadLog) ([]string, error) {
	restored := map[int64]time.Time{}
	latest := map[int64]overloadLog{}
	for _, row := range logs {
		id := row.AccountID
		if _, ok := restored[id]; !ok {
			var m ProbeMovement
			err := p.store.read(fmt.Sprintf("movements/%d", id), &m)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("原分组记录读取失败，停止复测")
			}
			restored[id] = time.Time{}
			if m.State == "restored" {
				restored[id] = m.UpdatedAt
			}
		}
		if row.CreatedAt.After(latest[id].CreatedAt) {
			latest[id] = row
		}
	}
	counts := overloadCounts(logs, restored)
	var ids []int64
	for id, n := range counts {
		if n > cfg.watchdog().Exceeds {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	lines := make([]string, len(ids))
	errs := make([]error, len(ids))
	var workers sync.WaitGroup
	slots := make(chan struct{}, 5)
	for i, id := range ids {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		workers.Go(func() {
			defer func() { <-slots }()
			lines[i], errs[i] = p.reviewOverload(ctx, c, recovery, cfg, groups, latest[id], counts[id])
		})
	}
	workers.Wait()
	lines = slices.DeleteFunc(lines, func(line string) bool { return line == "" })
	if ctx.Err() != nil {
		return lines, errors.New("过载复测超时，未执行的账号待下轮处理")
	}
	for _, err := range errs {
		if err != nil {
			return lines, err
		}
	}
	return lines, nil
}

func (p *AccountProber) reviewOverload(ctx context.Context, c *remediationClient, recovery *recoveryClient, cfg ProbeConfig, groups []subGroup, row overloadLog, count int) (string, error) {
	id := row.AccountID
	key := fmt.Sprintf("overload-reviews/%d", id)
	var review overloadReview
	if err := p.store.read(key, &review); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("过载复测记录读取失败")
	}
	if time.Since(review.At) < 30*time.Minute || !row.CreatedAt.After(review.At) {
		return "", nil
	}
	a, err := c.probeAccount(ctx, id)
	if err != nil {
		return "", err
	}
	if !slices.Contains(a.GroupIDs, row.GroupID) || slices.Contains(a.GroupIDs, cfg.DegradedGroup) ||
		probeScope(a, cfg) != "" || a.Status != "active" || !a.Schedulable ||
		(a.ExpiresAt != nil && *a.ExpiresAt <= time.Now().Unix()) ||
		(a.RateLimitResetAt != nil && a.RateLimitResetAt.After(time.Now())) {
		return "", nil
	}
	idle, err := recovery.idle(ctx, id)
	if !idle || err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", nil
	}
	review = overloadReview{At: time.Now().UTC(), Model: alternateModel(row.Model), Result: "pending"}
	// Reserve the cooldown before POST. Never replay an interrupted test.
	if p.store.write(key, review) != nil {
		return "", errors.New("复测记录保存失败，已跳过请求")
	}
	review.Result = c.testConnection(ctx, id, review.Model)
	label := ""
	switch review.Result {
	case "auth":
		check := recovery.checkCredentials(ctx, id, fmt.Sprintf("round_%x", review.At.UnixNano()), a.GroupIDs)
		review.Action = check.Status
		label = "复测 401，" + check.message()
	case "overload":
		reason := fmt.Sprintf("最近 %d 分钟累计 %d 次 overload，%s 复测确认过载", cfg.watchdog().WindowMinutes, count, review.Model)
		evidence := fmt.Sprintf("overload_%d_%d", review.At.UnixNano(), id)
		p.runner.remediationMu.Lock()
		var movement ProbeMovement
		readErr := p.store.read(fmt.Sprintf("movements/%d", id), &movement)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			err = errors.New("迁移审计读取失败")
		} else if movement.State == "restored" && !row.CreatedAt.After(movement.UpdatedAt) {
			review.Action = "stale"
		} else if fresh, readErr := c.probeAccount(ctx, id); readErr != nil {
			err = readErr
		} else if !sameGroupIDs(fresh.GroupIDs, a.GroupIDs) || fresh.Credentials != a.Credentials ||
			!fresh.Schedulable || probeScope(fresh, cfg) != "" || fresh.Status != "active" {
			review.Action = "account_changed"
		} else {
			// The test itself may refresh quota metadata and advance updated_at.
			var message string
			review.Action, message = p.moveWithReason(ctx, c, recovery, cfg, evidence, fresh, false, reason)
			switch review.Action {
			case "moved":
				label = fmt.Sprintf("%d 次 overload，已移至降智（%s 复测确认）", count, review.Model)
			case "uncertain":
				label = "复测过载，移组结果待核对"
			default:
				err = fmt.Errorf("账号 #%d 暂未迁组：%s", id, message)
			}
		}
		p.runner.remediationMu.Unlock()
	case "admin_error", "model_mismatch":
		err = fmt.Errorf("账号 #%d 连接测试接口或模型异常，未移组", id)
	}
	if p.store.write(key, review) != nil {
		return "", errors.New("复测结果保存失败，请核对迁移记录")
	}
	if label == "" {
		return "", err
	}
	return fmt.Sprintf("【%s】%s #%d：%s", probeGroupNames(a.GroupIDs, groups), safeAccountName(a.Name), id, label), err
}
