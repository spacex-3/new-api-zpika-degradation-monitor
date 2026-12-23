package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Streaming policy blocks can be HTTP 200 and excluded from upstream health.
// Only request-level events classified by Sub2API are evidence of a block.
type policyEvent struct {
	ID        int64     `json:"id"`
	GroupID   int64     `json:"group_id"`
	CreatedAt time.Time `json:"created_at"`
	Type      string    `json:"type"`
	Phase     string    `json:"phase"`
	Model     string    `json:"model"`
	Stream    bool      `json:"stream"`
	RequestID string    `json:"request_id"`
}

type policyCandidate struct {
	ID          int64  `json:"id"`
	UserID      int64  `json:"user_id"`
	Username    string `json:"username"`
	Channel     int64  `json:"channel"`
	ChannelName string `json:"channel_name"`
	Type        int    `json:"type"`
	CreatedAt   int64  `json:"created_at"`
	Model       string `json:"model_name"`
	Stream      bool   `json:"is_stream"`
	UpstreamID  string `json:"upstream_request_id"`
}

var policyChannelName = regexp.MustCompile(`^[\p{L}\p{N}._+ -]{1,64}$`)
var policyLabel = regexp.MustCompile(`^[\p{L}\p{N}._+@-]{1,48}$`)

func (c *remediationClient) policyCustomer(ctx context.Context, e policyEvent, channel int64) string {
	if c.config.NewURL == "" || c.config.NewToken == "" || c.config.NewUserID <= 0 {
		return "NewAPI 未配置"
	}
	ts := e.CreatedAt.Unix()
	q := url.Values{
		"start_timestamp": {strconv.FormatInt(ts-2, 10)}, "end_timestamp": {strconv.FormatInt(ts+2, 10)},
		"p": {"1"}, "page_size": {"100"},
	}
	if channel > 0 {
		q.Set("channel", strconv.FormatInt(channel, 10))
	}
	var data struct {
		Items []policyCandidate `json:"items"`
		Total *int              `json:"total"`
	}
	if err := c.request(ctx, false, http.MethodGet, "/api/log/?"+q.Encode(), nil, &data); err != nil {
		return "NewAPI 查询失败"
	}
	if data.Total == nil || data.Items == nil || *data.Total != len(data.Items) || len(data.Items) >= 100 {
		return "日志不完整，客户未确认"
	}
	var exact, timed []policyCandidate
	for _, row := range data.Items {
		if (row.Type != 2 && row.Type != 5) || row.CreatedAt < ts-2 || row.CreatedAt > ts+2 || (channel > 0 && row.Channel != channel) {
			continue
		}
		if row.UpstreamID != "" {
			if row.UpstreamID == e.RequestID {
				exact = append(exact, row)
			}
			continue
		}
		if channel > 0 && e.Model != "" && row.Model == e.Model && row.Stream == e.Stream {
			timed = append(timed, row)
		}
	}
	candidates, method := timed, "时间匹配"
	if len(exact) > 0 {
		candidates, method = exact, "请求 ID 匹配"
	}
	if len(candidates) > 1 {
		return "多条候选，客户未确认"
	}
	if len(candidates) == 0 || candidates[0].UserID <= 0 || candidates[0].ID <= 0 {
		return "客户未匹配"
	}
	hit := candidates[0]
	// This text goes only to the administrator's Bark destination. NewAPI
	// usernames may be email addresses, including aliases with a plus sign.
	customer := fmt.Sprintf("#%d", hit.UserID)
	if policyLabel.MatchString(hit.Username) && !strings.Contains(hit.Username, c.config.NewToken) {
		customer = fmt.Sprintf("%s（#%d）", hit.Username, hit.UserID)
	}
	lines := []string{"客户：" + customer}
	if hit.Channel > 0 {
		route := fmt.Sprintf("渠道：#%d", hit.Channel)
		if policyChannelName.MatchString(hit.ChannelName) && !strings.Contains(hit.ChannelName, c.config.NewToken) {
			route += " " + hit.ChannelName
		}
		lines = append(lines, route)
	}
	lines = append(lines, fmt.Sprintf("日志：#%d · %s", hit.ID, method))
	return strings.Join(lines, "\n")
}

func (p *AccountProber) pollCyberPolicy(ctx context.Context, c *remediationClient, groups []subGroup, w WatchdogConfig, now time.Time) error {
	// Allow the matching NewAPI stream log to settle before querying it.
	end := now.Add(-5 * time.Second)
	start := end.Add(-time.Duration(w.WindowMinutes) * time.Minute)
	sent := map[int64]time.Time{}
	if err := p.store.read("cyber-policy", &sent); sent == nil || (err != nil && !errors.Is(err, os.ErrNotExist)) {
		return errors.New("cyber_policy 去重记录读取失败")
	}
	for id, at := range sent {
		if at.Before(start) {
			delete(sent, id)
		}
	}
	channels := map[int64]int64{}
	for _, g := range groups {
		switch strings.ReplaceAll(g.Name, " ", "") {
		case "team":
			channels[g.ID] = 23
		case "0刀team":
			channels[g.ID] = 143
		}
	}
	q := url.Values{
		"view": {"all"}, "platform": {"openai"}, "category": {"cyber"},
		"start_time": {start.Format(time.RFC3339Nano)}, "end_time": {end.Format(time.RFC3339Nano)},
		"page_size": {"500"}, "sort_by": {"created_at"}, "sort_order": {"asc"},
	}
	expected := -1
	for page := 1; page <= 10; page++ {
		q.Set("page", strconv.Itoa(page))
		var data struct {
			Items []policyEvent `json:"items"`
			Total *int          `json:"total"`
		}
		if err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/ops/request-errors?"+q.Encode(), nil, &data); err != nil {
			return fmt.Errorf("cyber_policy 查询失败：%w", err)
		}
		if data.Total == nil || data.Items == nil || (expected >= 0 && expected != *data.Total) || len(data.Items) != min(500, *data.Total-(page-1)*500) {
			return errors.New("cyber_policy 日志分页无效")
		}
		expected = *data.Total
		lines := []string{}
		for _, e := range data.Items {
			if e.ID <= 0 || e.Type != "cyber_policy" || e.Phase != "request" || e.CreatedAt.Before(start) || !e.CreatedAt.Before(end) || !sent[e.ID].IsZero() {
				continue
			}
			model := e.Model
			if !policyLabel.MatchString(model) {
				model = "未知模型"
			}
			customer := c.policyCustomer(ctx, e, channels[e.GroupID])
			at := e.CreatedAt.In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("01-02 15:04:05")
			lines = append(lines, fmt.Sprintf("%s %s · Sub #%d\n%s", at, model, e.ID, customer))
			sent[e.ID] = e.CreatedAt
			if len(lines) == 8 {
				if err := p.sendPolicyAlerts(ctx, lines, sent); err != nil {
					return err
				}
				lines = nil
			}
		}
		if len(lines) > 0 {
			if err := p.sendPolicyAlerts(ctx, lines, sent); err != nil {
				return err
			}
		}
		if page*500 >= *data.Total {
			return nil
		}
	}
	return errors.New("cyber_policy 日志超过扫描上限")
}

func (p *AccountProber) sendPolicyAlerts(ctx context.Context, lines []string, sent map[int64]time.Time) error {
	title := fmt.Sprintf("cyber_policy 拦截 · %d 次", len(lines))
	if err := p.runner.notifyContext(ctx, title, strings.Join(lines, "\n\n")); err != nil {
		return errors.New("cyber_policy 通知发送失败，窗口内下轮重试")
	}
	if p.store.write("cyber-policy", sent) != nil {
		return errors.New("cyber_policy 去重记录保存失败")
	}
	return nil
}
