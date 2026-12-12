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
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Benchmark specification: ranxi2001/sub2api production 06958da715c205487703037cc40f4209892236b4.
// The question and accepted answer forms match the independently tested Sub2API probe contract.
const candyVersion = "ranxi-builtin-candy-06958da7-v1"
const candyPrompt = `在一个黑色的袋子里放有三种口味的糖果，每种糖果有两种不同的形状（圆形和五角星形，不同的形状靠手感可以分辨）。现已知不同口味的糖和不同形状的数量统计如下表。参赛者需要在活动前决定摸出的糖果数目，那么，最少取出多少个糖果才能保证手中同时拥有不同形状的苹果味和桃子味的糖？（同时手中有圆形苹果味匹配五角星桃子味糖果，或者有圆形桃子味匹配五角星苹果味糖果都满足要求）
苹果味 桃子味 西瓜味
圆形 7 9 8
五角星形 7 6 4

只输出最终整数，不要解释。`

var candyAnswer = regexp.MustCompile(`^(?:(?:(?:最终)?(?:答案|结果)(?:为|是)?[:：]?|(?:最少|至少)(?:需要)?(?:取出|抽取|摸出)?|(?:需要|取出|抽取|摸出))?(?:21|二十一)(?:个|颗|粒)?(?:糖果|糖)?(?:即可)?[。.!！]?|(?:(?:the)?answer(?:is|:)?|atleast)?21(?:candies)?[.!]?)$`)
var splitCandyNumber = regexp.MustCompile(`[0-9０-９][\s*_]+[0-9０-９]`)
var probeModelPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)

func candyCorrect(answer string) bool {
	if splitCandyNumber.MatchString(answer) {
		return false
	}
	normalized := strings.Map(func(c rune) rune {
		if unicode.IsSpace(c) || strings.ContainsRune("*_`\"'“”", c) {
			return -1
		}
		if c >= '０' && c <= '９' {
			return c - '０' + '0'
		}
		return unicode.ToLower(c)
	}, answer)
	return candyAnswer.MatchString(normalized)
}

type ProbeUsage struct {
	Input  *int64 `json:"input_tokens"`
	Output *int64 `json:"output_tokens"`
	Total  *int64 `json:"total_tokens"`
}
type ProbeAttempt struct {
	StartedAt      time.Time   `json:"started_at"`
	DurationMS     int64       `json:"duration_ms"`
	Answer         string      `json:"answer"`
	Grade          string      `json:"grade"`
	Complete       bool        `json:"complete"`
	Category       string      `json:"category,omitempty"`
	HTTPStatus     int         `json:"http_status,omitempty"`
	UpstreamStatus int         `json:"upstream_status,omitempty"`
	MappedModel    string      `json:"mapped_model,omitempty"`
	Usage          *ProbeUsage `json:"usage"`
}

func safeProbeCategory(category string) string {
	if category == "" {
		return ""
	}
	if slices.Contains([]string{"upstream_overload", "server_is_overloaded", "upstream_auth", "upstream_rate_limit", "upstream_error", "transport_error", "timeout", "cancelled", "error", "failed", "incomplete", "credential_expired", "credential_unavailable", "unsupported_account", "output_limit", "stream_limit", "parse_error"}, category) {
		return category
	}
	return "upstream_failure"
}

func (a ProbeAttempt) fatal() bool {
	return slices.Contains([]int{401, 403, 404}, a.HTTPStatus) || a.Category == "concurrency_unavailable" || a.Category == "identity_mismatch"
}
func (a ProbeAttempt) retryable() bool {
	if a.Complete || a.Answer != "" || a.fatal() || slices.Contains([]int{401, 403}, a.UpstreamStatus) {
		return false
	}
	return slices.Contains([]int{429, 500, 502, 503, 504}, a.UpstreamStatus) || slices.Contains([]int{429, 500, 502, 503, 504}, a.HTTPStatus) || (a.HTTPStatus == 200 && slices.Contains([]string{"error", "failed"}, a.Category))
}
func (c *remediationClient) probe(ctx context.Context, id int64, model, effort string) (result ProbeAttempt) {
	result = ProbeAttempt{StartedAt: time.Now().UTC(), Grade: "unknown", Category: "missing_completion"}
	defer func() { result.DurationMS = time.Since(result.StartedAt).Milliseconds() }()
	ctx, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	payload, _ := json.Marshal(map[string]string{"model_id": model, "prompt": candyPrompt, "reasoning_effort": effort})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.SubURL+"/api/v1/admin/accounts/"+strconv.FormatInt(id, 10)+"/quality-probe", bytes.NewReader(payload))
	if err != nil {
		result.Category = "request_invalid"
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	c.authorizeSub(req)
	client := *c.http
	client.Timeout = 150 * time.Second
	resp, err := client.Do(req)
	if err != nil {
		result.Category = "transport_error"
		return
	}
	defer resp.Body.Close()
	result.HTTPStatus = resp.StatusCode
	if resp.StatusCode != 200 {
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&problem)
		result.Category = "gateway_error"
		if resp.StatusCode == 409 {
			result.Category = "busy"
		}
		if resp.StatusCode == 503 && problem.Code == "concurrency_unavailable" {
			result.Category = problem.Code
		}
		return
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		result.Category = "invalid_content_type"
		return
	}
	reader := &io.LimitedReader{R: resp.Body, N: (2 << 20) + 1}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 512<<10)
	var frame strings.Builder
	var answer strings.Builder
	terminal := false
	consume := func() bool {
		if frame.Len() == 0 {
			return true
		}
		var event struct {
			Type           string      `json:"type"`
			AccountID      int64       `json:"account_id"`
			RequestedModel string      `json:"requested_model"`
			MappedModel    string      `json:"mapped_model"`
			Text           string      `json:"text"`
			Complete       bool        `json:"complete"`
			Status         string      `json:"status"`
			Category       string      `json:"category"`
			UpstreamStatus int         `json:"upstream_status"`
			Usage          *ProbeUsage `json:"usage"`
		}
		raw := frame.String()
		frame.Reset()
		if json.Unmarshal([]byte(raw), &event) != nil {
			result.Category = "invalid_event"
			return false
		}
		if event.AccountID != id || event.RequestedModel != model {
			result.Category = "identity_mismatch"
			return false
		}
		if terminal {
			result.Category = "conflicting_terminal"
			return false
		}
		if event.MappedModel != "" {
			if result.MappedModel != "" && result.MappedModel != event.MappedModel {
				result.Category = "identity_mismatch"
				return false
			}
			result.MappedModel = event.MappedModel
		}
		switch event.Type {
		case "probe_start":
		case "content":
			if answer.Len()+len(event.Text) > 256<<10 {
				result.Category = "output_limit"
				return false
			}
			answer.WriteString(event.Text)
		case "probe_complete":
			terminal = true
			result.UpstreamStatus = event.UpstreamStatus
			result.Usage = event.Usage
			result.Category = safeProbeCategory(event.Category)
			if event.Complete && event.Status == "completed" && strings.TrimSpace(answer.String()) != "" {
				result.Complete = true
				result.Grade = "incorrect"
				if candyCorrect(answer.String()) {
					result.Grade = "pass"
				}
			} else if result.Category == "" {
				result.Category = "incomplete"
			}
		default:
			result.Category = "invalid_event"
			return false
		}
		return true
	}
	for scanner.Scan() {
		if reader.N <= 0 {
			result.Category = "stream_limit"
			break
		}
		line := scanner.Text()
		if line == "" {
			if !consume() {
				break
			}
			// The contract's certified terminal event ends this probe. Do not wait for
			// proxy keepalive bytes or infer completion from a closed connection.
			if terminal {
				result.Answer = answer.String()
				return
			}
		} else if value, ok := strings.CutPrefix(line, "data:"); ok {
			value = strings.TrimPrefix(value, " ")
			if frame.Len()+len(value) > 512<<10 {
				result.Category = "event_limit"
				break
			}
			frame.WriteString(value)
			frame.WriteByte('\n')
		}
	}
	if scanner.Err() != nil {
		result.Category = "stream_error"
	}
	result.Answer = answer.String()
	result.Grade = "unknown"
	result.Complete = false
	return
}

// Only the required non-secret metadata is decoded. OAuth tokens in full account
// responses are never retained in this object, logs, or evidence files.
type probeAccount struct {
	subAccount
	Type            string `json:"type"`
	ParentAccountID *int64 `json:"parent_account_id"`
	Extra           struct {
		Synthetic bool `json:"synthetic_ui_test"`
	} `json:"extra"`
	Credentials struct {
		Plan             string `json:"plan_type"`
		Email            string `json:"email"`
		ChatGPTAccountID string `json:"chatgpt_account_id"`
		AuthMode         string `json:"auth_mode"`
		LegacyAuthMode   string `json:"openai_auth_mode"`
	} `json:"credentials"`
	UpdatedAt     time.Time `json:"updated_at"`
	ObservedPlan  string    `json:"-"`
	PlanCheckedAt time.Time `json:"-"`
}

func probePlan(a probeAccount) string {
	if a.ObservedPlan != "" {
		return a.ObservedPlan
	}
	return a.Credentials.Plan
}

// Query the upstream quota endpoint, never infer a Free downgrade from a model error.
func (c *remediationClient) observeProbePlan(ctx context.Context, a *probeAccount) error {
	var data struct {
		Plan      string `json:"plan_type"`
		AccountID string `json:"account_id"`
		Email     string `json:"email"`
		FetchedAt int64  `json:"fetched_at"`
	}
	started := time.Now()
	if err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/openai/accounts/"+strconv.FormatInt(a.ID, 10)+"/quota", nil, &data); err != nil {
		return errors.New("实时套餐查询失败，本轮不检测或移组")
	}
	plan := strings.ToLower(strings.TrimSpace(data.Plan))
	if plan == "" || !probePlanPattern.MatchString(plan) || data.FetchedAt < started.Unix()-30 || data.FetchedAt > time.Now().Unix()+30 {
		return errors.New("套餐信息缺失或过期")
	}
	expected := strings.TrimSpace(a.Credentials.ChatGPTAccountID)
	if expected != "" && data.AccountID != expected {
		return errors.New("套餐账号身份不匹配")
	}
	if expected == "" {
		email := probeAccountEmail(*a)
		if email == "" || !strings.EqualFold(email, strings.TrimSpace(data.Email)) {
			return errors.New("套餐邮箱身份不匹配")
		}
	}
	a.ObservedPlan = plan
	a.PlanCheckedAt = time.Unix(data.FetchedAt, 0).UTC()
	return nil
}

func (c *remediationClient) probeAccount(ctx context.Context, id int64) (probeAccount, error) {
	var a probeAccount
	err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/accounts/"+strconv.FormatInt(id, 10), nil, &a)
	if err == nil && (a.ID != id || a.Platform != "openai" || a.GroupIDs == nil) {
		err = errors.New("账号身份或分组数据不完整")
	}
	a.Credentials.Plan = strings.ToLower(strings.TrimSpace(a.Credentials.Plan))
	return a, err
}
func (c *remediationClient) probeAccounts(ctx context.Context, groups []int64) ([]probeAccount, error) {
	byID := map[int64]probeAccount{}
	for _, group := range groups {
		seen := map[int64]bool{}
		for page := 1; ; page++ {
			if page > 200 {
				return nil, errors.New("账号分页超过安全上限")
			}
			q := url.Values{"group": {strconv.FormatInt(group, 10)}, "platform": {"openai"}, "type": {"oauth"}, "lite": {"true"}, "page": {strconv.Itoa(page)}, "page_size": {"100"}}
			var data struct {
				Items []probeAccount `json:"items"`
				Total *int           `json:"total"`
			}
			if err := c.request(ctx, true, http.MethodGet, "/api/v1/admin/accounts?"+q.Encode(), nil, &data); err != nil {
				return nil, err
			}
			if data.Total == nil || *data.Total < 0 || data.Items == nil {
				return nil, errors.New("账号分页缺少总量")
			}
			for _, a := range data.Items {
				if a.ID <= 0 || seen[a.ID] || !slices.Contains(a.GroupIDs, group) {
					return nil, errors.New("账号分页重复或来源不符")
				}
				seen[a.ID] = true
				byID[a.ID] = a
			}
			if len(seen) == *data.Total {
				break
			}
			if len(data.Items) == 0 || len(seen) > *data.Total {
				return nil, errors.New("账号分页发生变化，请重试下一轮")
			}
		}
	}
	out := make([]probeAccount, 0, len(byID))
	for _, a := range byID {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b probeAccount) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

type recoveryClient struct {
	base, token string
	http        *http.Client
}

type ProbeCredentialCheck struct {
	AccountID      int64  `json:"account_id"`
	Status         string `json:"status"`
	Classification string `json:"classification,omitempty"`
}

func (check ProbeCredentialCheck) message() string {
	switch check.Status {
	case "queued", "already_queued":
		return "凭证失效，已交恢复"
	case "healthy":
		return "凭证复核正常"
	case "busy":
		return "恢复处理中，跳过复核"
	case "material_blocked", "automation_blocked":
		return "凭证失效，恢复需人工处理"
	case "terminal_account":
		return "账号已停用或替换"
	case "non_auth_error":
		return "复核为非认证错误"
	case "policy_disabled":
		return "来源组未开启自动重登"
	case "account_changed":
		return "账号分组已变化，未恢复"
	default:
		return "凭证复核未确认，待下轮重查"
	}
}

func (c *recoveryClient) checkCredentials(ctx context.Context, id int64, evidence string, groups []int64) ProbeCredentialCheck {
	var result ProbeCredentialCheck
	client := *c.http
	client.Timeout = 90 * time.Second
	copy := *c
	copy.http = &client
	_, err := copy.request(ctx, http.MethodPost, "/api/v1/accounts/"+strconv.FormatInt(id, 10)+"/credential-check", map[string]any{"evidence_id": evidence, "expected_group_ids": groups}, &result)
	allowed := []string{"healthy", "queued", "already_queued", "busy", "terminal_account", "material_blocked", "automation_blocked", "non_auth_error", "unconfirmed", "check_failed", "account_changed", "unknown_account", "policy_disabled"}
	if err != nil || result.AccountID != id || !slices.Contains(allowed, result.Status) {
		return ProbeCredentialCheck{AccountID: id, Status: "check_failed"}
	}
	if !slices.Contains([]string{"401_AUTH_FAILURE", "429_RATE_LIMIT", "403_PERMISSION", "NETWORK_ERROR", "ACCOUNT_ERROR", "UNKNOWN"}, result.Classification) {
		result.Classification = ""
	}
	return result
}

func (c *recoveryClient) request(ctx context.Context, method, path string, body any, output any) (int, error) {
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(data))
	if err != nil {
		return 0, errors.New("恢复服务地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, errors.New("恢复服务连接失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, fmt.Errorf("恢复服务 HTTP %d", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(output) != nil {
		return 200, errors.New("恢复服务响应无效")
	}
	return 200, nil
}
func newRecoveryClient(ctx context.Context, config ProbeConfig, transport *http.Client) (*recoveryClient, error) {
	client := *transport
	client.Timeout = 15 * time.Second
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	c := &recoveryClient{base: config.RecoveryURL, http: &client}
	var response struct {
		Token string `json:"access_token"`
	}
	_, err := c.request(ctx, http.MethodPost, "/api/v1/auth/login", map[string]string{"username": config.RecoveryUser, "password": config.RecoveryPassword}, &response)
	if err != nil {
		return nil, err
	}
	if response.Token == "" {
		return nil, errors.New("恢复服务未返回会话")
	}
	c.token = response.Token
	return c, nil
}
func (c *recoveryClient) idle(ctx context.Context, id int64) (bool, error) {
	return c.idleForPlan(ctx, id, false)
}
func (c *recoveryClient) idleForPlan(ctx context.Context, id int64, allowRateLimited bool) (bool, error) {
	state, err := c.accountState(ctx, id)
	return state == "healthy" || (allowRateLimited && state == "rate_limited"), err
}
func (c *recoveryClient) accountState(ctx context.Context, id int64) (string, error) {
	var a struct {
		ID     int64  `json:"sub2api_account_id"`
		Status string `json:"status"`
	}
	status, err := c.request(ctx, http.MethodGet, "/api/v1/accounts/"+strconv.FormatInt(id, 10), nil, &a)
	// Unknown mappings are not assumed idle: the recovery scanner may not have
	// observed this account yet. Re-evaluate next hour instead of probing blindly.
	if status == 404 {
		return "not_observed", nil
	}
	if err != nil {
		return "", err
	}
	if a.ID != id || a.Status == "" {
		return "", errors.New("恢复状态身份不符")
	}
	return a.Status, nil
}
