package turnstile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultVerifyEndpoint 是 Cloudflare Turnstile 官方校验接口。
	DefaultVerifyEndpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	// DefaultHTTPTimeout 是校验请求超时时间。
	DefaultHTTPTimeout = 10 * time.Second
	// maxResponseBytes 限制校验响应体大小，避免异常响应撑爆内存。
	maxResponseBytes = 64 << 10
)

// SiteVerifyResponse 是 Cloudflare siteverify 接口的响应体。
type SiteVerifyResponse struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts"`
	Hostname    string   `json:"hostname"`
	Action      string   `json:"action"`
	CData       string   `json:"cdata"`
	ErrorCodes  []string `json:"error-codes"`
}

// Verifier 抽象 Turnstile 校验客户端，便于单元测试注入。
type Verifier interface {
	SiteVerify(ctx context.Context, secret, token, remoteIP string) (*SiteVerifyResponse, error)
}

// HTTPVerifier 是 Verifier 的真实 HTTP 实现。
type HTTPVerifier struct {
	endpoint string
	client   *http.Client
}

// NewHTTPVerifier 构造 siteverify 客户端。endpoint 为空时使用官方地址，
// 便于单元测试指向 httptest.Server。
func NewHTTPVerifier(endpoint string, client *http.Client) (*HTTPVerifier, error) {
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == "" {
		trimmed = DefaultVerifyEndpoint
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("turnstile: 校验接口地址非法: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("turnstile: 校验接口协议必须为 http/https，实际 %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("turnstile: 校验接口缺少主机名")
	}
	if client == nil {
		client = &http.Client{Timeout: DefaultHTTPTimeout}
	}
	return &HTTPVerifier{endpoint: trimmed, client: client}, nil
}

// SiteVerify 调用 Cloudflare siteverify 校验令牌。
func (v *HTTPVerifier) SiteVerify(ctx context.Context, secret, token, remoteIP string) (*SiteVerifyResponse, error) {
	form := url.Values{}
	form.Set("secret", secret)
	form.Set("response", token)
	if trimmed := strings.TrimSpace(remoteIP); trimmed != "" {
		form.Set("remoteip", trimmed)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("turnstile: 构造校验请求失败: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")

	response, err := v.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("turnstile: 请求 Cloudflare 校验接口失败: %w", err)
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("turnstile: 读取校验响应失败: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("turnstile: 校验接口返回 HTTP %d", response.StatusCode)
	}

	result := &SiteVerifyResponse{}
	if err := json.Unmarshal(body, result); err != nil {
		return nil, fmt.Errorf("turnstile: 解析校验响应失败: %w", err)
	}
	return result, nil
}
