package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultTimeout 是单次 HTTP 请求超时时间。
	DefaultTimeout = 30 * time.Second
	// maxResponseBytes 限制打码平台响应体大小。
	maxResponseBytes = 256 << 10
)

// httpDoer 抽象 HTTP 客户端，便于单元测试注入。
type httpDoer interface {
	Do(request *http.Request) (*http.Response, error)
}

// transportError 剥离错误中携带凭据的请求 URL。
//
// 2Captcha 把 API Key 放在查询串里（res.php?key=...），而 net/url 的 *url.Error
// 会把完整 URL 拼进错误文本；一旦这种错误进入 API 响应、数据库 last_error、
// 系统日志或告警邮件，就等于明文泄露打码平台 API Key（违反 AGENTS 安全红线 4）。
// 因此这里只保留底层原因，绝不回传带查询串的 URL。
func transportError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

// readBody 读取有大小上限的响应体。
func readBody(response *http.Response) ([]byte, error) {
	defer func() {
		_ = response.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("读取打码平台响应失败: %w", err)
	}
	return body, nil
}

// postForm 以 application/x-www-form-urlencoded 提交表单并返回响应体。
func postForm(ctx context.Context, client httpDoer, endpoint string, form url.Values) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, fmt.Errorf("构造打码平台请求失败: %w", transportError(err))
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")

	response, err := client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("请求打码平台失败: %w", transportError(err))
	}
	body, err := readBody(response)
	if err != nil {
		return nil, response.StatusCode, err
	}
	return body, response.StatusCode, nil
}

// postJSON 以 application/json 提交并返回响应体。
func postJSON(ctx context.Context, client httpDoer, endpoint string, payload any) ([]byte, int, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, fmt.Errorf("序列化打码平台请求失败: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(encoded)))
	if err != nil {
		return nil, 0, fmt.Errorf("构造打码平台请求失败: %w", transportError(err))
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")

	response, err := client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("请求打码平台失败: %w", transportError(err))
	}
	body, err := readBody(response)
	if err != nil {
		return nil, response.StatusCode, err
	}
	return body, response.StatusCode, nil
}

// getJSON 发起 GET 请求并返回响应体。
func getJSON(ctx context.Context, client httpDoer, endpoint string, query url.Values) ([]byte, int, error) {
	target := endpoint
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("构造打码平台请求失败: %w", transportError(err))
	}
	request.Header.Set("Accept", "application/json")

	response, err := client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("请求打码平台失败: %w", transportError(err))
	}
	body, err := readBody(response)
	if err != nil {
		return nil, response.StatusCode, err
	}
	return body, response.StatusCode, nil
}

// newDefaultHTTPClient 构造带超时的默认 HTTP 客户端。
func newDefaultHTTPClient() *http.Client {
	return &http.Client{Timeout: DefaultTimeout}
}

// checkHTTPStatus 把非 2xx 响应转换为错误。
func checkHTTPStatus(provider ProviderKind, status int, endpoint string) error {
	if status >= 200 && status < 300 {
		return nil
	}
	return &ProviderError{
		Provider: provider,
		Code:     fmt.Sprintf("HTTP_%d", status),
		Message:  fmt.Sprintf("打码平台接口 %s 返回异常状态码", endpoint),
	}
}
