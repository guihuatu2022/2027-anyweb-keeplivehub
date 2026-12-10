package captcha

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const (
	// DefaultTwoCaptchaBaseURL 是 2Captcha 官方接口地址。
	DefaultTwoCaptchaBaseURL = "https://2captcha.com"
	// twoCaptchaNotReady 是 2Captcha 表示"结果未就绪"的固定文案。
	twoCaptchaNotReady = "CAPCHA_NOT_READY"
)

// TwoCaptcha 是 2Captcha 平台客户端。
type TwoCaptcha struct {
	apiKey  string
	baseURL string
	client  httpDoer
}

// NewTwoCaptcha 构造 2Captcha 客户端；baseURL 为空时使用官方地址。
func NewTwoCaptcha(apiKey, baseURL string, client httpDoer) *TwoCaptcha {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = DefaultTwoCaptchaBaseURL
	}
	if client == nil {
		client = newDefaultHTTPClient()
	}
	return &TwoCaptcha{apiKey: strings.TrimSpace(apiKey), baseURL: trimmed, client: client}
}

// Kind 返回平台标识。
func (c *TwoCaptcha) Kind() ProviderKind {
	return ProviderTwoCaptcha
}

// twoCaptchaResponse 是 2Captcha 的通用 JSON 响应信封。
type twoCaptchaResponse struct {
	Status  int             `json:"status"`
	Request json.RawMessage `json:"request"`
}

// Create 提交打码任务。
func (c *TwoCaptcha) Create(ctx context.Context, request SolveRequest) (string, error) {
	form := url.Values{}
	form.Set("key", c.apiKey)
	form.Set("json", "1")
	form.Set("pageurl", request.PageURL)

	switch request.Type {
	case TypeRecaptchaV2:
		form.Set("method", "userrecaptcha")
		form.Set("googlekey", request.SiteKey)
	case TypeRecaptchaV3:
		form.Set("method", "userrecaptcha")
		form.Set("version", "v3")
		form.Set("googlekey", request.SiteKey)
		if request.Action != "" {
			form.Set("action", request.Action)
		}
		if request.MinScore > 0 {
			form.Set("min_score", strconv.FormatFloat(request.MinScore, 'f', 2, 64))
		}
	case TypeTurnstile:
		form.Set("method", "turnstile")
		form.Set("sitekey", request.SiteKey)
		if request.Action != "" {
			form.Set("action", request.Action)
		}
	case TypeHCaptcha:
		form.Set("method", "hcaptcha")
		form.Set("sitekey", request.SiteKey)
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedTask, request.Type)
	}

	body, status, err := postForm(ctx, c.client, c.baseURL+"/in.php", form)
	if err != nil {
		return "", err
	}
	if err := checkHTTPStatus(c.Kind(), status, "in.php"); err != nil {
		return "", err
	}

	var response twoCaptchaResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return "", fmt.Errorf("captcha: 解析 2Captcha 响应失败: %w", err)
	}
	value := rawString(response.Request)
	if response.Status != 1 {
		return "", &ProviderError{Provider: c.Kind(), Code: value, Message: "任务提交被拒绝"}
	}
	if value == "" {
		return "", &ProviderError{Provider: c.Kind(), Message: "任务提交成功但未返回任务 ID"}
	}
	return value, nil
}

// Fetch 查询任务结果。
func (c *TwoCaptcha) Fetch(ctx context.Context, taskID string) (Solution, bool, error) {
	query := url.Values{}
	query.Set("key", c.apiKey)
	query.Set("action", "get")
	query.Set("id", taskID)
	query.Set("json", "1")

	body, status, err := getJSON(ctx, c.client, c.baseURL+"/res.php", query)
	if err != nil {
		return Solution{}, false, err
	}
	if err := checkHTTPStatus(c.Kind(), status, "res.php"); err != nil {
		return Solution{}, false, err
	}

	var response twoCaptchaResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Solution{}, false, fmt.Errorf("captcha: 解析 2Captcha 响应失败: %w", err)
	}

	value := rawString(response.Request)
	if response.Status != 1 {
		if strings.EqualFold(value, twoCaptchaNotReady) {
			return Solution{}, false, nil
		}
		return Solution{}, false, &ProviderError{Provider: c.Kind(), Code: value, Message: "任务处理失败"}
	}

	// Turnstile 等类型在 json=1 时可能返回 {"token": "...", "userAgent": "..."}。
	if strings.HasPrefix(strings.TrimSpace(string(response.Request)), "{") {
		var payload struct {
			Token     string `json:"token"`
			UserAgent string `json:"userAgent"`
		}
		if err := json.Unmarshal(response.Request, &payload); err == nil && payload.Token != "" {
			return Solution{Token: strings.TrimSpace(payload.Token), UserAgent: payload.UserAgent}, true, nil
		}
	}
	if value == "" {
		return Solution{}, false, &ProviderError{Provider: c.Kind(), Message: "任务完成但未返回令牌"}
	}
	return Solution{Token: value}, true, nil
}

// Balance 查询账户余额。
func (c *TwoCaptcha) Balance(ctx context.Context) (Balance, error) {
	query := url.Values{}
	query.Set("key", c.apiKey)
	query.Set("action", "getbalance")
	query.Set("json", "1")

	body, status, err := getJSON(ctx, c.client, c.baseURL+"/res.php", query)
	if err != nil {
		return Balance{}, err
	}
	if err := checkHTTPStatus(c.Kind(), status, "res.php"); err != nil {
		return Balance{}, err
	}

	var response twoCaptchaResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Balance{}, fmt.Errorf("captcha: 解析 2Captcha 余额响应失败: %w", err)
	}
	if response.Status != 1 {
		return Balance{}, &ProviderError{
			Provider: c.Kind(),
			Code:     rawString(response.Request),
			Message:  "余额查询失败",
		}
	}

	amount, err := strconv.ParseFloat(rawString(response.Request), 64)
	if err != nil {
		return Balance{}, fmt.Errorf("captcha: 2Captcha 余额格式非法: %w", err)
	}
	return Balance{Provider: c.Kind(), Amount: amount, Currency: "USD"}, nil
}

// rawString 把 RawMessage 统一转换为字符串（兼容字符串/数字/空值）。
func rawString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, `"`) {
		var text string
		if err := json.Unmarshal(raw, &text); err == nil {
			return strings.TrimSpace(text)
		}
		return ""
	}
	return strings.Trim(trimmed, `"`)
}
