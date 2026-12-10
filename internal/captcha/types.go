// Package captcha 封装商业打码平台（2Captcha / CapSolver），支持
// reCAPTCHA v2 / v3、Cloudflare Turnstile、hCaptcha 的任务提交、结果轮询与余额查询。
package captcha

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// TaskType 是打码任务类型，取值与 db.CaptchaType* 常量保持一致。
type TaskType string

const (
	// TypeRecaptchaV2 表示 Google reCAPTCHA v2（勾选框或无感模式）。
	TypeRecaptchaV2 TaskType = "recaptcha_v2"
	// TypeRecaptchaV3 表示 Google reCAPTCHA v3。
	TypeRecaptchaV3 TaskType = "recaptcha_v3"
	// TypeTurnstile 表示 Cloudflare Turnstile。
	TypeTurnstile TaskType = "turnstile"
	// TypeHCaptcha 表示 hCaptcha。
	TypeHCaptcha TaskType = "hcaptcha"
)

// ProviderKind 是打码平台标识，取值与 db.SettingCaptchaProvider 的取值一致。
type ProviderKind string

const (
	// ProviderTwoCaptcha 是 2Captcha 平台。
	ProviderTwoCaptcha ProviderKind = "2captcha"
	// ProviderCapSolver 是 CapSolver 平台。
	ProviderCapSolver ProviderKind = "capsolver"
)

var (
	// ErrNotConfigured 表示未配置打码平台 API Key。
	ErrNotConfigured = errors.New("captcha: 未配置打码平台 API Key")
	// ErrUnknownProvider 表示打码平台标识非法。
	ErrUnknownProvider = errors.New("captcha: 未知的打码平台")
	// ErrUnsupportedTask 表示平台不支持该验证类型。
	ErrUnsupportedTask = errors.New("captcha: 打码平台不支持该验证类型")
	// ErrTimeout 表示轮询超时仍未拿到结果。
	ErrTimeout = errors.New("captcha: 等待打码结果超时")
	// ErrEmptySolution 表示平台返回成功但令牌为空。
	ErrEmptySolution = errors.New("captcha: 打码平台返回了空令牌")
)

// ProviderError 是打码平台返回的业务错误。
type ProviderError struct {
	// Provider 是平台标识。
	Provider ProviderKind
	// Code 是平台错误码。
	Code string
	// Message 是可读的错误信息。
	Message string
}

// Error 实现 error 接口。
func (e *ProviderError) Error() string {
	if e == nil {
		return "captcha: 打码平台返回未知错误"
	}
	if e.Code == "" {
		return fmt.Sprintf("captcha: %s 打码失败: %s", e.Provider, e.Message)
	}
	return fmt.Sprintf("captcha: %s 打码失败（%s）: %s", e.Provider, e.Code, e.Message)
}

// SolveRequest 描述一次打码请求。
type SolveRequest struct {
	// Type 是验证码类型。
	Type TaskType
	// SiteKey 是页面中的站点密钥。
	SiteKey string
	// PageURL 是出现验证码的页面地址。
	PageURL string
	// Action 是 reCAPTCHA v3 的 action 名称（可选）。
	Action string
	// MinScore 是 reCAPTCHA v3 要求的最低分数（可选，0~1）。
	MinScore float64
}

// Normalize 规范化并校验打码请求。
func (r SolveRequest) Normalize() (SolveRequest, error) {
	normalized := SolveRequest{
		Type:     TaskType(strings.TrimSpace(string(r.Type))),
		SiteKey:  strings.TrimSpace(r.SiteKey),
		PageURL:  strings.TrimSpace(r.PageURL),
		Action:   strings.TrimSpace(r.Action),
		MinScore: r.MinScore,
	}
	switch normalized.Type {
	case TypeRecaptchaV2, TypeRecaptchaV3, TypeTurnstile, TypeHCaptcha:
	default:
		return SolveRequest{}, fmt.Errorf("%w: %q", ErrUnsupportedTask, r.Type)
	}
	if normalized.SiteKey == "" {
		return SolveRequest{}, errors.New("captcha: 缺少 sitekey")
	}
	if normalized.PageURL == "" {
		return SolveRequest{}, errors.New("captcha: 缺少页面地址")
	}
	if normalized.MinScore < 0 || normalized.MinScore > 1 {
		normalized.MinScore = 0
	}
	return normalized, nil
}

// Solution 是打码平台返回的令牌结果。
type Solution struct {
	// Token 是可直接注入页面的验证令牌。
	Token string
	// UserAgent 是部分平台（如 Turnstile）返回的要求 UA，空表示不需要覆盖。
	UserAgent string
	// Provider 是实际使用的平台。
	Provider ProviderKind
	// TaskID 是平台任务 ID，便于排错。
	TaskID string
}

// Balance 是打码平台账户余额。
type Balance struct {
	// Provider 是平台标识。
	Provider ProviderKind `json:"provider"`
	// Amount 是余额数值。
	Amount float64 `json:"balance"`
	// Currency 是币种（2Captcha / CapSolver 均以 USD 计价）。
	Currency string `json:"currency"`
}

// Provider 是打码平台客户端接口，便于单元测试注入。
type Provider interface {
	// Kind 返回平台标识。
	Kind() ProviderKind
	// Create 提交任务并返回平台任务 ID。
	Create(ctx context.Context, request SolveRequest) (string, error)
	// Fetch 查询任务结果；ready 为 false 表示仍在处理中。
	Fetch(ctx context.Context, taskID string) (solution Solution, ready bool, err error)
	// Balance 查询账户余额。
	Balance(ctx context.Context) (Balance, error)
}
