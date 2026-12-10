package turnstile

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrMissingToken 表示请求未携带 Turnstile 令牌。
	ErrMissingToken = errors.New("turnstile: 缺少人机验证令牌，请先完成验证")
	// ErrMissingTokenForUpdate 表示"先验后存"缺少本次实测令牌。
	ErrMissingTokenForUpdate = errors.New("turnstile: 启用或修改密钥前必须完成一次真实的人机验证（先验后存）")
	// ErrVerificationFailed 是所有人机验证失败错误的统一标识。
	ErrVerificationFailed = errors.New("turnstile: 人机验证未通过")
	// ErrMissingCredentials 表示启用 Turnstile 时缺少必要密钥。
	ErrMissingCredentials = errors.New("turnstile: 启用 Turnstile 必须同时配置 Site Key 与 Secret Key")
	// ErrUnavailable 表示无法完成校验（网络异常、接口报错等）。
	ErrUnavailable = errors.New("turnstile: 暂时无法完成人机验证，请稍后重试")
)

// VerificationError 携带 Cloudflare 返回的错误码。
type VerificationError struct {
	// Codes 是 Cloudflare siteverify 返回的 error-codes。
	Codes []string
}

// Error 实现 error 接口，错误码会被翻译为中文说明。
func (e *VerificationError) Error() string {
	if e == nil || len(e.Codes) == 0 {
		return ErrVerificationFailed.Error()
	}
	return fmt.Sprintf("%s（%s）", ErrVerificationFailed.Error(), TranslateErrorCodes(e.Codes))
}

// Is 支持 errors.Is(err, ErrVerificationFailed) 判断。
func (e *VerificationError) Is(target error) bool {
	return target == ErrVerificationFailed
}

// errorCodeMessages 把 Cloudflare 官方错误码翻译为可读中文。
var errorCodeMessages = map[string]string{
	"missing-input-secret":   "缺少 Secret Key",
	"invalid-input-secret":   "Secret Key 无效",
	"missing-input-response": "缺少验证令牌",
	"invalid-input-response": "验证令牌无效",
	"bad-request":            "请求格式错误",
	"timeout-or-duplicate":   "验证令牌已过期或已被使用",
	"internal-error":         "Cloudflare 内部错误，请稍后重试",
	"invalid-widget-id":      "Site Key 与 Secret Key 不匹配",
	"invalid-parsed-secret":  "Secret Key 格式错误",
	"invalid-hostname":       "当前域名与该 Site Key 不匹配",
}

// TranslateErrorCodes 把错误码列表翻译为中文说明。
func TranslateErrorCodes(codes []string) string {
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		if message, ok := errorCodeMessages[trimmed]; ok {
			parts = append(parts, fmt.Sprintf("%s（%s）", message, trimmed))
		} else {
			parts = append(parts, trimmed)
		}
	}
	if len(parts) == 0 {
		return "未知原因"
	}
	return strings.Join(parts, "；")
}
