package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
)

// maxJSONBodyBytes 是请求体大小上限（1 MiB），防止超大 JSON 拖垮小内存 VPS。
const maxJSONBodyBytes int64 = 1 << 20

// errorPayload 是所有错误响应的统一结构。
type errorPayload struct {
	// Code 是稳定的机器可读错误码，前端据此做分支处理。
	Code string `json:"code"`
	// Message 是给用户看的中文提示。
	Message string `json:"message"`
	// RemainingAttempts 是登录失败后剩余可尝试次数。
	RemainingAttempts *int `json:"remaining_attempts,omitempty"`
	// LockedUntil 是锁定解锁时间（北京时间文本）。
	LockedUntil string `json:"locked_until,omitempty"`
	// RetryAfterSeconds 是建议的重试等待秒数。
	RetryAfterSeconds *int `json:"retry_after_seconds,omitempty"`
}

// writeJSON 输出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(true)
	_ = encoder.Encode(payload)
}

// writeError 输出统一格式的错误响应。
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeErrorPayload(w, status, errorPayload{Code: code, Message: message})
}

// writeErrorPayload 输出带附加字段的错误响应。
func writeErrorPayload(w http.ResponseWriter, status int, payload errorPayload) {
	writeJSON(w, status, map[string]any{"error": payload})
}

// decodeJSONBody 解析 JSON 请求体：限制大小、校验 Content-Type。
func decodeJSONBody(w http.ResponseWriter, r *http.Request, target any) error {
	if r.Body == nil {
		return errors.New("请求体不能为空")
	}
	if rawContentType := strings.TrimSpace(r.Header.Get("Content-Type")); rawContentType != "" {
		mediaType, _, err := mime.ParseMediaType(rawContentType)
		if err != nil {
			return fmt.Errorf("Content-Type 非法: %w", err)
		}
		if !strings.EqualFold(mediaType, "application/json") {
			return errors.New("请求体 Content-Type 必须为 application/json")
		}
	}

	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
	if err := decoder.Decode(target); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return fmt.Errorf("请求体过大（上限 %d 字节）", maxJSONBodyBytes)
		}
		return fmt.Errorf("请求体 JSON 解析失败: %w", err)
	}
	return nil
}

// writeBadRequest 输出 400 校验错误。
func writeBadRequest(w http.ResponseWriter, message string) {
	writeError(w, http.StatusBadRequest, "invalid_request", message)
}

// validationError 表示请求参数校验失败，应映射为 HTTP 400。
type validationError struct {
	message string
}

// Error 实现 error 接口。
func (e *validationError) Error() string {
	return e.message
}

// newValidationError 构造参数校验错误。
func newValidationError(format string, args ...any) error {
	return &validationError{message: fmt.Sprintf(format, args...)}
}

// isValidationError 判断错误是否属于参数校验失败。
func isValidationError(err error) bool {
	var target *validationError
	return errors.As(err, &target)
}

// writeApplyError 按错误类型输出 400 或 500。
func (s *Server) writeApplyError(w http.ResponseWriter, err error, action string) {
	if isValidationError(err) {
		writeBadRequest(w, err.Error())
		return
	}
	s.logger().Error(action+"失败", "error", err)
	writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
}
