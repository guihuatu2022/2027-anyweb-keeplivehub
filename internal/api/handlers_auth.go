package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/config"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/turnstile"
)

// healthResponse 是 /api/health 的响应体。
type healthResponse struct {
	Status        string `json:"status"`
	Version       string `json:"version"`
	Time          string `json:"time"`
	Database      string `json:"database"`
	SchemaVersion int    `json:"schema_version"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// handleHealth 返回服务与数据库健康状态。
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	response := healthResponse{
		Status:        "ok",
		Version:       s.deps.Version,
		Time:          config.FormatTime(s.now()),
		Database:      "ok",
		UptimeSeconds: int64(time.Since(s.deps.StartedAt).Seconds()),
	}
	if err := s.deps.Store.Ping(ctx); err != nil {
		response.Status = "degraded"
		response.Database = "unavailable"
		s.logger().Error("健康检查发现数据库不可用", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, response)
		return
	}
	if schemaVersion, err := s.deps.Store.SchemaVersion(ctx); err == nil {
		response.SchemaVersion = schemaVersion
	}
	writeJSON(w, http.StatusOK, response)
}

// authConfigResponse 是登录页初始化所需的公开配置。
type authConfigResponse struct {
	Turnstile          turnstile.PublicConfig `json:"turnstile"`
	IdleTimeoutMinutes int                    `json:"idle_timeout_minutes"`
}

// handleAuthConfig 返回登录页所需配置（无需鉴权，不含任何密钥明文）。
func (s *Server) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	publicConfig, err := s.deps.Turnstile.PublicConfig(r.Context(), r)
	if err != nil {
		s.logger().Error("读取 Turnstile 公开配置失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	idleMinutes, err := s.deps.Auth.IdleMinutes(r.Context())
	if err != nil {
		s.logger().Error("读取会话空闲超时失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	writeJSON(w, http.StatusOK, authConfigResponse{
		Turnstile:          publicConfig,
		IdleTimeoutMinutes: idleMinutes,
	})
}

// loginRequest 是登录请求体。
type loginRequest struct {
	Username       string `json:"username"`
	Password       string `json:"password"`
	TurnstileToken string `json:"turnstile_token"`
}

// loginResponse 是登录成功响应。令牌仅通过响应体下发，服务端不设置任何 Cookie。
type loginResponse struct {
	Token              string    `json:"token"`
	TokenType          string    `json:"token_type"`
	ExpiresAt          int64     `json:"expires_at"`
	ExpiresAtText      string    `json:"expires_at_text"`
	IdleTimeoutMinutes int       `json:"idle_timeout_minutes"`
	Admin              adminView `json:"admin"`
}

// handleLogin 先做人机验证判定，再校验凭据并签发会话令牌。
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var payload loginRequest
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	decision, err := s.deps.Turnstile.Evaluate(r.Context(), r, payload.TurnstileToken)
	if err != nil {
		s.writeTurnstileError(w, err)
		return
	}
	s.logger().Info("登录人机验证判定",
		"需要验证", decision.Required,
		"已验证", decision.Verified,
		"已跳过", decision.Skipped,
		"原因", decision.Reason,
	)

	result, err := s.deps.Auth.Login(r.Context(), auth.LoginRequest{
		Username:  payload.Username,
		Password:  payload.Password,
		RemoteIP:  auth.ClientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		s.writeAuthError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, loginResponse{
		Token:              result.Token,
		TokenType:          "Bearer",
		ExpiresAt:          result.ExpiresAt.Unix(),
		ExpiresAtText:      config.FormatTime(result.ExpiresAt),
		IdleTimeoutMinutes: int(result.IdleTimeout / time.Minute),
		Admin:              newAdminView(result.Admin),
	})
}

// handleLogout 主动销毁当前会话（服务端立即失效）。
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if err := s.deps.Auth.Logout(r.Context(), identity.Token); err != nil {
		s.logger().Error("注销会话失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	s.logger().Info("管理员已退出登录", "用户名", identity.Admin.Username)
	writeJSON(w, http.StatusOK, map[string]any{"message": "已退出登录"})
}

// sessionResponse 是当前会话信息。
type sessionResponse struct {
	Admin              adminView              `json:"admin"`
	ExpiresAt          int64                  `json:"expires_at"`
	ExpiresAtText      string                 `json:"expires_at_text"`
	LastSeenAt         int64                  `json:"last_seen_at"`
	LastSeenAtText     string                 `json:"last_seen_at_text"`
	IdleTimeoutMinutes int                    `json:"idle_timeout_minutes"`
	Turnstile          turnstile.PublicConfig `json:"turnstile"`
}

// handleSession 返回当前登录会话信息（每次调用都会自动续期空闲超时）。
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	idleMinutes, err := s.deps.Auth.IdleMinutes(r.Context())
	if err != nil {
		s.logger().Error("读取会话空闲超时失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	publicConfig, err := s.deps.Turnstile.PublicConfig(r.Context(), r)
	if err != nil {
		s.logger().Error("读取 Turnstile 公开配置失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		Admin:              newAdminView(identity.Admin),
		ExpiresAt:          identity.Session.ExpiresAt,
		ExpiresAtText:      config.FormatUnix(identity.Session.ExpiresAt),
		LastSeenAt:         identity.Session.LastSeenAt,
		LastSeenAtText:     config.FormatUnix(identity.Session.LastSeenAt),
		IdleTimeoutMinutes: idleMinutes,
		Turnstile:          publicConfig,
	})
}

// changePasswordRequest 是修改密码请求体。
type changePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// handleChangePassword 修改管理员密码并注销全部旧会话。
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	var payload changePasswordRequest
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := crypto.ValidatePasswordPolicy(payload.NewPassword); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := s.deps.Auth.ChangePassword(r.Context(), identity.Admin.ID, payload.OldPassword, payload.NewPassword); err != nil {
		switch {
		case errors.Is(err, auth.ErrWrongPassword):
			writeError(w, http.StatusBadRequest, "wrong_password", err.Error())
		case errors.Is(err, auth.ErrPasswordUnchanged):
			writeError(w, http.StatusBadRequest, "password_unchanged", err.Error())
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		default:
			s.logger().Error("修改管理员密码失败", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message":          "密码已修改，所有旧会话已注销，请使用新密码重新登录",
		"sessions_revoked": true,
	})
}

// writeAuthError 把鉴权错误映射为 HTTP 响应。
func (s *Server) writeAuthError(w http.ResponseWriter, err error) {
	var locked *auth.LockedError
	if errors.As(err, &locked) {
		retryAfter := int(locked.Until.Sub(s.now()).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeErrorPayload(w, http.StatusTooManyRequests, errorPayload{
			Code:              "login_locked",
			Message:           err.Error(),
			LockedUntil:       config.FormatTime(locked.Until),
			RetryAfterSeconds: &retryAfter,
		})
		return
	}

	var invalid *auth.InvalidCredentialsError
	if errors.As(err, &invalid) {
		remaining := invalid.RemainingAttempts
		writeErrorPayload(w, http.StatusUnauthorized, errorPayload{
			Code:              "invalid_credentials",
			Message:           err.Error(),
			RemainingAttempts: &remaining,
		})
		return
	}

	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", err.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, auth.ErrSessionExpired):
		writeError(w, http.StatusUnauthorized, "session_expired", err.Error())
	default:
		s.logger().Error("登录处理失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
	}
}

// writeTurnstileError 把人机验证错误映射为 HTTP 响应。
func (s *Server) writeTurnstileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, turnstile.ErrMissingToken):
		writeError(w, http.StatusForbidden, "turnstile_required", err.Error())
	case errors.Is(err, turnstile.ErrMissingTokenForUpdate):
		writeError(w, http.StatusBadRequest, "turnstile_verification_required", err.Error())
	case errors.Is(err, turnstile.ErrVerificationFailed):
		writeError(w, http.StatusForbidden, "turnstile_failed", err.Error())
	case errors.Is(err, turnstile.ErrMissingCredentials):
		writeError(w, http.StatusBadRequest, "turnstile_config_incomplete", err.Error())
	case errors.Is(err, turnstile.ErrUnavailable):
		writeError(w, http.StatusBadGateway, "turnstile_unavailable", err.Error())
	default:
		s.logger().Error("人机验证处理失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
	}
}
