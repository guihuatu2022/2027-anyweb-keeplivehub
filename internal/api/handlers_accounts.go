package api

import (
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
	"site-keepalive/internal/scheduler"
)

// accountPayload 是新增/编辑保活账号的请求体。
//
// 敏感字段约定（SPEC 5.2）：password / totp_secret / proxy_password 留空表示
// "保持原值不修改"，需要清空时显式传 clear_* = true。
type accountPayload struct {
	Name      string `json:"name"`
	Site      string `json:"site"`
	Enabled   *bool  `json:"enabled"`
	LoginURL  string `json:"login_url"`
	LoginMode string `json:"login_mode"`
	Username  string `json:"username"`

	Password         *string `json:"password"`
	TOTPSecret       *string `json:"totp_secret"`
	ProxyPassword    *string `json:"proxy_password"`
	ClearPassword    bool    `json:"clear_password"`
	ClearTOTPSecret  bool    `json:"clear_totp_secret"`
	ClearProxySecret bool    `json:"clear_proxy_password"`

	Selectors *db.Selectors `json:"selectors"`

	CaptchaStrategy string `json:"captcha_strategy"`
	CaptchaType     string `json:"captcha_type"`
	CaptchaSiteKey  string `json:"captcha_sitekey"`

	SuccessURLKeyword string `json:"success_url_keyword"`
	SuccessSelector   string `json:"success_selector"`

	BrowseMinSeconds    *int `json:"browse_min_seconds"`
	BrowseMaxSeconds    *int `json:"browse_max_seconds"`
	IntervalDays        *int `json:"interval_days"`
	IntervalJitterHours *int `json:"interval_jitter_hours"`

	ReadonlyWhitelist []string `json:"readonly_whitelist"`

	ProxyMode     string `json:"proxy_mode"`
	ProxyURL      string `json:"proxy_url"`
	ProxyUsername string `json:"proxy_username"`

	NotifyPolicy string `json:"notify_policy"`
}

// handleListAccounts 列出全部账号（不解密任何凭据）。
func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	accounts, err := s.deps.Store.ListAccounts(r.Context())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": newAccountViews(accounts),
		"total": len(accounts),
	})
}

// handleGetAccount 返回单个账号详情（同样不含明文凭据）。
func (s *Server) handleGetAccount(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := accountIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	account, err := s.deps.Store.GetAccount(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, newAccountView(account))
}

// handleCreateAccount 新增保活账号。
func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	var payload accountPayload
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	account := db.DefaultAccount(strings.TrimSpace(payload.Site))
	applyAccountPayload(account, &payload)
	if err := applyAccountSecrets(account, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	account.Normalize()
	if strings.TrimSpace(account.Password) == "" {
		writeBadRequest(w, "新建账号必须填写登录密码")
		return
	}
	if err := account.Validate(); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := ValidateAccountNetwork(account); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_url", err.Error())
		return
	}
	// 新账号按"周期天数 ± 随机抖动"排期首次保活，避免创建后立刻占用浏览器资源。
	if account.NextRunAt <= 0 {
		account.NextRunAt = scheduler.NextRunAt(s.now(), account.IntervalDays, account.IntervalJitterHours, rand.Intn).Unix()
	}

	accountID, err := s.deps.Store.CreateAccount(r.Context(), account)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	created, err := s.deps.Store.GetAccount(r.Context(), accountID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger().Info("已新增保活账号",
		"账号", created.Name,
		"站点", created.Site,
		"操作员", identity.Admin.Username,
	)
	writeJSON(w, http.StatusCreated, newAccountView(created))
}

// handleUpdateAccount 编辑保活账号：非敏感字段整体覆盖，敏感字段留空保持原值。
func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := accountIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	var payload accountPayload
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	existing, err := s.deps.Store.GetAccount(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	applyAccountPayload(existing, &payload)
	if err := applyAccountSecrets(existing, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	existing.Normalize()
	if err := existing.Validate(); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := ValidateAccountNetwork(existing); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_url", err.Error())
		return
	}
	if err := s.deps.Store.UpdateAccount(r.Context(), existing); err != nil {
		s.writeStoreError(w, err)
		return
	}

	updated, err := s.deps.Store.GetAccount(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger().Info("已更新保活账号",
		"账号", updated.Name,
		"站点", updated.Site,
		"操作员", identity.Admin.Username,
	)
	writeJSON(w, http.StatusOK, newAccountView(updated))
}

// handleDeleteAccount 删除保活账号（历史日志保留）。
func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := accountIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := s.deps.Store.DeleteAccount(r.Context(), id); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger().Info("已删除保活账号", "账号ID", id, "操作员", identity.Admin.Username)
	w.WriteHeader(http.StatusNoContent)
}

// setAccountEnabledPayload 是启停开关请求体。
type setAccountEnabledPayload struct {
	Enabled bool `json:"enabled"`
}

// handleSetAccountEnabled 切换账号启停状态。
func (s *Server) handleSetAccountEnabled(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := accountIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	var payload setAccountEnabledPayload
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if err := s.deps.Store.SetAccountEnabled(r.Context(), id, payload.Enabled); err != nil {
		s.writeStoreError(w, err)
		return
	}
	account, err := s.deps.Store.GetAccount(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.logger().Info("已切换账号启停状态",
		"账号", account.Name,
		"启用", payload.Enabled,
		"操作员", identity.Admin.Username,
	)
	writeJSON(w, http.StatusOK, newAccountView(account))
}

// applyAccountPayload 把请求体中的非敏感字段写入账号对象。
func applyAccountPayload(account *db.Account, payload *accountPayload) {
	account.Name = strings.TrimSpace(payload.Name)
	account.Site = strings.TrimSpace(payload.Site)
	account.LoginURL = strings.TrimSpace(payload.LoginURL)
	account.LoginMode = strings.TrimSpace(payload.LoginMode)
	account.Username = strings.TrimSpace(payload.Username)
	account.CaptchaStrategy = strings.TrimSpace(payload.CaptchaStrategy)
	account.CaptchaType = strings.TrimSpace(payload.CaptchaType)
	account.CaptchaSiteKey = strings.TrimSpace(payload.CaptchaSiteKey)
	account.SuccessURLKeyword = strings.TrimSpace(payload.SuccessURLKeyword)
	account.SuccessSelector = strings.TrimSpace(payload.SuccessSelector)
	account.ProxyMode = strings.TrimSpace(payload.ProxyMode)
	account.ProxyURL = strings.TrimSpace(payload.ProxyURL)
	account.ProxyUsername = strings.TrimSpace(payload.ProxyUsername)
	account.NotifyPolicy = strings.TrimSpace(payload.NotifyPolicy)

	if payload.Enabled != nil {
		account.Enabled = *payload.Enabled
	}
	if payload.Selectors != nil {
		account.Selectors = *payload.Selectors
	}
	if payload.BrowseMinSeconds != nil {
		account.BrowseMinSeconds = *payload.BrowseMinSeconds
	}
	if payload.BrowseMaxSeconds != nil {
		account.BrowseMaxSeconds = *payload.BrowseMaxSeconds
	}
	if payload.IntervalDays != nil {
		account.IntervalDays = *payload.IntervalDays
	}
	if payload.IntervalJitterHours != nil {
		account.IntervalJitterHours = *payload.IntervalJitterHours
	}
	if payload.ReadonlyWhitelist != nil {
		account.ReadonlyWhitelist = payload.ReadonlyWhitelist
	}
}

// applyAccountSecrets 处理敏感字段：留空保持原值，clear_* 显式清空。
func applyAccountSecrets(account *db.Account, payload *accountPayload) error {
	if payload.ClearPassword {
		account.Password = ""
	} else if payload.Password != nil && strings.TrimSpace(*payload.Password) != "" {
		account.Password = *payload.Password
	}

	if payload.ClearTOTPSecret {
		account.TOTPSecret = ""
	} else if payload.TOTPSecret != nil {
		trimmed := strings.TrimSpace(*payload.TOTPSecret)
		if trimmed != "" {
			normalized, err := crypto.NormalizeTOTPSecret(trimmed)
			if err != nil {
				return fmt.Errorf("2FA TOTP 密钥格式非法: %w", err)
			}
			account.TOTPSecret = normalized
		}
	}

	if payload.ClearProxySecret {
		account.ProxyPassword = ""
	} else if payload.ProxyPassword != nil && strings.TrimSpace(*payload.ProxyPassword) != "" {
		account.ProxyPassword = *payload.ProxyPassword
	}
	return nil
}

// accountIDFromRequest 从路径参数解析账号 ID。
func accountIDFromRequest(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.PathValue("id"))
	accountID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || accountID <= 0 {
		return 0, fmt.Errorf("账号 ID %q 非法", raw)
	}
	return accountID, nil
}

// writeStoreError 把数据层错误映射为 HTTP 响应。
func (s *Server) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "目标记录不存在")
	case errors.Is(err, db.ErrDuplicate):
		writeError(w, http.StatusConflict, "duplicate", err.Error())
	default:
		s.logger().Error("数据层操作失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
	}
}
