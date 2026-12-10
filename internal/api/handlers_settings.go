package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/db"
	"site-keepalive/internal/turnstile"
)

// turnstileSettingsView 是 Turnstile 配置的脱敏视图（绝不返回 Secret Key）。
type turnstileSettingsView struct {
	Enabled          bool   `json:"enabled"`
	SiteKey          string `json:"site_key"`
	SecretConfigured bool   `json:"secret_configured"`
	BypassLoopback   bool   `json:"bypass_loopback"`
	DisabledByFlag   bool   `json:"disabled_by_flag"`
}

// settingsResponse 是系统配置回显结构。
type settingsResponse struct {
	Items              []settingItemView     `json:"items"`
	SessionIdleMinutes int                   `json:"session_idle_minutes"`
	SessionIdleMin     int                   `json:"session_idle_min"`
	SessionIdleMax     int                   `json:"session_idle_max"`
	Turnstile          turnstileSettingsView `json:"turnstile"`
}

// handleGetSettings 返回全部系统配置，敏感项仅返回脱敏值。
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	s.respondSettings(w, r)
}

// respondSettings 构建并输出配置回显。
func (s *Server) respondSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	settings, err := s.deps.Store.ListSettings(ctx, "")
	if err != nil {
		s.logger().Error("读取系统配置失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	items := make([]settingItemView, 0, len(settings))
	for _, setting := range settings {
		items = append(items, newSettingItemView(setting))
	}

	idleMinutes, err := s.deps.Auth.IdleMinutes(ctx)
	if err != nil {
		s.logger().Error("读取会话空闲超时失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}
	turnstileSettings, err := s.deps.Turnstile.Settings(ctx)
	if err != nil {
		s.logger().Error("读取 Turnstile 配置失败", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		return
	}

	writeJSON(w, http.StatusOK, settingsResponse{
		Items:              items,
		SessionIdleMinutes: idleMinutes,
		SessionIdleMin:     auth.MinIdleMinutes,
		SessionIdleMax:     auth.MaxIdleMinutes,
		Turnstile: turnstileSettingsView{
			Enabled:          turnstileSettings.Enabled,
			SiteKey:          turnstileSettings.SiteKey,
			SecretConfigured: turnstileSettings.SecretKey != "",
			BypassLoopback:   turnstileSettings.BypassLoopback,
			DisabledByFlag:   s.deps.Turnstile.Disabled(),
		},
	})
}

// turnstileUpdatePayload 是 Turnstile 配置更新入参。
// TurnstileToken 是"先验后存"所需的本次实测令牌。
type turnstileUpdatePayload struct {
	Enabled        bool   `json:"enabled"`
	SiteKey        string `json:"site_key"`
	SecretKey      string `json:"secret_key"`
	BypassLoopback bool   `json:"bypass_loopback"`
	TurnstileToken string `json:"turnstile_token"`
}

// captchaUpdatePayload 是打码平台配置更新入参（APIKey 为空表示保持原值）。
type captchaUpdatePayload struct {
	Provider            string   `json:"provider"`
	APIKey              string   `json:"api_key"`
	LowBalanceThreshold *float64 `json:"low_balance_threshold"`
}

// smtpUpdatePayload 是 SMTP 配置更新入参（Password 为空表示保持原值）。
type smtpUpdatePayload struct {
	Host         string `json:"host"`
	Port         *int   `json:"port"`
	Encryption   string `json:"encryption"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	From         string `json:"from"`
	To           string `json:"to"`
	NotifyPolicy string `json:"notify_policy"`
}

// updateSettingsRequest 是配置更新请求体，各分区可独立提交。
type updateSettingsRequest struct {
	SessionIdleMinutes *int                    `json:"session_idle_minutes"`
	Turnstile          *turnstileUpdatePayload `json:"turnstile"`
	Captcha            *captchaUpdatePayload   `json:"captcha"`
	SMTP               *smtpUpdatePayload      `json:"smtp"`
}

// handleUpdateSettings 分区更新系统配置。
func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	var payload updateSettingsRequest
	if err := decodeJSONBody(w, r, &payload); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	ctx := r.Context()

	// 防锁死 + 原子性：Turnstile 的"先验后存"必须最先做，且此步只校验、不落盘。
	// 否则若先写入会话超时 / 打码 / SMTP 等分区，再在 Turnstile 校验上失败，
	// 就会出现"接口报错但部分配置已生效"的半更新状态。
	var nextTurnstile *turnstile.Settings
	if payload.Turnstile != nil {
		next, err := s.deps.Turnstile.ValidateUpdate(ctx, r, turnstile.UpdateInput{
			Enabled:        payload.Turnstile.Enabled,
			SiteKey:        payload.Turnstile.SiteKey,
			SecretKey:      payload.Turnstile.SecretKey,
			BypassLoopback: payload.Turnstile.BypassLoopback,
			Token:          payload.Turnstile.TurnstileToken,
		})
		if err != nil {
			s.writeTurnstileError(w, err)
			return
		}
		nextTurnstile = &next
	}

	if payload.SessionIdleMinutes != nil {
		if err := s.deps.Auth.SetIdleTimeout(ctx, *payload.SessionIdleMinutes); err != nil {
			if isValidationError(err) || err == auth.ErrInvalidIdleMinutes {
				writeBadRequest(w, err.Error())
				return
			}
			s.logger().Error("更新会话空闲超时失败", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
			return
		}
	}

	if nextTurnstile != nil {
		if err := s.deps.Turnstile.SaveSettings(ctx, *nextTurnstile); err != nil {
			s.logger().Error("保存 Turnstile 配置失败", "error", err)
			writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
			return
		}
	}

	if payload.Captcha != nil {
		if err := s.applyCaptchaSettings(ctx, payload.Captcha); err != nil {
			s.writeApplyError(w, err, "保存打码平台配置")
			return
		}
	}

	if payload.SMTP != nil {
		if err := s.applySMTPSettings(ctx, payload.SMTP); err != nil {
			s.writeApplyError(w, err, "保存 SMTP 配置")
			return
		}
	}

	s.logger().Info("系统配置已更新", "操作员", identity.Admin.Username)
	s.respondSettings(w, r)
}

// applyCaptchaSettings 校验并写入打码平台配置。
func (s *Server) applyCaptchaSettings(ctx context.Context, payload *captchaUpdatePayload) error {
	writes := make([]db.SettingWrite, 0, 3)

	if provider := strings.ToLower(strings.TrimSpace(payload.Provider)); provider != "" {
		switch provider {
		case "2captcha", "capsolver":
		default:
			return newValidationError("打码平台仅支持 2captcha / capsolver，实际 %q", payload.Provider)
		}
		writes = append(writes, db.SettingWrite{Key: db.SettingCaptchaProvider, Value: provider, Category: "captcha"})
	}

	if apiKey := strings.TrimSpace(payload.APIKey); apiKey != "" {
		writes = append(writes, db.SettingWrite{
			Key:       db.SettingCaptchaAPIKey,
			Value:     apiKey,
			Category:  "captcha",
			Sensitive: true,
		})
	}

	if payload.LowBalanceThreshold != nil {
		threshold := *payload.LowBalanceThreshold
		if threshold < 0 || threshold > 1000 {
			return newValidationError("低余额阈值必须在 0~1000 之间")
		}
		writes = append(writes, db.SettingWrite{
			Key:      db.SettingCaptchaLowBalanceThreshold,
			Value:    strconv.FormatFloat(threshold, 'f', 2, 64),
			Category: "captcha",
		})
	}

	return s.deps.Store.SetSettingsBatch(ctx, writes)
}

// applySMTPSettings 校验并写入 SMTP 配置（邮件头注入防护在此统一处理）。
func (s *Server) applySMTPSettings(ctx context.Context, payload *smtpUpdatePayload) error {
	host := sanitizeHeaderValue(payload.Host)
	if strings.ContainsAny(host, " \t") {
		return newValidationError("SMTP 主机不能包含空白字符")
	}
	if len(host) > 253 {
		return newValidationError("SMTP 主机地址过长")
	}

	port := 465
	if payload.Port != nil {
		port = *payload.Port
	}
	if port < 1 || port > 65535 {
		return newValidationError("SMTP 端口 %d 非法（应为 1~65535）", port)
	}

	encryption := strings.ToLower(strings.TrimSpace(payload.Encryption))
	if encryption == "" {
		encryption = "ssl"
	}
	switch encryption {
	case "ssl", "starttls", "none":
	default:
		return newValidationError("SMTP 加密方式仅支持 ssl / starttls / none，实际 %q", payload.Encryption)
	}

	from := sanitizeHeaderValue(payload.From)
	if from != "" && !strings.Contains(from, "@") {
		return newValidationError("发件人邮箱格式非法")
	}
	to := sanitizeHeaderValue(payload.To)
	for _, address := range strings.Split(to, ",") {
		trimmed := sanitizeHeaderValue(address)
		if trimmed == "" {
			continue
		}
		if !strings.Contains(trimmed, "@") {
			return newValidationError("收件人邮箱 %q 格式非法", trimmed)
		}
	}

	notifyPolicy := strings.TrimSpace(payload.NotifyPolicy)
	if notifyPolicy == "" {
		notifyPolicy = db.NotifyPolicyAll
	}
	switch notifyPolicy {
	case db.NotifyPolicyAll, db.NotifyPolicyFailureOnly:
	default:
		return newValidationError("通知策略仅支持 all / failure_only，实际 %q", payload.NotifyPolicy)
	}

	writes := []db.SettingWrite{
		{Key: db.SettingSMTPHost, Value: host, Category: "smtp"},
		{Key: db.SettingSMTPPort, Value: strconv.Itoa(port), Category: "smtp"},
		{Key: db.SettingSMTPEncryption, Value: encryption, Category: "smtp"},
		{Key: db.SettingSMTPUsername, Value: sanitizeHeaderValue(payload.Username), Category: "smtp"},
		{Key: db.SettingSMTPFrom, Value: from, Category: "smtp"},
		{Key: db.SettingSMTPTo, Value: to, Category: "smtp"},
		{Key: db.SettingNotifyPolicy, Value: notifyPolicy, Category: "smtp"},
	}
	// 密码/授权码留空表示保持原值，避免掩码回显被原样提交后覆盖真实密钥。
	if password := payload.Password; strings.TrimSpace(password) != "" {
		writes = append(writes, db.SettingWrite{
			Key:       db.SettingSMTPPassword,
			Value:     password,
			Category:  "smtp",
			Sensitive: true,
		})
	}
	return s.deps.Store.SetSettingsBatch(ctx, writes)
}

// sanitizeHeaderValue 剥离 CR/LF 并去除首尾空白，防止邮件头注入。
func sanitizeHeaderValue(value string) string {
	replacer := strings.NewReplacer("\r", "", "\n", "")
	return strings.TrimSpace(replacer.Replace(value))
}
