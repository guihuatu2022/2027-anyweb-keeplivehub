package turnstile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// Settings 是 Turnstile 的完整配置（含解密后的 Secret Key）。
type Settings struct {
	// Enabled 表示后台登录是否启用 Turnstile。
	Enabled bool
	// SiteKey 是公开的站点密钥，下发给前端渲染组件。
	SiteKey string
	// SecretKey 是服务端密钥，仅用于 siteverify，禁止下发前端。
	SecretKey string
	// BypassLoopback 表示 127.0.0.1 直连且无转发头时自动免检。
	BypassLoopback bool
}

// PublicConfig 是可以安全下发给登录页的 Turnstile 配置。
type PublicConfig struct {
	Enabled        bool   `json:"turnstile_enabled"`
	SiteKey        string `json:"site_key"`
	BypassApplied  bool   `json:"bypass_applied"`
	DisabledByFlag bool   `json:"disabled_by_flag"`
	Reason         string `json:"reason,omitempty"`
}

// UpdateInput 是"先验后存"的保存入参。SecretKey 为空表示沿用数据库中的旧值。
type UpdateInput struct {
	Enabled        bool
	SiteKey        string
	SecretKey      string
	BypassLoopback bool
	Token          string
}

// Decision 是登录时人机验证的判定结果。
type Decision struct {
	// Required 表示本次请求确实需要人机验证。
	Required bool
	// Verified 表示验证已通过。
	Verified bool
	// Skipped 表示按配置或急救开关跳过校验。
	Skipped bool
	// Reason 是跳过或判定的原因，便于日志与排错。
	Reason string
}

// Options 是 Turnstile 服务的构造参数。
type Options struct {
	// Disabled 对应 --disable-turnstile / DISABLE_TURNSTILE=1 急救开关。
	Disabled bool
	// Endpoint 覆盖 siteverify 地址（单元测试用）。
	Endpoint string
	// HTTPClient 覆盖 HTTP 客户端（单元测试用）。
	HTTPClient *http.Client
	// Verifier 直接注入校验实现（优先级高于 Endpoint / HTTPClient）。
	Verifier Verifier
	// Logger 是日志器，为空时使用 slog.Default()。
	Logger *slog.Logger
}

// Service 提供 Turnstile 配置读写、登录校验与"先验后存"能力。
type Service struct {
	store    *db.Store
	logger   *slog.Logger
	verifier Verifier
	disabled bool
}

// New 构造 Turnstile 服务。
func New(store *db.Store, opts Options) (*Service, error) {
	if store == nil {
		return nil, errors.New("turnstile: 缺少数据层")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	verifier := opts.Verifier
	if verifier == nil {
		httpVerifier, err := NewHTTPVerifier(opts.Endpoint, opts.HTTPClient)
		if err != nil {
			return nil, err
		}
		verifier = httpVerifier
	}
	return &Service{
		store:    store,
		logger:   logger,
		verifier: verifier,
		disabled: opts.Disabled,
	}, nil
}

// Disabled 返回是否处于急救跳过模式。
func (s *Service) Disabled() bool {
	return s.disabled
}

// Settings 读取当前 Turnstile 配置（含解密后的 Secret Key）。
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	enabled, err := s.store.GetBoolSetting(ctx, db.SettingTurnstileEnabled, false)
	if err != nil {
		return Settings{}, err
	}
	siteKey, err := s.store.GetSettingDefault(ctx, db.SettingTurnstileSiteKey, "")
	if err != nil {
		return Settings{}, err
	}
	secretKey, err := s.store.GetSettingDefault(ctx, db.SettingTurnstileSecretKey, "")
	if err != nil {
		return Settings{}, err
	}
	bypass, err := s.store.GetBoolSetting(ctx, db.SettingTurnstileBypassLoopback, true)
	if err != nil {
		return Settings{}, err
	}
	return Settings{
		Enabled:        enabled,
		SiteKey:        strings.TrimSpace(siteKey),
		SecretKey:      strings.TrimSpace(secretKey),
		BypassLoopback: bypass,
	}, nil
}

// SaveSettings 原子写入 Turnstile 四项配置，Secret Key 加密落盘。
func (s *Service) SaveSettings(ctx context.Context, settings Settings) error {
	writes := []db.SettingWrite{
		{Key: db.SettingTurnstileEnabled, Value: strconv.FormatBool(settings.Enabled), Category: "security"},
		{Key: db.SettingTurnstileSiteKey, Value: strings.TrimSpace(settings.SiteKey), Category: "security"},
		{Key: db.SettingTurnstileSecretKey, Value: strings.TrimSpace(settings.SecretKey), Category: "security", Sensitive: true},
		{Key: db.SettingTurnstileBypassLoopback, Value: strconv.FormatBool(settings.BypassLoopback), Category: "security"},
	}
	if err := s.store.SetSettingsBatch(ctx, writes); err != nil {
		return err
	}
	s.logger.Info("Turnstile 配置已更新",
		"启用", settings.Enabled,
		"SiteKey", crypto.Mask(settings.SiteKey),
		"SecretKey已配置", settings.SecretKey != "",
		"本机免检", settings.BypassLoopback,
	)
	return nil
}

// ShouldBypass 判断本次请求是否命中"SSH 隧道本机直连免检"。
func (s *Service) ShouldBypass(r *http.Request, settings Settings) (bool, string) {
	if r == nil || !settings.BypassLoopback {
		return false, ""
	}
	if !auth.DirectLoopbackWithoutForwarding(r) {
		return false, ""
	}
	return true, "命中 SSH 隧道本机直连免检（127.0.0.1 且无转发头）"
}

// PublicConfig 返回可安全下发给登录页的配置。
func (s *Service) PublicConfig(ctx context.Context, r *http.Request) (PublicConfig, error) {
	settings, err := s.Settings(ctx)
	if err != nil {
		return PublicConfig{}, err
	}
	public := PublicConfig{
		SiteKey:        settings.SiteKey,
		DisabledByFlag: s.disabled,
	}
	if s.disabled {
		public.Reason = "已通过 --disable-turnstile / DISABLE_TURNSTILE 强制跳过"
		return public, nil
	}
	if !settings.Enabled {
		return public, nil
	}
	if bypassed, reason := s.ShouldBypass(r, settings); bypassed {
		public.BypassApplied = true
		public.Reason = reason
		return public, nil
	}
	public.Enabled = true
	return public, nil
}

// Evaluate 在登录流程中执行人机验证判定。
//
// 判定顺序（任何一步命中即短路）：
//  1. 急救开关 --disable-turnstile / DISABLE_TURNSTILE=1；
//  2. 后台未启用 Turnstile；
//  3. 命中 SSH 隧道本机直连免检；
//  4. 校验令牌：缺失 → ErrMissingToken；siteverify 失败 → VerificationError。
func (s *Service) Evaluate(ctx context.Context, r *http.Request, token string) (Decision, error) {
	if s.disabled {
		return Decision{Skipped: true, Reason: "已通过 --disable-turnstile / DISABLE_TURNSTILE 强制跳过"}, nil
	}

	settings, err := s.Settings(ctx)
	if err != nil {
		return Decision{}, err
	}
	if !settings.Enabled {
		return Decision{Skipped: true, Reason: "后台未启用 Turnstile"}, nil
	}
	if bypassed, reason := s.ShouldBypass(r, settings); bypassed {
		return Decision{Skipped: true, Reason: reason}, nil
	}

	trimmedToken := strings.TrimSpace(token)
	if trimmedToken == "" {
		return Decision{Required: true}, ErrMissingToken
	}
	if settings.SecretKey == "" {
		return Decision{Required: true}, fmt.Errorf("%w: 缺少 Secret Key", ErrMissingCredentials)
	}

	response, err := s.verifier.SiteVerify(ctx, settings.SecretKey, trimmedToken, auth.ClientIP(r))
	if err != nil {
		return Decision{Required: true}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !response.Success {
		s.logger.Warn("Turnstile 校验未通过",
			"错误码", strings.Join(response.ErrorCodes, ","),
			"来源IP", auth.ClientIP(r),
		)
		return Decision{Required: true}, &VerificationError{Codes: response.ErrorCodes}
	}
	return Decision{Required: true, Verified: true, Reason: "人机验证通过"}, nil
}

// ValidateUpdate 实现"先验后存"：
// 只有在开启 Turnstile 或修改 Site Key / Secret Key 时，才要求携带本次实测通过的
// 令牌并当场调用 siteverify；仅关闭 Turnstile 或调整本机免检开关时无需验证，
// 避免误配置把管理员锁在门外（防锁死双保险的第二道保险）。
func (s *Service) ValidateUpdate(ctx context.Context, r *http.Request, input UpdateInput) (Settings, error) {
	current, err := s.Settings(ctx)
	if err != nil {
		return Settings{}, err
	}

	next := Settings{
		Enabled:        input.Enabled,
		SiteKey:        strings.TrimSpace(input.SiteKey),
		SecretKey:      current.SecretKey,
		BypassLoopback: input.BypassLoopback,
	}
	if next.SiteKey == "" {
		next.SiteKey = current.SiteKey
	}
	if secret := strings.TrimSpace(input.SecretKey); secret != "" {
		next.SecretKey = secret
	}

	if next.Enabled && (next.SiteKey == "" || next.SecretKey == "") {
		return Settings{}, ErrMissingCredentials
	}
	if !next.Enabled {
		return next, nil
	}

	keysChanged := !current.Enabled ||
		next.SiteKey != current.SiteKey ||
		next.SecretKey != current.SecretKey
	if !keysChanged {
		return next, nil
	}

	token := strings.TrimSpace(input.Token)
	if token == "" {
		return Settings{}, ErrMissingTokenForUpdate
	}
	response, err := s.verifier.SiteVerify(ctx, next.SecretKey, token, auth.ClientIP(r))
	if err != nil {
		return Settings{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if !response.Success {
		s.logger.Warn("Turnstile 先验后存校验未通过",
			"错误码", strings.Join(response.ErrorCodes, ","),
		)
		return Settings{}, &VerificationError{Codes: response.ErrorCodes}
	}
	return next, nil
}
