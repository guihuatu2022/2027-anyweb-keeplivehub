package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"site-keepalive/internal/config"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

const (
	// DefaultAdminUsername 是首次启动自动创建的管理员用户名。
	DefaultAdminUsername = "admin"
	// MinIdleMinutes 是会话空闲超时的最小分钟数。
	MinIdleMinutes = 5
	// MaxIdleMinutes 是会话空闲超时的最大分钟数。
	MaxIdleMinutes = 120
	// DefaultIdleMinutes 是会话空闲超时的默认分钟数。
	DefaultIdleMinutes = 20
	// MaxUserAgentRunes 是写入会话表的 User-Agent 最大字符数。
	MaxUserAgentRunes = 255
)

// Options 是鉴权服务的可选项。
type Options struct {
	// Clock 允许测试注入可控时钟；为空时使用 time.Now。
	Clock func() time.Time
	// MaxFailures 是触发锁定前允许的连续失败次数；非正数时取 MaxLoginFailures。
	MaxFailures int
	// LockDuration 是锁定时长；非正数时取 LoginLockDuration。
	LockDuration time.Duration
	// Logger 是日志器；为空时使用 slog.Default()。
	Logger *slog.Logger
}

// Service 提供管理员初始化、登录、会话校验、改密与限流能力。
type Service struct {
	store   *db.Store
	logger  *slog.Logger
	limiter *Limiter
	now     func() time.Time

	dummyOnce sync.Once
	dummyHash string
}

// Identity 是一次通过 Bearer 令牌校验后的身份信息。
type Identity struct {
	Admin     *db.Admin
	Session   *db.Session
	TokenHash string
	// Token 是本次请求携带的明文令牌，仅用于主动登出时定位会话，禁止写日志。
	Token string
}

// LoginRequest 是登录请求参数。
type LoginRequest struct {
	Username  string
	Password  string
	RemoteIP  string
	UserAgent string
}

// LoginResult 是登录成功后的返回内容（Token 为明文，仅下发一次）。
type LoginResult struct {
	Token       string
	ExpiresAt   time.Time
	IdleTimeout time.Duration
	Admin       *db.Admin
}

// BootstrapResult 是首次启动管理员初始化结果。
type BootstrapResult struct {
	// Created 表示本次是否真的创建了管理员。
	Created bool
	// Username 是管理员用户名。
	Username string
	// GeneratedPassword 仅在自动生成密码时非空，用于一次性展示。
	GeneratedPassword string
	// PasswordSource 描述密码来源（环境变量 / 自动生成）。
	PasswordSource string
	// AdminID 是新建管理员的 ID。
	AdminID int64
}

// NewService 构造鉴权服务。
func NewService(store *db.Store, opts Options) (*Service, error) {
	if store == nil {
		return nil, errors.New("auth: 缺少数据层")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Service{
		store:   store,
		logger:  logger,
		now:     clock,
		limiter: NewLimiter(store, clock, opts.MaxFailures, opts.LockDuration),
	}, nil
}

// Bootstrap 在数据库没有管理员时创建初始管理员：
//   - 优先使用环境变量 INIT_ADMIN_PASSWORD 提供的密码；
//   - 未提供时用 crypto/rand 生成 20 位高强度随机密码，写入日志并打印到 out 一次。
//
// 密码只以 bcrypt 哈希入库，明文不会写入数据库或日志文件。
func (s *Service) Bootstrap(ctx context.Context, initialPassword string, out io.Writer) (BootstrapResult, error) {
	adminCount, err := s.store.CountAdmins(ctx)
	if err != nil {
		return BootstrapResult{}, err
	}
	if adminCount > 0 {
		s.logger.Info("管理员账号已存在，跳过初始化", "管理员数量", adminCount)
		return BootstrapResult{}, nil
	}

	password := strings.TrimSpace(initialPassword)
	source := "环境变量 " + config.EnvInitAdminPassword
	generated := false
	if password == "" {
		password, err = crypto.GeneratePassword()
		if err != nil {
			return BootstrapResult{}, err
		}
		generated = true
		source = "自动生成"
	}
	if err := crypto.ValidatePasswordPolicy(password); err != nil {
		return BootstrapResult{}, fmt.Errorf("%s 提供的管理员密码不符合安全策略: %w", config.EnvInitAdminPassword, err)
	}

	passwordHash, err := crypto.HashPassword(password)
	if err != nil {
		return BootstrapResult{}, err
	}
	adminID, err := s.store.CreateAdmin(ctx, DefaultAdminUsername, passwordHash)
	if err != nil {
		return BootstrapResult{}, err
	}

	s.logger.Info("已创建初始管理员账号",
		"用户名", DefaultAdminUsername,
		"管理员ID", adminID,
		"密码来源", source,
	)

	result := BootstrapResult{
		Created:        true,
		Username:       DefaultAdminUsername,
		PasswordSource: source,
		AdminID:        adminID,
	}
	if generated {
		result.GeneratedPassword = password
		if out != nil {
			fmt.Fprintf(out, `
================================================================================
  首次启动：已自动生成后台管理员账号，请立即抄录并登录后修改密码！

      用户名： %s
      密  码： %s

  提示：该密码仅在此处显示一次，数据库中只保存 bcrypt 哈希，无法找回；
        如已丢失，可设置环境变量 INIT_ADMIN_PASSWORD 并清空数据库后重新初始化。
================================================================================

`, DefaultAdminUsername, password)
		}
	}
	return result, nil
}

// Login 校验凭据并签发会话令牌。失败会计入来源 IP 的防爆破限流。
func (s *Service) Login(ctx context.Context, req LoginRequest) (*LoginResult, error) {
	ip := strings.TrimSpace(req.RemoteIP)

	state, err := s.limiter.Check(ctx, ip)
	if err != nil {
		return nil, err
	}
	if state.Locked {
		return nil, &LockedError{IP: ip, Until: state.LockedUntil}
	}

	username := strings.TrimSpace(req.Username)
	password := req.Password
	if username == "" || password == "" {
		return nil, s.recordFailure(ctx, ip)
	}

	admin, err := s.store.AdminByUsername(ctx, username)
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) {
			return nil, err
		}
		// 账号不存在时也执行一次等价的 bcrypt 校验，避免通过响应耗时枚举账号。
		s.burnPasswordComparison(password)
		return nil, s.recordFailure(ctx, ip)
	}
	if !crypto.VerifyPassword(admin.PasswordHash, password) {
		return nil, s.recordFailure(ctx, ip)
	}

	if err := s.limiter.Reset(ctx, ip); err != nil {
		s.logger.Warn("清除登录失败计数失败（不影响本次登录）", "error", err)
	}

	idle, err := s.IdleTimeout(ctx)
	if err != nil {
		return nil, err
	}
	token, err := NewSessionToken()
	if err != nil {
		return nil, err
	}

	now := s.now()
	session := &db.Session{
		AdminID:    admin.ID,
		TokenHash:  HashSessionToken(token),
		IP:         ip,
		UserAgent:  truncateRunes(req.UserAgent, MaxUserAgentRunes),
		CreatedAt:  now.Unix(),
		LastSeenAt: now.Unix(),
		ExpiresAt:  now.Add(idle).Unix(),
	}
	if _, err := s.store.CreateSession(ctx, session); err != nil {
		return nil, err
	}

	s.logger.Info("管理员登录成功",
		"用户名", admin.Username,
		"来源IP", ip,
		"会话到期", config.FormatUnix(session.ExpiresAt),
	)
	return &LoginResult{
		Token:       token,
		ExpiresAt:   time.Unix(session.ExpiresAt, 0),
		IdleTimeout: idle,
		Admin:       admin,
	}, nil
}

// recordFailure 记录一次登录失败，并把结果转换为对外的错误类型。
func (s *Service) recordFailure(ctx context.Context, ip string) error {
	state, err := s.limiter.Fail(ctx, ip)
	if err != nil {
		return err
	}
	if state.Locked {
		s.logger.Warn("登录失败次数达到上限，已锁定来源 IP",
			"来源IP", ip,
			"解锁时间", config.FormatUnix(state.LockedUntil.Unix()),
		)
		return &LockedError{IP: ip, Until: state.LockedUntil}
	}
	return &InvalidCredentialsError{RemainingAttempts: state.RemainingAttempts}
}

// Authenticate 校验 Bearer 令牌并实施滑动空闲超时（每次请求自动续期）。
func (s *Service) Authenticate(ctx context.Context, token string) (*Identity, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, ErrUnauthenticated
	}
	tokenHash := HashSessionToken(trimmed)

	session, err := s.store.SessionByTokenHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}

	now := s.now()
	if session.ExpiresAt <= now.Unix() {
		if err := s.store.DeleteSession(ctx, tokenHash); err != nil {
			s.logger.Warn("清理过期会话失败", "error", err)
		}
		return nil, ErrSessionExpired
	}

	admin, err := s.store.AdminByID(ctx, session.AdminID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			if err := s.store.DeleteSession(ctx, tokenHash); err != nil {
				s.logger.Warn("清理孤立会话失败", "error", err)
			}
			return nil, ErrUnauthenticated
		}
		return nil, err
	}

	idle, err := s.IdleTimeout(ctx)
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(idle)
	if err := s.store.TouchSession(ctx, tokenHash, now.Unix(), expiresAt.Unix()); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return nil, ErrUnauthenticated
		}
		return nil, err
	}
	session.LastSeenAt = now.Unix()
	session.ExpiresAt = expiresAt.Unix()

	return &Identity{Admin: admin, Session: session, TokenHash: tokenHash, Token: trimmed}, nil
}

// Logout 主动销毁当前会话（幂等：会话不存在也视为成功）。
func (s *Service) Logout(ctx context.Context, token string) error {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil
	}
	return s.store.DeleteSession(ctx, HashSessionToken(trimmed))
}

// ChangePassword 校验原密码后更新密码，并注销该管理员的全部旧会话。
func (s *Service) ChangePassword(ctx context.Context, adminID int64, oldPassword, newPassword string) error {
	if adminID <= 0 {
		return ErrUnauthenticated
	}
	admin, err := s.store.AdminByID(ctx, adminID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return ErrUnauthenticated
		}
		return err
	}
	if !crypto.VerifyPassword(admin.PasswordHash, oldPassword) {
		return ErrWrongPassword
	}
	if oldPassword == newPassword {
		return ErrPasswordUnchanged
	}
	if err := crypto.ValidatePasswordPolicy(newPassword); err != nil {
		return err
	}
	passwordHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.store.UpdateAdminPasswordAndRevokeSessions(ctx, adminID, passwordHash); err != nil {
		return err
	}
	s.logger.Info("管理员密码已更新，全部旧会话已注销", "用户名", admin.Username)
	return nil
}

// IdleMinutes 返回当前生效的会话空闲超时分钟数（自动收敛到 5~120）。
func (s *Service) IdleMinutes(ctx context.Context) (int, error) {
	minutes, err := s.store.GetIntSetting(ctx, db.SettingSessionIdleMinutes, DefaultIdleMinutes)
	if err != nil {
		return 0, err
	}
	return clampIdleMinutes(minutes), nil
}

// IdleTimeout 返回当前生效的会话空闲超时。
func (s *Service) IdleTimeout(ctx context.Context) (time.Duration, error) {
	minutes, err := s.IdleMinutes(ctx)
	if err != nil {
		return 0, err
	}
	return time.Duration(minutes) * time.Minute, nil
}

// SetIdleTimeout 修改会话空闲超时（仅允许 5~120 分钟）。
func (s *Service) SetIdleTimeout(ctx context.Context, minutes int) error {
	if minutes < MinIdleMinutes || minutes > MaxIdleMinutes {
		return ErrInvalidIdleMinutes
	}
	return s.store.SetValue(ctx, db.SettingSessionIdleMinutes, strconv.Itoa(minutes))
}

// PurgeStaleData 清理长期未更新的登录失败记录，返回清理条数。
func (s *Service) PurgeStaleData(ctx context.Context) (int64, error) {
	cutoff := s.now().Add(-LoginAttemptRetention).Unix()
	return s.store.PurgeLoginAttempts(ctx, cutoff)
}

// burnPasswordComparison 执行一次无意义的 bcrypt 校验以对齐响应耗时。
func (s *Service) burnPasswordComparison(password string) {
	_ = crypto.VerifyPassword(s.dummyPassword(), password)
}

// dummyPassword 惰性生成用于耗时对齐的固定 bcrypt 哈希。
func (s *Service) dummyPassword() string {
	s.dummyOnce.Do(func() {
		hash, err := crypto.HashPassword("dummy-password-for-timing-equalisation-only")
		if err != nil {
			// 兜底：即使哈希失败也保留一个字符串，避免空哈希导致校验直接短路。
			hash = "$2a$12$dummydummydummydummydudummydummydummydummydummydummydum"
		}
		s.dummyHash = hash
	})
	return s.dummyHash
}

// clampIdleMinutes 把配置值收敛到允许区间。
func clampIdleMinutes(minutes int) int {
	if minutes < MinIdleMinutes {
		return MinIdleMinutes
	}
	if minutes > MaxIdleMinutes {
		return MaxIdleMinutes
	}
	return minutes
}

// truncateRunes 按字符（而非字节）截断文本，避免截断出非法 UTF-8。
func truncateRunes(text string, limit int) string {
	trimmed := strings.TrimSpace(text)
	if limit <= 0 {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= limit {
		return trimmed
	}
	return string(runes[:limit])
}
