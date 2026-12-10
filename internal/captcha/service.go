package captcha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"site-keepalive/internal/db"
)

const (
	// DefaultPollInterval 是轮询打码结果的默认间隔。
	DefaultPollInterval = 3 * time.Second
	// DefaultPollTimeout 是单次打码的默认最长等待时间。
	DefaultPollTimeout = 180 * time.Second
)

// Options 是打码服务的构造参数。
type Options struct {
	// TwoCaptchaBaseURL 覆盖 2Captcha 接口地址（单元测试用）。
	TwoCaptchaBaseURL string
	// CapSolverBaseURL 覆盖 CapSolver 接口地址（单元测试用）。
	CapSolverBaseURL string
	// HTTPClient 覆盖 HTTP 客户端（单元测试用）。
	HTTPClient httpDoer
	// PollInterval 覆盖轮询间隔。
	PollInterval time.Duration
	// PollTimeout 覆盖单次打码最长等待时间。
	PollTimeout time.Duration
	// Logger 是日志器，为空时使用 slog.Default()。
	Logger *slog.Logger
	// ProviderFactory 直接注入打码平台实现（优先级最高，便于单元测试）。
	ProviderFactory func(kind ProviderKind, apiKey string) (Provider, error)
}

// Service 按系统配置路由到 2Captcha / CapSolver，并统一处理提交与轮询。
type Service struct {
	store        *db.Store
	logger       *slog.Logger
	options      Options
	client       httpDoer
	pollInterval time.Duration
	pollTimeout  time.Duration
}

// New 构造打码服务。
func New(store *db.Store, options Options) (*Service, error) {
	if store == nil {
		return nil, errors.New("captcha: 缺少数据层")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := options.HTTPClient
	if client == nil {
		client = newDefaultHTTPClient()
	}
	pollInterval := options.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	pollTimeout := options.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = DefaultPollTimeout
	}
	return &Service{
		store:        store,
		logger:       logger,
		options:      options,
		client:       client,
		pollInterval: pollInterval,
		pollTimeout:  pollTimeout,
	}, nil
}

// Configured 报告是否已配置打码平台 API Key。
func (s *Service) Configured(ctx context.Context) (bool, error) {
	apiKey, err := s.store.GetSettingDefault(ctx, db.SettingCaptchaAPIKey, "")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(apiKey) != "", nil
}

// ProviderKindOf 返回当前生效的打码平台标识（未配置 API Key 时第二个返回值为 false）。
func (s *Service) ProviderKindOf(ctx context.Context) (ProviderKind, bool, error) {
	kind, err := s.providerKind(ctx)
	if err != nil {
		return "", false, err
	}
	configured, err := s.Configured(ctx)
	if err != nil {
		return "", false, err
	}
	return kind, configured, nil
}

// LowBalanceThreshold 返回低余额告警阈值（美元）。
func (s *Service) LowBalanceThreshold(ctx context.Context) (float64, error) {
	return s.store.GetFloatSetting(ctx, db.SettingCaptchaLowBalanceThreshold, 0.5)
}

// Solve 提交打码任务并轮询直到拿到令牌、超时或失败。
func (s *Service) Solve(ctx context.Context, request SolveRequest) (Solution, error) {
	provider, err := s.provider(ctx)
	if err != nil {
		return Solution{}, err
	}
	normalized, err := request.Normalize()
	if err != nil {
		return Solution{}, err
	}

	startedAt := time.Now()
	taskID, err := provider.Create(ctx, normalized)
	if err != nil {
		return Solution{}, err
	}
	s.logger.Info("已提交打码任务",
		"平台", provider.Kind(),
		"类型", normalized.Type,
		"任务ID", taskID,
	)

	deadline := time.Now().Add(s.pollTimeout)
	for {
		solution, ready, fetchErr := provider.Fetch(ctx, taskID)
		if fetchErr != nil {
			return Solution{}, fetchErr
		}
		if ready {
			token := strings.TrimSpace(solution.Token)
			if token == "" {
				return Solution{}, ErrEmptySolution
			}
			solution.Token = token
			solution.Provider = provider.Kind()
			solution.TaskID = taskID
			s.logger.Info("打码完成",
				"平台", provider.Kind(),
				"任务ID", taskID,
				"耗时毫秒", time.Since(startedAt).Milliseconds(),
			)
			return solution, nil
		}
		if time.Now().After(deadline) {
			return Solution{}, fmt.Errorf("%w（平台 %s，任务 %s）", ErrTimeout, provider.Kind(), taskID)
		}
		timer := time.NewTimer(s.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Solution{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// Balance 查询当前打码平台实时余额。
func (s *Service) Balance(ctx context.Context) (Balance, error) {
	provider, err := s.provider(ctx)
	if err != nil {
		return Balance{}, err
	}
	balance, err := provider.Balance(ctx)
	if err != nil {
		return Balance{}, err
	}
	if balance.Currency == "" {
		balance.Currency = "USD"
	}
	if balance.Provider == "" {
		balance.Provider = provider.Kind()
	}
	return balance, nil
}

// provider 按系统配置构造打码平台客户端。
func (s *Service) provider(ctx context.Context) (Provider, error) {
	kind, err := s.providerKind(ctx)
	if err != nil {
		return nil, err
	}
	apiKey, err := s.store.GetSettingDefault(ctx, db.SettingCaptchaAPIKey, "")
	if err != nil {
		return nil, err
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, ErrNotConfigured
	}
	if s.options.ProviderFactory != nil {
		return s.options.ProviderFactory(kind, apiKey)
	}
	switch kind {
	case ProviderTwoCaptcha:
		return NewTwoCaptcha(apiKey, s.options.TwoCaptchaBaseURL, s.client), nil
	case ProviderCapSolver:
		return NewCapSolver(apiKey, s.options.CapSolverBaseURL, s.client), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, kind)
	}
}

// providerKind 读取并校验打码平台配置。
func (s *Service) providerKind(ctx context.Context) (ProviderKind, error) {
	raw, err := s.store.GetSettingDefault(ctx, db.SettingCaptchaProvider, string(ProviderTwoCaptcha))
	if err != nil {
		return "", err
	}
	kind := ProviderKind(strings.ToLower(strings.TrimSpace(raw)))
	if kind == "" {
		kind = ProviderTwoCaptcha
	}
	switch kind {
	case ProviderTwoCaptcha, ProviderCapSolver:
		return kind, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownProvider, raw)
	}
}
