package notify

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"site-keepalive/internal/db"
)

// Options 是邮件通知服务的构造参数。
type Options struct {
	// Sender 是发信实现；为空时使用真实 SMTP 客户端。
	Sender Sender
	// Logger 是日志器，为空时使用 slog.Default()。
	Logger *slog.Logger
	// Clock 允许测试注入时钟。
	Clock func() time.Time
}

// Service 读取 SMTP 配置并发送保活报告邮件。
type Service struct {
	store  *db.Store
	sender Sender
	logger *slog.Logger
	now    func() time.Time
}

// New 构造邮件通知服务。
func New(store *db.Store, options Options) (*Service, error) {
	if store == nil {
		return nil, errors.New("notify: 缺少数据层")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	sender := options.Sender
	if sender == nil {
		sender = NewSMTPClient()
	}
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Service{store: store, sender: sender, logger: logger, now: clock}, nil
}

// LoadConfig 读取 SMTP 配置与通知策略。
// 返回的第二个值是通知策略（all / failure_only）。
func (s *Service) LoadConfig(ctx context.Context) (Config, string, error) {
	host, err := s.store.GetSettingDefault(ctx, db.SettingSMTPHost, "")
	if err != nil {
		return Config{}, "", err
	}
	port, err := s.store.GetIntSetting(ctx, db.SettingSMTPPort, 465)
	if err != nil {
		return Config{}, "", err
	}
	encryption, err := s.store.GetSettingDefault(ctx, db.SettingSMTPEncryption, EncryptionSSL)
	if err != nil {
		return Config{}, "", err
	}
	username, err := s.store.GetSettingDefault(ctx, db.SettingSMTPUsername, "")
	if err != nil {
		return Config{}, "", err
	}
	password, err := s.store.GetSettingDefault(ctx, db.SettingSMTPPassword, "")
	if err != nil {
		return Config{}, "", err
	}
	from, err := s.store.GetSettingDefault(ctx, db.SettingSMTPFrom, "")
	if err != nil {
		return Config{}, "", err
	}
	to, err := s.store.GetSettingDefault(ctx, db.SettingSMTPTo, "")
	if err != nil {
		return Config{}, "", err
	}
	policy, err := s.store.GetSettingDefault(ctx, db.SettingNotifyPolicy, db.NotifyPolicyAll)
	if err != nil {
		return Config{}, "", err
	}
	return Config{
		Host:       SanitizeHeader(host),
		Port:       port,
		Encryption: strings.ToLower(SanitizeHeader(encryption)),
		Username:   SanitizeHeader(username),
		Password:   password,
		From:       SanitizeHeader(from),
		To:         SanitizeHeader(to),
	}, strings.TrimSpace(policy), nil
}

// Configured 报告 SMTP 是否已具备发信条件（主机、发件人、收件人齐全）。
func (s *Service) Configured(ctx context.Context) (bool, error) {
	cfg, _, err := s.LoadConfig(ctx)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.From) == "" {
		return false, nil
	}
	return len(SplitRecipients(cfg.To)) > 0, nil
}

// SendReport 按通知策略发送保活报告。
// 失败时返回错误，但调用方（调度器）应仅记录日志，不得影响任务结果。
func (s *Service) SendReport(ctx context.Context, report Report) error {
	cfg, policy, err := s.LoadConfig(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.From) == "" || len(SplitRecipients(cfg.To)) == 0 {
		return ErrNotConfigured
	}
	if policy == db.NotifyPolicyFailureOnly && report.Success {
		s.logger.Info("通知策略为仅失败告警，跳过成功邮件", "账号", report.AccountName)
		return nil
	}

	message := &Message{
		From:     cfg.From,
		To:       SplitRecipients(cfg.To),
		Subject:  SubjectFor(report.Success, report.AccountName),
		HTMLBody: RenderReport(report),
	}
	if !report.Success && len(report.Screenshot) > 0 {
		message.InlineImages = []InlineImage{{
			ContentID: DefaultScreenshotCID,
			Filename:  "screenshot.png",
			Data:      report.Screenshot,
		}}
	}

	if err := s.sender.Send(ctx, cfg, message); err != nil {
		return err
	}
	s.logger.Info("保活邮件已发送",
		"账号", report.AccountName,
		"结果", map[bool]string{true: "成功", false: "失败"}[report.Success],
		"收件人数", len(message.To),
		"内嵌截图", len(message.InlineImages) > 0,
	)
	return nil
}

// SendTest 发送一封 SMTP 配置测试邮件（不受通知策略限制）。
func (s *Service) SendTest(ctx context.Context) error {
	cfg, _, err := s.LoadConfig(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Host) == "" || strings.TrimSpace(cfg.From) == "" || len(SplitRecipients(cfg.To)) == 0 {
		return ErrNotConfigured
	}
	now := s.now()
	message := &Message{
		From:     cfg.From,
		To:       SplitRecipients(cfg.To),
		Subject:  "【测试邮件】AnyWeb 保活系统 SMTP 配置正常",
		HTMLBody: RenderTestEmail(now.Unix()),
	}
	if err := s.sender.Send(ctx, cfg, message); err != nil {
		return err
	}
	s.logger.Info("SMTP 测试邮件已发送", "收件人数", len(message.To))
	return nil
}
