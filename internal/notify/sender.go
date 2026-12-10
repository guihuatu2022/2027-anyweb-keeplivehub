// Package notify 负责 SMTP 邮件通知：SSL/TLS 与 STARTTLS 发信、
// 600px 卡片式纯内联 CSS 邮件模板、CID 内嵌失败截图与邮件头注入防护。
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Config 是 SMTP 发信配置（由系统设置解密后提供）。
type Config struct {
	// Host 是 SMTP 服务器地址。
	Host string
	// Port 是 SMTP 端口。
	Port int
	// Encryption 取值 ssl / starttls / none。
	Encryption string
	// Username 是登录用户名。
	Username string
	// Password 是密码或授权码（敏感，仅内存使用）。
	Password string
	// From 是发件人。
	From string
	// To 是收件人列表（逗号分隔）。
	To string
}

// Encryption 常量。
const (
	EncryptionSSL      = "ssl"
	EncryptionStartTLS = "starttls"
	EncryptionNone     = "none"
)

// ErrNotConfigured 表示 SMTP 未配置完整。
var ErrNotConfigured = errors.New("notify: SMTP 未配置（缺少主机或收件人）")

// headerSanitizer 剥离 CR/LF 与多余空白，防止邮件头注入。
var headerSanitizer = strings.NewReplacer("\r", "", "\n", "", "\x00", "")

// SanitizeHeader 清理邮件头字段，防止 CRLF 注入。
func SanitizeHeader(value string) string {
	return strings.TrimSpace(headerSanitizer.Replace(value))
}

// SplitRecipients 拆分并清理收件人列表。
func SplitRecipients(raw string) []string {
	parts := strings.Split(raw, ",")
	recipients := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := SanitizeHeader(part)
		if trimmed != "" {
			recipients = append(recipients, trimmed)
		}
	}
	return recipients
}

// Sender 抽象发信动作，便于单元测试与替换实现。
type Sender interface {
	Send(ctx context.Context, config Config, message *Message) error
}

// Message 是一封待发送的邮件。
type Message struct {
	// From 是发件人。
	From string
	// To 是收件人列表。
	To []string
	// Subject 是邮件主题。
	Subject string
	// HTMLBody 是 HTML 正文。
	HTMLBody string
	// InlineImages 是 CID 内嵌图片（ContentID 不含尖括号）。
	InlineImages []InlineImage
}

// InlineImage 是一张 CID 内嵌图片。
type InlineImage struct {
	// ContentID 是 CID 标识，例如 "screenshot@site-keepalive"。
	ContentID string
	// Filename 是附件名。
	Filename string
	// Data 是 PNG 字节。
	Data []byte
}

// SMTPClient 是真实 SMTP 发信实现。
type SMTPClient struct {
	// DialTimeout 是建连超时。
	DialTimeout time.Duration
	// TLSConfig 允许测试注入证书；为空时使用系统默认配置。
	TLSConfig *tls.Config
}

// NewSMTPClient 构造 SMTP 发信客户端。
func NewSMTPClient() *SMTPClient {
	return &SMTPClient{DialTimeout: 20 * time.Second}
}

// Send 发送邮件。
func (c *SMTPClient) Send(ctx context.Context, cfg Config, message *Message) error {
	if message == nil {
		return errors.New("notify: 邮件内容为空")
	}
	normalized, err := c.normalizeConfig(cfg)
	if err != nil {
		return err
	}

	from := SanitizeHeader(message.From)
	if from == "" {
		from = normalized.From
	}
	if from == "" {
		return errors.New("notify: 缺少发件人")
	}
	recipients := make([]string, 0, len(message.To))
	for _, item := range message.To {
		if cleaned := SanitizeHeader(item); cleaned != "" {
			recipients = append(recipients, cleaned)
		}
	}
	if len(recipients) == 0 {
		return errors.New("notify: 缺少收件人")
	}

	envelopeFrom := envelopeAddress(from)
	raw, err := BuildMessage(Message{
		From:         from,
		To:           recipients,
		Subject:      message.Subject,
		HTMLBody:     message.HTMLBody,
		InlineImages: message.InlineImages,
	})
	if err != nil {
		return err
	}

	address := net.JoinHostPort(normalized.Host, strconv.Itoa(normalized.Port))
	dialer := &net.Dialer{Timeout: c.timeout()}

	var conn net.Conn
	if normalized.Encryption == EncryptionSSL {
		tlsConfig := c.tlsConfig(normalized.Host)
		conn, err = tls.DialWithDialer(dialer, "tcp", address, tlsConfig)
		if err != nil {
			return fmt.Errorf("notify: 建立 SSL/TLS 连接失败: %w", err)
		}
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return fmt.Errorf("notify: 连接 SMTP 服务器失败: %w", err)
		}
	}
	defer conn.Close()

	// 设置整体写入超时，避免半开连接导致任务卡死。
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	}

	client, err := smtp.NewClient(conn, normalized.Host)
	if err != nil {
		return fmt.Errorf("notify: 创建 SMTP 客户端失败: %w", err)
	}
	defer client.Close()

	if normalized.Encryption == EncryptionStartTLS {
		if err := client.StartTLS(c.tlsConfig(normalized.Host)); err != nil {
			return fmt.Errorf("notify: STARTTLS 握手失败: %w", err)
		}
	}
	if normalized.Username != "" {
		auth := smtp.PlainAuth("", normalized.Username, normalized.Password, normalized.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("notify: SMTP 认证失败: %w", err)
		}
	}
	if err := client.Mail(envelopeFrom); err != nil {
		return fmt.Errorf("notify: 设置发件人失败: %w", err)
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(envelopeAddress(recipient)); err != nil {
			return fmt.Errorf("notify: 设置收件人 %s 失败: %w", recipient, err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("notify: 开始写入邮件正文失败: %w", err)
	}
	if _, err := writer.Write(raw); err != nil {
		_ = writer.Close()
		return fmt.Errorf("notify: 写入邮件正文失败: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("notify: 结束邮件正文失败: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("notify: 关闭 SMTP 会话失败: %w", err)
	}
	return nil
}

// normalizeConfig 校验并规范化 SMTP 配置。
func (c *SMTPClient) normalizeConfig(cfg Config) (Config, error) {
	normalized := Config{
		Host:       SanitizeHeader(cfg.Host),
		Port:       cfg.Port,
		Encryption: strings.ToLower(SanitizeHeader(cfg.Encryption)),
		Username:   SanitizeHeader(cfg.Username),
		Password:   cfg.Password,
		From:       SanitizeHeader(cfg.From),
		To:         SanitizeHeader(cfg.To),
	}
	if normalized.Host == "" {
		return Config{}, ErrNotConfigured
	}
	if normalized.Port <= 0 {
		return Config{}, fmt.Errorf("notify: SMTP 端口非法: %d", cfg.Port)
	}
	if normalized.Encryption == "" {
		normalized.Encryption = EncryptionSSL
	}
	switch normalized.Encryption {
	case EncryptionSSL, EncryptionStartTLS, EncryptionNone:
	default:
		return Config{}, fmt.Errorf("notify: 未知的 SMTP 加密方式 %q", cfg.Encryption)
	}
	return normalized, nil
}

// timeout 返回建连超时。
func (c *SMTPClient) timeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 20 * time.Second
}

// tlsConfig 返回 TLS 配置。
func (c *SMTPClient) tlsConfig(host string) *tls.Config {
	if c.TLSConfig != nil {
		cloned := c.TLSConfig.Clone()
		if cloned.ServerName == "" {
			cloned.ServerName = host
		}
		return cloned
	}
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
}

// envelopeAddress 提取 <a@b> 或 a@b 中的纯地址，用于 SMTP 信封。
func envelopeAddress(value string) string {
	trimmed := SanitizeHeader(value)
	if start := strings.LastIndex(trimmed, "<"); start >= 0 {
		if end := strings.LastIndex(trimmed, ">"); end > start {
			return strings.TrimSpace(trimmed[start+1 : end])
		}
	}
	return trimmed
}
