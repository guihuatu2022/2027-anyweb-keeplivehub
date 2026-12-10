package notify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// quietLogger 丢弃日志输出。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// pngBytes 返回一段带合法 PNG 文件头的样本数据。
func pngBytes() []byte {
	return append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("fake-png-for-cid")...)
}

// headerBlock 返回原始邮件中头部区块的行。
func headerBlock(t *testing.T, raw []byte) []string {
	t.Helper()
	text := string(raw)
	index := strings.Index(text, "\r\n\r\n")
	if index < 0 {
		t.Fatalf("邮件缺少头部与正文分隔符")
	}
	return strings.Split(text[:index], "\r\n")
}

// findHeader 在头部区块中查找指定名称的首行值。
func findHeader(t *testing.T, lines []string, name string) string {
	t.Helper()
	prefix := name + ": "
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

// assertNoInjectedHeader 断言头部区块中不存在注入的 Bcc 头。
func assertNoInjectedHeader(t *testing.T, lines []string) {
	t.Helper()
	for _, line := range lines {
		lowered := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lowered, "bcc:") {
			t.Fatalf("检测到邮件头注入: %q", line)
		}
	}
}

// decodeBase64Body 解码邮件正文中的 base64 区块。
func decodeBase64Body(t *testing.T, body string) string {
	t.Helper()
	cleaned := strings.ReplaceAll(body, "\r\n", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cleaned))
	if err != nil {
		t.Fatalf("正文 base64 解码失败: %v", err)
	}
	return string(decoded)
}

func TestSanitizeHeaderStripsInjection(t *testing.T) {
	cases := map[string]string{
		"normal@example.com":               "normal@example.com",
		"a@b.com\r\nBcc: evil@example.com": "a@b.comBcc: evil@example.com",
		"\nX-Injected: 1\t":                "X-Injected: 1",
		"  padded@example.com  ":           "padded@example.com",
		"with\x00null":                     "withnull",
		"line1\r\nline2\r\nline3":          "line1line2line3",
	}
	for input, want := range cases {
		if got := SanitizeHeader(input); got != want {
			t.Fatalf("SanitizeHeader(%q) 期望 %q，实际 %q", input, want, got)
		}
	}
	if strings.ContainsAny(SanitizeHeader("a\r\nb"), "\r\n") {
		t.Fatal("清理后不应残留 CR/LF")
	}
}

func TestSplitRecipients(t *testing.T) {
	recipients := SplitRecipients(" a@example.com , ,b@example.com,\r\nc@example.com ")
	if len(recipients) != 3 {
		t.Fatalf("收件人数量期望 3，实际 %d（%v）", len(recipients), recipients)
	}
	if recipients[0] != "a@example.com" || recipients[2] != "c@example.com" {
		t.Fatalf("收件人清理异常: %v", recipients)
	}
	if len(SplitRecipients("  ,  ")) != 0 {
		t.Fatal("空收件人列表应返回空切片")
	}
}

func TestBuildMessageSinglePart(t *testing.T) {
	raw, err := BuildMessage(Message{
		From:     "AnyWeb <notify@example.com>",
		To:       []string{"admin@example.com"},
		Subject:  "【保活成功】企业官网",
		HTMLBody: "<html><body>hello 中文</body></html>",
	})
	if err != nil {
		t.Fatalf("构建邮件失败: %v", err)
	}
	lines := headerBlock(t, raw)
	assertNoInjectedHeader(t, lines)

	if got := findHeader(t, lines, "From"); got != "AnyWeb <notify@example.com>" {
		t.Fatalf("From 头异常: %q", got)
	}
	if got := findHeader(t, lines, "To"); got != "admin@example.com" {
		t.Fatalf("To 头异常: %q", got)
	}
	if got := findHeader(t, lines, "MIME-Version"); got != "1.0" {
		t.Fatalf("MIME-Version 头异常: %q", got)
	}
	if got := findHeader(t, lines, "Content-Type"); !strings.Contains(got, "text/html") {
		t.Fatalf("Content-Type 头异常: %q", got)
	}
	if got := findHeader(t, lines, "Subject"); !strings.HasPrefix(strings.ToUpper(got), "=?UTF-8?B?") {
		t.Fatalf("中文主题应使用 RFC 2047 编码，实际 %q", got)
	}

	text := string(raw)
	bodyIndex := strings.Index(text, "\r\n\r\n")
	if bodyIndex < 0 {
		t.Fatal("缺少正文分隔符")
	}
	decoded := decodeBase64Body(t, text[bodyIndex+4:])
	if !strings.Contains(decoded, "hello 中文") {
		t.Fatalf("正文解码异常: %q", decoded)
	}
}

func TestBuildMessageSubjectInjectionIsNeutralized(t *testing.T) {
	raw, err := BuildMessage(Message{
		From:     "notify@example.com",
		To:       []string{"admin@example.com"},
		Subject:  "正常主题\r\nBcc: attacker@example.com\r\nX-Pwn: 1",
		HTMLBody: "<p>x</p>",
	})
	if err != nil {
		t.Fatalf("构建邮件失败: %v", err)
	}
	lines := headerBlock(t, raw)
	assertNoInjectedHeader(t, lines)
	for _, line := range lines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "x-pwn:") {
			t.Fatalf("检测到自定义头注入: %q", line)
		}
	}

	// 收件人与发件人中的 CRLF 同样必须被剥离。
	raw, err = BuildMessage(Message{
		From:     "notify@example.com\r\nBcc: attacker@example.com",
		To:       []string{"admin@example.com\r\nBcc: attacker@example.com"},
		Subject:  "主题",
		HTMLBody: "<p>x</p>",
	})
	if err != nil {
		t.Fatalf("构建邮件失败: %v", err)
	}
	assertNoInjectedHeader(t, headerBlock(t, raw))
}

func TestBuildMessageMultipartWithInlineImage(t *testing.T) {
	image := pngBytes()
	raw, err := BuildMessage(Message{
		From:     "notify@example.com",
		To:       []string{"admin@example.com"},
		Subject:  "【保活告警】企业官网",
		HTMLBody: `<img src="cid:` + DefaultScreenshotCID + `">`,
		InlineImages: []InlineImage{{
			ContentID: DefaultScreenshotCID,
			Filename:  "screenshot.png",
			Data:      image,
		}},
	})
	if err != nil {
		t.Fatalf("构建邮件失败: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"multipart/related",
		"Content-ID: <" + DefaultScreenshotCID + ">",
		"Content-Type: image/png",
		`Content-Disposition: inline; filename="screenshot.png"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("多部分邮件缺少 %q", want)
		}
	}

	// 图片字节必须能通过 base64 还原。
	parts := strings.Split(text, "Content-ID: <"+DefaultScreenshotCID+">")
	if len(parts) != 2 {
		t.Fatalf("Content-ID 出现次数异常: %d", len(parts))
	}
	imagePart := parts[1]
	bodyIndex := strings.Index(imagePart, "\r\n\r\n")
	if bodyIndex < 0 {
		t.Fatal("图片部分缺少正文分隔符")
	}
	body := imagePart[bodyIndex+4:]
	if end := strings.Index(body, "--"); end >= 0 {
		body = body[:end]
	}
	decoded := decodeBase64Body(t, body)
	if !bytes.Equal([]byte(decoded), image) {
		t.Fatal("内嵌图片 base64 还原后与原始字节不一致")
	}
}

func TestRenderReportSuccess(t *testing.T) {
	report := Report{
		AccountName:       "企业官网",
		Site:              "x10",
		Success:           true,
		Trigger:           "schedule",
		StartedAt:         1767300000,
		FinishedAt:        1767300120,
		DurationSeconds:   120,
		BrowseSeconds:     95,
		CaptchaType:       "recaptcha_v2",
		CaptchaDurationMS: 12500,
		VisitedPages:      []string{"https://x10hosting.com/panel", "https://x10hosting.com/services"},
		NextRunAt:         1768600000,
	}
	html := RenderReport(report)

	for _, want := range []string{
		"保活成功",
		"600px",
		colorSuccess,
		"企业官网",
		"x10Hosting",
		"定时调度",
		"reCAPTCHA v2",
		"12.5 秒",
		"95 秒",
		"https://x10hosting.com/panel",
		"北京时间（UTC+8）",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("成功邮件缺少内容 %q", want)
		}
	}
	if strings.Contains(html, "cid:") {
		t.Fatal("成功邮件不应包含内嵌截图")
	}
	if strings.Contains(html, "background:"+colorFailure) {
		t.Fatal("成功邮件不应使用失败配色")
	}
	// 严禁出现任何凭据字样。
	for _, forbidden := range []string{"password", "密码", "secret", "proxy_pass"} {
		if strings.Contains(strings.ToLower(html), forbidden) {
			t.Fatalf("邮件正文不应出现敏感字样 %q", forbidden)
		}
	}
}

func TestRenderReportFailureWithScreenshot(t *testing.T) {
	report := Report{
		AccountName:     "Alwaysdata 主账号",
		Site:            "alwaysdata",
		Success:         false,
		Trigger:         "manual",
		StartedAt:       1767300000,
		FinishedAt:      1767300030,
		DurationSeconds: 30,
		ErrorStage:      "登录提交",
		ErrorMessage:    "用户名或密码错误",
		Screenshot:      pngBytes(),
	}
	html := RenderReport(report)

	for _, want := range []string{
		"保活告警",
		colorFailure,
		"登录提交",
		"用户名或密码错误",
		"cid:" + DefaultScreenshotCID,
		"后台立即测试",
		"Alwaysdata",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("失败邮件缺少内容 %q", want)
		}
	}
	if strings.Contains(html, "下次预计保活") {
		t.Fatal("失败邮件不应展示下次保活时间")
	}
}

func TestRenderReportEscapesHTML(t *testing.T) {
	report := Report{
		AccountName:  `<script>alert(1)</script>`,
		Site:         "custom",
		Success:      false,
		ErrorStage:   `<img src=x onerror=alert(1)>`,
		ErrorMessage: `"><b>injected</b>`,
		StartedAt:    1767300000,
		FinishedAt:   1767300001,
	}
	html := RenderReport(report)
	// 动态内容里的尖括号 / 引号必须全部实体化，因此文档中不允许出现由用户输入
	// 构成的标签开标签或"引号逃逸 + 标签"组合（注意：实体化之后的 onerror=alert
	// 只是文本节点里的普通字符，本身不具备可执行能力，故不作为判据）。
	for _, raw := range []string{"<script", "<img", `"><b>`} {
		if strings.Contains(html, raw) {
			t.Fatalf("动态内容必须进行 HTML 转义，仍出现未转义片段 %q", raw)
		}
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatal("转义后的脚本应以实体形式出现")
	}
	if !strings.Contains(html, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("转义后的 img 标签应以实体形式出现")
	}
}

func TestRenderLowBalanceBanner(t *testing.T) {
	report := Report{
		AccountName: "站点",
		Site:        "custom",
		Success:     true,
		StartedAt:   1767300000,
		FinishedAt:  1767300001,
		LowBalance: &LowBalanceInfo{
			Provider:  "2captcha",
			Amount:    0.32,
			Threshold: 0.5,
			Currency:  "USD",
		},
	}
	html := RenderReport(report)
	for _, want := range []string{colorAmberBg, "0.32", "0.50", "2captcha"} {
		if !strings.Contains(html, want) {
			t.Fatalf("低余额提醒缺少内容 %q", want)
		}
	}

	// 余额充足时不显示提醒。
	report.LowBalance = &LowBalanceInfo{Provider: "2captcha", Amount: 5, Threshold: 0.5, Currency: "USD"}
	if strings.Contains(RenderReport(report), colorAmberBg) {
		t.Fatal("余额充足时不应出现琥珀黄提醒条")
	}
}

func TestBuildMessageRequiresAddresses(t *testing.T) {
	if _, err := BuildMessage(Message{From: "", To: []string{"a@b.com"}, HTMLBody: "x"}); err == nil {
		t.Fatal("缺少发件人应报错")
	}
	if _, err := BuildMessage(Message{From: "a@b.com", To: nil, HTMLBody: "x"}); err == nil {
		t.Fatal("缺少收件人应报错")
	}
}

func TestSMTPClientValidatesConfig(t *testing.T) {
	client := NewSMTPClient()
	message := &Message{From: "a@b.com", To: []string{"c@d.com"}, Subject: "s", HTMLBody: "x"}

	if err := client.Send(context.Background(), Config{}, message); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("缺少主机期望 ErrNotConfigured，实际 %v", err)
	}
	if err := client.Send(context.Background(), Config{Host: "smtp.example.com", Port: 0}, message); err == nil {
		t.Fatal("非法端口应报错")
	}
	if err := client.Send(context.Background(), Config{
		Host: "smtp.example.com", Port: 465, Encryption: "weird",
	}, message); err == nil {
		t.Fatal("未知加密方式应报错")
	}
	if err := client.Send(context.Background(), Config{
		Host: "smtp.example.com", Port: 25, Encryption: EncryptionNone,
	}, &Message{From: "", To: []string{"c@d.com"}}); err == nil {
		t.Fatal("缺少发件人应报错")
	}
	if err := client.Send(context.Background(), Config{
		Host: "smtp.example.com", Port: 25, Encryption: EncryptionNone,
	}, &Message{From: "a@b.com", To: nil}); err == nil {
		t.Fatal("缺少收件人应报错")
	}
}

func TestSMTPClientTLSConfig(t *testing.T) {
	client := NewSMTPClient()
	config := client.tlsConfig("smtp.example.com")
	if config.ServerName != "smtp.example.com" {
		t.Fatalf("ServerName 期望 smtp.example.com，实际 %q", config.ServerName)
	}
	if config.MinVersion < 0x0303 {
		t.Fatalf("TLS 最低版本应为 TLS1.2，实际 %d", config.MinVersion)
	}
}

// fakeSMTPServer 是极简 SMTP 收信服务器（仅用于验证发信链路）。
type fakeSMTPServer struct {
	listener  net.Listener
	mu        sync.Mutex
	messages  []string
	envelopes []string
}

// newFakeSMTPServer 启动本地假 SMTP 服务器。
func newFakeSMTPServer(t *testing.T) *fakeSMTPServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("启动假 SMTP 服务失败: %v", err)
	}
	server := &fakeSMTPServer{listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.handle(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return server
}

// handle 处理单个 SMTP 会话。
func (s *fakeSMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	reply := func(line string) {
		_, _ = writer.WriteString(line + "\r\n")
		_ = writer.Flush()
	}
	reply("220 fake-smtp ready")

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
			reply("250-fake-smtp")
			reply("250 8BITMIME")
		case strings.HasPrefix(command, "MAIL FROM"):
			s.mu.Lock()
			s.envelopes = append(s.envelopes, strings.TrimSpace(line))
			s.mu.Unlock()
			reply("250 OK")
		case strings.HasPrefix(command, "RCPT TO"):
			reply("250 OK")
		case command == "DATA":
			reply("354 End data with <CR><LF>.<CR><LF>")
			var data strings.Builder
			for {
				bodyLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(bodyLine, "\r\n") == "." {
					break
				}
				data.WriteString(bodyLine)
			}
			s.mu.Lock()
			s.messages = append(s.messages, data.String())
			s.mu.Unlock()
			reply("250 OK queued")
		case command == "QUIT":
			reply("221 Bye")
			return
		case command == "RSET":
			reply("250 OK")
		default:
			reply("250 OK")
		}
	}
}

// messageCount 返回收到的邮件数量。
func (s *fakeSMTPServer) messageCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.messages)
}

// lastMessage 返回最近收到的邮件原文。
func (s *fakeSMTPServer) lastMessage(t *testing.T) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.messages) == 0 {
		t.Fatal("假 SMTP 服务器未收到邮件")
	}
	return s.messages[len(s.messages)-1]
}

func TestSMTPClientSendEndToEnd(t *testing.T) {
	server := newFakeSMTPServer(t)
	host, portText, err := net.SplitHostPort(server.listener.Addr().String())
	if err != nil {
		t.Fatalf("解析监听地址失败: %v", err)
	}
	port, convErr := strconv.Atoi(portText)
	if convErr != nil {
		t.Fatalf("解析端口失败: %v", convErr)
	}

	client := NewSMTPClient()
	client.DialTimeout = 5 * time.Second
	err = client.Send(context.Background(), Config{
		Host:       host,
		Port:       port,
		Encryption: EncryptionNone,
		From:       "notify@example.com",
		To:         "admin@example.com",
	}, &Message{
		From:     "AnyWeb <notify@example.com>",
		To:       []string{"admin@example.com"},
		Subject:  "【保活成功】端到端测试",
		HTMLBody: RenderTestEmail(1767300000),
	})
	if err != nil {
		t.Fatalf("发送邮件失败: %v", err)
	}
	if server.messageCount() != 1 {
		t.Fatalf("假服务器应收到 1 封邮件，实际 %d", server.messageCount())
	}

	raw := server.lastMessage(t)
	if !strings.Contains(raw, "MIME-Version: 1.0") {
		t.Fatalf("邮件缺少 MIME-Version: %s", raw)
	}
	lines := strings.Split(raw, "\r\n\r\n")
	if len(lines) < 2 {
		t.Fatal("邮件缺少正文")
	}
	decoded := decodeBase64Body(t, strings.TrimSuffix(lines[1], "\r\n"))
	if !strings.Contains(decoded, "SMTP 配置测试") {
		t.Fatalf("正文内容异常: %q", decoded)
	}
	// 信封发件人必须是纯地址（不含显示名）。
	server.mu.Lock()
	envelope := server.envelopes[0]
	server.mu.Unlock()
	if !strings.Contains(envelope, "notify@example.com") || strings.Contains(envelope, "AnyWeb") {
		t.Fatalf("MAIL FROM 应使用纯地址，实际 %q", envelope)
	}
}

// fakeSender 记录发送调用，用于验证通知策略。
type fakeSender struct {
	mu      sync.Mutex
	calls   int
	lastMsg *Message
	lastCfg Config
	sendErr error
}

func (f *fakeSender) Send(ctx context.Context, config Config, message *Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastMsg = message
	f.lastCfg = config
	return f.sendErr
}

// newNotifyStore 创建带默认配置的临时数据库。
func newNotifyStore(t *testing.T) *db.Store {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 5)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "notify-test.db"), cipher)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.SeedDefaultSettings(context.Background()); err != nil {
		t.Fatalf("写入默认配置失败: %v", err)
	}
	return store
}

// configureSMTP 写入 SMTP 与通知策略配置。
func configureSMTP(t *testing.T, store *db.Store, policy string) {
	t.Helper()
	ctx := context.Background()
	writes := []db.SettingWrite{
		{Key: db.SettingSMTPHost, Value: "smtp.example.com", Category: "smtp"},
		{Key: db.SettingSMTPPort, Value: "465", Category: "smtp"},
		{Key: db.SettingSMTPEncryption, Value: EncryptionSSL, Category: "smtp"},
		{Key: db.SettingSMTPUsername, Value: "notify@example.com", Category: "smtp"},
		{Key: db.SettingSMTPPassword, Value: "smtp-secret", Category: "smtp", Sensitive: true},
		{Key: db.SettingSMTPFrom, Value: "AnyWeb <notify@example.com>", Category: "smtp"},
		{Key: db.SettingSMTPTo, Value: "admin@example.com,ops@example.com", Category: "smtp"},
		{Key: db.SettingNotifyPolicy, Value: policy, Category: "smtp"},
	}
	if err := store.SetSettingsBatch(ctx, writes); err != nil {
		t.Fatalf("写入 SMTP 配置失败: %v", err)
	}
}

func TestServiceSendReportRespectsPolicy(t *testing.T) {
	ctx := context.Background()
	store := newNotifyStore(t)
	configureSMTP(t, store, db.NotifyPolicyFailureOnly)
	sender := &fakeSender{}
	service, err := New(store, Options{Sender: sender, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("构造通知服务失败: %v", err)
	}

	successReport := Report{AccountName: "站点 A", Site: "custom", Success: true, StartedAt: 1767300000, FinishedAt: 1767300001}
	if err := service.SendReport(ctx, successReport); err != nil {
		t.Fatalf("仅失败策略下成功邮件应静默跳过: %v", err)
	}
	if sender.calls != 0 {
		t.Fatalf("仅失败策略下不应发信，实际 %d 次", sender.calls)
	}

	failureReport := Report{
		AccountName:  "站点 A",
		Site:         "custom",
		Success:      false,
		ErrorStage:   "登录提交",
		ErrorMessage: "密码错误",
		StartedAt:    1767300000,
		FinishedAt:   1767300005,
		Screenshot:   pngBytes(),
	}
	if err := service.SendReport(ctx, failureReport); err != nil {
		t.Fatalf("发送失败邮件出错: %v", err)
	}
	if sender.calls != 1 {
		t.Fatalf("失败邮件应发送 1 次，实际 %d", sender.calls)
	}
	if len(sender.lastMsg.InlineImages) != 1 || sender.lastMsg.InlineImages[0].ContentID != DefaultScreenshotCID {
		t.Fatalf("失败邮件应内嵌 CID 截图: %+v", sender.lastMsg.InlineImages)
	}
	if !strings.Contains(sender.lastMsg.Subject, "【保活告警】") {
		t.Fatalf("主题前缀异常: %q", sender.lastMsg.Subject)
	}
	if len(sender.lastMsg.To) != 2 {
		t.Fatalf("收件人应解析为 2 个，实际 %d", len(sender.lastMsg.To))
	}

	// 全部通知策略下成功邮件也要发送。
	configureSMTP(t, store, db.NotifyPolicyAll)
	if err := service.SendReport(ctx, successReport); err != nil {
		t.Fatalf("发送成功邮件出错: %v", err)
	}
	if sender.calls != 2 {
		t.Fatalf("全部通知策略下应发送，实际 %d 次", sender.calls)
	}
	if !strings.Contains(sender.lastMsg.Subject, "【保活成功】") {
		t.Fatalf("成功主题前缀异常: %q", sender.lastMsg.Subject)
	}
	if len(sender.lastMsg.InlineImages) != 0 {
		t.Fatal("成功邮件不应内嵌截图")
	}
}

func TestServiceSendReportNotConfigured(t *testing.T) {
	store := newNotifyStore(t)
	sender := &fakeSender{}
	service, err := New(store, Options{Sender: sender, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("构造通知服务失败: %v", err)
	}
	configured, err := service.Configured(context.Background())
	if err != nil || configured {
		t.Fatalf("默认配置应为未配置: %v %v", configured, err)
	}
	if err := service.SendReport(context.Background(), Report{AccountName: "x", Success: true}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("未配置期望 ErrNotConfigured，实际 %v", err)
	}
	if err := service.SendTest(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("测试邮件未配置期望 ErrNotConfigured，实际 %v", err)
	}
	if sender.calls != 0 {
		t.Fatal("未配置时不应发信")
	}
}

func TestServiceLoadConfigSanitizesHeaders(t *testing.T) {
	store := newNotifyStore(t)
	ctx := context.Background()
	configureSMTP(t, store, db.NotifyPolicyAll)
	if err := store.SetValue(ctx, db.SettingSMTPFrom, "notify@example.com\r\nBcc: evil@example.com"); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	service, err := New(store, Options{Sender: &fakeSender{}, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("构造通知服务失败: %v", err)
	}
	config, policy, err := service.LoadConfig(ctx)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if strings.ContainsAny(config.From, "\r\n") {
		t.Fatalf("发件人必须剥离 CR/LF，实际 %q", config.From)
	}
	if policy != db.NotifyPolicyAll {
		t.Fatalf("通知策略异常: %q", policy)
	}
	if config.Password != "smtp-secret" {
		t.Fatal("SMTP 授权码应从加密存储正确解密")
	}
}

func TestServiceSendTestMail(t *testing.T) {
	store := newNotifyStore(t)
	configureSMTP(t, store, db.NotifyPolicyFailureOnly)
	sender := &fakeSender{}
	service, err := New(store, Options{Sender: sender, Logger: quietLogger(), Clock: func() time.Time {
		return time.Unix(1767300000, 0)
	}})
	if err != nil {
		t.Fatalf("构造通知服务失败: %v", err)
	}
	if err := service.SendTest(context.Background()); err != nil {
		t.Fatalf("发送测试邮件失败: %v", err)
	}
	if sender.calls != 1 {
		t.Fatalf("测试邮件应发送 1 次，实际 %d", sender.calls)
	}
	// 测试邮件不受"仅失败"策略限制。
	if !strings.Contains(sender.lastMsg.Subject, "测试邮件") {
		t.Fatalf("测试邮件主题异常: %q", sender.lastMsg.Subject)
	}
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Fatal("缺少数据层应报错")
	}
}
