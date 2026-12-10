package notify

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime"
	"strings"
	"time"

	"site-keepalive/internal/config"
)

// DefaultScreenshotCID 是失败截图在邮件中的 Content-ID。
const DefaultScreenshotCID = "screenshot@site-keepalive"

// maxSubjectRunes 是主题最大字符数（防止超长头部）。
const maxSubjectRunes = 200

// BuildMessage 生成符合 RFC 5322 / MIME 的原始邮件字节流。
//
// 安全要点：所有头部字段在写入前都会剥离 CR/LF 与 NUL，杜绝邮件头注入；
// 有内嵌图片时使用 multipart/related，HTML 通过 cid: 引用，兼容 Gmail / QQ / Outlook。
func BuildMessage(message Message) ([]byte, error) {
	from := SanitizeHeader(message.From)
	if from == "" {
		return nil, fmt.Errorf("notify: 缺少发件人")
	}
	recipients := make([]string, 0, len(message.To))
	for _, item := range message.To {
		if cleaned := SanitizeHeader(item); cleaned != "" {
			recipients = append(recipients, cleaned)
		}
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("notify: 缺少收件人")
	}

	subject := sanitizeSubject(message.Subject)
	if subject == "" {
		subject = "AnyWeb 保活通知"
	}

	var buffer bytes.Buffer
	writeHeader := func(name, value string) {
		buffer.WriteString(name)
		buffer.WriteString(": ")
		buffer.WriteString(value)
		buffer.WriteString("\r\n")
	}

	writeHeader("From", from)
	writeHeader("To", strings.Join(recipients, ", "))
	writeHeader("Subject", mime.BEncoding.Encode("UTF-8", subject))
	writeHeader("Date", time.Now().Format(time.RFC1123Z))
	writeHeader("MIME-Version", "1.0")
	writeHeader("Message-ID", fmt.Sprintf("<%d@site-keepalive>", time.Now().UnixNano()))
	writeHeader("X-Mailer", "AnyWeb-Keepalive")

	if len(message.InlineImages) == 0 {
		writeHeader("Content-Type", `text/html; charset="UTF-8"`)
		writeHeader("Content-Transfer-Encoding", "base64")
		buffer.WriteString("\r\n")
		buffer.WriteString(encodeBase64Lines([]byte(message.HTMLBody)))
		return buffer.Bytes(), nil
	}

	boundary := fmt.Sprintf("site-keepalive-%d", time.Now().UnixNano())
	writeHeader("Content-Type", fmt.Sprintf(`multipart/related; type="text/html"; boundary="%s"`, boundary))
	buffer.WriteString("\r\n")

	buffer.WriteString("--")
	buffer.WriteString(boundary)
	buffer.WriteString("\r\n")
	buffer.WriteString(`Content-Type: text/html; charset="UTF-8"` + "\r\n")
	buffer.WriteString("Content-Transfer-Encoding: base64\r\n")
	buffer.WriteString("\r\n")
	buffer.WriteString(encodeBase64Lines([]byte(message.HTMLBody)))

	for _, image := range message.InlineImages {
		if len(image.Data) == 0 {
			continue
		}
		contentID := SanitizeHeader(image.ContentID)
		if contentID == "" {
			contentID = DefaultScreenshotCID
		}
		filename := SanitizeHeader(image.Filename)
		if filename == "" {
			filename = "screenshot.png"
		}
		buffer.WriteString("--")
		buffer.WriteString(boundary)
		buffer.WriteString("\r\n")
		buffer.WriteString("Content-Type: image/png\r\n")
		buffer.WriteString("Content-Transfer-Encoding: base64\r\n")
		buffer.WriteString("Content-ID: <" + contentID + ">\r\n")
		buffer.WriteString("Content-Disposition: inline; filename=\"" + filename + "\"\r\n")
		buffer.WriteString("\r\n")
		buffer.WriteString(encodeBase64Lines(image.Data))
	}

	buffer.WriteString("--")
	buffer.WriteString(boundary)
	buffer.WriteString("--\r\n")
	return buffer.Bytes(), nil
}

// sanitizeSubject 清理主题：剥离 CR/LF/NUL、去首尾空白并限制长度。
func sanitizeSubject(subject string) string {
	cleaned := SanitizeHeader(subject)
	runes := []rune(cleaned)
	if len(runes) > maxSubjectRunes {
		return string(runes[:maxSubjectRunes])
	}
	return cleaned
}

// encodeBase64Lines 把数据编码为 base64 并按 76 字符换行（CRLF）。
func encodeBase64Lines(data []byte) string {
	encoded := base64.StdEncoding.EncodeToString(data)
	var builder strings.Builder
	builder.Grow(len(encoded) + len(encoded)/76*2 + 4)
	for len(encoded) > 76 {
		builder.WriteString(encoded[:76])
		builder.WriteString("\r\n")
		encoded = encoded[76:]
	}
	builder.WriteString(encoded)
	builder.WriteString("\r\n")
	return builder.String()
}

// SubjectFor 返回带状态前缀的邮件主题。
func SubjectFor(success bool, accountName string) string {
	prefix := "【保活告警】"
	if success {
		prefix = "【保活成功】"
	}
	return sanitizeSubject(prefix + SanitizeHeader(accountName))
}

// FormatTime 把 Unix 秒格式化为北京时间文本（空值显示为"—"）。
func FormatTime(unixSeconds int64) string {
	if unixSeconds <= 0 {
		return "—"
	}
	return config.FormatUnix(unixSeconds)
}
