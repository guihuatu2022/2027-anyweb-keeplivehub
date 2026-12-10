package notify

import (
	"fmt"
	stdhtml "html"
	"strings"
)

// 邮件配色：成功翠绿、失败正红、低余额琥珀黄。
const (
	colorSuccess    = "#16a34a"
	colorFailure    = "#dc2626"
	colorAmberBg    = "#fef3c7"
	colorAmberText  = "#92400e"
	colorText       = "#111827"
	colorMuted      = "#4b5563"
	colorBorder     = "#e5e7eb"
	colorPageBg     = "#f3f4f6"
	cardWidthPixels = 600
)

// LowBalanceInfo 是打码平台低余额提醒信息。
type LowBalanceInfo struct {
	// Provider 是打码平台名称。
	Provider string
	// Amount 是当前余额。
	Amount float64
	// Threshold 是告警阈值。
	Threshold float64
	// Currency 是币种。
	Currency string
}

// Report 是一次保活执行的邮件报告内容（绝不包含任何密码、密钥或代理凭据）。
type Report struct {
	// AccountName 是账号名称。
	AccountName string
	// Site 是站点模板标识。
	Site string
	// Success 表示本次执行是否成功。
	Success bool
	// Trigger 是触发方式（schedule / manual）。
	Trigger string
	// StartedAt / FinishedAt 是起止时间（Unix 秒）。
	StartedAt  int64
	FinishedAt int64
	// DurationSeconds 是总耗时秒数。
	DurationSeconds int
	// BrowseSeconds 是实际只读浏览秒数。
	BrowseSeconds int
	// CaptchaType 是本次触发的人机验证类型。
	CaptchaType string
	// CaptchaDurationMS 是打码耗时（毫秒）。
	CaptchaDurationMS int
	// VisitedPages 是本次访问过的白名单页面。
	VisitedPages []string
	// NextRunAt 是下次预计保活时间（Unix 秒）。
	NextRunAt int64
	// ErrorStage 是失败阶段。
	ErrorStage string
	// ErrorMessage 是失败原因。
	ErrorMessage string
	// Screenshot 是失败全页截图 PNG（成功时为空）。
	Screenshot []byte
	// LowBalance 非空时在邮件底部追加琥珀黄提醒条。
	LowBalance *LowBalanceInfo
}

// siteLabel 返回站点模板的中文展示名。
func siteLabel(site string) string {
	switch strings.TrimSpace(site) {
	case "x10":
		return "x10Hosting"
	case "alwaysdata":
		return "Alwaysdata"
	default:
		return "自定义站点"
	}
}

// triggerLabel 返回触发方式中文名。
func triggerLabel(trigger string) string {
	if strings.TrimSpace(trigger) == "manual" {
		return "后台立即测试"
	}
	return "定时调度"
}

// captchaLabel 返回验证码类型中文名。
func captchaLabel(captchaType string) string {
	switch strings.TrimSpace(captchaType) {
	case "recaptcha_v2":
		return "reCAPTCHA v2"
	case "recaptcha_v3":
		return "reCAPTCHA v3"
	case "turnstile":
		return "Cloudflare Turnstile"
	case "hcaptcha":
		return "hCaptcha"
	default:
		return "未检测到人机验证"
	}
}

// RenderReport 渲染完整邮件 HTML（600px 居中卡片、100% 内联 CSS）。
func RenderReport(report Report) string {
	accent := colorSuccess
	title := "保活成功"
	subtitle := "本次自动保活已顺利完成，以下为执行摘要。"
	if !report.Success {
		accent = colorFailure
		title = "保活告警"
		subtitle = "本次自动保活失败，请根据下方报错与截图排查。"
	}

	rows := make([][2]string, 0, 8)
	rows = append(rows,
		[2]string{"账号名称", report.AccountName},
		[2]string{"所属站点", siteLabel(report.Site)},
		[2]string{"触发方式", triggerLabel(report.Trigger)},
		[2]string{"开始时间", FormatTime(report.StartedAt)},
		[2]string{"结束时间", FormatTime(report.FinishedAt)},
		[2]string{"总耗时", fmt.Sprintf("%d 秒", report.DurationSeconds)},
	)
	if report.Success {
		rows = append(rows,
			[2]string{"实际浏览时长", fmt.Sprintf("%d 秒", report.BrowseSeconds)},
			[2]string{"人机验证", captchaDetail(report.CaptchaType, report.CaptchaDurationMS)},
			[2]string{"下次预计保活", FormatTime(report.NextRunAt)},
		)
	} else {
		rows = append(rows,
			[2]string{"失败阶段", emptyDash(report.ErrorStage)},
		)
	}

	var body strings.Builder
	body.WriteString(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + stdhtml.EscapeString(title) + `</title>
</head>
<body style="margin:0;padding:0;background:` + colorPageBg + `;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:` + colorPageBg + `;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;background:#ffffff;border-radius:12px;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Hiragino Sans GB','Microsoft YaHei',Arial,sans-serif;color:` + colorText + `;box-shadow:0 1px 3px rgba(0,0,0,0.08);">
<tr><td style="height:6px;background:` + accent + `;font-size:0;line-height:0;">&nbsp;</td></tr>
<tr><td style="padding:26px 28px 6px 28px;">
<div style="font-size:21px;font-weight:700;color:` + accent + `;letter-spacing:0.5px;">` + stdhtml.EscapeString(title) + `</div>
<div style="margin-top:8px;font-size:14px;line-height:22px;color:` + colorMuted + `;">` + stdhtml.EscapeString(subtitle) + `</div>
</td></tr>
<tr><td style="padding:14px 28px 4px 28px;">`)

	if !report.Success {
		body.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #fecaca;background:#fef2f2;border-radius:8px;">
<tr><td style="padding:14px 16px;font-size:14px;line-height:22px;color:#991b1b;">
<div style="font-weight:600;">` + stdhtml.EscapeString(emptyDash(report.ErrorStage)) + `</div>
<div style="margin-top:4px;">` + stdhtml.EscapeString(emptyDash(report.ErrorMessage)) + `</div>
</td></tr>
</table>`)
	}

	body.WriteString(renderRows(rows))
	body.WriteString(`</td></tr>`)

	if report.Success && len(report.VisitedPages) > 0 {
		body.WriteString(`<tr><td style="padding:6px 28px 4px 28px;">
<div style="font-size:13px;font-weight:600;color:` + colorMuted + `;margin-bottom:6px;">本次访问的只读页面</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid ` + colorBorder + `;border-radius:8px;">
<tr><td style="padding:12px 14px;font-size:13px;line-height:22px;color:` + colorText + `;word-break:break-all;">` + renderVisitedPages(report.VisitedPages) + `</td></tr>
</table>
</td></tr>`)
	}

	if !report.Success && len(report.Screenshot) > 0 {
		body.WriteString(`<tr><td style="padding:10px 28px 4px 28px;">
<div style="font-size:13px;font-weight:600;color:` + colorMuted + `;margin-bottom:6px;">失败瞬间的完整页面截图</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid ` + colorBorder + `;border-radius:8px;overflow:hidden;">
<tr><td style="padding:0;"><img src="cid:` + DefaultScreenshotCID + `" alt="失败截图" width="544" style="display:block;width:100%;max-width:544px;height:auto;border:0;"></td></tr>
</table>
</td></tr>`)
	}

	body.WriteString(renderLowBalance(report.LowBalance))

	body.WriteString(`<tr><td style="padding:18px 28px 24px 28px;border-top:1px solid ` + colorBorder + `;">
<div style="font-size:12px;line-height:20px;color:#9ca3af;">本邮件由 AnyWeb 网站自动保活系统自动发送，请勿直接回复。<br>所有时间均为北京时间（UTC+8）。</div>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`)

	return body.String()
}

// renderRows 渲染键值网格。
func renderRows(rows [][2]string) string {
	var builder strings.Builder
	builder.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:10px;border:1px solid ` + colorBorder + `;border-radius:8px;">`)
	for index, row := range rows {
		borderTop := ""
		if index > 0 {
			borderTop = "border-top:1px solid " + colorBorder + ";"
		}
		builder.WriteString(`<tr>`)
		builder.WriteString(`<td width="150" style="padding:11px 14px;font-size:13px;color:#6b7280;background:#f9fafb;` + borderTop + `white-space:nowrap;">` + stdhtml.EscapeString(row[0]) + `</td>`)
		builder.WriteString(`<td style="padding:11px 14px;font-size:13px;color:` + colorText + `;` + borderTop + `word-break:break-all;">` + stdhtml.EscapeString(emptyDash(row[1])) + `</td>`)
		builder.WriteString(`</tr>`)
	}
	builder.WriteString(`</table>`)
	return builder.String()
}

// renderVisitedPages 渲染访问页面清单。
func renderVisitedPages(pages []string) string {
	lines := make([]string, 0, len(pages))
	for index, page := range pages {
		if index >= 20 {
			lines = append(lines, "…")
			break
		}
		lines = append(lines, stdhtml.EscapeString(page))
	}
	return strings.Join(lines, "<br>")
}

// renderLowBalance 渲染琥珀黄低余额底栏。
func renderLowBalance(info *LowBalanceInfo) string {
	if info == nil || info.Amount >= info.Threshold {
		return ""
	}
	currency := info.Currency
	if currency == "" {
		currency = "USD"
	}
	provider := info.Provider
	if provider == "" {
		provider = "打码平台"
	}
	message := fmt.Sprintf("打码平台余额不足提醒：%s 当前余额 %.2f %s，已低于告警阈值 %.2f %s，请及时充值以免影响后续保活。",
		provider, info.Amount, currency, info.Threshold, currency)
	return `<tr><td style="padding:8px 28px 4px 28px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:` + colorAmberBg + `;border:1px solid #fcd34d;border-radius:8px;">
<tr><td style="padding:12px 14px;font-size:13px;line-height:21px;color:` + colorAmberText + `;">` + stdhtml.EscapeString(message) + `</td></tr>
</table>
</td></tr>`
}

// captchaDetail 返回"类型（耗时）"文案。
func captchaDetail(captchaType string, durationMS int) string {
	label := captchaLabel(captchaType)
	if durationMS <= 0 {
		return label
	}
	return fmt.Sprintf("%s（打码耗时 %.1f 秒）", label, float64(durationMS)/1000)
}

// emptyDash 把空值替换为破折号。
func emptyDash(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "—"
	}
	return trimmed
}

// RenderTestEmail 渲染一封配置测试邮件。
func RenderTestEmail(now int64) string {
	return RenderReport(Report{
		AccountName:     "SMTP 配置测试",
		Site:            "custom",
		Success:         true,
		Trigger:         "manual",
		StartedAt:       now,
		FinishedAt:      now,
		DurationSeconds: 1,
		BrowseSeconds:   0,
		NextRunAt:       0,
	})
}
