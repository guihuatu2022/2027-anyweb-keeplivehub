package api

import (
	"fmt"

	"site-keepalive/internal/config"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// adminView 是可安全下发的前端管理员信息（绝不包含密码哈希）。
type adminView struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

// newAdminView 构造管理员视图。
func newAdminView(admin *db.Admin) adminView {
	if admin == nil {
		return adminView{}
	}
	return adminView{ID: admin.ID, Username: admin.Username}
}

// accountView 是保活账号的前端视图。
// 这里刻意不包含 Password / TOTPSecret / ProxyPassword 字段，
// 只提供 has_* 标记，从结构上杜绝明文凭据回显。
type accountView struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Site      string `json:"site"`
	Enabled   bool   `json:"enabled"`
	LoginURL  string `json:"login_url"`
	LoginMode string `json:"login_mode"`
	Username  string `json:"username"`

	HasPassword      bool `json:"has_password"`
	HasTOTPSecret    bool `json:"has_totp_secret"`
	HasProxyPassword bool `json:"has_proxy_password"`

	Selectors db.Selectors `json:"selectors"`

	CaptchaStrategy string `json:"captcha_strategy"`
	CaptchaType     string `json:"captcha_type"`
	CaptchaSiteKey  string `json:"captcha_sitekey"`

	SuccessURLKeyword string `json:"success_url_keyword"`
	SuccessSelector   string `json:"success_selector"`

	BrowseMinSeconds int `json:"browse_min_seconds"`
	BrowseMaxSeconds int `json:"browse_max_seconds"`

	IntervalDays        int `json:"interval_days"`
	IntervalJitterHours int `json:"interval_jitter_hours"`

	ReadonlyWhitelist []string `json:"readonly_whitelist"`

	ProxyMode     string `json:"proxy_mode"`
	ProxyURL      string `json:"proxy_url"`
	ProxyUsername string `json:"proxy_username"`

	NotifyPolicy string `json:"notify_policy"`

	LastRunAt     int64  `json:"last_run_at"`
	LastRunAtText string `json:"last_run_at_text"`
	NextRunAt     int64  `json:"next_run_at"`
	NextRunAtText string `json:"next_run_at_text"`
	LastStatus    string `json:"last_status"`
	LastError     string `json:"last_error"`

	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`
}

// newAccountView 把数据层账号转换为前端视图。
func newAccountView(account *db.Account) accountView {
	if account == nil {
		return accountView{}
	}
	whitelist := account.ReadonlyWhitelist
	if whitelist == nil {
		whitelist = []string{}
	}
	return accountView{
		ID:                  account.ID,
		Name:                account.Name,
		Site:                account.Site,
		Enabled:             account.Enabled,
		LoginURL:            account.LoginURL,
		LoginMode:           account.LoginMode,
		Username:            account.Username,
		HasPassword:         account.HasPassword,
		HasTOTPSecret:       account.HasTOTPSecret,
		HasProxyPassword:    account.HasProxyPassword,
		Selectors:           account.Selectors,
		CaptchaStrategy:     account.CaptchaStrategy,
		CaptchaType:         account.CaptchaType,
		CaptchaSiteKey:      account.CaptchaSiteKey,
		SuccessURLKeyword:   account.SuccessURLKeyword,
		SuccessSelector:     account.SuccessSelector,
		BrowseMinSeconds:    account.BrowseMinSeconds,
		BrowseMaxSeconds:    account.BrowseMaxSeconds,
		IntervalDays:        account.IntervalDays,
		IntervalJitterHours: account.IntervalJitterHours,
		ReadonlyWhitelist:   whitelist,
		ProxyMode:           account.ProxyMode,
		ProxyURL:            account.ProxyURL,
		ProxyUsername:       account.ProxyUsername,
		NotifyPolicy:        account.NotifyPolicy,
		LastRunAt:           account.LastRunAt,
		LastRunAtText:       config.FormatUnix(account.LastRunAt),
		NextRunAt:           account.NextRunAt,
		NextRunAtText:       config.FormatUnix(account.NextRunAt),
		LastStatus:          account.LastStatus,
		LastError:           account.LastError,
		CreatedAt:           account.CreatedAt,
		UpdatedAt:           account.UpdatedAt,
	}
}

// newAccountViews 批量转换账号视图。
func newAccountViews(accounts []*db.Account) []accountView {
	views := make([]accountView, 0, len(accounts))
	for _, account := range accounts {
		views = append(views, newAccountView(account))
	}
	return views
}

// logSummaryView 是执行日志列表项视图（不含步骤明细）。
// 截图只暴露鉴权接口地址，绝不暴露服务器磁盘路径。
type logSummaryView struct {
	ID          int64  `json:"id"`
	AccountID   int64  `json:"account_id"`
	AccountName string `json:"account_name"`
	Trigger     string `json:"trigger"`
	Status      string `json:"status"`

	StartedAt      int64  `json:"started_at"`
	StartedAtText  string `json:"started_at_text"`
	FinishedAt     int64  `json:"finished_at"`
	FinishedAtText string `json:"finished_at_text"`

	DurationSeconds int `json:"duration_seconds"`
	BrowseSeconds   int `json:"browse_seconds"`

	CaptchaType       string `json:"captcha_type"`
	CaptchaDurationMS int    `json:"captcha_duration_ms"`

	ErrorStage   string `json:"error_stage"`
	ErrorMessage string `json:"error_message"`

	HasScreenshot bool   `json:"has_screenshot"`
	ScreenshotURL string `json:"screenshot_url,omitempty"`
}

// newLogSummaryView 构造日志列表项视图。
func newLogSummaryView(entry *db.ExecutionLog) logSummaryView {
	if entry == nil {
		return logSummaryView{}
	}
	view := logSummaryView{
		ID:                entry.ID,
		AccountID:         entry.AccountID,
		AccountName:       entry.AccountName,
		Trigger:           entry.Trigger,
		Status:            entry.Status,
		StartedAt:         entry.StartedAt,
		StartedAtText:     config.FormatUnix(entry.StartedAt),
		FinishedAt:        entry.FinishedAt,
		FinishedAtText:    config.FormatUnix(entry.FinishedAt),
		DurationSeconds:   entry.DurationSeconds,
		BrowseSeconds:     entry.BrowseSeconds,
		CaptchaType:       entry.CaptchaType,
		CaptchaDurationMS: entry.CaptchaDurationMS,
		ErrorStage:        entry.ErrorStage,
		ErrorMessage:      entry.ErrorMessage,
	}
	if entry.ScreenshotPath != "" {
		view.HasScreenshot = true
		view.ScreenshotURL = fmt.Sprintf("/api/logs/%d/screenshot", entry.ID)
	}
	return view
}

// logDetailView 是执行日志详情视图。
type logDetailView struct {
	logSummaryView
	VisitedPages []string     `json:"visited_pages"`
	Steps        []db.LogStep `json:"steps"`
}

// newLogDetailView 构造日志详情视图。
func newLogDetailView(entry *db.ExecutionLog) logDetailView {
	detail := logDetailView{logSummaryView: newLogSummaryView(entry)}
	if entry == nil {
		detail.VisitedPages = []string{}
		detail.Steps = []db.LogStep{}
		return detail
	}
	detail.VisitedPages = entry.VisitedPages
	if detail.VisitedPages == nil {
		detail.VisitedPages = []string{}
	}
	detail.Steps = entry.Steps
	if detail.Steps == nil {
		detail.Steps = []db.LogStep{}
	}
	return detail
}

// settingItemView 是系统配置项视图：敏感值只返回脱敏结果。
type settingItemView struct {
	Key        string `json:"key"`
	Category   string `json:"category"`
	Sensitive  bool   `json:"sensitive"`
	Configured bool   `json:"configured"`
	Value      string `json:"value,omitempty"`
	Masked     string `json:"masked,omitempty"`
}

// newSettingItemView 构造配置项视图；
// 敏感项（按键名或落盘加密标记判定）只输出 crypto.Mask 结果。
func newSettingItemView(setting db.Setting) settingItemView {
	sensitive := setting.Encrypted || db.IsSensitiveSettingKey(setting.Key)
	view := settingItemView{
		Key:        setting.Key,
		Category:   setting.Category,
		Sensitive:  sensitive,
		Configured: setting.Value != "",
	}
	if sensitive {
		view.Masked = crypto.Mask(setting.Value)
	} else {
		view.Value = setting.Value
	}
	return view
}
