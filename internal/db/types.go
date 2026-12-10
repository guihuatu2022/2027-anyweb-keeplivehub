package db

// 站点模板标识。
const (
	// SiteX10 是内置 x10Hosting 模板。
	SiteX10 = "x10"
	// SiteAlwaysdata 是内置 Alwaysdata 模板。
	SiteAlwaysdata = "alwaysdata"
	// SiteCustom 是用户自定义站点模板。
	SiteCustom = "custom"
)

// 登录步骤模式。
const (
	// LoginModeSingle 表示邮箱与密码在同一页提交。
	LoginModeSingle = "single"
	// LoginModeTwoStep 表示先提交邮箱再进入密码页（如 x10Hosting）。
	LoginModeTwoStep = "two_step"
)

// 目标站人机验证打码策略。
const (
	// CaptchaStrategyAuto 表示自动嗅探验证码类型并路由打码平台。
	CaptchaStrategyAuto = "auto"
	// CaptchaStrategyManual 表示用户手动指定验证码类型。
	CaptchaStrategyManual = "manual"
	// CaptchaStrategyDisabled 表示禁用打码，纯浏览器尝试。
	CaptchaStrategyDisabled = "disabled"
)

// 目标站人机验证类型。
const (
	// CaptchaTypeNone 表示未检测到验证码。
	CaptchaTypeNone = ""
	// CaptchaTypeRecaptchaV2 表示 Google reCAPTCHA v2。
	CaptchaTypeRecaptchaV2 = "recaptcha_v2"
	// CaptchaTypeRecaptchaV3 表示 Google reCAPTCHA v3。
	CaptchaTypeRecaptchaV3 = "recaptcha_v3"
	// CaptchaTypeTurnstile 表示 Cloudflare Turnstile。
	CaptchaTypeTurnstile = "turnstile"
	// CaptchaTypeHCaptcha 表示 hCaptcha。
	CaptchaTypeHCaptcha = "hcaptcha"
)

// 账号独立代理模式。
const (
	// ProxyModeDirect 表示直连。
	ProxyModeDirect = "direct"
	// ProxyModeHTTP 表示 HTTP/HTTPS 代理。
	ProxyModeHTTP = "http"
	// ProxyModeSOCKS5 表示 SOCKS5 代理。
	ProxyModeSOCKS5 = "socks5"
)

// 邮件通知策略。
const (
	// NotifyPolicyAll 表示成功与失败都发送。
	NotifyPolicyAll = "all"
	// NotifyPolicyFailureOnly 表示仅失败告警。
	NotifyPolicyFailureOnly = "failure_only"
)

// 账号与日志状态。
const (
	// StatusPending 表示尚未执行过。
	StatusPending = "pending"
	// StatusRunning 表示任务正在执行。
	StatusRunning = "running"
	// StatusSuccess 表示最近一次执行成功。
	StatusSuccess = "success"
	// StatusFailed 表示最近一次执行失败。
	StatusFailed = "failed"
	// StatusDisabled 表示账号已被停用。
	StatusDisabled = "disabled"
)

// 任务触发方式。
const (
	// TriggerSchedule 表示由定时调度触发。
	TriggerSchedule = "schedule"
	// TriggerManual 表示由后台"立即测试"触发。
	TriggerManual = "manual"
)

// 账号浏览时长与周期的合法区间（SPEC 4.3 / 4.4）。
const (
	// MinBrowseSeconds 是只读浏览时长下限。
	MinBrowseSeconds = 10
	// MaxBrowseSeconds 是只读浏览时长上限。
	MaxBrowseSeconds = 3600
	// DefaultBrowseMinSeconds 是默认浏览时长下限。
	DefaultBrowseMinSeconds = 30
	// DefaultBrowseMaxSeconds 是默认浏览时长上限。
	DefaultBrowseMaxSeconds = 600
	// MaxIntervalDays 是保活周期上限。
	MaxIntervalDays = 365
	// MaxJitterHours 是随机抖动上限。
	MaxJitterHours = 168
	// MaxWhitelistEntries 是只读白名单条目上限。
	MaxWhitelistEntries = 50
)

// 设置项键名。系统配置以键值形式存放，敏感项加密落盘。
const (
	// SettingSessionIdleMinutes 是后台会话滑动空闲超时（分钟）。
	SettingSessionIdleMinutes = "auth.session_idle_minutes"
	// SettingTurnstileEnabled 是后台登录是否启用 Cloudflare Turnstile。
	SettingTurnstileEnabled = "turnstile.enabled"
	// SettingTurnstileSiteKey 是 Turnstile Site Key（公开值，明文存储）。
	SettingTurnstileSiteKey = "turnstile.site_key"
	// SettingTurnstileSecretKey 是 Turnstile Secret Key（敏感，加密存储）。
	SettingTurnstileSecretKey = "turnstile.secret_key"
	// SettingTurnstileBypassLoopback 表示 127.0.0.1 直连时跳过 Turnstile。
	SettingTurnstileBypassLoopback = "turnstile.bypass_loopback"
	// SettingCaptchaProvider 是打码平台（2captcha / capsolver）。
	SettingCaptchaProvider = "captcha.provider"
	// SettingCaptchaAPIKey 是打码平台 API Key（敏感，加密存储）。
	SettingCaptchaAPIKey = "captcha.api_key"
	// SettingCaptchaLowBalanceThreshold 是打码平台低余额告警阈值。
	SettingCaptchaLowBalanceThreshold = "captcha.low_balance_threshold"
	// SettingSMTPHost 是 SMTP 服务器地址。
	SettingSMTPHost = "smtp.host"
	// SettingSMTPPort 是 SMTP 端口。
	SettingSMTPPort = "smtp.port"
	// SettingSMTPEncryption 是 SMTP 加密方式（ssl / starttls）。
	SettingSMTPEncryption = "smtp.encryption"
	// SettingSMTPUsername 是 SMTP 登录用户名。
	SettingSMTPUsername = "smtp.username"
	// SettingSMTPPassword 是 SMTP 密码/授权码（敏感，加密存储）。
	SettingSMTPPassword = "smtp.password"
	// SettingSMTPFrom 是发件人。
	SettingSMTPFrom = "smtp.from"
	// SettingSMTPTo 是收件人（多个用逗号分隔）。
	SettingSMTPTo = "smtp.to"
	// SettingNotifyPolicy 是邮件通知策略。
	SettingNotifyPolicy = "notify.policy"
	// SettingBrowserExecutable 是宿主机 Chromium/Chrome 可执行文件路径。
	SettingBrowserExecutable = "browser.executable_path"
	// SettingBrowserHeadless 表示浏览器是否无头运行。
	SettingBrowserHeadless = "browser.headless"
)

// DefaultSetting 描述一个设置项的默认值与元数据。
type DefaultSetting struct {
	Key       string
	Value     string
	Category  string
	Sensitive bool
}

// defaultSettings 是首次启动写入数据库的默认配置，随后所有修改都以数据库为准。
var defaultSettings = []DefaultSetting{
	{Key: SettingSessionIdleMinutes, Value: "20", Category: "security"},
	{Key: SettingTurnstileEnabled, Value: "false", Category: "security"},
	{Key: SettingTurnstileSiteKey, Value: "", Category: "security"},
	{Key: SettingTurnstileSecretKey, Value: "", Category: "security", Sensitive: true},
	{Key: SettingTurnstileBypassLoopback, Value: "true", Category: "security"},
	{Key: SettingCaptchaProvider, Value: "2captcha", Category: "captcha"},
	{Key: SettingCaptchaAPIKey, Value: "", Category: "captcha", Sensitive: true},
	{Key: SettingCaptchaLowBalanceThreshold, Value: "0.50", Category: "captcha"},
	{Key: SettingSMTPHost, Value: "", Category: "smtp"},
	{Key: SettingSMTPPort, Value: "465", Category: "smtp"},
	{Key: SettingSMTPEncryption, Value: "ssl", Category: "smtp"},
	{Key: SettingSMTPUsername, Value: "", Category: "smtp"},
	{Key: SettingSMTPPassword, Value: "", Category: "smtp", Sensitive: true},
	{Key: SettingSMTPFrom, Value: "", Category: "smtp"},
	{Key: SettingSMTPTo, Value: "", Category: "smtp"},
	{Key: SettingNotifyPolicy, Value: NotifyPolicyAll, Category: "smtp"},
	{Key: SettingBrowserExecutable, Value: "", Category: "general"},
	{Key: SettingBrowserHeadless, Value: "true", Category: "general"},
}

// DefaultSettings 返回默认配置的副本，供首次初始化与测试使用。
func DefaultSettings() []DefaultSetting {
	copied := make([]DefaultSetting, len(defaultSettings))
	copy(copied, defaultSettings)
	return copied
}

// IsSensitiveSettingKey 判断设置键是否属于必须加密落盘的敏感项。
func IsSensitiveSettingKey(key string) bool {
	for _, item := range defaultSettings {
		if item.Key == key {
			return item.Sensitive
		}
	}
	return false
}

// Admin 是后台管理员，密码只以 bcrypt 哈希形式存在。
type Admin struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// Session 是后台登录会话。数据库只保存 Token 的 SHA-256 哈希，
// 明文 Token 仅存在于前端 sessionStorage 与请求头中。
type Session struct {
	ID         int64  `json:"id"`
	AdminID    int64  `json:"admin_id"`
	TokenHash  string `json:"-"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

// Setting 是一条系统配置，Value 在读取时已自动解密。
type Setting struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Encrypted bool   `json:"encrypted"`
	Category  string `json:"category"`
	UpdatedAt int64  `json:"updated_at"`
}

// Selectors 是目标站登录表单元素的手动 CSS 选择器覆写，空值表示走智能自动识别。
type Selectors struct {
	Email        string `json:"email,omitempty"`
	NextButton   string `json:"next_button,omitempty"`
	Password     string `json:"password,omitempty"`
	SubmitButton string `json:"submit_button,omitempty"`
	TwoFactor    string `json:"two_factor,omitempty"`
}

// Account 是保活账号。内存中的 Password / TOTPSecret / ProxyPassword 为明文，
// 数据库中以 AES-256-GCM 密文存放；三者均标注 json:"-"，杜绝误序列化泄露。
type Account struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Site string `json:"site"`

	Enabled   bool   `json:"enabled"`
	LoginURL  string `json:"login_url"`
	LoginMode string `json:"login_mode"`

	Username string `json:"username"`
	// Password 是站点登录密码明文（仅在内存中存在）。
	Password string `json:"-"`
	// TOTPSecret 是 2FA 动态码密钥明文（仅在内存中存在）。
	TOTPSecret string `json:"-"`

	Selectors Selectors `json:"selectors"`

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
	// ProxyPassword 是独立代理密码明文（仅在内存中存在）。
	ProxyPassword string `json:"-"`

	NotifyPolicy string `json:"notify_policy"`

	LastRunAt  int64  `json:"last_run_at"`
	NextRunAt  int64  `json:"next_run_at"`
	LastStatus string `json:"last_status"`
	LastError  string `json:"last_error"`

	CreatedAt int64 `json:"created_at"`
	UpdatedAt int64 `json:"updated_at"`

	// HasPassword / HasTOTPSecret / HasProxyPassword 表示数据库中是否已配置对应凭据，
	// 供后台在编辑时展示"留空则保持原值"的占位提示。
	HasPassword      bool `json:"has_password"`
	HasTOTPSecret    bool `json:"has_totp_secret"`
	HasProxyPassword bool `json:"has_proxy_password"`
}

// ExecutionLog 是一次保活执行记录。
type ExecutionLog struct {
	ID          int64  `json:"id"`
	AccountID   int64  `json:"account_id"`
	AccountName string `json:"account_name"`
	Trigger     string `json:"trigger"`
	Status      string `json:"status"`

	StartedAt       int64 `json:"started_at"`
	FinishedAt      int64 `json:"finished_at"`
	DurationSeconds int   `json:"duration_seconds"`
	BrowseSeconds   int   `json:"browse_seconds"`

	CaptchaType       string `json:"captcha_type"`
	CaptchaDurationMS int    `json:"captcha_duration_ms"`

	VisitedPages []string  `json:"visited_pages"`
	Steps        []LogStep `json:"steps"`

	ErrorStage     string `json:"error_stage"`
	ErrorMessage   string `json:"error_message"`
	ScreenshotPath string `json:"screenshot_path"`

	CreatedAt int64 `json:"created_at"`
}

// LogStep 是执行过程中的一步进度轨迹，用于前端实时展示与事后排错。
type LogStep struct {
	At      int64  `json:"at"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// LogFilter 是执行日志列表查询条件。
type LogFilter struct {
	// AccountID 为 0 表示不按账号过滤。
	AccountID int64
	// OnlyFailed 为 true 时只返回失败记录。
	OnlyFailed bool
	// Trigger 为空表示不按触发方式过滤。
	Trigger string
	// Since / Until 是 started_at 的时间范围（Unix 秒，0 表示不限）。
	Since int64
	Until int64
	// Limit 默认 20，最大 200。
	Limit int
	// Offset 是分页偏移。
	Offset int
}

// SuccessStats 是执行成功率统计。
type SuccessStats struct {
	Total   int `json:"total"`
	Success int `json:"success"`
	Failed  int `json:"failed"`
}

// Rate 返回成功率百分比（0~100），无记录时返回 0。
func (s SuccessStats) Rate() float64 {
	if s.Total == 0 {
		return 0
	}
	return float64(s.Success) * 100 / float64(s.Total)
}

// DefaultAccount 返回指定站点模板的推荐默认配置，供新增账号时预填。
func DefaultAccount(site string) *Account {
	account := &Account{
		Site:                site,
		Enabled:             true,
		LoginMode:           LoginModeSingle,
		CaptchaStrategy:     CaptchaStrategyAuto,
		BrowseMinSeconds:    DefaultBrowseMinSeconds,
		BrowseMaxSeconds:    DefaultBrowseMaxSeconds,
		IntervalJitterHours: 6,
		ProxyMode:           ProxyModeDirect,
		NotifyPolicy:        NotifyPolicyAll,
		LastStatus:          StatusPending,
		ReadonlyWhitelist:   []string{},
	}
	switch site {
	case SiteX10:
		account.LoginURL = "https://x10hosting.com/login"
		account.LoginMode = LoginModeTwoStep
		account.CaptchaType = CaptchaTypeRecaptchaV2
		account.IntervalDays = 15
		account.ReadonlyWhitelist = []string{"x10hosting.com/panel", "x10hosting.com/services", "x10hosting.com/account"}
	case SiteAlwaysdata:
		account.LoginURL = "https://admin.alwaysdata.com/login/"
		account.IntervalDays = 60
		account.ReadonlyWhitelist = []string{"admin.alwaysdata.com/dashboard", "admin.alwaysdata.com/site/", "admin.alwaysdata.com/database/", "admin.alwaysdata.com/domain/"}
	default:
		account.Site = SiteCustom
		account.IntervalDays = 30
	}
	return account
}
