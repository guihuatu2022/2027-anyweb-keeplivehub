// Package browser 实现基于 go-rod/rod + go-rod/stealth 的保活核心引擎：
// Chromium 探测、独立临时用户目录与代理、验证码嗅探、内置站点模板登录、
// 30~600 秒只读仿真浏览（四条硬红线）、失败全页截图与进程清理。
package browser

import (
	"context"
	"errors"
	"time"

	"site-keepalive/internal/captcha"
	"site-keepalive/internal/db"
)

const (
	// HardTimeoutPadding 是硬超时在目标浏览时长之外额外追加的秒数（SPEC 4.4）。
	HardTimeoutPadding = 180 * time.Second
	// MaxHardTimeout 是硬超时上限，防止异常配置导致任务几乎永不超时。
	MaxHardTimeout = 30 * time.Minute
)

var (
	// ErrChromiumNotFound 表示宿主机未找到可用的 Chromium/Chrome。
	ErrChromiumNotFound = errors.New("browser: 未找到 Chromium/Chrome 可执行文件，请安装 chromium 或用 CHROME_PATH 指定路径")
	// ErrTimeout 表示任务超过硬超时被强制中止。
	ErrTimeout = errors.New("browser: 任务超过硬超时，已强制终止浏览器")
	// ErrDialogDetected 表示页面弹出 alert/confirm/prompt，触发熔断。
	ErrDialogDetected = errors.New("browser: 页面弹出交互式对话框，已熔断并终止浏览器")
	// ErrCaptchaUnsolved 表示需要打码但未能取得令牌。
	ErrCaptchaUnsolved = errors.New("browser: 人机验证未通过")
	// ErrLoginFailed 表示登录未成功进入目标页面。
	ErrLoginFailed = errors.New("browser: 登录未成功")
)

// 执行阶段常量，用于日志与前端进度展示。
const (
	StageQueue      = "queue"
	StageLaunch     = "launch"
	StageNavigate   = "navigate"
	StageDetect     = "detect"
	StageCaptcha    = "captcha"
	StageLogin      = "login"
	StageTwoFactor  = "two_factor"
	StageVerify     = "verify"
	StageBrowse     = "browse"
	StageScreenshot = "screenshot"
	StageCleanup    = "cleanup"
	StageDone       = "done"
)

// Solver 是打码能力抽象（由 captcha.Service 实现，测试可注入假实现）。
type Solver interface {
	Solve(ctx context.Context, request captcha.SolveRequest) (captcha.Solution, error)
}

// Step 是一条带北京时间戳的执行步骤。
type Step struct {
	At      int64  `json:"at"`
	Stage   string `json:"stage"`
	Message string `json:"message"`
}

// Job 是一次保活任务。
type Job struct {
	// Account 是账号配置（含解密后的凭据，仅在内存中使用）。
	Account *db.Account
	// Trigger 是触发方式（schedule / manual）。
	Trigger string
	// Progress 接收实时阶段进度（可为空）。
	Progress func(stage, message string)
	// OnStep 接收每一步轨迹（可为空）。
	OnStep func(step Step)
}

// Result 是一次保活任务的执行结果。
type Result struct {
	// Success 表示整体是否成功。
	Success bool
	// BrowseSeconds 是实际只读浏览秒数。
	BrowseSeconds int
	// VisitedPages 是浏览阶段访问过的白名单页面。
	VisitedPages []string
	// CaptchaType 是本次触发的人机验证类型。
	CaptchaType string
	// CaptchaDurationMS 是打码耗时（毫秒）。
	CaptchaDurationMS int
	// ErrorStage 是失败阶段。
	ErrorStage string
	// ErrorMessage 是失败原因。
	ErrorMessage string
	// ScreenshotPath 是失败截图的文件名（不含目录）。
	ScreenshotPath string
	// Steps 是完整步骤轨迹。
	Steps []Step
}

// Options 是引擎构造参数。
type Options struct {
	// ChromiumPath 是显式指定的 Chromium 路径；为空时自动探测。
	ChromiumPath string
	// TempRoot 是浏览器临时用户目录的父目录。
	TempRoot string
	// ScreenshotsDir 是失败截图保存目录。
	ScreenshotsDir string
	// ShowBrowser 仅用于本机调试：为 true 时显示浏览器窗口（默认无头运行）。
	ShowBrowser bool
	// Solver 是打码能力；为空表示禁用打码。
	Solver Solver
	// Logger 是日志器（可为空，使用 slog.Default）。
	Logger Logger
	// Clock 允许测试注入时钟。
	Clock func() time.Time
	// Intn 是随机数函数，用于浏览时长与抖动（为空时使用 math/rand）。
	Intn func(n int) int
}

// Logger 是引擎使用的最小日志接口，便于测试注入。
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}
