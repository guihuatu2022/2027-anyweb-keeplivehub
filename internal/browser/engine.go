package browser

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/stealth"

	"site-keepalive/internal/db"
)

// Engine 是保活浏览器引擎。
type Engine struct {
	options        Options
	logger         Logger
	now            func() time.Time
	intn           func(int) int
	chromiumPath   string
	tempRoot       string
	screenshotsDir string
}

// NewEngine 构造浏览器引擎并校验必要目录。
func NewEngine(options Options) (*Engine, error) {
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tempRoot, err := ResolveTempRoot(options.TempRoot)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(options.ScreenshotsDir) == "" {
		return nil, errors.New("browser: 未配置截图目录")
	}
	screenshotsDir, err := filepath.Abs(options.ScreenshotsDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(screenshotsDir, 0o700); err != nil {
		return nil, err
	}

	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	intn := options.Intn
	if intn == nil {
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		intn = rng.Intn
	}

	return &Engine{
		options:        options,
		logger:         logger,
		now:            clock,
		intn:           intn,
		tempRoot:       tempRoot,
		screenshotsDir: screenshotsDir,
	}, nil
}

// Run 执行一次保活任务。
//
// 生命周期保证（SPEC 4.4 与 AGENTS 红线 8）：
// 无论成功、失败、超时还是 panic，浏览器进程树都会被强制终止，临时用户目录都会被删除。
func (e *Engine) Run(ctx context.Context, job Job) Result {
	account := job.Account
	if account == nil {
		return Result{ErrorStage: StageQueue, ErrorMessage: "账号配置为空"}
	}

	targetSeconds := ChooseBrowseSeconds(account.BrowseMinSeconds, account.BrowseMaxSeconds, e.intn)
	hardTimeout := time.Duration(targetSeconds)*time.Second + HardTimeoutPadding
	if hardTimeout > MaxHardTimeout {
		hardTimeout = MaxHardTimeout
	}

	report := &reporter{engine: e, job: job, startedAt: e.now().Unix()}
	report.step(StageQueue, fmt.Sprintf("任务入队：目标浏览 %d 秒，硬超时 %s", targetSeconds, hardTimeout))

	tempDir, err := os.MkdirTemp(e.tempRoot, "run-")
	if err != nil {
		return report.failure(StageLaunch, fmt.Errorf("创建临时用户目录失败: %w", err))
	}

	runCtx, cancel := context.WithTimeout(ctx, hardTimeout)
	defer cancel()

	done := make(chan Result, 1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				e.logger.Error("浏览器任务发生 panic",
					"账号", account.Name,
					"panic", recovered,
					"堆栈", string(debug.Stack()),
				)
				done <- report.failure(StageBrowse, fmt.Errorf("浏览器任务 panic: %v", recovered))
			}
		}()
		done <- e.execute(runCtx, job, report, targetSeconds, tempDir)
	}()

	select {
	case result := <-done:
		return result
	case <-runCtx.Done():
		// 超时：execute 可能阻塞在 rod 的原生调用上，直接强杀进程并清理目录。
		e.forceCleanup(tempDir)
		report.step(StageCleanup, "任务超过硬超时，已强制终止浏览器进程并清理临时目录")
		result := report.failure(StageBrowse, fmt.Errorf("%w（%s）", ErrTimeout, hardTimeout))
		result.BrowseSeconds = 0
		return result
	}
}

// execute 完成一次完整的浏览器生命周期（启动 → 登录 → 浏览 → 清理）。
func (e *Engine) execute(ctx context.Context, job Job, report *reporter, targetSeconds int, tempDir string) (result Result) {
	var browser *rod.Browser
	defer func() {
		if browser != nil {
			_ = browser.Close()
		}
		killed := KillProcessesUsingPath(tempDir)
		if err := os.RemoveAll(tempDir); err != nil {
			e.logger.Warn("删除浏览器临时目录失败", "目录", tempDir, "错误", err)
		}
		report.step(StageCleanup, fmt.Sprintf("浏览器已关闭，清理残留进程 %d 个，临时目录已删除", killed))
	}()

	if err := ctx.Err(); err != nil {
		return report.failure(StageQueue, err)
	}

	chromiumPath, err := DetectChromium(e.options.ChromiumPath)
	if err != nil {
		return report.failure(StageLaunch, err)
	}
	e.chromiumPath = chromiumPath
	report.step(StageLaunch, "已定位 Chromium："+chromiumPath)

	if err := ctx.Err(); err != nil {
		return report.failure(StageLaunch, err)
	}

	controlURL, err := e.launchChromium(chromiumPath, tempDir, job.Account)
	if err != nil {
		return report.failure(StageLaunch, err)
	}
	browser = rod.New().ControlURL(controlURL)
	if err := browser.Connect(); err != nil {
		return report.failure(StageLaunch, fmt.Errorf("连接 Chromium 失败: %w", err))
	}
	report.step(StageLaunch, "Chromium 已启动（独立临时用户目录）")

	if proxyUser := strings.TrimSpace(job.Account.ProxyUsername); proxyUser != "" &&
		job.Account.ProxyMode != db.ProxyModeDirect {
		auth := browser.HandleAuth(proxyUser, job.Account.ProxyPassword)
		go func() {
			if authErr := auth(); authErr != nil {
				e.logger.Warn("代理认证处理失败", "错误", authErr)
			}
		}()
	}

	page, err := stealth.Page(browser)
	if err != nil {
		return report.failure(StageLaunch, fmt.Errorf("创建隐身页面失败: %w", err))
	}
	defer func() {
		_ = page.Close()
	}()

	rt := &runState{
		engine:        e,
		account:       job.Account,
		page:          page,
		report:        report,
		ctx:           ctx,
		targetSeconds: targetSeconds,
	}
	rt.installDialogGuard()

	if err := rt.navigate(job.Account.LoginURL); err != nil {
		return rt.fail(StageNavigate, err)
	}
	if err := rt.detectCaptcha(); err != nil {
		e.logger.Warn("验证码嗅探失败（按无验证码继续）", "错误", err)
	}

	switch job.Account.Site {
	case db.SiteX10:
		result = rt.loginX10()
	case db.SiteAlwaysdata:
		result = rt.loginAlwaysdata()
	default:
		result = rt.loginCustom()
	}
	if !result.Success {
		return result
	}

	result = rt.browse()
	return result
}

// launchChromium 以独立用户目录与可选代理启动 Chromium。
func (e *Engine) launchChromium(chromiumPath, tempDir string, account *db.Account) (string, error) {
	instance := launcher.New().
		Bin(chromiumPath).
		UserDataDir(tempDir).
		Headless(!e.options.ShowBrowser).
		Set("no-sandbox").
		Set("disable-dev-shm-usage").
		Set("disable-gpu").
		Set("disable-notifications").
		Set("disable-background-networking").
		Set("window-size", "1366,900")

	if account.ProxyMode != db.ProxyModeDirect && strings.TrimSpace(account.ProxyURL) != "" {
		instance = instance.Set("proxy-server", strings.TrimSpace(account.ProxyURL))
		e.logger.Info("已为浏览器配置独立代理", "模式", account.ProxyMode, "地址", account.ProxyURL)
	}

	controlURL, err := instance.Launch()
	if err != nil {
		return "", fmt.Errorf("启动 Chromium 失败: %w", err)
	}
	return controlURL, nil
}

// forceCleanup 在超时场景下强杀残留浏览器进程并删除临时目录。
func (e *Engine) forceCleanup(tempDir string) {
	killed := KillProcessesUsingPath(tempDir)
	e.logger.Warn("已强制终止超时任务的浏览器进程", "数量", killed, "临时目录", tempDir)
	if err := os.RemoveAll(tempDir); err != nil {
		e.logger.Warn("删除浏览器临时目录失败", "目录", tempDir, "错误", err)
	}
}

// KillProcessesUsingPath 扫描 /proc，强制终止命令行中包含指定路径的进程。
// 该函数用于兜底清理 Chromium 进程树；非 Linux 平台直接返回 0。
func KillProcessesUsingPath(marker string) int {
	trimmed := strings.TrimSpace(marker)
	if trimmed == "" || runtime.GOOS != "linux" {
		return 0
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	self := os.Getpid()
	killed := 0
	for _, entry := range entries {
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 1 || pid == self {
			continue
		}
		cmdline, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if readErr != nil || len(cmdline) == 0 {
			continue
		}
		if !strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), trimmed) {
			continue
		}
		process, findErr := os.FindProcess(pid)
		if findErr != nil {
			continue
		}
		if killErr := process.Kill(); killErr == nil {
			killed++
		}
	}
	return killed
}

// reporter 负责收集步骤轨迹并同步推送实时进度。
type reporter struct {
	engine    *Engine
	job       Job
	steps     []Step
	startedAt int64
}

// step 记录一步执行轨迹。
func (r *reporter) step(stage, message string) {
	now := r.engine.now().Unix()
	item := Step{At: now, Stage: stage, Message: message}
	r.steps = append(r.steps, item)
	if r.job.OnStep != nil {
		r.job.OnStep(item)
	}
	if r.job.Progress != nil {
		r.job.Progress(stage, message)
	}
	accountName := ""
	if r.job.Account != nil {
		accountName = r.job.Account.Name
	}
	r.engine.logger.Info("["+stage+"] "+message, "账号", accountName)
}

// stepsSnapshot 返回当前步骤副本。
func (r *reporter) stepsSnapshot() []Step {
	copied := make([]Step, len(r.steps))
	copy(copied, r.steps)
	return copied
}

// failure 构造失败结果。
func (r *reporter) failure(stage string, err error) Result {
	message := "未知错误"
	if err != nil {
		message = err.Error()
	}
	return Result{
		Success:      false,
		ErrorStage:   stage,
		ErrorMessage: message,
		Steps:        r.stepsSnapshot(),
	}
}

// failureWith 构造带附加字段的失败结果。
func (r *reporter) failureWith(stage string, err error, apply func(*Result)) Result {
	result := r.failure(stage, err)
	if apply != nil {
		apply(&result)
	}
	return result
}
