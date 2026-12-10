package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"site-keepalive/internal/api"
	"site-keepalive/internal/auth"
	"site-keepalive/internal/browser"
	"site-keepalive/internal/captcha"
	"site-keepalive/internal/config"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
	"site-keepalive/internal/scheduler"
	"site-keepalive/internal/turnstile"
)

// version 由 GitHub Actions 通过 -ldflags "-X main.version=v1.0.0" 注入。
var version = "dev"

// startedAt 记录进程启动时间，用于健康检查中的运行时长。
var startedAt = time.Now()

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

// run 解析参数并分派到环境自检或正常启动流程。
func run() error {
	opts, err := config.ParseArgs(os.Args[1:], os.Getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(os.Stdout)
			return nil
		}
		printUsage(os.Stderr)
		return err
	}
	return runWithOptions(opts)
}

// runWithOptions 是程序主流程：自检模式或"加载配置 → 打开数据库 → 初始化管理员
// → 装配鉴权 / Turnstile / API → 启动 HTTP 服务"。
func runWithOptions(opts *config.Options) error {
	if opts.CheckEnv {
		return runCheckEnv(opts)
	}

	cfg, err := config.Load(opts, os.Getenv)
	if err != nil {
		return err
	}
	logger := newLogger(os.Stdout)
	logStartup(logger, cfg)

	cipher, err := cfg.Cipher()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := db.Open(ctx, cfg.DBPath(), cipher)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			logger.Warn("关闭数据库时出现异常", "error", closeErr)
		}
	}()

	if err := store.SeedDefaultSettings(ctx); err != nil {
		return err
	}

	authService, err := auth.NewService(store, auth.Options{Logger: logger})
	if err != nil {
		return err
	}
	bootstrapResult, err := authService.Bootstrap(ctx, cfg.InitialAdminPassword, os.Stdout)
	if err != nil {
		return err
	}
	if bootstrapResult.Created && cfg.InitialAdminPassword != "" {
		// 初始密码用完即从进程环境变量中清除，避免被后续子进程继承。
		_ = os.Unsetenv(config.EnvInitAdminPassword)
	}

	purgeExpiredSessions(ctx, store, logger)
	purgeLoginAttempts(ctx, authService, logger)

	turnstileService, err := turnstile.New(store, turnstile.Options{
		Disabled: cfg.DisableTurnstile,
		Logger:   logger,
	})
	if err != nil {
		return err
	}

	captchaService, err := captcha.New(store, captcha.Options{Logger: logger})
	if err != nil {
		return err
	}

	notifyService, err := notify.New(store, notify.Options{Logger: logger})
	if err != nil {
		return err
	}

	if _, chromiumErr := browser.DetectChromium(""); chromiumErr != nil {
		logger.Error("未检测到 Chromium/Chrome，保活任务将全部失败；请安装 chromium 或用 CHROME_PATH 指定路径，也可执行 --check-env 自检")
	}

	browserEngine, err := browser.NewEngine(browser.Options{
		TempRoot:       cfg.TempDir(),
		ScreenshotsDir: cfg.ScreenshotDir(),
		Solver:         captchaService,
		Logger:         logger,
	})
	if err != nil {
		return err
	}

	schedulerService, err := scheduler.New(scheduler.Options{
		Store:          store,
		Runner:         browserEngine,
		Notifier:       notifyService,
		Balance:        captchaService,
		ScreenshotsDir: cfg.ScreenshotDir(),
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	schedulerService.Start(ctx)
	defer schedulerService.Stop()

	apiServer, err := api.New(api.Deps{
		Store:          store,
		Auth:           authService,
		Turnstile:      turnstileService,
		Scheduler:      schedulerService,
		Captcha:        captchaService,
		Notify:         notifyService,
		ScreenshotsDir: cfg.ScreenshotDir(),
		Logger:         logger,
		Version:        version,
		StartedAt:      startedAt,
	})
	if err != nil {
		return err
	}

	return serve(ctx, cfg, apiServer.Handler(), logger)
}

// serve 启动 HTTP 服务并等待退出信号，实现优雅关闭。
func serve(ctx context.Context, cfg *config.Config, handler http.Handler, logger *slog.Logger) error {
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败（端口是否被占用？）: %w", cfg.Addr, err)
	}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	logger.Info("HTTP 服务已启动",
		"监听地址", cfg.Addr,
		"管理后台", "/",
		"健康检查", "/api/health",
		"登录接口", "/api/auth/login",
		"启动时间", config.FormatTime(time.Now()),
	)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("HTTP 服务异常退出: %w", err)
	case <-ctx.Done():
		logger.Info("收到退出信号，正在优雅关闭 HTTP 服务")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("优雅关闭 HTTP 服务失败: %w", err)
		}
		return nil
	}
}

// purgeExpiredSessions 在启动时清理一次过期会话，避免会话表无限增长。
func purgeExpiredSessions(ctx context.Context, store *db.Store, logger *slog.Logger) {
	removed, err := store.PurgeExpiredSessions(ctx, time.Now().Unix())
	if err != nil {
		logger.Warn("启动清理过期会话失败（不影响服务运行）", "error", err)
		return
	}
	if removed > 0 {
		logger.Info("已清理过期会话", "数量", removed)
	}
}

// purgeLoginAttempts 在启动时清理长期未更新的登录失败记录。
func purgeLoginAttempts(ctx context.Context, authService *auth.Service, logger *slog.Logger) {
	removed, err := authService.PurgeStaleData(ctx)
	if err != nil {
		logger.Warn("启动清理登录失败记录失败（不影响服务运行）", "error", err)
		return
	}
	if removed > 0 {
		logger.Info("已清理过期的登录失败记录", "数量", removed)
	}
}

// newLogger 构造统一的文本日志器，时间统一输出为北京时间。
func newLogger(w io.Writer) *slog.Logger {
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if attr.Key == slog.TimeKey && attr.Value.Kind() == slog.KindTime {
				return slog.String(slog.TimeKey, config.FormatTime(attr.Value.Time()))
			}
			return attr
		},
	})
	return slog.New(handler)
}

// logStartup 打印分阶段启动日志，便于远程排错时一眼确认关键配置。
func logStartup(logger *slog.Logger, cfg *config.Config) {
	logger.Info("配置加载完成",
		"程序版本", version,
		"监听地址", cfg.Addr,
		"数据目录", cfg.DataDir,
		"数据库", cfg.DBPath(),
		"主密钥来源", string(cfg.MasterKeySource),
		"主密钥文件", cfg.MasterKeyPath,
		"主密钥指纹", cfg.MasterKeyFingerprint,
		"当前时间", config.FormatTime(time.Now()),
	)
	for _, notice := range cfg.Notices {
		logger.Warn("配置提示", "详情", notice)
	}
	if !cfg.IsLoopbackListen() {
		logger.Warn("警告：监听地址不是本机回环地址，管理后台将暴露到网络，请务必通过 Nginx/Caddy HTTPS 反代并配置 Cloudflare Turnstile")
	}
	if cfg.DisableTurnstile {
		logger.Warn("警告：已通过 --disable-turnstile / DISABLE_TURNSTILE 强制跳过后台 Turnstile 校验，仅建议在本机 SSH 隧道紧急登录时临时使用")
	}
}

// printUsage 打印命令行帮助。
func printUsage(w io.Writer) {
	fmt.Fprintf(w, `AnyWeb 网站自动保活系统 %s

用法:
  keepalive [参数]

参数:
  --addr string              HTTP 监听地址，默认 127.0.0.1:18080
  --data-dir string          数据目录（SQLite 数据库、主密钥、失败截图），默认 ./data
  --disable-turnstile        急救开关：临时跳过后台登录的 Cloudflare Turnstile 校验
  --check-env                执行运行环境自检并退出
  -h, --help                 显示本帮助

环境变量:
  MASTER_KEY                 32 字节主密钥（hex / base64 / 不少于 16 字符的口令），
                             未设置时自动在数据目录生成权限 0600 的 master.key
  INIT_ADMIN_PASSWORD        首次启动时指定初始管理员密码（不设置则随机生成并打印一次）
  DISABLE_TURNSTILE=1        等价的 Turnstile 急救开关
  ADDR / DATA_DIR            监听地址与数据目录的环境变量默认值（命令行优先）
  CHROME_PATH                Chromium/Chrome 可执行文件路径（--check-env 自检使用）
`, version)
}
