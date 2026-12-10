// Package api 实现管理后台 RESTful 接口：Bearer 鉴权、严格安全响应头、
// 敏感字段脱敏回显、截图鉴权下载与 SSRF / 路径穿越拦截。
package api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/captcha"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
	"site-keepalive/internal/scheduler"
	"site-keepalive/internal/turnstile"
)

// Deps 是 API 服务的依赖集合。
type Deps struct {
	// Store 是加密持久化数据层。
	Store *db.Store
	// Auth 是鉴权服务。
	Auth *auth.Service
	// Turnstile 是人机验证服务。
	Turnstile *turnstile.Service
	// Scheduler 是串行调度器（为空时相关接口返回 503）。
	Scheduler *scheduler.Service
	// Captcha 是打码服务（为空时余额接口返回 503）。
	Captcha *captcha.Service
	// Notify 是邮件通知服务（为空时测试邮件接口返回 503）。
	Notify *notify.Service
	// ScreenshotsDir 是失败截图目录绝对路径。
	ScreenshotsDir string
	// Logger 是日志器，为空时使用 slog.Default()。
	Logger *slog.Logger
	// Version 是编译时注入的程序版本。
	Version string
	// StartedAt 是进程启动时间。
	StartedAt time.Time
	// Clock 允许测试注入可控时钟。
	Clock func() time.Time
}

// Server 是管理后台 API 服务。
type Server struct {
	deps Deps
	now  func() time.Time
}

// New 构造 API 服务并校验必需依赖。
func New(deps Deps) (*Server, error) {
	if deps.Store == nil {
		return nil, errors.New("api: 缺少数据层")
	}
	if deps.Auth == nil {
		return nil, errors.New("api: 缺少鉴权服务")
	}
	if deps.Turnstile == nil {
		return nil, errors.New("api: 缺少 Turnstile 服务")
	}
	if deps.ScreenshotsDir == "" {
		return nil, errors.New("api: 缺少截图目录")
	}
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	if deps.StartedAt.IsZero() {
		deps.StartedAt = time.Now()
	}
	return &Server{deps: deps, now: deps.Clock}, nil
}

// Handler 返回挂载了全部中间件的 HTTP 处理器。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 公开接口：健康检查、登录页配置、登录。
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/config", s.handleAuthConfig)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)

	// 需要 Bearer 令牌的接口：一律不做 Cookie 鉴权。
	mux.HandleFunc("POST /api/auth/logout", s.authed(s.handleLogout))
	mux.HandleFunc("GET /api/auth/session", s.authed(s.handleSession))
	mux.HandleFunc("POST /api/auth/password", s.authed(s.handleChangePassword))

	mux.HandleFunc("GET /api/settings", s.authed(s.handleGetSettings))
	mux.HandleFunc("PUT /api/settings", s.authed(s.handleUpdateSettings))

	mux.HandleFunc("GET /api/accounts", s.authed(s.handleListAccounts))
	mux.HandleFunc("POST /api/accounts", s.authed(s.handleCreateAccount))
	mux.HandleFunc("GET /api/accounts/{id}", s.authed(s.handleGetAccount))
	mux.HandleFunc("PUT /api/accounts/{id}", s.authed(s.handleUpdateAccount))
	mux.HandleFunc("DELETE /api/accounts/{id}", s.authed(s.handleDeleteAccount))
	mux.HandleFunc("PATCH /api/accounts/{id}/enabled", s.authed(s.handleSetAccountEnabled))

	mux.HandleFunc("GET /api/logs", s.authed(s.handleListLogs))
	mux.HandleFunc("GET /api/logs/{id}", s.authed(s.handleGetLog))
	mux.HandleFunc("GET /api/logs/{id}/screenshot", s.authed(s.handleScreenshot))

	// 阶段 3 新增：串行队列、实时进度、余额查询、测试邮件与总览面板。
	mux.HandleFunc("POST /api/accounts/{id}/test", s.authed(s.handleEnqueueTest))
	mux.HandleFunc("GET /api/tasks/{id}", s.authed(s.handleTask))
	mux.HandleFunc("GET /api/scheduler/status", s.authed(s.handleSchedulerStatus))
	mux.HandleFunc("GET /api/captcha/balance", s.authed(s.handleCaptchaBalance))
	mux.HandleFunc("POST /api/notify/test", s.authed(s.handleSendTestEmail))
	mux.HandleFunc("GET /api/overview", s.authed(s.handleOverview))

	// 阶段 4：内嵌管理后台页面与静态资源（go:embed 单二进制交付）。
	mux.HandleFunc("GET /assets/{path...}", s.handleAsset)
	mux.HandleFunc("/", s.handleRoot)

	return s.securityHeaders(s.recoverer(s.accessLog(mux)))
}

// logger 返回统一的日志器。
func (s *Server) logger() *slog.Logger {
	return s.deps.Logger
}
