package api

import (
	"errors"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"site-keepalive/internal/auth"
)

// CSPForAPI 是纯 JSON 接口使用的最严格内容安全策略：
// 禁止一切外部资源、内联脚本与表单提交，禁止被任何页面嵌套。
const CSPForAPI = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// CSPForPage 返回管理后台 HTML 页面使用的 CSP。
// 未启用 Turnstile 时禁止任何外部脚本；启用时仅白名单放行 Cloudflare 官方域名。
// style-src 允许 'unsafe-inline'：Cloudflare Turnstile 组件会在容器上写入内联样式，
// 而脚本来源仍严格限制为本站 + challenges.cloudflare.com，XSS 防护不受影响。
func CSPForPage(turnstileEnabled bool) string {
	if turnstileEnabled {
		return "default-src 'self'; " +
			"script-src 'self' https://challenges.cloudflare.com; " +
			"frame-src https://challenges.cloudflare.com; " +
			"connect-src 'self' https://challenges.cloudflare.com; " +
			"img-src 'self' data: blob:; " +
			"style-src 'self' 'unsafe-inline'; font-src 'self'; " +
			"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	}
	return "default-src 'self'; " +
		"script-src 'self'; " +
		"img-src 'self' data: blob:; connect-src 'self'; " +
		"style-src 'self' 'unsafe-inline'; font-src 'self'; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// securityHeaders 为所有响应注入严格安全响应头（SPEC 3.4 与 AGENTS 安全红线 3）。
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", CSPForAPI)
		header.Set("X-Frame-Options", "DENY")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cache-Control", "no-store")
		header.Set("X-XSS-Protection", "0")
		next.ServeHTTP(w, r)
	})
}

// recoverer 捕获处理器 panic，避免进程退出并返回统一 JSON 错误。
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger().Error("接口处理发生 panic",
					"路径", r.URL.Path,
					"panic", recovered,
					"堆栈", string(debug.Stack()),
				)
				writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// statusRecorder 记录响应状态码用于访问日志。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

// WriteHeader 记录状态码。
func (w *statusRecorder) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Write 在未显式写状态码时按 200 记录。
func (w *statusRecorder) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

// accessLog 记录访问日志（只记方法、路径、状态、耗时与真实 IP，绝不记录请求体）。
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" || strings.HasPrefix(r.URL.Path, "/assets/") {
			// 健康检查与静态资源不写访问日志，避免日志刷屏。
			next.ServeHTTP(w, r)
			return
		}
		startedAt := time.Now()
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		s.logger().Info("接口请求",
			"方法", r.Method,
			"路径", r.URL.Path,
			"状态", status,
			"耗时ms", time.Since(startedAt).Milliseconds(),
			"来源IP", auth.ClientIP(r),
		)
	})
}

// authedFunc 是已通过 Bearer 鉴权的处理器签名。
type authedFunc func(w http.ResponseWriter, r *http.Request, identity *auth.Identity)

// authed 校验 Authorization: Bearer <token> 并把身份传给业务处理器。
// 本系统全程不读取 Cookie，确保"关闭浏览器标签页即需重新登录"。
func (s *Server) authed(next authedFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := bearerToken(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		identity, err := s.deps.Auth.Authenticate(r.Context(), token)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrSessionExpired):
				writeError(w, http.StatusUnauthorized, "session_expired", err.Error())
			case errors.Is(err, auth.ErrUnauthenticated):
				writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			default:
				s.logger().Error("会话校验失败", "error", err)
				writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
			}
			return
		}
		next(w, r, identity)
	}
}

// bearerToken 从 Authorization 请求头解析 Bearer 令牌。
func bearerToken(r *http.Request) (string, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		return "", errors.New("缺少 Authorization: Bearer 令牌")
	}
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", errors.New("Authorization 请求头格式必须为 Bearer <token>")
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" {
		return "", errors.New("Bearer 令牌为空")
	}
	return token, nil
}
