package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
	"site-keepalive/internal/turnstile"
)

const (
	testAdminUsername   = "admin"
	testAdminPassword   = "Admin-Pass-123456"
	testSiteVerifyToken = "valid-token"
)

// apiTestClock 是可推进的假时钟。
type apiTestClock struct {
	current time.Time
}

func (c *apiTestClock) Now() time.Time { return c.current }

func (c *apiTestClock) Advance(duration time.Duration) { c.current = c.current.Add(duration) }

// quietLogger 丢弃日志输出。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newFakeSiteVerifyServer 启动本地伪造的 Cloudflare 校验服务。
func newFakeSiteVerifyServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("response") == testSiteVerifyToken {
			_, _ = io.WriteString(w, `{"success":true,"hostname":"panel.example.com"}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
	}))
	t.Cleanup(server.Close)
	return server
}

// envOptions 控制测试环境的人机验证状态。
type envOptions struct {
	// disableTurnstile 对应 --disable-turnstile 急救开关。
	disableTurnstile bool
	// enableTurnstile 会在数据库中启用 Turnstile（需要真实校验）。
	enableTurnstile bool
	// turnstileBypass 控制"本机直连免检"开关。
	turnstileBypass bool
}

// testEnv 是一套完整的 API 测试环境。
type testEnv struct {
	t              *testing.T
	store          *db.Store
	authService    *auth.Service
	turnstileSvc   *turnstile.Service
	server         *Server
	handler        http.Handler
	screenshotsDir string
	clock          *apiTestClock
	options        envOptions
}

// newTestEnv 构造临时数据库 + 真实鉴权服务 + 真实 Turnstile 服务（指向本地伪造接口）+ API 服务。
// decorate 允许测试追加调度器、打码与邮件等阶段 3 依赖。
func newTestEnv(t *testing.T, options envOptions, decorate ...func(*Deps)) *testEnv {
	t.Helper()
	root := t.TempDir()
	screenshotsDir := filepath.Join(root, "screenshots")
	if err := os.MkdirAll(screenshotsDir, 0o700); err != nil {
		t.Fatalf("创建截图目录失败: %v", err)
	}

	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i*3 + 7)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(root, "api-test.db"), cipher)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.SeedDefaultSettings(context.Background()); err != nil {
		t.Fatalf("写入默认配置失败: %v", err)
	}

	clock := &apiTestClock{current: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}

	siteVerifyServer := newFakeSiteVerifyServer(t)
	if options.enableTurnstile {
		if err := store.SetSettingsBatch(context.Background(), []db.SettingWrite{
			{Key: db.SettingTurnstileEnabled, Value: "true", Category: "security"},
			{Key: db.SettingTurnstileSiteKey, Value: "site-key", Category: "security"},
			{Key: db.SettingTurnstileSecretKey, Value: "secret-key", Category: "security", Sensitive: true},
			{Key: db.SettingTurnstileBypassLoopback, Value: "false", Category: "security"},
		}); err != nil {
			t.Fatalf("启用 Turnstile 失败: %v", err)
		}
		if options.turnstileBypass {
			if err := store.SetValue(context.Background(), db.SettingTurnstileBypassLoopback, "true"); err != nil {
				t.Fatalf("开启本机免检失败: %v", err)
			}
		}
	}

	turnstileService, err := turnstile.New(store, turnstile.Options{
		Disabled: options.disableTurnstile,
		Endpoint: siteVerifyServer.URL,
		Logger:   quietLogger(),
	})
	if err != nil {
		t.Fatalf("构造 Turnstile 服务失败: %v", err)
	}

	authService, err := auth.NewService(store, auth.Options{Clock: clock.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("构造鉴权服务失败: %v", err)
	}
	if _, err := authService.Bootstrap(context.Background(), testAdminPassword, io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}

	deps := Deps{
		Store:          store,
		Auth:           authService,
		Turnstile:      turnstileService,
		ScreenshotsDir: screenshotsDir,
		Logger:         quietLogger(),
		Version:        "test-version",
		StartedAt:      clock.Now().Add(-time.Minute),
		Clock:          clock.Now,
	}
	for _, apply := range decorate {
		if apply != nil {
			apply(&deps)
		}
	}
	server, err := New(deps)
	if err != nil {
		t.Fatalf("构造 API 服务失败: %v", err)
	}

	return &testEnv{
		t:              t,
		store:          store,
		authService:    authService,
		turnstileSvc:   turnstileService,
		server:         server,
		handler:        server.Handler(),
		screenshotsDir: screenshotsDir,
		clock:          clock,
		options:        options,
	}
}

// request 发起一次 API 请求（默认来源为本机回环）。
func (e *testEnv) request(method, path string, body any, token string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("序列化请求体失败: %v", err)
		}
		reader = bytes.NewReader(payload)
	}
	request := httptest.NewRequest(method, path, reader)
	request.RemoteAddr = "127.0.0.1:5555"
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if mutate != nil {
		mutate(request)
	}
	recorder := httptest.NewRecorder()
	e.handler.ServeHTTP(recorder, request)
	return recorder
}

// login 使用默认管理员凭据登录。
func (e *testEnv) login(mutate func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username": testAdminUsername,
		"password": testAdminPassword,
	}, "", mutate)
}

// mustToken 登录并返回 Bearer 令牌。
func (e *testEnv) mustToken() string {
	e.t.Helper()
	recorder := e.login(nil)
	if recorder.Code != http.StatusOK {
		e.t.Fatalf("登录失败: 状态 %d，响应 %s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Token string `json:"token"`
	}
	decodeJSONBodyForTest(e.t, recorder, &payload)
	if payload.Token == "" {
		e.t.Fatal("登录响应缺少 token")
	}
	return payload.Token
}

// decodeJSONBodyForTest 解析响应体。
func decodeJSONBodyForTest(t *testing.T, recorder *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.Unmarshal(recorder.Body.Bytes(), target); err != nil {
		t.Fatalf("解析响应体失败: %v（响应 %s）", err, recorder.Body.String())
	}
}

// errorCodeForTest 提取错误响应中的 code。
func errorCodeForTest(t *testing.T, recorder *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	decodeJSONBodyForTest(t, recorder, &payload)
	return payload.Error.Code
}

// assertSecurityHeaders 校验严格安全响应头。
func assertSecurityHeaders(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	header := recorder.Header()
	if got := header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Fatalf("CSP 头缺失或过于宽松: %q", got)
	}
	if got := header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options 期望 DENY，实际 %q", got)
	}
	if got := header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options 期望 nosniff，实际 %q", got)
	}
	if got := header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy 期望 no-referrer，实际 %q", got)
	}
	if got := header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control 应包含 no-store，实际 %q", got)
	}
}

// accountPayloadForTest 返回一份合法的自定义站点账号请求体。
func accountPayloadForTest(name string) map[string]any {
	return map[string]any{
		"name":                  name,
		"site":                  db.SiteCustom,
		"enabled":               true,
		"login_url":             "https://panel.example.com/login",
		"login_mode":            db.LoginModeSingle,
		"username":              "user@example.com",
		"password":              "Site-Pass-123456",
		"browse_min_seconds":    30,
		"browse_max_seconds":    120,
		"interval_days":         15,
		"interval_jitter_hours": 6,
		"readonly_whitelist":    []string{"panel.example.com/home"},
		"proxy_mode":            db.ProxyModeDirect,
		"notify_policy":         db.NotifyPolicyAll,
	}
}

// ---------------------------------------------------------------------------
// 健康检查与安全响应头
// ---------------------------------------------------------------------------

func TestHealthEndpointIsPublicAndSecure(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	recorder := env.request(http.MethodGet, "/api/health", nil, "", nil)

	if recorder.Code != http.StatusOK {
		t.Fatalf("健康检查期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	assertSecurityHeaders(t, recorder)

	var payload healthResponse
	decodeJSONBodyForTest(t, recorder, &payload)
	if payload.Status != "ok" || payload.Database != "ok" {
		t.Fatalf("健康检查内容异常: %+v", payload)
	}
	if payload.Version != "test-version" {
		t.Fatalf("版本号异常: %q", payload.Version)
	}
	if payload.SchemaVersion != db.CurrentSchemaVersion() {
		t.Fatalf("表结构版本期望 %d，实际 %d", db.CurrentSchemaVersion(), payload.SchemaVersion)
	}
}

func TestSecurityHeadersOnErrorsAnd404(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	unauthorized := env.request(http.MethodGet, "/api/accounts", nil, "", nil)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("未带令牌期望 401，实际 %d", unauthorized.Code)
	}
	assertSecurityHeaders(t, unauthorized)

	notFound := env.request(http.MethodGet, "/api/not-exists", nil, "", nil)
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("未知路径期望 404，实际 %d", notFound.Code)
	}
	assertSecurityHeaders(t, notFound)
	if code := errorCodeForTest(t, notFound); code != "not_found" {
		t.Fatalf("404 错误码期望 not_found，实际 %q", code)
	}
}

// ---------------------------------------------------------------------------
// 鉴权：Bearer only，Cookie 完全无效
// ---------------------------------------------------------------------------

func TestProtectedEndpointsRejectMissingBearer(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/session"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodPost, "/api/auth/password"},
		{http.MethodGet, "/api/settings"},
		{http.MethodPut, "/api/settings"},
		{http.MethodGet, "/api/accounts"},
		{http.MethodPost, "/api/accounts"},
		{http.MethodGet, "/api/accounts/1"},
		{http.MethodPut, "/api/accounts/1"},
		{http.MethodDelete, "/api/accounts/1"},
		{http.MethodPatch, "/api/accounts/1/enabled"},
		{http.MethodGet, "/api/logs"},
		{http.MethodGet, "/api/logs/1"},
		{http.MethodGet, "/api/logs/1/screenshot"},
	}

	for _, route := range routes {
		recorder := env.request(route.method, route.path, nil, "", nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s 未带令牌期望 401，实际 %d", route.method, route.path, recorder.Code)
		}
		if code := errorCodeForTest(t, recorder); code != "unauthorized" {
			t.Fatalf("%s %s 错误码期望 unauthorized，实际 %q", route.method, route.path, code)
		}
		assertSecurityHeaders(t, recorder)
	}
}

func TestBearerHeaderFormatIsStrict(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	cases := []struct {
		name   string
		header string
	}{
		{"缺少 Bearer 前缀", token},
		{"使用 Token 关键字", "Token " + token},
		{"只有 Bearer 无令牌", "Bearer"},
		{"Bearer 后为空", "Bearer   "},
	}
	for _, item := range cases {
		recorder := env.request(http.MethodGet, "/api/auth/session", nil, "", func(r *http.Request) {
			r.Header.Set("Authorization", item.header)
		})
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s 期望 401，实际 %d", item.name, recorder.Code)
		}
	}

	// 正确格式（小写 bearer 也应接受）应通过。
	lowercase := env.request(http.MethodGet, "/api/auth/session", nil, "", func(r *http.Request) {
		r.Header.Set("Authorization", "bearer "+token)
	})
	if lowercase.Code != http.StatusOK {
		t.Fatalf("小写 bearer 应被接受，实际 %d（%s）", lowercase.Code, lowercase.Body.String())
	}
}

func TestCookieIsNeverAcceptedAsCredentials(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	// 仅携带 Cookie（即使里面放着有效令牌）也必须 401。
	cookieOnly := env.request(http.MethodGet, "/api/auth/session", nil, "", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "session", Value: token})
		r.AddCookie(&http.Cookie{Name: "token", Value: token})
	})
	if cookieOnly.Code != http.StatusUnauthorized {
		t.Fatalf("Cookie 不应被接受为登录凭证，实际 %d", cookieOnly.Code)
	}

	// 登录响应本身也不得下发任何 Cookie。
	recorder := env.login(nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("登录失败: %d %s", recorder.Code, recorder.Body.String())
	}
	if cookies := recorder.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("登录响应不应设置 Cookie，实际 %v", cookies)
	}
}

func TestLoginAndSessionInfo(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	recorder := env.login(nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("登录期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	var login loginResponse
	decodeJSONBodyForTest(t, recorder, &login)
	if login.Token == "" || login.TokenType != "Bearer" {
		t.Fatalf("登录响应异常: %+v", login)
	}
	if login.IdleTimeoutMinutes != auth.DefaultIdleMinutes {
		t.Fatalf("空闲超时期望 %d，实际 %d", auth.DefaultIdleMinutes, login.IdleTimeoutMinutes)
	}
	if login.ExpiresAtText == "" {
		t.Fatal("应返回北京时间格式的到期时间")
	}
	if strings.Contains(recorder.Body.String(), "password") {
		t.Fatalf("登录响应不应包含任何密码字段: %s", recorder.Body.String())
	}

	sessionRecorder := env.request(http.MethodGet, "/api/auth/session", nil, login.Token, nil)
	if sessionRecorder.Code != http.StatusOK {
		t.Fatalf("会话查询期望 200，实际 %d", sessionRecorder.Code)
	}
	var session sessionResponse
	decodeJSONBodyForTest(t, sessionRecorder, &session)
	if session.Admin.Username != testAdminUsername {
		t.Fatalf("会话用户异常: %+v", session.Admin)
	}
	body := sessionRecorder.Body.String()
	if strings.Contains(body, "password_hash") || strings.Contains(body, testAdminPassword) {
		t.Fatalf("会话响应泄露敏感信息: %s", body)
	}
}

func TestLogoutInvalidatesToken(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	logout := env.request(http.MethodPost, "/api/auth/logout", nil, token, nil)
	if logout.Code != http.StatusOK {
		t.Fatalf("登出期望 200，实际 %d（%s）", logout.Code, logout.Body.String())
	}
	after := env.request(http.MethodGet, "/api/auth/session", nil, token, nil)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("登出后令牌应立即失效，实际 %d", after.Code)
	}
}

func TestChangePasswordRevokesSessions(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	wrongOld := env.request(http.MethodPost, "/api/auth/password", map[string]any{
		"old_password": "wrong-old-pass",
		"new_password": "Brand-New-Pass-123",
	}, token, nil)
	if wrongOld.Code != http.StatusBadRequest {
		t.Fatalf("原密码错误期望 400，实际 %d（%s）", wrongOld.Code, wrongOld.Body.String())
	}

	weak := env.request(http.MethodPost, "/api/auth/password", map[string]any{
		"old_password": testAdminPassword,
		"new_password": "short",
	}, token, nil)
	if weak.Code != http.StatusBadRequest {
		t.Fatalf("弱密码期望 400，实际 %d", weak.Code)
	}

	success := env.request(http.MethodPost, "/api/auth/password", map[string]any{
		"old_password": testAdminPassword,
		"new_password": "Brand-New-Pass-123",
	}, token, nil)
	if success.Code != http.StatusOK {
		t.Fatalf("修改密码期望 200，实际 %d（%s）", success.Code, success.Body.String())
	}

	after := env.request(http.MethodGet, "/api/auth/session", nil, token, nil)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("修改密码后旧会话应失效，实际 %d", after.Code)
	}

	relogin := env.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username": testAdminUsername,
		"password": "Brand-New-Pass-123",
	}, "", nil)
	if relogin.Code != http.StatusOK {
		t.Fatalf("新密码登录失败: %d（%s）", relogin.Code, relogin.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 登录限流
// ---------------------------------------------------------------------------

func TestLoginRateLimitReturns429(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	var last *httptest.ResponseRecorder
	for attempt := 1; attempt <= auth.MaxLoginFailures; attempt++ {
		last = env.request(http.MethodPost, "/api/auth/login", map[string]any{
			"username": testAdminUsername,
			"password": "definitely-wrong",
		}, "", nil)
		if attempt < auth.MaxLoginFailures {
			if last.Code != http.StatusUnauthorized {
				t.Fatalf("第 %d 次失败期望 401，实际 %d", attempt, last.Code)
			}
			var payload struct {
				Error struct {
					Code              string `json:"code"`
					RemainingAttempts *int   `json:"remaining_attempts"`
				} `json:"error"`
			}
			decodeJSONBodyForTest(t, last, &payload)
			if payload.Error.RemainingAttempts == nil {
				t.Fatalf("第 %d 次失败应返回剩余尝试次数", attempt)
			}
		}
	}

	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("第 %d 次失败后期望 429，实际 %d（%s）", auth.MaxLoginFailures, last.Code, last.Body.String())
	}
	if code := errorCodeForTest(t, last); code != "login_locked" {
		t.Fatalf("错误码期望 login_locked，实际 %q", code)
	}
	if last.Header().Get("Retry-After") == "" {
		t.Fatal("锁定响应应带 Retry-After 头")
	}

	// 锁定期内正确密码同样被拒绝。
	locked := env.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username": testAdminUsername,
		"password": testAdminPassword,
	}, "", nil)
	if locked.Code != http.StatusTooManyRequests {
		t.Fatalf("锁定期内正确密码也应 429，实际 %d", locked.Code)
	}

	// 锁定到期后恢复。
	env.clock.Advance(auth.LoginLockDuration + time.Minute)
	recovered := env.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username": testAdminUsername,
		"password": testAdminPassword,
	}, "", nil)
	if recovered.Code != http.StatusOK {
		t.Fatalf("锁定到期后应可登录，实际 %d（%s）", recovered.Code, recovered.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Turnstile 门禁
// ---------------------------------------------------------------------------

func TestLoginRequiresTurnstileWhenEnabled(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: false, enableTurnstile: true, turnstileBypass: false})

	publicRequest := func(r *http.Request) { r.RemoteAddr = "203.0.113.9:5555" }

	missing := env.login(publicRequest)
	if missing.Code != http.StatusForbidden {
		t.Fatalf("缺少 Turnstile 令牌期望 403，实际 %d（%s）", missing.Code, missing.Body.String())
	}
	if code := errorCodeForTest(t, missing); code != "turnstile_required" {
		t.Fatalf("错误码期望 turnstile_required，实际 %q", code)
	}

	invalid := env.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username":        testAdminUsername,
		"password":        testAdminPassword,
		"turnstile_token": "bad-token",
	}, "", publicRequest)
	if invalid.Code != http.StatusForbidden {
		t.Fatalf("无效 Turnstile 令牌期望 403，实际 %d", invalid.Code)
	}
	if code := errorCodeForTest(t, invalid); code != "turnstile_failed" {
		t.Fatalf("错误码期望 turnstile_failed，实际 %q", code)
	}

	valid := env.request(http.MethodPost, "/api/auth/login", map[string]any{
		"username":        testAdminUsername,
		"password":        testAdminPassword,
		"turnstile_token": testSiteVerifyToken,
	}, "", publicRequest)
	if valid.Code != http.StatusOK {
		t.Fatalf("有效 Turnstile 令牌应登录成功，实际 %d（%s）", valid.Code, valid.Body.String())
	}
}

func TestAuthConfigEndpointIsPublicAndHidesSecret(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: false, enableTurnstile: true, turnstileBypass: false})

	recorder := env.request(http.MethodGet, "/api/auth/config", nil, "", func(r *http.Request) {
		r.RemoteAddr = "203.0.113.9:5555"
	})
	if recorder.Code != http.StatusOK {
		t.Fatalf("登录页配置期望 200，实际 %d", recorder.Code)
	}
	body := recorder.Body.String()
	if !strings.Contains(body, "site-key") {
		t.Fatalf("应下发 Site Key: %s", body)
	}
	if strings.Contains(body, "secret-key") {
		t.Fatalf("不得下发 Secret Key: %s", body)
	}
	var payload authConfigResponse
	decodeJSONBodyForTest(t, recorder, &payload)
	if !payload.Turnstile.Enabled {
		t.Fatalf("应报告 Turnstile 已启用: %+v", payload.Turnstile)
	}
}

func TestDisableTurnstileFlagSkipsGate(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true, enableTurnstile: true, turnstileBypass: false})

	recorder := env.login(func(r *http.Request) { r.RemoteAddr = "203.0.113.9:5555" })
	if recorder.Code != http.StatusOK {
		t.Fatalf("急救开关下应跳过人机验证，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	if code := errorCodeForTest(t, recorder); code != "" {
		t.Fatalf("成功响应不应包含错误码: %q", code)
	}
}

// ---------------------------------------------------------------------------
// 系统配置：脱敏回显与更新
// ---------------------------------------------------------------------------

func TestSettingsMaskSecrets(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	const captchaKey = "sk-live-captcha-secret-123456"
	const smtpPassword = "smtp-auth-code-abcdef"
	const turnstileSecret = "turnstile-secret-abcdef"
	for key, value := range map[string]string{
		db.SettingCaptchaAPIKey:      captchaKey,
		db.SettingSMTPPassword:       smtpPassword,
		db.SettingTurnstileSecretKey: turnstileSecret,
	} {
		if err := env.store.SetValue(context.Background(), key, value); err != nil {
			t.Fatalf("写入敏感配置失败: %v", err)
		}
	}

	recorder := env.request(http.MethodGet, "/api/settings", nil, token, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("读取配置期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, secret := range []string{captchaKey, smtpPassword, turnstileSecret} {
		if strings.Contains(body, secret) {
			t.Fatalf("配置回显泄露明文密钥: %s", body)
		}
	}

	var payload settingsResponse
	decodeJSONBodyForTest(t, recorder, &payload)
	found := map[string]settingItemView{}
	for _, item := range payload.Items {
		found[item.Key] = item
	}
	for _, key := range []string{db.SettingCaptchaAPIKey, db.SettingSMTPPassword, db.SettingTurnstileSecretKey} {
		item, ok := found[key]
		if !ok {
			t.Fatalf("配置项 %q 未返回", key)
		}
		if !item.Sensitive {
			t.Fatalf("配置项 %q 应标记为敏感", key)
		}
		if !item.Configured {
			t.Fatalf("配置项 %q 应标记为已配置", key)
		}
		if item.Value != "" {
			t.Fatalf("敏感配置项 %q 不得返回 value，实际 %q", key, item.Value)
		}
		if !strings.Contains(item.Masked, "****") {
			t.Fatalf("敏感配置项 %q 应返回脱敏值，实际 %q", key, item.Masked)
		}
	}
	if payload.SessionIdleMinutes != auth.DefaultIdleMinutes {
		t.Fatalf("默认空闲超时期望 %d，实际 %d", auth.DefaultIdleMinutes, payload.SessionIdleMinutes)
	}
	if payload.SessionIdleMin != auth.MinIdleMinutes || payload.SessionIdleMax != auth.MaxIdleMinutes {
		t.Fatalf("空闲超时区间异常: %+v", payload)
	}
}

func TestUpdateSettingsIdleTimeout(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	ok := env.request(http.MethodPut, "/api/settings", map[string]any{"session_idle_minutes": 45}, token, nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("更新空闲超时期望 200，实际 %d（%s）", ok.Code, ok.Body.String())
	}
	var payload settingsResponse
	decodeJSONBodyForTest(t, ok, &payload)
	if payload.SessionIdleMinutes != 45 {
		t.Fatalf("空闲超时应更新为 45，实际 %d", payload.SessionIdleMinutes)
	}

	tooSmall := env.request(http.MethodPut, "/api/settings", map[string]any{"session_idle_minutes": 4}, token, nil)
	if tooSmall.Code != http.StatusBadRequest {
		t.Fatalf("低于下限期望 400，实际 %d", tooSmall.Code)
	}
	tooLarge := env.request(http.MethodPut, "/api/settings", map[string]any{"session_idle_minutes": 121}, token, nil)
	if tooLarge.Code != http.StatusBadRequest {
		t.Fatalf("高于上限期望 400，实际 %d", tooLarge.Code)
	}
}

func TestUpdateSettingsTurnstileVerifyBeforeSave(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	withoutToken := env.request(http.MethodPut, "/api/settings", map[string]any{
		"turnstile": map[string]any{
			"enabled":         true,
			"site_key":        "new-site-key",
			"secret_key":      "new-secret-key",
			"bypass_loopback": true,
			"turnstile_token": "",
		},
	}, token, nil)
	if withoutToken.Code != http.StatusBadRequest {
		t.Fatalf("启用 Turnstile 未验证期望 400，实际 %d（%s）", withoutToken.Code, withoutToken.Body.String())
	}
	if code := errorCodeForTest(t, withoutToken); code != "turnstile_verification_required" {
		t.Fatalf("错误码期望 turnstile_verification_required，实际 %q", code)
	}
	settings, err := env.turnstileSvc.Settings(context.Background())
	if err != nil {
		t.Fatalf("读取 Turnstile 配置失败: %v", err)
	}
	if settings.Enabled {
		t.Fatal("先验后存失败后不得启用 Turnstile")
	}

	invalidToken := env.request(http.MethodPut, "/api/settings", map[string]any{
		"turnstile": map[string]any{
			"enabled":         true,
			"site_key":        "new-site-key",
			"secret_key":      "new-secret-key",
			"bypass_loopback": true,
			"turnstile_token": "bad-token",
		},
	}, token, nil)
	if invalidToken.Code != http.StatusForbidden {
		t.Fatalf("无效令牌期望 403，实际 %d（%s）", invalidToken.Code, invalidToken.Body.String())
	}

	valid := env.request(http.MethodPut, "/api/settings", map[string]any{
		"turnstile": map[string]any{
			"enabled":         true,
			"site_key":        "new-site-key",
			"secret_key":      "new-secret-key",
			"bypass_loopback": true,
			"turnstile_token": testSiteVerifyToken,
		},
	}, token, nil)
	if valid.Code != http.StatusOK {
		t.Fatalf("先验后存期望 200，实际 %d（%s）", valid.Code, valid.Body.String())
	}
	var payload settingsResponse
	decodeJSONBodyForTest(t, valid, &payload)
	if !payload.Turnstile.Enabled || !payload.Turnstile.SecretConfigured {
		t.Fatalf("Turnstile 应已启用且密钥已配置: %+v", payload.Turnstile)
	}
	if strings.Contains(valid.Body.String(), "new-secret-key") {
		t.Fatalf("响应不得回显 Secret Key: %s", valid.Body.String())
	}

	// 关闭不需要令牌（防锁死）。
	disable := env.request(http.MethodPut, "/api/settings", map[string]any{
		"turnstile": map[string]any{
			"enabled":         false,
			"site_key":        "new-site-key",
			"bypass_loopback": true,
		},
	}, token, nil)
	if disable.Code != http.StatusOK {
		t.Fatalf("关闭 Turnstile 不需要令牌，实际 %d（%s）", disable.Code, disable.Body.String())
	}
}

func TestUpdateSettingsCaptchaAndSMTP(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()
	ctx := context.Background()

	ok := env.request(http.MethodPut, "/api/settings", map[string]any{
		"captcha": map[string]any{
			"provider":              "capsolver",
			"api_key":               "cap-key-123",
			"low_balance_threshold": 0.35,
		},
		"smtp": map[string]any{
			"host":          "smtp.example.com",
			"port":          587,
			"encryption":    "starttls",
			"username":      "notify@example.com",
			"password":      "smtp-secret-123",
			"from":          "AnyWeb <notify@example.com>\r\nBcc: evil@example.com",
			"to":            "admin@example.com",
			"notify_policy": db.NotifyPolicyFailureOnly,
		},
	}, token, nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("更新配置期望 200，实际 %d（%s）", ok.Code, ok.Body.String())
	}

	if value, err := env.store.GetSettingDefault(ctx, db.SettingCaptchaProvider, ""); err != nil || value != "capsolver" {
		t.Fatalf("打码平台未写入: %q（err=%v）", value, err)
	}
	if value, err := env.store.GetSettingDefault(ctx, db.SettingCaptchaAPIKey, ""); err != nil || value != "cap-key-123" {
		t.Fatalf("打码 API Key 未加密写入: %q（err=%v）", value, err)
	}
	if value, err := env.store.GetSettingDefault(ctx, db.SettingSMTPPassword, ""); err != nil || value != "smtp-secret-123" {
		t.Fatalf("SMTP 授权码未写入: %q（err=%v）", value, err)
	}
	from, err := env.store.GetSettingDefault(ctx, db.SettingSMTPFrom, "")
	if err != nil {
		t.Fatalf("读取发件人失败: %v", err)
	}
	if strings.ContainsAny(from, "\r\n") {
		t.Fatalf("发件人必须剥离 CR/LF 防止头注入，实际 %q", from)
	}
	if strings.ContainsAny(strings.Split(from, "@")[0], "\r\n") {
		t.Fatal("发件人本地部分不应包含换行")
	}

	badProvider := env.request(http.MethodPut, "/api/settings", map[string]any{
		"captcha": map[string]any{"provider": "unknown-platform"},
	}, token, nil)
	if badProvider.Code != http.StatusBadRequest {
		t.Fatalf("非法打码平台期望 400，实际 %d", badProvider.Code)
	}

	badEncryption := env.request(http.MethodPut, "/api/settings", map[string]any{
		"smtp": map[string]any{"host": "smtp.example.com", "encryption": "plain"},
	}, token, nil)
	if badEncryption.Code != http.StatusBadRequest {
		t.Fatalf("非法加密方式期望 400，实际 %d", badEncryption.Code)
	}
}

// ---------------------------------------------------------------------------
// 账号 CRUD 与脱敏
// ---------------------------------------------------------------------------

func TestAccountCRUDNeverLeaksSecrets(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()
	ctx := context.Background()

	created := env.request(http.MethodPost, "/api/accounts", accountPayloadForTest("企业官网"), token, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("创建账号期望 201，实际 %d（%s）", created.Code, created.Body.String())
	}
	body := created.Body.String()
	for _, forbidden := range []string{"Site-Pass-123456", "\"password\"", "\"totp_secret\"", "\"proxy_password\""} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("创建响应泄露敏感字段 %q: %s", forbidden, body)
		}
	}

	var view accountView
	decodeJSONBodyForTest(t, created, &view)
	if view.ID <= 0 {
		t.Fatal("应返回账号 ID")
	}
	if !view.HasPassword {
		t.Fatal("has_password 应为 true")
	}
	if view.LastRunAtText != "" {
		t.Fatal("从未执行的账号不应有上次执行时间文本")
	}

	list := env.request(http.MethodGet, "/api/accounts", nil, token, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("列表期望 200，实际 %d", list.Code)
	}
	if strings.Contains(list.Body.String(), "Site-Pass-123456") {
		t.Fatal("列表接口泄露密码")
	}

	detail := env.request(http.MethodGet, "/api/accounts/"+itoa(view.ID), nil, token, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("详情期望 200，实际 %d", detail.Code)
	}
	if strings.Contains(detail.Body.String(), "Site-Pass-123456") {
		t.Fatal("详情接口泄露密码")
	}

	// 编辑时密码留空 → 保持原值。
	update := accountPayloadForTest("企业官网（改名）")
	update["password"] = ""
	updated := env.request(http.MethodPut, "/api/accounts/"+itoa(view.ID), update, token, nil)
	if updated.Code != http.StatusOK {
		t.Fatalf("更新账号期望 200，实际 %d（%s）", updated.Code, updated.Body.String())
	}
	stored, err := env.store.GetAccount(ctx, view.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if stored.Password != "Site-Pass-123456" {
		t.Fatalf("密码留空应保持原值，实际 %q", stored.Password)
	}
	if stored.Name != "企业官网（改名）" {
		t.Fatalf("改名未生效: %q", stored.Name)
	}

	// 显式清空密码。
	clear := accountPayloadForTest("企业官网（清空密码）")
	clear["clear_password"] = true
	cleared := env.request(http.MethodPut, "/api/accounts/"+itoa(view.ID), clear, token, nil)
	if cleared.Code != http.StatusOK {
		t.Fatalf("清空密码期望 200，实际 %d（%s）", cleared.Code, cleared.Body.String())
	}
	stored, err = env.store.GetAccount(ctx, view.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if stored.Password != "" {
		t.Fatalf("clear_password 应清空密码，实际 %q", stored.Password)
	}

	// 重名冲突。
	if reconflict := env.request(http.MethodPost, "/api/accounts", accountPayloadForTest("企业官网（清空密码）"), token, nil); reconflict.Code != http.StatusConflict {
		t.Fatalf("重名期望 409，实际 %d", reconflict.Code)
	}

	// 启停开关。
	toggle := env.request(http.MethodPatch, "/api/accounts/"+itoa(view.ID)+"/enabled", map[string]any{"enabled": false}, token, nil)
	if toggle.Code != http.StatusOK {
		t.Fatalf("停用期望 200，实际 %d（%s）", toggle.Code, toggle.Body.String())
	}
	stored, err = env.store.GetAccount(ctx, view.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if stored.Enabled {
		t.Fatal("账号应已停用")
	}

	// 删除。
	deleted := env.request(http.MethodDelete, "/api/accounts/"+itoa(view.ID), nil, token, nil)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("删除期望 204，实际 %d", deleted.Code)
	}
	after := env.request(http.MethodGet, "/api/accounts/"+itoa(view.ID), nil, token, nil)
	if after.Code != http.StatusNotFound {
		t.Fatalf("删除后期望 404，实际 %d", after.Code)
	}
}

func TestAccountTOTPAndProxySecretHandling(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()
	ctx := context.Background()

	payload := accountPayloadForTest("带 2FA 的站点")
	payload["totp_secret"] = "jbswy3dp ehpk3pxp"
	payload["proxy_mode"] = db.ProxyModeHTTP
	payload["proxy_url"] = "http://proxy.example.com:8080"
	payload["proxy_username"] = "proxy-user"
	payload["proxy_password"] = "proxy-pass-123"

	created := env.request(http.MethodPost, "/api/accounts", payload, token, nil)
	if created.Code != http.StatusCreated {
		t.Fatalf("创建账号期望 201，实际 %d（%s）", created.Code, created.Body.String())
	}
	var view accountView
	decodeJSONBodyForTest(t, created, &view)
	if !view.HasTOTPSecret || !view.HasProxyPassword {
		t.Fatalf("has_* 标记异常: %+v", view)
	}

	stored, err := env.store.GetAccount(ctx, view.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if stored.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("TOTP 密钥应被规范化，实际 %q", stored.TOTPSecret)
	}
	if stored.ProxyPassword != "proxy-pass-123" {
		t.Fatalf("代理密码未加密保存: %q", stored.ProxyPassword)
	}

	// 切回直连应清空代理凭据。
	direct := accountPayloadForTest("带 2FA 的站点")
	direct["proxy_mode"] = db.ProxyModeDirect
	updated := env.request(http.MethodPut, "/api/accounts/"+itoa(view.ID), direct, token, nil)
	if updated.Code != http.StatusOK {
		t.Fatalf("切回直连期望 200，实际 %d（%s）", updated.Code, updated.Body.String())
	}
	stored, err = env.store.GetAccount(ctx, view.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if stored.ProxyPassword != "" || stored.ProxyURL != "" {
		t.Fatalf("直连模式应清空代理配置: %+v", stored)
	}
	// TOTP 留空应保持原值。
	if stored.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("TOTP 留空应保持原值，实际 %q", stored.TOTPSecret)
	}
}

func TestAccountCreationValidation(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	missingPassword := accountPayloadForTest("缺密码")
	missingPassword["password"] = ""
	if recorder := env.request(http.MethodPost, "/api/accounts", missingPassword, token, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("缺少密码期望 400，实际 %d", recorder.Code)
	}

	missingName := accountPayloadForTest("")
	if recorder := env.request(http.MethodPost, "/api/accounts", missingName, token, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("缺少名称期望 400，实际 %d", recorder.Code)
	}

	badTOTP := accountPayloadForTest("坏 TOTP")
	badTOTP["totp_secret"] = "!!!not-base32!!!"
	if recorder := env.request(http.MethodPost, "/api/accounts", badTOTP, token, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("非法 TOTP 密钥期望 400，实际 %d", recorder.Code)
	}

	badProxyMode := accountPayloadForTest("坏代理模式")
	badProxyMode["proxy_mode"] = "ssh"
	if recorder := env.request(http.MethodPost, "/api/accounts", badProxyMode, token, nil); recorder.Code != http.StatusBadRequest {
		t.Fatalf("非法代理模式期望 400，实际 %d", recorder.Code)
	}
}

// ---------------------------------------------------------------------------
// SSRF 拦截
// ---------------------------------------------------------------------------

func TestAccountSSRFProtection(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"登录地址指向回环", func(payload map[string]any) { payload["login_url"] = "http://127.0.0.1:8080/admin" }},
		{"登录地址指向 IPv6 回环", func(payload map[string]any) { payload["login_url"] = "http://[::1]:8080/admin" }},
		{"登录地址指向云元数据", func(payload map[string]any) { payload["login_url"] = "http://169.254.169.254/latest/meta-data/" }},
		{"登录地址指向内网域名", func(payload map[string]any) {
			payload["login_url"] = "http://metadata.google.internal/computeMetadata/v1/"
		}},
		{"登录地址使用非 HTTP 协议", func(payload map[string]any) { payload["login_url"] = "ftp://panel.example.com/login" }},
		{"代理指向回环", func(payload map[string]any) {
			payload["proxy_mode"] = db.ProxyModeHTTP
			payload["proxy_url"] = "http://127.0.0.1:8080"
		}},
		{"SOCKS5 代理指向元数据", func(payload map[string]any) {
			payload["proxy_mode"] = db.ProxyModeSOCKS5
			payload["proxy_url"] = "socks5://169.254.169.254:1080"
		}},
		{"代理缺少端口", func(payload map[string]any) {
			payload["proxy_mode"] = db.ProxyModeHTTP
			payload["proxy_url"] = "http://proxy.example.com"
		}},
	}

	for _, item := range cases {
		payload := accountPayloadForTest("SSRF-" + item.name)
		item.mutate(payload)
		recorder := env.request(http.MethodPost, "/api/accounts", payload, token, nil)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s 期望 400，实际 %d（%s）", item.name, recorder.Code, recorder.Body.String())
		}
		code := errorCodeForTest(t, recorder)
		if code != "invalid_url" && code != "invalid_request" {
			t.Fatalf("%s 错误码期望 invalid_url / invalid_request，实际 %q", item.name, code)
		}
	}

	// 合法公网地址不受影响。
	ok := env.request(http.MethodPost, "/api/accounts", accountPayloadForTest("正常公网站点"), token, nil)
	if ok.Code != http.StatusCreated {
		t.Fatalf("合法地址应创建成功，实际 %d（%s）", ok.Code, ok.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 截图接口
// ---------------------------------------------------------------------------

// pngBytes 返回一段带合法 PNG 文件头的最小内容。
func pngBytes() []byte {
	return append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("fake-png-body")...)
}

// createLogWithScreenshot 创建一条绑定截图文件名的执行日志。
func (e *testEnv) createLogWithScreenshot(screenshotPath string) int64 {
	e.t.Helper()
	ctx := context.Background()
	accountID, err := e.store.CreateAccount(ctx, &db.Account{
		Name:             "截图账号-" + screenshotPath,
		Site:             db.SiteCustom,
		Enabled:          true,
		LoginURL:         "https://panel.example.com/login",
		LoginMode:        db.LoginModeSingle,
		Username:         "user@example.com",
		Password:         "Site-Pass-123456",
		BrowseMinSeconds: 30,
		BrowseMaxSeconds: 120,
		IntervalDays:     15,
		ProxyMode:        db.ProxyModeDirect,
		NotifyPolicy:     db.NotifyPolicyAll,
	})
	if err != nil {
		e.t.Fatalf("创建账号失败: %v", err)
	}
	entry := &db.ExecutionLog{
		AccountID:      accountID,
		AccountName:    "截图账号",
		Trigger:        db.TriggerManual,
		Status:         db.StatusFailed,
		ErrorStage:     "login",
		ErrorMessage:   "用户名或密码错误",
		ScreenshotPath: screenshotPath,
	}
	if _, err := e.store.StartLog(ctx, entry); err != nil {
		e.t.Fatalf("创建日志失败: %v", err)
	}
	if err := e.store.FinishLog(ctx, entry); err != nil {
		e.t.Fatalf("结束日志失败: %v", err)
	}
	return entry.ID
}

func TestScreenshotDownloadRequiresAuthAndStreamsImage(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	logID := env.createLogWithScreenshot("shot-20260102-030405.png")
	imageBytes := pngBytes()
	if err := os.WriteFile(filepath.Join(env.screenshotsDir, "shot-20260102-030405.png"), imageBytes, 0o600); err != nil {
		t.Fatalf("写入截图文件失败: %v", err)
	}

	unauthorized := env.request(http.MethodGet, "/api/logs/"+itoa(logID)+"/screenshot", nil, "", nil)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("截图接口未带令牌期望 401，实际 %d", unauthorized.Code)
	}

	recorder := env.request(http.MethodGet, "/api/logs/"+itoa(logID)+"/screenshot", nil, token, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("截图下载期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "image/png") {
		t.Fatalf("Content-Type 期望 image/png，实际 %q", got)
	}
	if !strings.Contains(recorder.Header().Get("Content-Disposition"), "inline") {
		t.Fatalf("应使用 inline 展示截图，实际 %q", recorder.Header().Get("Content-Disposition"))
	}
	if got := recorder.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("截图响应不应被缓存，实际 %q", got)
	}
	if !bytes.Equal(recorder.Body.Bytes(), imageBytes) {
		t.Fatal("截图内容与磁盘文件不一致")
	}
	assertSecurityHeaders(t, recorder)

	// 日志详情只暴露鉴权接口 URL，不暴露磁盘路径。
	detail := env.request(http.MethodGet, "/api/logs/"+itoa(logID), nil, token, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("日志详情期望 200，实际 %d", detail.Code)
	}
	if strings.Contains(detail.Body.String(), env.screenshotsDir) {
		t.Fatalf("日志详情泄露服务器磁盘路径: %s", detail.Body.String())
	}
	if !strings.Contains(detail.Body.String(), "/api/logs/"+itoa(logID)+"/screenshot") {
		t.Fatalf("日志详情应返回鉴权截图地址: %s", detail.Body.String())
	}
}

func TestScreenshotPathTraversalIsBlocked(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	// 在截图目录外放一个诱饵文件，确认路径穿越无法读到它。
	outsidePath := filepath.Join(filepath.Dir(env.screenshotsDir), "secret.png")
	if err := os.WriteFile(outsidePath, []byte("TOP-SECRET-CONTENT"), 0o600); err != nil {
		t.Fatalf("写入诱饵文件失败: %v", err)
	}

	traversals := []string{
		"../secret.png",
		"..\\secret.png",
		"/etc/passwd",
		"sub/dir/shot.png",
		"..%2Fsecret.png",
		"shot.png/../../secret.png",
		"C:\\Windows\\System32\\config.png",
		"shot.txt",
		"",
	}
	for _, name := range traversals {
		logID := env.createLogWithScreenshot(name)
		recorder := env.request(http.MethodGet, "/api/logs/"+itoa(logID)+"/screenshot", nil, token, nil)
		if recorder.Code == http.StatusOK {
			t.Fatalf("路径穿越 %q 不应成功，实际 200（内容 %q）", name, recorder.Body.String())
		}
		if strings.Contains(recorder.Body.String(), "TOP-SECRET-CONTENT") {
			t.Fatalf("路径穿越 %q 读到了截图目录外的文件", name)
		}
	}

	// 合法文件名但文件不存在 → 404。
	missingID := env.createLogWithScreenshot("missing-file.png")
	missing := env.request(http.MethodGet, "/api/logs/"+itoa(missingID)+"/screenshot", nil, token, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("不存在的截图期望 404，实际 %d（%s）", missing.Code, missing.Body.String())
	}
}

func TestScreenshotRejectsNonImageContent(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	logID := env.createLogWithScreenshot("not-an-image.png")
	if err := os.WriteFile(filepath.Join(env.screenshotsDir, "not-an-image.png"), []byte("plain text, not png"), 0o600); err != nil {
		t.Fatalf("写入非图片文件失败: %v", err)
	}
	recorder := env.request(http.MethodGet, "/api/logs/"+itoa(logID)+"/screenshot", nil, token, nil)
	if recorder.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("非图片文件期望 415，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
}

func TestLogsListPaginationAndFiltering(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()
	ctx := context.Background()

	accountID, err := env.store.CreateAccount(ctx, &db.Account{
		Name:             "日志分页账号",
		Site:             db.SiteCustom,
		Enabled:          true,
		LoginURL:         "https://panel.example.com/login",
		LoginMode:        db.LoginModeSingle,
		Username:         "user@example.com",
		Password:         "Site-Pass-123456",
		BrowseMinSeconds: 30,
		BrowseMaxSeconds: 120,
		IntervalDays:     15,
		ProxyMode:        db.ProxyModeDirect,
		NotifyPolicy:     db.NotifyPolicyAll,
	})
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}

	for index := 0; index < 3; index++ {
		entry := &db.ExecutionLog{
			AccountID:   accountID,
			AccountName: "日志分页账号",
			Trigger:     db.TriggerSchedule,
			Status:      db.StatusSuccess,
		}
		if index == 1 {
			entry.Status = db.StatusFailed
			entry.ErrorStage = "browse"
			entry.ErrorMessage = "页面异常"
		}
		if _, err := env.store.StartLog(ctx, entry); err != nil {
			t.Fatalf("创建日志失败: %v", err)
		}
		entry.FinishedAt = entry.StartedAt + 60
		if err := env.store.FinishLog(ctx, entry); err != nil {
			t.Fatalf("结束日志失败: %v", err)
		}
	}

	firstPage := env.request(http.MethodGet, "/api/logs?page=1&page_size=2", nil, token, nil)
	if firstPage.Code != http.StatusOK {
		t.Fatalf("日志列表期望 200，实际 %d（%s）", firstPage.Code, firstPage.Body.String())
	}
	var page struct {
		Items    []logSummaryView `json:"items"`
		Total    int              `json:"total"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
	}
	decodeJSONBodyForTest(t, firstPage, &page)
	if page.Total != 3 || len(page.Items) != 2 || page.PageSize != 2 {
		t.Fatalf("分页结果异常: %+v", page)
	}

	secondPage := env.request(http.MethodGet, "/api/logs?page=2&page_size=2", nil, token, nil)
	decodeJSONBodyForTest(t, secondPage, &page)
	if len(page.Items) != 1 {
		t.Fatalf("第二页应有 1 条，实际 %d", len(page.Items))
	}

	failedOnly := env.request(http.MethodGet, "/api/logs?only_failed=1", nil, token, nil)
	decodeJSONBodyForTest(t, failedOnly, &page)
	if page.Total != 1 {
		t.Fatalf("仅看失败期望 1 条，实际 %d", page.Total)
	}
	if page.Items[0].Status != db.StatusFailed {
		t.Fatalf("仅看失败返回了非失败记录: %+v", page.Items[0])
	}

	byAccount := env.request(http.MethodGet, "/api/logs?account_id="+itoa(accountID), nil, token, nil)
	decodeJSONBodyForTest(t, byAccount, &page)
	if page.Total != 3 {
		t.Fatalf("按账号过滤期望 3 条，实际 %d", page.Total)
	}

	invalidAccount := env.request(http.MethodGet, "/api/logs?account_id=abc", nil, token, nil)
	if invalidAccount.Code != http.StatusBadRequest {
		t.Fatalf("非法 account_id 期望 400，实际 %d", invalidAccount.Code)
	}
}

// itoa 把 int64 转为十进制字符串，用于拼接测试 URL。
func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}
