package turnstile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// fakeCloudflare 是本地伪造的 siteverify 服务，用于离线验证 HTTP 客户端行为。
type fakeCloudflare struct {
	mu      sync.Mutex
	calls   []url.Values
	respond func(form url.Values) (int, any)
}

// lastCall 返回最近一次收到的表单；没有请求时直接失败。
func (f *fakeCloudflare) lastCall(t *testing.T) url.Values {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("未收到任何 siteverify 请求")
	}
	return f.calls[len(f.calls)-1]
}

// callCount 返回已收到的请求总数。
func (f *fakeCloudflare) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// setResponder 替换响应策略。
func (f *fakeCloudflare) setResponder(responder func(form url.Values) (int, any)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.respond = responder
}

// newFakeCloudflare 启动本地伪造校验服务：valid-token 一律通过，其余一律失败。
func newFakeCloudflare(t *testing.T) (*fakeCloudflare, *httptest.Server) {
	t.Helper()
	fake := &fakeCloudflare{
		respond: func(form url.Values) (int, any) {
			if form.Get("response") == "valid-token" {
				return http.StatusOK, map[string]any{
					"success":      true,
					"hostname":     "panel.example.com",
					"challenge_ts": "2026-01-02T03:04:05Z",
				}
			}
			return http.StatusOK, map[string]any{
				"success":     false,
				"error-codes": []string{"invalid-input-response"},
			}
		},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		form := make(url.Values, len(r.PostForm))
		for key, values := range r.PostForm {
			form[key] = append([]string(nil), values...)
		}

		fake.mu.Lock()
		fake.calls = append(fake.calls, form)
		responder := fake.respond
		fake.mu.Unlock()

		status, body := responder(form)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	return fake, server
}

// quietLogger 丢弃日志输出。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestService 构造绑定临时数据库与本地伪造校验服务的 Turnstile 服务。
func newTestService(t *testing.T, options Options) (*Service, *db.Store, *fakeCloudflare) {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i*5 + 1)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "turnstile-test.db"), cipher)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.SeedDefaultSettings(context.Background()); err != nil {
		t.Fatalf("写入默认配置失败: %v", err)
	}

	fake, server := newFakeCloudflare(t)
	options.Endpoint = server.URL
	options.Logger = quietLogger()
	service, err := New(store, options)
	if err != nil {
		t.Fatalf("构造 Turnstile 服务失败: %v", err)
	}
	return service, store, fake
}

// enableTurnstile 直接写入配置（绕过"先验后存"，用于准备测试前置状态）。
func enableTurnstile(t *testing.T, store *db.Store, siteKey, secretKey string, bypassLoopback bool) {
	t.Helper()
	ctx := context.Background()
	writes := []db.SettingWrite{
		{Key: db.SettingTurnstileEnabled, Value: "true", Category: "security"},
		{Key: db.SettingTurnstileSiteKey, Value: siteKey, Category: "security"},
		{Key: db.SettingTurnstileSecretKey, Value: secretKey, Category: "security", Sensitive: true},
		{Key: db.SettingTurnstileBypassLoopback, Value: strconv.FormatBool(bypassLoopback), Category: "security"},
	}
	if err := store.SetSettingsBatch(ctx, writes); err != nil {
		t.Fatalf("写入 Turnstile 配置失败: %v", err)
	}
}

// newLoginRequest 构造带指定直连来源与请求头的登录请求。
func newLoginRequest(remoteAddr string, headers map[string]string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	request.RemoteAddr = remoteAddr
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	return request
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Fatal("缺少数据层时应报错")
	}
}

func TestNewHTTPVerifierValidatesEndpoint(t *testing.T) {
	if _, err := NewHTTPVerifier("ftp://example.com/verify", nil); err == nil {
		t.Fatal("非 http/https 校验地址应被拒绝")
	}
	if _, err := NewHTTPVerifier("http://", nil); err == nil {
		t.Fatal("缺少主机名的校验地址应被拒绝")
	}
	verifier, err := NewHTTPVerifier("", nil)
	if err != nil {
		t.Fatalf("空地址应回落到官方默认地址: %v", err)
	}
	if verifier.endpoint != DefaultVerifyEndpoint {
		t.Fatalf("默认地址期望 %q，实际 %q", DefaultVerifyEndpoint, verifier.endpoint)
	}
}

func TestDisabledByFlagSkipsVerification(t *testing.T) {
	service, store, fake := newTestService(t, Options{Disabled: true})
	ctx := context.Background()
	enableTurnstile(t, store, "site-key", "secret-key", false)

	decision, err := service.Evaluate(ctx, newLoginRequest("203.0.113.9:5555", nil), "")
	if err != nil {
		t.Fatalf("急救开关下不应报错: %v", err)
	}
	if !decision.Skipped {
		t.Fatal("急救开关下应跳过校验")
	}
	if !strings.Contains(decision.Reason, "disable-turnstile") {
		t.Fatalf("跳过原因应说明急救开关，实际 %q", decision.Reason)
	}
	if fake.callCount() != 0 {
		t.Fatal("跳过时不应请求 Cloudflare")
	}

	publicConfig, err := service.PublicConfig(ctx, newLoginRequest("203.0.113.9:5555", nil))
	if err != nil {
		t.Fatalf("读取公开配置失败: %v", err)
	}
	if publicConfig.Enabled || !publicConfig.DisabledByFlag {
		t.Fatalf("急救开关下公开配置应关闭校验: %+v", publicConfig)
	}
}

func TestNotEnabledSkipsVerification(t *testing.T) {
	service, _, fake := newTestService(t, Options{})
	decision, err := service.Evaluate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), "")
	if err != nil {
		t.Fatalf("未启用时不应报错: %v", err)
	}
	if !decision.Skipped {
		t.Fatal("未启用 Turnstile 时应跳过校验")
	}
	if fake.callCount() != 0 {
		t.Fatal("未启用时不应请求 Cloudflare")
	}
}

func TestLoopbackBypassSkipsVerification(t *testing.T) {
	service, store, fake := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "secret-key", true)

	// 本机直连且完全没有转发头 → SSH 隧道免检。
	decision, err := service.Evaluate(context.Background(), newLoginRequest("127.0.0.1:5555", nil), "")
	if err != nil {
		t.Fatalf("免检场景不应报错: %v", err)
	}
	if !decision.Skipped {
		t.Fatalf("SSH 隧道本机直连应免检，实际 %+v", decision)
	}
	if !strings.Contains(decision.Reason, "SSH 隧道") {
		t.Fatalf("免检原因应说明 SSH 隧道，实际 %q", decision.Reason)
	}
	if fake.callCount() != 0 {
		t.Fatal("免检时不应请求 Cloudflare")
	}

	// 关闭本机免检后，同样的本机直连也必须校验。
	enableTurnstile(t, store, "site-key", "secret-key", false)
	if _, err := service.Evaluate(context.Background(), newLoginRequest("127.0.0.1:5555", nil), ""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("关闭免检后缺少令牌期望 ErrMissingToken，实际 %v", err)
	}
}

func TestLoopbackWithForwardedHeaderRequiresVerification(t *testing.T) {
	service, store, fake := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "secret-key", true)

	// 反代会附加转发头，说明不是原始 SSH 隧道访问，必须校验。
	request := newLoginRequest("127.0.0.1:5555", map[string]string{
		"X-Forwarded-For": "203.0.113.9",
	})
	if _, err := service.Evaluate(context.Background(), request, ""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("带转发头时应要求令牌，实际 %v", err)
	}

	decision, err := service.Evaluate(context.Background(), request, "valid-token")
	if err != nil {
		t.Fatalf("有效令牌应校验通过: %v", err)
	}
	if !decision.Required || !decision.Verified {
		t.Fatalf("判定结果异常: %+v", decision)
	}

	form := fake.lastCall(t)
	if form.Get("secret") != "secret-key" {
		t.Fatalf("应携带 Secret Key，实际 %q", form.Get("secret"))
	}
	if form.Get("response") != "valid-token" {
		t.Fatalf("应携带令牌，实际 %q", form.Get("response"))
	}
	if form.Get("remoteip") != "203.0.113.9" {
		t.Fatalf("应传递真实客户端 IP，实际 %q", form.Get("remoteip"))
	}
}

func TestPublicPeerRequiresVerification(t *testing.T) {
	service, store, _ := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "secret-key", true)

	publicRequest := newLoginRequest("203.0.113.9:5555", nil)
	if _, err := service.Evaluate(context.Background(), publicRequest, ""); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("公网来源缺少令牌期望 ErrMissingToken，实际 %v", err)
	}
	decision, err := service.Evaluate(context.Background(), publicRequest, "valid-token")
	if err != nil {
		t.Fatalf("公网来源有效令牌应通过: %v", err)
	}
	if !decision.Verified {
		t.Fatalf("判定结果异常: %+v", decision)
	}
}

func TestVerificationFailureTranslatesErrorCodes(t *testing.T) {
	service, store, _ := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "secret-key", true)

	_, err := service.Evaluate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), "bad-token")
	if !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("校验失败期望 ErrVerificationFailed，实际 %v", err)
	}
	var verificationError *VerificationError
	if !errors.As(err, &verificationError) {
		t.Fatalf("应返回 VerificationError，实际 %v", err)
	}
	if len(verificationError.Codes) != 1 || verificationError.Codes[0] != "invalid-input-response" {
		t.Fatalf("错误码未透传: %+v", verificationError.Codes)
	}
	if !strings.Contains(err.Error(), "验证令牌无效") {
		t.Fatalf("错误信息应翻译为中文，实际 %q", err.Error())
	}
}

func TestUpstreamErrorIsReportedAsUnavailable(t *testing.T) {
	service, store, fake := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "secret-key", true)
	fake.setResponder(func(form url.Values) (int, any) {
		return http.StatusInternalServerError, map[string]any{"success": false}
	})

	_, err := service.Evaluate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), "valid-token")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("上游 500 期望 ErrUnavailable，实际 %v", err)
	}
}

func TestEvaluateRequiresSecretKey(t *testing.T) {
	service, store, _ := newTestService(t, Options{})
	enableTurnstile(t, store, "site-key", "", false)

	_, err := service.Evaluate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), "valid-token")
	if !errors.Is(err, ErrMissingCredentials) {
		t.Fatalf("缺少 Secret Key 期望 ErrMissingCredentials，实际 %v", err)
	}
}

func TestValidateUpdateRequiresCredentialsWhenEnabling(t *testing.T) {
	service, _, _ := newTestService(t, Options{})
	_, err := service.ValidateUpdate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "",
		SecretKey:      "",
		BypassLoopback: true,
		Token:          "valid-token",
	})
	if !errors.Is(err, ErrMissingCredentials) {
		t.Fatalf("启用但缺少密钥期望 ErrMissingCredentials，实际 %v", err)
	}
}

func TestValidateUpdateRequiresTokenWhenEnabling(t *testing.T) {
	service, _, _ := newTestService(t, Options{})
	_, err := service.ValidateUpdate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "site-key",
		SecretKey:      "secret-key",
		BypassLoopback: true,
	})
	if !errors.Is(err, ErrMissingTokenForUpdate) {
		t.Fatalf("启用但缺少令牌期望 ErrMissingTokenForUpdate，实际 %v", err)
	}
}

func TestValidateUpdateSuccessThenSave(t *testing.T) {
	service, _, fake := newTestService(t, Options{})
	ctx := context.Background()

	settings, err := service.ValidateUpdate(ctx, newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "new-site-key",
		SecretKey:      "new-secret-key",
		BypassLoopback: true,
		Token:          "valid-token",
	})
	if err != nil {
		t.Fatalf("先验后存应通过: %v", err)
	}
	if !settings.Enabled || settings.SiteKey != "new-site-key" || settings.SecretKey != "new-secret-key" {
		t.Fatalf("返回的生效配置异常: %+v", settings)
	}
	if form := fake.lastCall(t); form.Get("secret") != "new-secret-key" {
		t.Fatalf("应使用新 Secret Key 校验，实际 %q", form.Get("secret"))
	}

	if err := service.SaveSettings(ctx, settings); err != nil {
		t.Fatalf("保存配置失败: %v", err)
	}
	persisted, err := service.Settings(ctx)
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if !persisted.Enabled || persisted.SiteKey != "new-site-key" || persisted.SecretKey != "new-secret-key" {
		t.Fatalf("配置未正确落盘: %+v", persisted)
	}
	if !persisted.BypassLoopback {
		t.Fatal("本机免检开关未落盘")
	}
}

func TestValidateUpdateKeepsSecretWhenBlank(t *testing.T) {
	service, store, fake := newTestService(t, Options{})
	ctx := context.Background()
	enableTurnstile(t, store, "site-key", "stored-secret", true)

	// 仅切换本机免检开关，Site Key / Secret Key 都不变 → 无需令牌。
	settings, err := service.ValidateUpdate(ctx, newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "site-key",
		SecretKey:      "",
		BypassLoopback: false,
	})
	if err != nil {
		t.Fatalf("仅调整免检开关不应要求令牌: %v", err)
	}
	if settings.SecretKey != "stored-secret" {
		t.Fatalf("Secret Key 留空应沿用原值，实际 %q", settings.SecretKey)
	}
	if fake.callCount() != 0 {
		t.Fatal("未变更密钥时不应请求 Cloudflare")
	}

	// 变更 Secret Key 必须携带令牌。
	if _, err := service.ValidateUpdate(ctx, newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "site-key",
		SecretKey:      "another-secret",
		BypassLoopback: false,
	}); !errors.Is(err, ErrMissingTokenForUpdate) {
		t.Fatalf("变更密钥缺少令牌期望 ErrMissingTokenForUpdate，实际 %v", err)
	}

	if _, err := service.ValidateUpdate(ctx, newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "site-key",
		SecretKey:      "another-secret",
		BypassLoopback: false,
		Token:          "valid-token",
	}); err != nil {
		t.Fatalf("变更密钥携带有效令牌应通过: %v", err)
	}
	if form := fake.lastCall(t); form.Get("secret") != "another-secret" {
		t.Fatalf("应使用新密钥校验，实际 %q", form.Get("secret"))
	}
}

func TestValidateUpdateAllowsDisablingWithoutToken(t *testing.T) {
	service, store, fake := newTestService(t, Options{})
	ctx := context.Background()
	enableTurnstile(t, store, "site-key", "secret-key", true)

	settings, err := service.ValidateUpdate(ctx, newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        false,
		SiteKey:        "site-key",
		SecretKey:      "",
		BypassLoopback: true,
	})
	if err != nil {
		t.Fatalf("关闭 Turnstile 不应要求令牌: %v", err)
	}
	if settings.Enabled {
		t.Fatal("关闭后生效配置应为未启用")
	}
	if fake.callCount() != 0 {
		t.Fatal("关闭 Turnstile 时不应请求 Cloudflare")
	}
	if err := service.SaveSettings(ctx, settings); err != nil {
		t.Fatalf("保存配置失败: %v", err)
	}
	decision, err := service.Evaluate(ctx, newLoginRequest("203.0.113.9:5555", nil), "")
	if err != nil || !decision.Skipped {
		t.Fatalf("关闭后应跳过校验: %+v / %v", decision, err)
	}
}

func TestValidateUpdateRejectsInvalidToken(t *testing.T) {
	service, _, _ := newTestService(t, Options{})
	_, err := service.ValidateUpdate(context.Background(), newLoginRequest("203.0.113.9:5555", nil), UpdateInput{
		Enabled:        true,
		SiteKey:        "site-key",
		SecretKey:      "secret-key",
		BypassLoopback: true,
		Token:          "bad-token",
	})
	if !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("无效令牌期望 ErrVerificationFailed，实际 %v", err)
	}
	// 校验失败时不得落盘任何启用状态。
	settings, err := service.Settings(context.Background())
	if err != nil {
		t.Fatalf("读取配置失败: %v", err)
	}
	if settings.Enabled {
		t.Fatal("先验后存失败后不应启用 Turnstile")
	}
}

func TestPublicConfigShapes(t *testing.T) {
	ctx := context.Background()

	t.Run("未启用", func(t *testing.T) {
		service, _, _ := newTestService(t, Options{})
		public, err := service.PublicConfig(ctx, newLoginRequest("203.0.113.9:5555", nil))
		if err != nil {
			t.Fatalf("读取公开配置失败: %v", err)
		}
		if public.Enabled || public.BypassApplied || public.DisabledByFlag {
			t.Fatalf("未启用时配置异常: %+v", public)
		}
	})

	t.Run("启用后公网访问", func(t *testing.T) {
		service, store, _ := newTestService(t, Options{})
		enableTurnstile(t, store, "site-key", "secret-key", true)
		public, err := service.PublicConfig(ctx, newLoginRequest("203.0.113.9:5555", nil))
		if err != nil {
			t.Fatalf("读取公开配置失败: %v", err)
		}
		if !public.Enabled || public.SiteKey != "site-key" {
			t.Fatalf("公网访问应启用校验并下发 Site Key: %+v", public)
		}
		if public.BypassApplied {
			t.Fatal("公网访问不应命中免检")
		}
	})

	t.Run("启用后本机免检", func(t *testing.T) {
		service, store, _ := newTestService(t, Options{})
		enableTurnstile(t, store, "site-key", "secret-key", true)
		public, err := service.PublicConfig(ctx, newLoginRequest("127.0.0.1:5555", nil))
		if err != nil {
			t.Fatalf("读取公开配置失败: %v", err)
		}
		if public.Enabled || !public.BypassApplied {
			t.Fatalf("本机直连应命中免检: %+v", public)
		}
		if !strings.Contains(public.Reason, "SSH 隧道") {
			t.Fatalf("免检原因异常: %q", public.Reason)
		}
	})
}

func TestTranslateErrorCodes(t *testing.T) {
	if got := TranslateErrorCodes(nil); got != "未知原因" {
		t.Fatalf("空错误码期望“未知原因”，实际 %q", got)
	}
	got := TranslateErrorCodes([]string{"timeout-or-duplicate", "unknown-code"})
	if !strings.Contains(got, "验证令牌已过期或已被使用") {
		t.Fatalf("已知错误码应翻译: %q", got)
	}
	if !strings.Contains(got, "unknown-code") {
		t.Fatalf("未知错误码应原样保留: %q", got)
	}
	if !strings.Contains(TranslateErrorCodes([]string{"invalid-widget-id"}), "Site Key") {
		t.Fatal("invalid-widget-id 应提示 Site Key 不匹配")
	}
}
