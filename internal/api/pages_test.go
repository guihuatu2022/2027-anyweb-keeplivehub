package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"site-keepalive/internal/db"
)

func TestIndexPageServedFromEmbedWithStrictCSP(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	recorder := env.request(http.MethodGet, "/", nil, "", nil)

	if recorder.Code != http.StatusOK {
		t.Fatalf("根路径应返回 200，实际 %d", recorder.Code)
	}
	contentType := recorder.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "text/html") {
		t.Fatalf("Content-Type 期望 text/html，实际 %q", contentType)
	}
	body := recorder.Body.String()
	for _, want := range []string{"AnyWeb", "/assets/main.js", "/assets/app.css", "view-login", "account-dialog"} {
		if !strings.Contains(body, want) {
			t.Fatalf("内嵌页面缺少 %q", want)
		}
	}
	// 页面内不得出现内联事件处理器或内联样式。
	for _, forbidden := range []string{"onclick=", "onchange=", "onsubmit=", "javascript:", "style="} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("页面内不应出现 %q（严格 CSP 要求）", forbidden)
		}
	}

	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("页面 CSP 异常: %q", csp)
	}
	if !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("页面脚本来源应为本站: %q", csp)
	}
	if strings.Contains(csp, "challenges.cloudflare.com") {
		t.Fatalf("未启用 Turnstile 时 CSP 不应放行 Cloudflare: %q", csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP 必须禁止被嵌套: %q", csp)
	}
	if got := recorder.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options 期望 DENY，实际 %q", got)
	}
	if got := recorder.Header().Get("X-Robots-Tag"); !strings.Contains(got, "noindex") {
		t.Fatalf("页面应禁止被搜索引擎索引，实际 %q", got)
	}
}

func TestIndexPageCSPAllowsTurnstileWhenEnabled(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: false, enableTurnstile: true, turnstileBypass: true})
	recorder := env.request(http.MethodGet, "/", nil, "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("根路径应返回 200，实际 %d", recorder.Code)
	}
	csp := recorder.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"script-src 'self' https://challenges.cloudflare.com",
		"frame-src https://challenges.cloudflare.com",
		"connect-src 'self' https://challenges.cloudflare.com",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("启用 Turnstile 后 CSP 应包含 %q，实际 %q", want, csp)
		}
	}
}

func TestIndexPageCSPAllowsTurnstileSetupMarker(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	recorder := env.request(http.MethodGet, "/?turnstile_setup=1", nil, "", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("带配置标记的根路径应返回 200，实际 %d", recorder.Code)
	}
	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "challenges.cloudflare.com") {
		t.Fatalf("首次配置标记应放行 Cloudflare 组件: %q", csp)
	}
}

func TestStaticAssetsServed(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	cases := []struct {
		path     string
		contains string
		prefix   string
	}{
		{"/assets/app.css", "AnyWeb", "text/css"},
		{"/assets/main.js", "boot()", "text/javascript"},
		{"/assets/api.js", "Authorization", "text/javascript"},
		{"/assets/views/accounts.js", "startTest", "text/javascript"},
		{"/assets/favicon.svg", "<svg", "image/svg+xml"},
	}
	for _, item := range cases {
		recorder := env.request(http.MethodGet, item.path, nil, "", nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s 期望 200，实际 %d", item.path, recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, item.prefix) {
			t.Fatalf("%s Content-Type 期望前缀 %q，实际 %q", item.path, item.prefix, got)
		}
		if !strings.Contains(recorder.Body.String(), item.contains) {
			t.Fatalf("%s 内容异常", item.path)
		}
		if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s 应带 nosniff，实际 %q", item.path, got)
		}
	}
}

func TestStaticAssetPathTraversalBlocked(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	cases := []string{
		"/assets/..%2Fgo.mod",
		"/assets/%2e%2e%2fgo.mod",
		"/assets/sub/..%2F..%2Fgo.mod",
		"/assets/index.html",
		"/assets/",
		"/assets/nested/missing.js",
	}
	for _, target := range cases {
		recorder := env.request(http.MethodGet, target, nil, "", nil)
		if recorder.Code == http.StatusOK {
			t.Fatalf("%s 不应返回 200（可能存在路径穿越）", target)
		}
		if strings.Contains(recorder.Body.String(), "module site-keepalive") {
			t.Fatalf("%s 读取到了非静态资源文件", target)
		}
	}
}

func TestUnknownPathsReturnJSON404(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	for _, target := range []string{"/unknown-page", "/api/unknown", "/index.html"} {
		recorder := env.request(http.MethodGet, target, nil, "", nil)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s 期望 404，实际 %d", target, recorder.Code)
		}
		if code := errorCodeForTest(t, recorder); code != "not_found" {
			t.Fatalf("%s 期望 JSON 404（not_found），实际 %q", target, code)
		}
	}

	postRoot := env.request(http.MethodPost, "/", nil, "", nil)
	if postRoot.Code != http.StatusNotFound {
		t.Fatalf("POST / 期望 404，实际 %d", postRoot.Code)
	}
}

func TestPageCSPMatchesTurnstileSetting(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	ctx := context.Background()

	if err := env.store.SetValue(ctx, db.SettingTurnstileEnabled, "true"); err != nil {
		t.Fatalf("启用 Turnstile 失败: %v", err)
	}
	if err := env.store.SetValue(ctx, db.SettingTurnstileSiteKey, "site-key"); err != nil {
		t.Fatalf("写入 Site Key 失败: %v", err)
	}
	recorder := env.request(http.MethodGet, "/", nil, "", nil)
	if !strings.Contains(recorder.Header().Get("Content-Security-Policy"), "challenges.cloudflare.com") {
		t.Fatal("后台启用 Turnstile 后页面 CSP 应放行 Cloudflare")
	}
}

// TestFrontendNeverPersistsTokenOutsideSessionStorage 是"关页即重登"红线的静态回归测试。
//
// 遍历全部内嵌前端资源，确认：
//   - 绝不使用 Cookie 或 localStorage 持久化任何令牌（只允许 sessionStorage）；
//   - 绝不出现内联事件处理器属性；
//   - 绝不通过 innerHTML / insertAdjacentHTML / eval 渲染动态内容。
func TestFrontendNeverPersistsTokenOutsideSessionStorage(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})

	targets := []string{
		"/",
		"/assets/api.js",
		"/assets/main.js",
		"/assets/ui.js",
		"/assets/views/login.js",
		"/assets/views/accounts.js",
		"/assets/views/logs.js",
		"/assets/views/overview.js",
		"/assets/views/settings.js",
	}
	forbidden := []string{
		"document.cookie",
		"localStorage",
		"onclick=",
		"onchange=",
		"onsubmit=",
		"oninput=",
		"onload=",
		"onerror=",
		".innerHTML =",
		".innerHTML=",
		"insertAdjacentHTML",
		"eval(",
		"new Function",
	}
	for _, target := range targets {
		recorder := env.request(http.MethodGet, target, nil, "", nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s 期望 200，实际 %d", target, recorder.Code)
		}
		body := recorder.Body.String()
		for _, word := range forbidden {
			if strings.Contains(body, word) {
				t.Fatalf("%s 出现被禁止的前端写法 %q（违反关页重登 / 严格 CSP 红线）", target, word)
			}
		}
	}

	// 令牌必须通过 Authorization: Bearer 请求头传递。
	apiJS := env.request(http.MethodGet, "/assets/api.js", nil, "", nil).Body.String()
	if !strings.Contains(apiJS, "Authorization") || !strings.Contains(apiJS, "Bearer ") {
		t.Fatal("api.js 必须通过 Authorization: Bearer 请求头携带令牌")
	}
	if !strings.Contains(apiJS, "sessionStorage") {
		t.Fatal("api.js 必须使用 sessionStorage 保存令牌")
	}
}
