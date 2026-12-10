package api

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"site-keepalive/internal/db"
)

func TestSafeScreenshotName(t *testing.T) {
	valid := []string{
		"shot-20260102-030405.png",
		"a.png",
		"ABC_123-456.png",
		"x.y.png",
		"20260102030405_failed.png",
	}
	for _, name := range valid {
		got, err := SafeScreenshotName(name)
		if err != nil {
			t.Fatalf("%q 应为合法文件名，实际报错: %v", name, err)
		}
		if got != name {
			t.Fatalf("合法文件名不应被改写：期望 %q，实际 %q", name, got)
		}
	}

	invalid := []string{
		"",
		"   ",
		"../secret.png",
		"..\\secret.png",
		"/etc/passwd",
		"/etc/passwd.png",
		"sub/dir/shot.png",
		"sub\\shot.png",
		"..",
		"shot.txt",
		"shot.png.txt",
		".png",
		"shot png.png",
		"shot\x00.png",
		"..%2Fshot.png",
		"shot.png/../../x.png",
	}
	for _, name := range invalid {
		if _, err := SafeScreenshotName(name); !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("%q 应被判定为非法并返回 ErrPathTraversal，实际 %v", name, err)
		}
	}
}

func TestSafeScreenshotPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "screenshots")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("创建目录失败: %v", err)
	}

	fullPath, err := safeScreenshotPath(dir, "shot.png")
	if err != nil {
		t.Fatalf("合法文件名拼接失败: %v", err)
	}
	if filepath.Dir(fullPath) != dir {
		t.Fatalf("截图路径应位于截图目录内：%q", fullPath)
	}

	for _, name := range []string{"../shot.png", "..\\shot.png", "/etc/passwd", ""} {
		if _, err := safeScreenshotPath(dir, name); !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("%q 应被拒绝，实际 %v", name, err)
		}
	}
}

func TestValidateLoginURL(t *testing.T) {
	valid := []string{
		"https://panel.example.com/login",
		"http://panel.example.com",
		"https://panel.example.com:8443/admin/login?next=%2Fhome",
		"https://x10hosting.com/login",
		"https://admin.alwaysdata.com/login/",
	}
	for _, raw := range valid {
		if err := ValidateLoginURL(raw); err != nil {
			t.Fatalf("%q 应为合法登录地址，实际报错: %v", raw, err)
		}
	}

	invalid := []struct {
		raw    string
		reason string
	}{
		{"", "空地址"},
		{"ftp://panel.example.com/login", "非 http 协议"},
		{"javascript:alert(1)", "危险协议"},
		{"not a url", "无法解析"},
		{"http:///nohost", "缺少主机名"},
		{"http://127.0.0.1:8080/admin", "IPv4 回环"},
		{"http://127.1.2.3/", "回环网段"},
		{"http://[::1]:8080/admin", "IPv6 回环"},
		{"http://0.0.0.0/", "未指定地址"},
		{"http://169.254.169.254/latest/meta-data/", "云元数据"},
		{"http://[fe80::1]/", "IPv6 链路本地"},
		{"http://localhost/", "localhost"},
		{"http://metadata.google.internal/computeMetadata/v1/", "元数据域名"},
		{"http://foo.internal/", "内网域名后缀"},
		{"http://something.local/", "mDNS 域名"},
		{"https://user:pass@panel.example.com/login", "URL 内嵌凭据"},
		{"http://panel.example.com:99999/", "端口越界"},
		{"http://224.0.0.1/", "组播"},
		{"http://255.255.255.255/", "广播"},
	}
	for _, item := range invalid {
		if err := ValidateLoginURL(item.raw); err == nil {
			t.Fatalf("%q（%s）应被拒绝", item.raw, item.reason)
		}
	}
}

func TestValidateProxyURL(t *testing.T) {
	valid := []struct {
		mode string
		raw  string
	}{
		{db.ProxyModeHTTP, "http://proxy.example.com:8080"},
		{db.ProxyModeHTTP, "https://proxy.example.com:8443"},
		{db.ProxyModeHTTP, "http://user:pass@proxy.example.com:3128"},
		{db.ProxyModeSOCKS5, "socks5://proxy.example.com:1080"},
		{db.ProxyModeSOCKS5, "socks5h://proxy.example.com:1080"},
	}
	for _, item := range valid {
		if err := ValidateProxyURL(item.mode, item.raw); err != nil {
			t.Fatalf("%s / %q 应为合法代理地址，实际报错: %v", item.mode, item.raw, err)
		}
	}

	invalid := []struct {
		mode string
		raw  string
	}{
		{db.ProxyModeHTTP, ""},
		{db.ProxyModeHTTP, "socks5://proxy.example.com:1080"},
		{db.ProxyModeSOCKS5, "http://proxy.example.com:8080"},
		{db.ProxyModeHTTP, "http://127.0.0.1:8080"},
		{db.ProxyModeSOCKS5, "socks5://[::1]:1080"},
		{db.ProxyModeHTTP, "http://169.254.169.254:80"},
		{db.ProxyModeHTTP, "http://proxy.example.com"},
		{db.ProxyModeHTTP, "http://proxy.example.com:0"},
		{"ssh", "http://proxy.example.com:22"},
	}
	for _, item := range invalid {
		if err := ValidateProxyURL(item.mode, item.raw); err == nil {
			t.Fatalf("%s / %q 应被拒绝", item.mode, item.raw)
		}
	}
}

func TestValidateAccountNetwork(t *testing.T) {
	account := &db.Account{
		LoginURL:  "https://panel.example.com/login",
		ProxyMode: db.ProxyModeDirect,
	}
	if err := ValidateAccountNetwork(account); err != nil {
		t.Fatalf("直连账号不应有网络校验错误: %v", err)
	}

	account.ProxyMode = db.ProxyModeHTTP
	account.ProxyURL = "http://127.0.0.1:8080"
	if err := ValidateAccountNetwork(account); err == nil {
		t.Fatal("代理指向回环应被拒绝")
	}

	account.ProxyMode = db.ProxyModeDirect
	account.LoginURL = "http://169.254.169.254/latest/meta-data/"
	if err := ValidateAccountNetwork(account); err == nil {
		t.Fatal("登录地址指向云元数据应被拒绝")
	}

	if err := ValidateAccountNetwork(nil); err == nil {
		t.Fatal("空账号应被拒绝")
	}
}

func TestCSPForPage(t *testing.T) {
	withoutTurnstile := CSPForPage(false)
	if strings.Contains(withoutTurnstile, "challenges.cloudflare.com") {
		t.Fatalf("未启用 Turnstile 时 CSP 不应放行 Cloudflare: %q", withoutTurnstile)
	}
	if !strings.Contains(withoutTurnstile, "frame-ancestors 'none'") {
		t.Fatalf("CSP 必须禁止被嵌套: %q", withoutTurnstile)
	}

	withTurnstile := CSPForPage(true)
	if !strings.Contains(withTurnstile, "https://challenges.cloudflare.com") {
		t.Fatalf("启用 Turnstile 时应放行 Cloudflare 域名: %q", withTurnstile)
	}
	if !strings.Contains(withTurnstile, "frame-src https://challenges.cloudflare.com") {
		t.Fatalf("启用 Turnstile 时应放行 iframe: %q", withTurnstile)
	}
	if !strings.Contains(withTurnstile, "frame-ancestors 'none'") {
		t.Fatalf("CSP 必须禁止被嵌套: %q", withTurnstile)
	}
}
