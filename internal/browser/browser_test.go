package browser

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestContainsDangerousKeyword(t *testing.T) {
	dangerous := []string{
		"Delete account",
		"REMOVE",
		"Reset password",
		"注销账号",
		"删除站点",
		"Log Out",
		"sign out now",
		"停用服务",
		"编辑资料",
		"保存设置",
		"新建数据库",
	}
	for _, value := range dangerous {
		if keyword, hit := ContainsDangerousKeyword(value); !hit {
			t.Fatalf("%q 应命中危险关键词，实际未命中", value)
		} else if keyword == "" {
			t.Fatalf("%q 命中时应返回关键词", value)
		}
	}

	safe := []string{"Dashboard", "Web Sites", "Databases", "Domains", "概览", "服务列表", "账户资料", ""}
	for _, value := range safe {
		if keyword, hit := ContainsDangerousKeyword(value); hit {
			t.Fatalf("%q 不应命中危险关键词，实际命中 %q", value, keyword)
		}
	}

	// 多字段任意命中即拦截（文本安全但 id 危险）。
	if _, hit := ContainsDangerousKeyword("概览", "menu-delete-account"); !hit {
		t.Fatal("href/id/class 命中危险关键词也必须拦截")
	}
}

func TestMatchReadonlyWhitelist(t *testing.T) {
	whitelist := []string{"x10hosting.com/panel", "https://admin.alwaysdata.com/dashboard", "panel.example.com/services"}

	matching := []string{
		"https://x10hosting.com/panel",
		"https://x10hosting.com/panel/services?page=2",
		"https://admin.alwaysdata.com/dashboard",
		"https://panel.example.com/services",
	}
	for _, target := range matching {
		if !MatchReadonlyWhitelist(target, whitelist) {
			t.Fatalf("%q 应命中白名单", target)
		}
	}

	notMatching := []string{
		"https://x10hosting.com/login",
		"https://evil.example.com/panel",
		"https://admin.alwaysdata.com/settings/delete",
		"javascript:void(0)",
		"",
	}
	for _, target := range notMatching {
		if MatchReadonlyWhitelist(target, whitelist) {
			t.Fatalf("%q 不应命中白名单", target)
		}
	}

	// 白名单为空时一律不放行（未配置只读白名单的账号绝不乱点）。
	if MatchReadonlyWhitelist("https://x10hosting.com/panel", nil) {
		t.Fatal("空白名单不应放行任何链接")
	}
}

func TestBrowseRequestAllowed(t *testing.T) {
	whitelist := []string{"panel.example.com/api/status"}

	cases := []struct {
		method  string
		url     string
		allowed bool
	}{
		{"GET", "https://panel.example.com/home", true},
		{"HEAD", "https://panel.example.com/home", true},
		{"OPTIONS", "https://panel.example.com/home", true},
		{"GET", "data:image/png;base64,AAA", true},
		{"POST", "https://panel.example.com/api/status", true},
		{"POST", "https://panel.example.com/api/delete", false},
		{"POST", "https://panel.example.com/login", false},
		{"DELETE", "https://panel.example.com/api/user/1", false},
		{"PUT", "https://panel.example.com/api/user/1", false},
		{"PATCH", "https://panel.example.com/api/user/1", false},
		{"TRACE", "https://panel.example.com/", false},
	}
	for _, item := range cases {
		allowed, reason := BrowseRequestAllowed(item.method, item.url, whitelist)
		if allowed != item.allowed {
			t.Fatalf("%s %s 期望 allowed=%v，实际 %v（%s）", item.method, item.url, item.allowed, allowed, reason)
		}
		if reason == "" {
			t.Fatalf("%s %s 应返回判定原因", item.method, item.url)
		}
	}
}

func TestChooseBrowseSeconds(t *testing.T) {
	// 固定随机源便于断言。
	fixed := func(n int) int { return 0 }
	if got := ChooseBrowseSeconds(30, 600, fixed); got != 30 {
		t.Fatalf("固定随机源应取最小值 30，实际 %d", got)
	}
	upper := func(n int) int { return n - 1 }
	if got := ChooseBrowseSeconds(30, 600, upper); got != 600 {
		t.Fatalf("上界随机源应取最大值 600，实际 %d", got)
	}
	if got := ChooseBrowseSeconds(600, 30, upper); got != 600 {
		t.Fatalf("区间颠倒时应收敛为 600，实际 %d", got)
	}
	if got := ChooseBrowseSeconds(5, 8, fixed); got != 10 {
		t.Fatalf("过小配置应收敛到 10 秒下限，实际 %d", got)
	}
	if got := ChooseBrowseSeconds(3000, 5000, fixed); got != 3000 {
		t.Fatalf("过大配置应收敛到 3600 秒上限以内，实际 %d", got)
	}
	if got := ChooseBrowseSeconds(120, 120, func(n int) int { return n }); got != 120 {
		t.Fatalf("等值区间应返回 120，实际 %d", got)
	}
	if got := ChooseBrowseSeconds(30, 600, nil); got != 30 {
		t.Fatalf("空随机源应返回最小值，实际 %d", got)
	}
}

func TestParseDetection(t *testing.T) {
	detection, err := ParseDetection(`{"type":"RECAPTCHA_V2","sitekey":" 6Le-abc ","pageUrl":"https://x/login","frames":2}`)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if detection.Type != "recaptcha_v2" {
		t.Fatalf("类型应转小写，实际 %q", detection.Type)
	}
	if detection.SiteKey != "6Le-abc" {
		t.Fatalf("sitekey 应去空白，实际 %q", detection.SiteKey)
	}
	if !detection.Detected() {
		t.Fatal("应判定为已检测到验证码")
	}

	empty, err := ParseDetection(`{"type":"","sitekey":""}`)
	if err != nil || empty.Detected() {
		t.Fatalf("空结果应判定为未检测到: %+v / %v", empty, err)
	}

	if _, err := ParseDetection(`not-json`); err == nil {
		t.Fatal("非法 JSON 应返回错误")
	}
	if blank, err := ParseDetection("   "); err != nil || blank.Detected() {
		t.Fatalf("空白输入应返回空结果: %+v / %v", blank, err)
	}
}

func TestTokenInjectionScriptMentionsRequiredHooks(t *testing.T) {
	// 注入脚本必须覆盖 g-recaptcha-response、data-callback 与 ___grecaptcha_cfg.clients。
	for _, want := range []string{
		"g-recaptcha-response",
		"data-callback",
		"___grecaptcha_cfg",
		"cf-turnstile-response",
		"h-captcha-response",
	} {
		if !strings.Contains(TokenInjectionScript, want) {
			t.Fatalf("令牌注入脚本缺少关键特征 %q", want)
		}
	}
}

func TestDetectionScriptCoversCaptchaTypes(t *testing.T) {
	for _, want := range []string{"turnstile", "hcaptcha", "recaptcha_v2", "recaptcha_v3", "data-sitekey"} {
		if !strings.Contains(DetectionScript, want) {
			t.Fatalf("嗅探脚本缺少关键特征 %q", want)
		}
	}
}

func TestNewEngineValidatesOptions(t *testing.T) {
	if _, err := NewEngine(Options{}); err == nil {
		t.Fatal("缺少临时目录应报错")
	}
	tempRoot := t.TempDir()
	if _, err := NewEngine(Options{TempRoot: tempRoot}); err == nil {
		t.Fatal("缺少截图目录应报错")
	}
	engine, err := NewEngine(Options{TempRoot: tempRoot, ScreenshotsDir: t.TempDir()})
	if err != nil {
		t.Fatalf("合法配置应构造成功: %v", err)
	}
	if engine.intn == nil || engine.now == nil {
		t.Fatal("随机源与时钟应有默认实现")
	}
}

func TestDetectChromiumExplicitPathInvalid(t *testing.T) {
	_, err := DetectChromium("/not/exists/chromium")
	if err == nil {
		t.Fatal("不存在的显式路径应报错")
	}
	if errors.Is(err, ErrChromiumNotFound) {
		t.Fatal("显式路径错误不应等同为未找到浏览器")
	}
}

func TestIsExecutableFile(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatalf("准备文件失败: %v", err)
	}
	if IsExecutableFile(plain) {
		t.Fatal("普通文件不应被视为可执行文件")
	}
	if IsExecutableFile(dir) {
		t.Fatal("目录不应被视为可执行文件")
	}
	if IsExecutableFile(filepath.Join(dir, "missing")) {
		t.Fatal("不存在的路径不应被视为可执行文件")
	}

	if runtime.GOOS == "windows" {
		return
	}
	executable := filepath.Join(dir, "fake-chromium")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatalf("准备可执行文件失败: %v", err)
	}
	if err := os.Chmod(executable, 0o700); err != nil {
		t.Fatalf("设置可执行权限失败: %v", err)
	}
	if !IsExecutableFile(executable) {
		t.Fatal("可执行文件应被识别")
	}
}

func TestKillProcessesUsingPathRejectsEmpty(t *testing.T) {
	if killed := KillProcessesUsingPath(""); killed != 0 {
		t.Fatalf("空标记不应终止任何进程，实际 %d", killed)
	}
	// 使用一个绝不会出现在命令行中的随机标记，确保不会误杀。
	if killed := KillProcessesUsingPath("/definitely-not-a-real-path-" + t.Name()); killed != 0 {
		t.Fatalf("不存在的标记不应终止任何进程，实际 %d", killed)
	}
}
