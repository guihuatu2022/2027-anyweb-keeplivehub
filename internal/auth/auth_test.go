package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// testClock 是可手动推进的假时钟，用于验证滑动超时与锁定到期。
type testClock struct {
	current time.Time
}

func newTestClock() *testClock {
	return &testClock{current: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	return c.current
}

func (c *testClock) Advance(duration time.Duration) {
	c.current = c.current.Add(duration)
}

// quietLogger 是丢弃输出的日志器，避免测试刷屏。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestService 构造绑定临时数据库与假时钟的鉴权服务。
func newTestService(t *testing.T) (*Service, *db.Store, *testClock) {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 3)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "auth-test.db"), cipher)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.SeedDefaultSettings(context.Background()); err != nil {
		t.Fatalf("写入默认配置失败: %v", err)
	}

	clock := newTestClock()
	service, err := NewService(store, Options{Clock: clock.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("构造鉴权服务失败: %v", err)
	}
	return service, store, clock
}

func TestNewServiceRequiresStore(t *testing.T) {
	if _, err := NewService(nil, Options{}); err == nil {
		t.Fatal("缺少数据层时应报错")
	}
}

func TestClientIP(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		headers    map[string]string
		want       string
	}{
		{
			name:       "公网直连忽略伪造的 X-Forwarded-For",
			remoteAddr: "203.0.113.9:5555",
			headers:    map[string]string{"X-Forwarded-For": "1.2.3.4"},
			want:       "203.0.113.9",
		},
		{
			name:       "公网直连忽略伪造的 X-Real-IP",
			remoteAddr: "203.0.113.9:5555",
			headers:    map[string]string{"X-Real-IP": "1.2.3.4"},
			want:       "203.0.113.9",
		},
		{
			name:       "本机回环信任 XFF 链最左侧",
			remoteAddr: "127.0.0.1:5555",
			headers:    map[string]string{"X-Forwarded-For": "1.2.3.4, 5.6.7.8"},
			want:       "1.2.3.4",
		},
		{
			name:       "本机回环无转发头",
			remoteAddr: "127.0.0.1:5555",
			want:       "127.0.0.1",
		},
		{
			name:       "IPv6 回环信任 X-Real-IP",
			remoteAddr: "[::1]:5555",
			headers:    map[string]string{"X-Real-IP": "8.8.8.8"},
			want:       "8.8.8.8",
		},
		{
			name:       "XFF 中的垃圾片段被跳过",
			remoteAddr: "127.0.0.1:5555",
			headers:    map[string]string{"X-Forwarded-For": "not-an-ip, 9.9.9.9"},
			want:       "9.9.9.9",
		},
		{
			name:       "内网直连同样忽略转发头",
			remoteAddr: "10.0.0.5:1234",
			headers:    map[string]string{"X-Forwarded-For": "1.2.3.4"},
			want:       "10.0.0.5",
		},
		{
			name:       "RemoteAddr 无端口时仍按回环处理",
			remoteAddr: "127.0.0.1",
			headers:    map[string]string{"X-Real-IP": "4.4.4.4"},
			want:       "4.4.4.4",
		},
		{
			name:       "转发头全部非法时回落直连地址",
			remoteAddr: "127.0.0.1:5555",
			headers:    map[string]string{"X-Forwarded-For": "garbage", "X-Real-IP": "also-garbage"},
			want:       "127.0.0.1",
		},
		{
			name:       "IPv6 公网地址规范化",
			remoteAddr: "[2001:db8::1]:443",
			want:       "2001:db8::1",
		},
	}

	for _, item := range cases {
		request := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		request.RemoteAddr = item.remoteAddr
		for key, value := range item.headers {
			request.Header.Set(key, value)
		}
		if got := ClientIP(request); got != item.want {
			t.Fatalf("%s: ClientIP 期望 %q，实际 %q", item.name, item.want, got)
		}
	}

	if got := ClientIP(nil); got != "" {
		t.Fatalf("nil 请求应返回空字符串，实际 %q", got)
	}
}

func TestDirectLoopbackWithoutForwarding(t *testing.T) {
	loopbackPlain := httptest.NewRequest(http.MethodGet, "/api/auth/login", nil)
	loopbackPlain.RemoteAddr = "127.0.0.1:5555"
	if !DirectLoopbackWithoutForwarding(loopbackPlain) {
		t.Fatal("本机直连且无转发头应判定为免检场景")
	}

	loopbackForwarded := httptest.NewRequest(http.MethodGet, "/api/auth/login", nil)
	loopbackForwarded.RemoteAddr = "127.0.0.1:5555"
	loopbackForwarded.Header.Set("X-Forwarded-For", "203.0.113.9")
	if DirectLoopbackWithoutForwarding(loopbackForwarded) {
		t.Fatal("带转发头时不应判定为免检")
	}
	if !HasForwardingHeaders(loopbackForwarded) {
		t.Fatal("应识别出转发头")
	}

	publicPeer := httptest.NewRequest(http.MethodGet, "/api/auth/login", nil)
	publicPeer.RemoteAddr = "203.0.113.9:5555"
	if DirectLoopbackWithoutForwarding(publicPeer) {
		t.Fatal("公网直连不应判定为免检")
	}

	if !DirectPeerIsLoopback(loopbackPlain) || DirectPeerIsLoopback(publicPeer) {
		t.Fatal("DirectPeerIsLoopback 判定错误")
	}
	if got := DirectPeerIP(loopbackPlain); got != "127.0.0.1" {
		t.Fatalf("DirectPeerIP 期望 127.0.0.1，实际 %q", got)
	}
}

func TestSessionTokenGeneration(t *testing.T) {
	first, err := NewSessionToken()
	if err != nil {
		t.Fatalf("生成令牌失败: %v", err)
	}
	second, err := NewSessionToken()
	if err != nil {
		t.Fatalf("生成令牌失败: %v", err)
	}
	if first == second {
		t.Fatal("两次生成的令牌相同")
	}
	if len(first) < 40 {
		t.Fatalf("令牌长度过短: %d", len(first))
	}
	hash := HashSessionToken(first)
	if len(hash) != 64 {
		t.Fatalf("令牌哈希应为 64 位十六进制，实际 %d", len(hash))
	}
	if hash != HashSessionToken(" "+first+" ") {
		t.Fatal("令牌哈希应忽略首尾空白")
	}
	if hash == HashSessionToken(second) {
		t.Fatal("不同令牌哈希相同")
	}
	if strings.Contains(hash, first) {
		t.Fatal("哈希中不应包含明文令牌")
	}
}

func TestBootstrapCreatesAdminWithGeneratedPassword(t *testing.T) {
	service, store, _ := newTestService(t)
	ctx := context.Background()

	var output bytes.Buffer
	result, err := service.Bootstrap(ctx, "", &output)
	if err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	if !result.Created {
		t.Fatal("首次启动应创建管理员")
	}
	if result.Username != DefaultAdminUsername {
		t.Fatalf("管理员用户名期望 %q，实际 %q", DefaultAdminUsername, result.Username)
	}
	if result.GeneratedPassword == "" {
		t.Fatal("未提供 INIT_ADMIN_PASSWORD 时应自动生成密码")
	}
	if err := crypto.ValidatePasswordPolicy(result.GeneratedPassword); err != nil {
		t.Fatalf("自动生成的密码不符合策略: %v", err)
	}
	if !strings.Contains(output.String(), result.GeneratedPassword) {
		t.Fatal("自动生成的密码应打印到控制台")
	}
	if !strings.Contains(output.String(), DefaultAdminUsername) {
		t.Fatal("控制台横幅应包含用户名")
	}

	admin, err := store.AdminByUsername(ctx, DefaultAdminUsername)
	if err != nil {
		t.Fatalf("查询管理员失败: %v", err)
	}
	if !crypto.VerifyPassword(admin.PasswordHash, result.GeneratedPassword) {
		t.Fatal("数据库中的哈希与初始密码不匹配")
	}
	if strings.Contains(admin.PasswordHash, result.GeneratedPassword) {
		t.Fatal("数据库中不应出现明文密码")
	}

	again, err := service.Bootstrap(ctx, "", &output)
	if err != nil {
		t.Fatalf("二次初始化应幂等: %v", err)
	}
	if again.Created {
		t.Fatal("已有管理员时不应重复创建")
	}
}

func TestBootstrapUsesEnvironmentPassword(t *testing.T) {
	service, store, _ := newTestService(t)
	ctx := context.Background()
	const initPassword = "Env-Admin-Pass-123"

	var output bytes.Buffer
	result, err := service.Bootstrap(ctx, initPassword, &output)
	if err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	if !result.Created || result.GeneratedPassword != "" {
		t.Fatal("使用环境变量密码时不应回传或打印明文密码")
	}
	if output.Len() != 0 {
		t.Fatalf("使用环境变量密码时不应打印横幅，实际输出: %q", output.String())
	}

	admin, err := store.AdminByUsername(ctx, DefaultAdminUsername)
	if err != nil {
		t.Fatalf("查询管理员失败: %v", err)
	}
	if !crypto.VerifyPassword(admin.PasswordHash, initPassword) {
		t.Fatal("初始密码未生效")
	}
}

func TestBootstrapRejectsWeakPassword(t *testing.T) {
	service, _, _ := newTestService(t)
	if _, err := service.Bootstrap(context.Background(), "short", io.Discard); err == nil {
		t.Fatal("过短的初始密码应被拒绝")
	}
}

func TestLoginAndAuthenticate(t *testing.T) {
	service, _, clock := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}

	result, err := service.Login(ctx, LoginRequest{
		Username:  "admin",
		Password:  "Admin-Pass-123456",
		RemoteIP:  "127.0.0.1",
		UserAgent: "Mozilla/5.0 test",
	})
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if result.Token == "" {
		t.Fatal("登录应返回令牌")
	}
	wantExpires := clock.Now().Add(DefaultIdleMinutes * time.Minute).Unix()
	if result.ExpiresAt.Unix() != wantExpires {
		t.Fatalf("会话到期时间期望 %d，实际 %d", wantExpires, result.ExpiresAt.Unix())
	}
	if result.IdleTimeout != DefaultIdleMinutes*time.Minute {
		t.Fatalf("空闲超时期望 %v，实际 %v", DefaultIdleMinutes*time.Minute, result.IdleTimeout)
	}

	identity, err := service.Authenticate(ctx, result.Token)
	if err != nil {
		t.Fatalf("令牌校验失败: %v", err)
	}
	if identity.Admin.Username != "admin" {
		t.Fatalf("身份信息异常: %+v", identity.Admin)
	}
	if identity.Session.IP != "127.0.0.1" {
		t.Fatalf("会话应记录来源 IP，实际 %q", identity.Session.IP)
	}
	if identity.Token != result.Token {
		t.Fatal("身份信息应携带本次明文令牌")
	}

	if _, err := service.Authenticate(ctx, "not-a-valid-token"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("无效令牌期望 ErrUnauthenticated，实际 %v", err)
	}
	if _, err := service.Authenticate(ctx, "  "); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("空令牌期望 ErrUnauthenticated，实际 %v", err)
	}
}

func TestLoginWrongCredentialsAreIndistinguishable(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}

	_, unknownUserErr := service.Login(ctx, LoginRequest{
		Username: "nobody", Password: "whatever-pass", RemoteIP: "203.0.113.10",
	})
	_, wrongPasswordErr := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "wrong-pass", RemoteIP: "203.0.113.11",
	})
	if unknownUserErr == nil || wrongPasswordErr == nil {
		t.Fatal("错误凭据应返回错误")
	}
	if !errors.Is(unknownUserErr, ErrInvalidCredentials) || !errors.Is(wrongPasswordErr, ErrInvalidCredentials) {
		t.Fatalf("错误类型异常: %v / %v", unknownUserErr, wrongPasswordErr)
	}
	if unknownUserErr.Error() != wrongPasswordErr.Error() {
		t.Fatalf("未知用户与错误密码的提示必须一致，实际 %q / %q", unknownUserErr.Error(), wrongPasswordErr.Error())
	}

	_, emptyErr := service.Login(ctx, LoginRequest{Username: "", Password: "", RemoteIP: "203.0.113.12"})
	if !errors.Is(emptyErr, ErrInvalidCredentials) {
		t.Fatalf("空输入期望 ErrInvalidCredentials，实际 %v", emptyErr)
	}
}

func TestLoginLockoutAfterFiveFailures(t *testing.T) {
	service, _, clock := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}

	const attackIP = "203.0.113.9"
	var lastErr error
	for attempt := 1; attempt <= MaxLoginFailures; attempt++ {
		_, lastErr = service.Login(ctx, LoginRequest{
			Username: "admin", Password: "wrong-password", RemoteIP: attackIP,
		})
		if attempt < MaxLoginFailures {
			var invalid *InvalidCredentialsError
			if !errors.As(lastErr, &invalid) {
				t.Fatalf("第 %d 次失败应为凭据错误，实际 %v", attempt, lastErr)
			}
			if want := MaxLoginFailures - attempt; invalid.RemainingAttempts != want {
				t.Fatalf("第 %d 次失败剩余次数期望 %d，实际 %d", attempt, want, invalid.RemainingAttempts)
			}
		}
	}

	var locked *LockedError
	if !errors.As(lastErr, &locked) {
		t.Fatalf("第 %d 次失败后应锁定，实际 %v", MaxLoginFailures, lastErr)
	}
	if !errors.Is(lastErr, ErrLocked) {
		t.Fatal("锁定错误应可被 errors.Is(err, ErrLocked) 识别")
	}
	if want := clock.Now().Add(LoginLockDuration).Unix(); locked.Until.Unix() != want {
		t.Fatalf("解锁时间期望 %d，实际 %d", want, locked.Until.Unix())
	}
	if locked.IP != attackIP {
		t.Fatalf("锁定错误应携带来源 IP，实际 %q", locked.IP)
	}

	// 锁定期内即使密码正确也必须拒绝。
	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: attackIP,
	}); !errors.As(err, &locked) {
		t.Fatalf("锁定期内正确密码也应被拒绝，实际 %v", err)
	}

	// 其他来源 IP 不受影响。
	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "198.51.100.7",
	}); err != nil {
		t.Fatalf("其他 IP 不应被误锁: %v", err)
	}

	// 锁定到期后恢复。
	clock.Advance(LoginLockDuration + time.Minute)
	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: attackIP,
	}); err != nil {
		t.Fatalf("锁定到期后应可正常登录: %v", err)
	}
}

func TestSuccessfulLoginResetsFailureCounter(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	const sourceIP = "203.0.113.20"

	for attempt := 0; attempt < MaxLoginFailures-1; attempt++ {
		if _, err := service.Login(ctx, LoginRequest{
			Username: "admin", Password: "wrong-password", RemoteIP: sourceIP,
		}); err == nil {
			t.Fatal("错误密码不应登录成功")
		}
	}
	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: sourceIP,
	}); err != nil {
		t.Fatalf("第 %d 次失败后正确密码应可登录: %v", MaxLoginFailures-1, err)
	}

	// 计数已清零：再连续失败 4 次仍不应锁定。
	for attempt := 0; attempt < MaxLoginFailures-1; attempt++ {
		_, err := service.Login(ctx, LoginRequest{
			Username: "admin", Password: "wrong-password", RemoteIP: sourceIP,
		})
		if errors.Is(err, ErrLocked) {
			t.Fatalf("登录成功应重置失败计数，第 %d 次失败即被锁定", attempt+1)
		}
	}
}

func TestLockoutPersistsAcrossServiceInstances(t *testing.T) {
	service, store, clock := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	const sourceIP = "203.0.113.30"
	for attempt := 0; attempt < MaxLoginFailures; attempt++ {
		_, _ = service.Login(ctx, LoginRequest{
			Username: "admin", Password: "wrong-password", RemoteIP: sourceIP,
		})
	}

	// 模拟进程重启：新服务实例复用同一数据库。
	restarted, err := NewService(store, Options{Clock: clock.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatalf("重建服务失败: %v", err)
	}
	_, loginErr := restarted.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: sourceIP,
	})
	var locked *LockedError
	if !errors.As(loginErr, &locked) {
		t.Fatalf("重启后锁定状态应保持，实际 %v", loginErr)
	}
}

func TestSessionSlidingExpiry(t *testing.T) {
	service, store, clock := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	login, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}

	clock.Advance(15 * time.Minute)
	if _, err := service.Authenticate(ctx, login.Token); err != nil {
		t.Fatalf("15 分钟后会话应仍有效: %v", err)
	}

	// 上一次请求已续期，再过 15 分钟（累计 30 分钟）仍然有效。
	clock.Advance(15 * time.Minute)
	identity, err := service.Authenticate(ctx, login.Token)
	if err != nil {
		t.Fatalf("滑动续期未生效，累计 30 分钟即失效: %v", err)
	}
	if identity.Session.ExpiresAt <= clock.Now().Unix() {
		t.Fatalf("续期后过期时间应晚于当前时间，实际 %d", identity.Session.ExpiresAt)
	}

	// 超过空闲窗口后失效，且会话记录应被清理。
	clock.Advance(DefaultIdleMinutes*time.Minute + time.Minute)
	if _, err := service.Authenticate(ctx, login.Token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("超过空闲超时应返回 ErrSessionExpired，实际 %v", err)
	}
	if count, err := store.CountSessionsByAdmin(ctx, login.Admin.ID); err != nil || count != 0 {
		t.Fatalf("过期会话应被清理，剩余 %d 条（err=%v）", count, err)
	}
}

func TestLogoutInvalidatesSession(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	login, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if err := service.Logout(ctx, login.Token); err != nil {
		t.Fatalf("登出失败: %v", err)
	}
	if _, err := service.Authenticate(ctx, login.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("登出后令牌应立即失效，实际 %v", err)
	}
	if err := service.Logout(ctx, "unknown-token"); err != nil {
		t.Fatalf("重复登出应幂等: %v", err)
	}
	if err := service.Logout(ctx, ""); err != nil {
		t.Fatalf("空令牌登出应幂等: %v", err)
	}
}

func TestChangePasswordRevokesAllSessions(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	first, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("首次登录失败: %v", err)
	}
	second, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.2",
	})
	if err != nil {
		t.Fatalf("二次登录失败: %v", err)
	}

	if err := service.ChangePassword(ctx, first.Admin.ID, "wrong-old", "New-Pass-123456"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("原密码错误期望 ErrWrongPassword，实际 %v", err)
	}
	if err := service.ChangePassword(ctx, first.Admin.ID, "Admin-Pass-123456", "short"); err == nil {
		t.Fatal("过短的新密码应被拒绝")
	}
	if err := service.ChangePassword(ctx, first.Admin.ID, "Admin-Pass-123456", "Admin-Pass-123456"); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("新旧密码相同期望 ErrPasswordUnchanged，实际 %v", err)
	}
	if err := service.ChangePassword(ctx, first.Admin.ID, "Admin-Pass-123456", "New-Pass-123456"); err != nil {
		t.Fatalf("修改密码失败: %v", err)
	}

	for index, token := range []string{first.Token, second.Token} {
		if _, err := service.Authenticate(ctx, token); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("第 %d 个旧会话应被注销，实际 %v", index+1, err)
		}
	}

	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "New-Pass-123456", RemoteIP: "127.0.0.1",
	}); err != nil {
		t.Fatalf("新密码登录失败: %v", err)
	}
	if _, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.1",
	}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("旧密码应失效，实际 %v", err)
	}
}

func TestIdleTimeoutClampingAndValidation(t *testing.T) {
	service, store, _ := newTestService(t)
	ctx := context.Background()

	minutes, err := service.IdleMinutes(ctx)
	if err != nil || minutes != DefaultIdleMinutes {
		t.Fatalf("默认空闲超时期望 %d 分钟，实际 %d（err=%v）", DefaultIdleMinutes, minutes, err)
	}

	if err := store.SetValue(ctx, db.SettingSessionIdleMinutes, "1"); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	if minutes, err := service.IdleMinutes(ctx); err != nil || minutes != MinIdleMinutes {
		t.Fatalf("过小值应收敛为 %d，实际 %d（err=%v）", MinIdleMinutes, minutes, err)
	}

	if err := store.SetValue(ctx, db.SettingSessionIdleMinutes, "600"); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	if minutes, err := service.IdleMinutes(ctx); err != nil || minutes != MaxIdleMinutes {
		t.Fatalf("过大值应收敛为 %d，实际 %d（err=%v）", MaxIdleMinutes, minutes, err)
	}

	if err := store.SetValue(ctx, db.SettingSessionIdleMinutes, "not-a-number"); err != nil {
		t.Fatalf("写入配置失败: %v", err)
	}
	if _, err := service.IdleMinutes(ctx); err == nil {
		t.Fatal("非法配置值应报错")
	}

	if err := service.SetIdleTimeout(ctx, MinIdleMinutes-1); !errors.Is(err, ErrInvalidIdleMinutes) {
		t.Fatalf("低于下限期望 ErrInvalidIdleMinutes，实际 %v", err)
	}
	if err := service.SetIdleTimeout(ctx, MaxIdleMinutes+1); !errors.Is(err, ErrInvalidIdleMinutes) {
		t.Fatalf("高于上限期望 ErrInvalidIdleMinutes，实际 %v", err)
	}
	if err := service.SetIdleTimeout(ctx, 45); err != nil {
		t.Fatalf("合法值应写入成功: %v", err)
	}
	if minutes, err := service.IdleMinutes(ctx); err != nil || minutes != 45 {
		t.Fatalf("写入后应读到 45，实际 %d（err=%v）", minutes, err)
	}
}

func TestAuthenticateRejectsOrphanSession(t *testing.T) {
	service, store, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.Bootstrap(ctx, "Admin-Pass-123456", io.Discard); err != nil {
		t.Fatalf("初始化管理员失败: %v", err)
	}
	login, err := service.Login(ctx, LoginRequest{
		Username: "admin", Password: "Admin-Pass-123456", RemoteIP: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	// 模拟管理员记录被删除后仍持有有效令牌的情况。
	if _, err := store.DeleteSessionsByAdmin(ctx, login.Admin.ID); err != nil {
		t.Fatalf("清理会话失败: %v", err)
	}
	if _, err := service.Authenticate(ctx, login.Token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("会话已被注销时期望 ErrUnauthenticated，实际 %v", err)
	}
}
