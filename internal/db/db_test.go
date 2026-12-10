package db

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"site-keepalive/internal/crypto"
)

func testCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造测试加解密器失败: %v", err)
	}
	return cipher
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(context.Background(), filepath.Join(t.TempDir(), "keepalive-test.db"), testCipher(t))
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store
}

func sampleAccount(name string) *Account {
	return &Account{
		Name:                name,
		Site:                SiteCustom,
		Enabled:             true,
		LoginURL:            "https://panel.example.com/login",
		LoginMode:           LoginModeTwoStep,
		Username:            "user@example.com",
		Password:            "Site-P@ssw0rd-123",
		TOTPSecret:          "JBSWY3DPEHPK3PXP",
		Selectors:           Selectors{Email: "#email", Password: "#password"},
		CaptchaStrategy:     CaptchaStrategyAuto,
		BrowseMinSeconds:    30,
		BrowseMaxSeconds:    120,
		IntervalDays:        15,
		IntervalJitterHours: 6,
		ReadonlyWhitelist:   []string{"panel.example.com/home", "panel.example.com/services"},
		ProxyMode:           ProxyModeHTTP,
		ProxyURL:            "http://127.0.0.1:8080",
		ProxyUsername:       "proxy-user",
		ProxyPassword:       "proxy-secret-pass",
		NotifyPolicy:        NotifyPolicyAll,
	}
}

func TestOpenValidatesArguments(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, "", testCipher(t)); !errors.Is(err, ErrPathRequired) {
		t.Fatalf("空路径期望 ErrPathRequired，实际 %v", err)
	}
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "x.db"), nil); !errors.Is(err, ErrCipherRequired) {
		t.Fatalf("缺少加解密器期望 ErrCipherRequired，实际 %v", err)
	}
}

func TestMigrateIdempotentAndSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migrate.db")
	ctx := context.Background()

	store, err := Open(ctx, path, testCipher(t))
	if err != nil {
		t.Fatalf("首次 Open 失败: %v", err)
	}
	version, err := store.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion 失败: %v", err)
	}
	if version != CurrentSchemaVersion() {
		t.Fatalf("初始迁移版本期望 %d，实际 %d", CurrentSchemaVersion(), version)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("关闭数据库失败: %v", err)
	}

	// 重复打开同一文件不应重复执行迁移或报错。
	again, err := Open(ctx, path, testCipher(t))
	if err != nil {
		t.Fatalf("二次 Open 失败: %v", err)
	}
	defer again.Close()
	version, err = again.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion 失败: %v", err)
	}
	if version != CurrentSchemaVersion() {
		t.Fatalf("二次迁移版本期望 %d，实际 %d", CurrentSchemaVersion(), version)
	}
	if err := again.Ping(ctx); err != nil {
		t.Fatalf("Ping 失败: %v", err)
	}
	if again.Path() != path {
		t.Fatalf("Path() 期望 %q，实际 %q", path, again.Path())
	}
}

func TestSeedDefaultSettings(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	if err := store.SeedDefaultSettings(ctx); err != nil {
		t.Fatalf("首次写入默认设置失败: %v", err)
	}
	if err := store.SeedDefaultSettings(ctx); err != nil {
		t.Fatalf("重复写入默认设置应幂等: %v", err)
	}

	settings, err := store.ListSettings(ctx, "")
	if err != nil {
		t.Fatalf("列出设置失败: %v", err)
	}
	if len(settings) != len(DefaultSettings()) {
		t.Fatalf("默认设置条目期望 %d，实际 %d", len(DefaultSettings()), len(settings))
	}

	idle, err := store.GetIntSetting(ctx, SettingSessionIdleMinutes, 0)
	if err != nil {
		t.Fatalf("读取会话超时失败: %v", err)
	}
	if idle != 20 {
		t.Fatalf("默认会话空闲超时期望 20 分钟，实际 %d", idle)
	}
	enabled, err := store.GetBoolSetting(ctx, SettingTurnstileEnabled, true)
	if err != nil {
		t.Fatalf("读取 Turnstile 开关失败: %v", err)
	}
	if enabled {
		t.Fatal("Turnstile 默认应为关闭")
	}
	if err := store.SetValue(ctx, SettingSessionIdleMinutes, "45"); err != nil {
		t.Fatalf("修改会话超时失败: %v", err)
	}
	if err := store.SeedDefaultSettings(ctx); err != nil {
		t.Fatalf("再次写入默认设置失败: %v", err)
	}
	idle, err = store.GetIntSetting(ctx, SettingSessionIdleMinutes, 0)
	if err != nil {
		t.Fatalf("读取会话超时失败: %v", err)
	}
	if idle != 45 {
		t.Fatalf("默认值不应覆盖用户修改，期望 45，实际 %d", idle)
	}
}

func TestSensitiveSettingEncryptedAtRest(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	const plaintext = "sk-live-abcdef1234567890"
	if !IsSensitiveSettingKey(SettingCaptchaAPIKey) {
		t.Fatal("打码平台 API Key 必须被登记为敏感设置项")
	}
	if err := store.SetValue(ctx, SettingCaptchaAPIKey, plaintext); err != nil {
		t.Fatalf("写入敏感设置失败: %v", err)
	}

	var (
		stored    string
		encrypted int
	)
	if err := store.db.QueryRowContext(ctx,
		`SELECT value, encrypted FROM settings WHERE key = ?`, SettingCaptchaAPIKey,
	).Scan(&stored, &encrypted); err != nil {
		t.Fatalf("读取原始列失败: %v", err)
	}
	if encrypted != 1 {
		t.Fatal("敏感设置项必须标记 encrypted = 1")
	}
	if !strings.HasPrefix(stored, "v1:") {
		t.Fatalf("落盘值必须是 AES-256-GCM 信封，实际 %q", stored)
	}
	if strings.Contains(stored, plaintext) || strings.Contains(stored, "sk-live") {
		t.Fatalf("落盘值泄露明文: %q", stored)
	}

	value, found, err := store.GetSetting(ctx, SettingCaptchaAPIKey)
	if err != nil {
		t.Fatalf("读取敏感设置失败: %v", err)
	}
	if !found || value != plaintext {
		t.Fatalf("解密结果期望 %q，实际 %q（found=%v）", plaintext, value, found)
	}

	listed, err := store.ListSettings(ctx, "captcha")
	if err != nil {
		t.Fatalf("按分类列出设置失败: %v", err)
	}
	foundItem := false
	for _, item := range listed {
		if item.Key == SettingCaptchaAPIKey {
			foundItem = true
			if !item.Encrypted {
				t.Fatal("列表中的敏感项应标记 Encrypted")
			}
			if item.Value != plaintext {
				t.Fatalf("列表解密结果异常: %q", item.Value)
			}
		}
	}
	if !foundItem {
		t.Fatal("分类过滤后未找到打码 API Key")
	}

	// 非敏感项必须原样明文存储，便于人工排错。
	if err := store.SetValue(ctx, SettingSMTPHost, "smtp.example.com"); err != nil {
		t.Fatalf("写入非敏感设置失败: %v", err)
	}
	if err := store.db.QueryRowContext(ctx,
		`SELECT value, encrypted FROM settings WHERE key = ?`, SettingSMTPHost,
	).Scan(&stored, &encrypted); err != nil {
		t.Fatalf("读取原始列失败: %v", err)
	}
	if encrypted != 0 || stored != "smtp.example.com" {
		t.Fatalf("非敏感项应明文存储，实际 value=%q encrypted=%d", stored, encrypted)
	}

	if err := store.DeleteSetting(ctx, SettingSMTPHost); err != nil {
		t.Fatalf("删除设置失败: %v", err)
	}
	if _, found, err := store.GetSetting(ctx, SettingSMTPHost); err != nil || found {
		t.Fatalf("删除后不应再读到设置项（found=%v err=%v）", found, err)
	}
	if value, err := store.GetSettingDefault(ctx, SettingSMTPHost, "fallback"); err != nil || value != "fallback" {
		t.Fatalf("缺省值回落异常: value=%q err=%v", value, err)
	}
}

func TestSettingTypeParsing(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	if err := store.SetValue(ctx, SettingSMTPPort, "587"); err != nil {
		t.Fatalf("写入端口失败: %v", err)
	}
	port, err := store.GetIntSetting(ctx, SettingSMTPPort, 465)
	if err != nil || port != 587 {
		t.Fatalf("端口解析异常: port=%d err=%v", port, err)
	}
	if threshold, err := store.GetFloatSetting(ctx, SettingCaptchaLowBalanceThreshold, 0.5); err != nil || threshold != 0.5 {
		t.Fatalf("缺省浮点值异常: %v %v", threshold, err)
	}
	if err := store.SetValue(ctx, SettingCaptchaLowBalanceThreshold, "1.25"); err != nil {
		t.Fatalf("写入阈值失败: %v", err)
	}
	if threshold, err := store.GetFloatSetting(ctx, SettingCaptchaLowBalanceThreshold, 0); err != nil || threshold != 1.25 {
		t.Fatalf("浮点解析异常: %v %v", threshold, err)
	}
	if err := store.SetValue(ctx, SettingCaptchaLowBalanceThreshold, "not-a-number"); err != nil {
		t.Fatalf("写入脏值失败: %v", err)
	}
	if _, err := store.GetFloatSetting(ctx, SettingCaptchaLowBalanceThreshold, 0); err == nil {
		t.Fatal("脏浮点值应报错")
	}
	if err := store.SetValue(ctx, SettingBrowserHeadless, "yes"); err != nil {
		t.Fatalf("写入布尔失败: %v", err)
	}
	if headless, err := store.GetBoolSetting(ctx, SettingBrowserHeadless, false); err != nil || !headless {
		t.Fatalf("布尔解析异常: %v %v", headless, err)
	}
	if _, err := store.GetIntSetting(ctx, "not.exist.key", 42); err != nil {
		t.Fatalf("缺省整型值应回落默认值: %v", err)
	}
	if err := store.SetSetting(ctx, "", "x", "general", false); err == nil {
		t.Fatal("空设置键应被拒绝")
	}
}

func TestAdminLifecycle(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	count, err := store.CountAdmins(ctx)
	if err != nil || count != 0 {
		t.Fatalf("初始管理员数量期望 0，实际 %d（err=%v）", count, err)
	}

	id, err := store.CreateAdmin(ctx, "admin", "$2a$12$fakehashfakehashfakehashfakehashfakehashfakehashfakeha")
	if err != nil {
		t.Fatalf("创建管理员失败: %v", err)
	}
	if id <= 0 {
		t.Fatalf("管理员 ID 非法: %d", id)
	}
	if _, err := store.CreateAdmin(ctx, "admin", "another-hash"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("重复管理员期望 ErrDuplicate，实际 %v", err)
	}
	if _, err := store.CreateAdmin(ctx, "  ", "hash"); err == nil {
		t.Fatal("空用户名应被拒绝")
	}
	if _, err := store.CreateAdmin(ctx, "someone", ""); err == nil {
		t.Fatal("空密码哈希应被拒绝")
	}

	admin, err := store.AdminByUsername(ctx, " admin ")
	if err != nil {
		t.Fatalf("按用户名查询管理员失败: %v", err)
	}
	if admin.ID != id || admin.Username != "admin" {
		t.Fatalf("管理员记录异常: %+v", admin)
	}
	if _, err := store.AdminByID(ctx, id); err != nil {
		t.Fatalf("按 ID 查询管理员失败: %v", err)
	}
	if _, err := store.AdminByID(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在的管理员期望 ErrNotFound，实际 %v", err)
	}

	if err := store.UpdateAdminPassword(ctx, id, "$2a$12$newhash"); err != nil {
		t.Fatalf("更新密码失败: %v", err)
	}
	updated, err := store.AdminByID(ctx, id)
	if err != nil {
		t.Fatalf("更新后查询失败: %v", err)
	}
	if updated.PasswordHash != "$2a$12$newhash" {
		t.Fatalf("密码哈希未更新: %q", updated.PasswordHash)
	}
	if err := store.UpdateAdminPassword(ctx, 9999, "hash"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("更新不存在管理员期望 ErrNotFound，实际 %v", err)
	}

	now := time.Now().Unix()
	if _, err := store.CreateSession(ctx, &Session{
		AdminID:    id,
		TokenHash:  "token-hash-1",
		IP:         "127.0.0.1",
		UserAgent:  "test-agent",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now + 1200,
	}); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := store.UpdateAdminPasswordAndRevokeSessions(ctx, id, "$2a$12$newerhash"); err != nil {
		t.Fatalf("修改密码并注销会话失败: %v", err)
	}
	remaining, err := store.CountSessionsByAdmin(ctx, id)
	if err != nil {
		t.Fatalf("统计会话失败: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("修改密码后旧会话应全部注销，剩余 %d 条", remaining)
	}
}

func TestSessionLifecycle(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	adminID, err := store.CreateAdmin(ctx, "admin", "$2a$12$hash")
	if err != nil {
		t.Fatalf("创建管理员失败: %v", err)
	}
	now := time.Now().Unix()

	if _, err := store.CreateSession(ctx, nil); err == nil {
		t.Fatal("空会话对象应被拒绝")
	}
	if _, err := store.CreateSession(ctx, &Session{TokenHash: "x", ExpiresAt: now + 60}); err == nil {
		t.Fatal("缺少管理员 ID 应被拒绝")
	}
	if _, err := store.CreateSession(ctx, &Session{AdminID: adminID, ExpiresAt: now + 60}); err == nil {
		t.Fatal("缺少令牌哈希应被拒绝")
	}
	if _, err := store.CreateSession(ctx, &Session{
		AdminID: adminID, TokenHash: "t", CreatedAt: now, LastSeenAt: now, ExpiresAt: now,
	}); err == nil {
		t.Fatal("过期时间必须晚于活跃时间")
	}

	session := &Session{
		AdminID:   adminID,
		TokenHash: "session-token-hash",
		IP:        "127.0.0.1",
		UserAgent: "Mozilla/5.0 test",
		ExpiresAt: now + 1200,
	}
	if _, err := store.CreateSession(ctx, session); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if session.ID <= 0 {
		t.Fatalf("会话 ID 未回填: %d", session.ID)
	}
	if _, err := store.CreateSession(ctx, &Session{
		AdminID: adminID, TokenHash: "session-token-hash", ExpiresAt: now + 600,
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("重复令牌期望 ErrDuplicate，实际 %v", err)
	}

	loaded, err := store.SessionByTokenHash(ctx, "session-token-hash")
	if err != nil {
		t.Fatalf("按令牌查询会话失败: %v", err)
	}
	if loaded.AdminID != adminID || loaded.IP != "127.0.0.1" {
		t.Fatalf("会话记录异常: %+v", loaded)
	}

	if err := store.TouchSession(ctx, "session-token-hash", now+10, now+1210); err != nil {
		t.Fatalf("刷新会话失败: %v", err)
	}
	touched, err := store.SessionByTokenHash(ctx, "session-token-hash")
	if err != nil {
		t.Fatalf("刷新后查询失败: %v", err)
	}
	if touched.LastSeenAt != now+10 || touched.ExpiresAt != now+1210 {
		t.Fatalf("滑动超时未生效: %+v", touched)
	}
	if err := store.TouchSession(ctx, "missing-token", now, now+10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("刷新不存在会话期望 ErrNotFound，实际 %v", err)
	}

	if err := store.DeleteSession(ctx, "missing-token"); err != nil {
		t.Fatalf("注销不存在会话应幂等返回 nil: %v", err)
	}
	if err := store.DeleteSession(ctx, "session-token-hash"); err != nil {
		t.Fatalf("注销会话失败: %v", err)
	}
	if _, err := store.SessionByTokenHash(ctx, "session-token-hash"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("注销后期望 ErrNotFound，实际 %v", err)
	}

	if _, err := store.CreateSession(ctx, &Session{AdminID: adminID, TokenHash: "expire-me", ExpiresAt: now + 60}); err != nil {
		t.Fatalf("创建待过期会话失败: %v", err)
	}
	removed, err := store.PurgeExpiredSessions(ctx, now+120)
	if err != nil {
		t.Fatalf("清理过期会话失败: %v", err)
	}
	if removed != 1 {
		t.Fatalf("应清理 1 条过期会话，实际 %d", removed)
	}
	deleted, err := store.DeleteSessionsByAdmin(ctx, adminID)
	if err != nil {
		t.Fatalf("按管理员注销会话失败: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("此时不应还有会话，实际删除 %d 条", deleted)
	}
}

func TestAccountCRUDAndEncryptedFields(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	account := sampleAccount("测试站点 A")
	id, err := store.CreateAccount(ctx, account)
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	if id <= 0 || account.ID != id {
		t.Fatalf("账号 ID 未正确回填: %d / %d", id, account.ID)
	}

	var passwordEnc, totpEnc, proxyPasswordEnc string
	var enabled int
	if err := store.db.QueryRowContext(ctx,
		`SELECT password_enc, totp_secret_enc, proxy_password_enc, enabled FROM accounts WHERE id = ?`, id,
	).Scan(&passwordEnc, &totpEnc, &proxyPasswordEnc, &enabled); err != nil {
		t.Fatalf("读取账号原始列失败: %v", err)
	}
	if enabled != 1 {
		t.Fatalf("enabled 期望 1，实际 %d", enabled)
	}
	for name, stored := range map[string]string{
		"站点密码":    passwordEnc,
		"TOTP 密钥": totpEnc,
		"代理密码":    proxyPasswordEnc,
	} {
		if !strings.HasPrefix(stored, "v1:") {
			t.Fatalf("%s 必须以 AES-256-GCM 信封落盘，实际 %q", name, stored)
		}
	}
	for plaintextName, plaintext := range map[string]string{
		"站点密码":    account.Password,
		"TOTP 密钥": account.TOTPSecret,
		"代理密码":    account.ProxyPassword,
	} {
		if strings.Contains(passwordEnc+totpEnc+proxyPasswordEnc, plaintext) {
			t.Fatalf("数据库落盘内容泄露 %s 明文", plaintextName)
		}
	}

	loaded, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if loaded.Password != account.Password || loaded.TOTPSecret != account.TOTPSecret {
		t.Fatalf("账号凭据解密不一致: %q / %q", loaded.Password, loaded.TOTPSecret)
	}
	if loaded.ProxyPassword != account.ProxyPassword {
		t.Fatalf("代理密码解密不一致: %q", loaded.ProxyPassword)
	}
	if !loaded.HasPassword || !loaded.HasTOTPSecret || !loaded.HasProxyPassword {
		t.Fatal("Has* 标记应为 true")
	}
	if len(loaded.ReadonlyWhitelist) != 2 || loaded.ReadonlyWhitelist[0] != "panel.example.com/home" {
		t.Fatalf("只读白名单未正确保存: %#v", loaded.ReadonlyWhitelist)
	}
	if loaded.Selectors.Email != "#email" || loaded.Selectors.Password != "#password" {
		t.Fatalf("表单选择器未正确保存: %#v", loaded.Selectors)
	}
	if loaded.LastStatus != StatusPending {
		t.Fatalf("新建账号状态期望 %q，实际 %q", StatusPending, loaded.LastStatus)
	}
	if loaded.LastRunAt != 0 {
		t.Fatalf("新建账号不应有上次执行时间，实际 %d", loaded.LastRunAt)
	}

	listed, err := store.ListAccounts(ctx)
	if err != nil {
		t.Fatalf("列出账号失败: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("账号数量期望 1，实际 %d", len(listed))
	}
	if listed[0].Password != "" || listed[0].TOTPSecret != "" || listed[0].ProxyPassword != "" {
		t.Fatal("列表接口不得解密敏感凭据")
	}
	if !listed[0].HasPassword || !listed[0].HasTOTPSecret {
		t.Fatal("列表接口应通过 Has* 标记告知凭据已配置")
	}

	if _, err := store.CreateAccount(ctx, sampleAccount("测试站点 A")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("重名账号期望 ErrDuplicate，实际 %v", err)
	}

	loaded.Password = "New-Site-Password-456"
	loaded.Name = "测试站点 A 改名"
	loaded.BrowseMaxSeconds = 300
	loaded.NotifyPolicy = NotifyPolicyFailureOnly
	if err := store.UpdateAccount(ctx, loaded); err != nil {
		t.Fatalf("更新账号失败: %v", err)
	}
	reloaded, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("更新后读取失败: %v", err)
	}
	if reloaded.Name != "测试站点 A 改名" || reloaded.Password != "New-Site-Password-456" {
		t.Fatalf("更新未生效: %+v", reloaded)
	}
	if reloaded.BrowseMaxSeconds != 300 || reloaded.NotifyPolicy != NotifyPolicyFailureOnly {
		t.Fatalf("更新未生效: %+v", reloaded)
	}

	ghost := sampleAccount("幽灵账号")
	ghost.ID = 9999
	if err := store.UpdateAccount(ctx, ghost); !errors.Is(err, ErrNotFound) {
		t.Fatalf("更新不存在账号期望 ErrNotFound，实际 %v", err)
	}

	if err := store.SetAccountEnabled(ctx, id, false); err != nil {
		t.Fatalf("停用账号失败: %v", err)
	}
	disabled, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("停用后读取失败: %v", err)
	}
	if disabled.Enabled {
		t.Fatal("账号应已停用")
	}
	if err := store.SetAccountEnabled(ctx, 9999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("切换不存在账号期望 ErrNotFound，实际 %v", err)
	}

	if err := store.MarkAccountRun(ctx, id, 1700000000, 1700500000, StatusSuccess, ""); err != nil {
		t.Fatalf("记录执行结果失败: %v", err)
	}
	ran, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("记录后读取失败: %v", err)
	}
	if ran.LastRunAt != 1700000000 || ran.NextRunAt != 1700500000 || ran.LastStatus != StatusSuccess {
		t.Fatalf("执行状态未写入: %+v", ran)
	}
	if err := store.SetAccountSchedule(ctx, id, 1700900000); err != nil {
		t.Fatalf("更新排期失败: %v", err)
	}
	if err := store.MarkAccountRun(ctx, 9999, 1, 2, StatusFailed, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("记录不存在账号期望 ErrNotFound，实际 %v", err)
	}

	total, enabledCount, err := store.CountAccounts(ctx)
	if err != nil {
		t.Fatalf("统计账号失败: %v", err)
	}
	if total != 1 || enabledCount != 0 {
		t.Fatalf("统计结果异常: total=%d enabled=%d", total, enabledCount)
	}

	if err := store.DeleteAccount(ctx, id); err != nil {
		t.Fatalf("删除账号失败: %v", err)
	}
	if _, err := store.GetAccount(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("删除后期望 ErrNotFound，实际 %v", err)
	}
	if err := store.DeleteAccount(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重复删除期望 ErrNotFound，实际 %v", err)
	}
}

func TestAccountNormalizeDefaults(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	account := &Account{
		Name:     "x10 默认模板",
		Site:     SiteX10,
		Username: "user@example.com",
	}
	id, err := store.CreateAccount(ctx, account)
	if err != nil {
		t.Fatalf("创建 x10 账号失败: %v", err)
	}
	loaded, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("读取 x10 账号失败: %v", err)
	}
	if loaded.LoginURL != "https://x10hosting.com/login" {
		t.Fatalf("x10 默认登录地址异常: %q", loaded.LoginURL)
	}
	if loaded.LoginMode != LoginModeTwoStep {
		t.Fatalf("x10 应为两步登录，实际 %q", loaded.LoginMode)
	}
	if loaded.BrowseMinSeconds != DefaultBrowseMinSeconds || loaded.BrowseMaxSeconds != DefaultBrowseMaxSeconds {
		t.Fatalf("默认浏览时长异常: %d~%d", loaded.BrowseMinSeconds, loaded.BrowseMaxSeconds)
	}
	if loaded.IntervalDays != 15 {
		t.Fatalf("x10 推荐周期期望 15 天，实际 %d", loaded.IntervalDays)
	}
	if len(loaded.ReadonlyWhitelist) == 0 {
		t.Fatal("x10 应带默认只读白名单")
	}

	always := DefaultAccount(SiteAlwaysdata)
	if always.LoginURL != "https://admin.alwaysdata.com/login/" || always.IntervalDays != 60 {
		t.Fatalf("Alwaysdata 模板默认值异常: %+v", always)
	}
	custom := DefaultAccount(SiteCustom)
	if custom.Site != SiteCustom || custom.IntervalDays != 30 {
		t.Fatalf("自定义模板默认值异常: %+v", custom)
	}
}

func TestAccountValidation(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	cases := []struct {
		name    string
		mutate  func(*Account)
		expects string
	}{
		{"空名称", func(a *Account) { a.Name = "  " }, "账号名称"},
		{"非法站点", func(a *Account) { a.Site = "unknown" }, "未知站点模板"},
		{"非法登录模式", func(a *Account) { a.LoginMode = "triple" }, "登录步骤模式"},
		{"空用户名", func(a *Account) { a.Username = " " }, "登录用户名"},
		{"非法登录地址", func(a *Account) { a.LoginURL = "ftp://example.com" }, "登录地址"},
		{"浏览下限过小", func(a *Account) { a.BrowseMinSeconds = 5 }, "浏览时长下限"},
		{"浏览区间颠倒", func(a *Account) { a.BrowseMinSeconds = 300; a.BrowseMaxSeconds = 100 }, "不能大于上限"},
		{"周期非法", func(a *Account) { a.IntervalDays = -1 }, "保活周期"},
		{"抖动过大", func(a *Account) { a.IntervalJitterHours = 999 }, "随机抖动"},
		{"非法打码策略", func(a *Account) { a.CaptchaStrategy = "sometimes" }, "打码策略"},
		{"手动打码缺类型", func(a *Account) {
			a.CaptchaStrategy = CaptchaStrategyManual
			a.CaptchaType = ""
		}, "验证类型"},
		{"HTTP 代理缺地址", func(a *Account) {
			a.ProxyMode = ProxyModeHTTP
			a.ProxyURL = ""
		}, "HTTP 代理"},
		{"SOCKS5 协议错误", func(a *Account) {
			a.ProxyMode = ProxyModeSOCKS5
			a.ProxyURL = "http://127.0.0.1:1080"
		}, "SOCKS5 代理"},
		{"代理缺端口", func(a *Account) {
			a.ProxyMode = ProxyModeHTTP
			a.ProxyURL = "http://proxy.example.com"
		}, "缺少端口"},
		{"非法通知策略", func(a *Account) { a.NotifyPolicy = "sometimes" }, "通知策略"},
		{"非法代理模式", func(a *Account) { a.ProxyMode = "ssh" }, "代理模式"},
	}
	for _, item := range cases {
		account := sampleAccount("校验用例-" + item.name)
		item.mutate(account)
		_, err := store.CreateAccount(ctx, account)
		if err == nil {
			t.Fatalf("用例 %q 应校验失败", item.name)
		}
		if !strings.Contains(err.Error(), item.expects) {
			t.Fatalf("用例 %q 的错误信息应包含 %q，实际 %v", item.name, item.expects, err)
		}
	}

	tooMany := sampleAccount("白名单超限")
	tooMany.ReadonlyWhitelist = make([]string, 0, MaxWhitelistEntries+1)
	for i := 0; i <= MaxWhitelistEntries; i++ {
		tooMany.ReadonlyWhitelist = append(tooMany.ReadonlyWhitelist, fmt.Sprintf("page-%d", i))
	}
	if _, err := store.CreateAccount(ctx, tooMany); err == nil || !strings.Contains(err.Error(), "只读白名单") {
		t.Fatalf("白名单超限应校验失败，实际 %v", err)
	}

	// 直连模式应自动清空代理配置，避免残留凭据被误用。
	direct := sampleAccount("直连账号")
	direct.ProxyMode = ProxyModeDirect
	id, err := store.CreateAccount(ctx, direct)
	if err != nil {
		t.Fatalf("创建直连账号失败: %v", err)
	}
	loaded, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatalf("读取直连账号失败: %v", err)
	}
	if loaded.ProxyURL != "" || loaded.ProxyUsername != "" || loaded.ProxyPassword != "" {
		t.Fatalf("直连模式应清空代理配置，实际 %+v", loaded)
	}
	if loaded.HasProxyPassword {
		t.Fatal("直连模式不应有代理密码")
	}
}

func TestDueAccounts(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()

	due := sampleAccount("到期账号")
	due.NextRunAt = now - 60
	if _, err := store.CreateAccount(ctx, due); err != nil {
		t.Fatalf("创建到期账号失败: %v", err)
	}

	future := sampleAccount("未来账号")
	future.NextRunAt = now + 3600
	if _, err := store.CreateAccount(ctx, future); err != nil {
		t.Fatalf("创建未来账号失败: %v", err)
	}

	never := sampleAccount("从未排期账号")
	newID, err := store.CreateAccount(ctx, never)
	if err != nil {
		t.Fatalf("创建未排期账号失败: %v", err)
	}

	disabled := sampleAccount("停用账号")
	disabled.NextRunAt = now - 60
	disabledID, err := store.CreateAccount(ctx, disabled)
	if err != nil {
		t.Fatalf("创建停用账号失败: %v", err)
	}
	if err := store.SetAccountEnabled(ctx, disabledID, false); err != nil {
		t.Fatalf("停用账号失败: %v", err)
	}

	accounts, err := store.DueAccounts(ctx, now, 0)
	if err != nil {
		t.Fatalf("查询到期账号失败: %v", err)
	}
	names := make(map[string]bool, len(accounts))
	for _, account := range accounts {
		names[account.Name] = true
		if account.Password != "" {
			t.Fatal("到期查询不应解密凭据")
		}
	}
	if len(accounts) != 2 {
		t.Fatalf("到期账号期望 2 个，实际 %d（%v）", len(accounts), names)
	}
	if !names["到期账号"] || !names["从未排期账号"] {
		t.Fatalf("到期账号集合异常: %v", names)
	}
	if names["未来账号"] || names["停用账号"] {
		t.Fatalf("未到期或已停用账号被误判为到期: %v", names)
	}

	// 排序：next_run_at = 0 表示"从未排期"，优先于已过期任务，保证新账号尽快首跑。
	accounts, err = store.DueAccounts(ctx, now, 1)
	if err != nil {
		t.Fatalf("查询到期账号失败: %v", err)
	}
	if len(accounts) != 1 || accounts[0].Name != "从未排期账号" {
		t.Fatalf("limit 与排序未生效: %+v", accounts)
	}

	// 排期改到未来后，该账号必须立刻从"到期集合"中消失。
	if err := store.SetAccountSchedule(ctx, newID, now+60); err != nil {
		t.Fatalf("更新排期失败: %v", err)
	}
	accounts, err = store.DueAccounts(ctx, now, 5)
	if err != nil {
		t.Fatalf("查询到期账号失败: %v", err)
	}
	if len(accounts) != 1 || accounts[0].Name != "到期账号" {
		t.Fatalf("排期更新后到期集合异常: %+v", accounts)
	}
}

func TestExecutionLogLifecycle(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	accountID, err := store.CreateAccount(ctx, sampleAccount("日志账号"))
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}

	entry := &ExecutionLog{
		AccountID:   accountID,
		AccountName: "日志账号",
		Trigger:     TriggerSchedule,
	}
	if _, err := store.StartLog(ctx, entry); err != nil {
		t.Fatalf("创建执行日志失败: %v", err)
	}
	if entry.ID <= 0 {
		t.Fatalf("日志 ID 未回填: %d", entry.ID)
	}
	if entry.Status != StatusRunning {
		t.Fatalf("初始状态期望 running，实际 %q", entry.Status)
	}

	if err := store.AppendLogStep(ctx, entry.ID, LogStep{Stage: "queue", Message: "已进入队列"}); err != nil {
		t.Fatalf("追加步骤失败: %v", err)
	}
	if err := store.AppendLogStep(ctx, entry.ID, LogStep{Stage: "login", Message: "正在输入凭据"}); err != nil {
		t.Fatalf("追加步骤失败: %v", err)
	}
	if err := store.AppendLogStep(ctx, 9999, LogStep{Stage: "x", Message: "y"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("追加到不存在日志期望 ErrNotFound，实际 %v", err)
	}

	entry.Status = StatusSuccess
	entry.FinishedAt = entry.StartedAt + 150
	entry.BrowseSeconds = 120
	entry.CaptchaType = CaptchaTypeRecaptchaV2
	entry.CaptchaDurationMS = 23000
	entry.VisitedPages = []string{"https://panel.example.com/home", "https://panel.example.com/services"}
	entry.ScreenshotPath = "shot-1.png"
	if err := store.FinishLog(ctx, entry); err != nil {
		t.Fatalf("结束执行日志失败: %v", err)
	}
	if entry.DurationSeconds != 150 {
		t.Fatalf("耗时应自动计算为 150，实际 %d", entry.DurationSeconds)
	}

	loaded, err := store.GetLog(ctx, entry.ID)
	if err != nil {
		t.Fatalf("读取执行日志失败: %v", err)
	}
	if loaded.Status != StatusSuccess || loaded.BrowseSeconds != 120 {
		t.Fatalf("执行日志内容异常: %+v", loaded)
	}
	if len(loaded.Steps) != 2 || loaded.Steps[0].Stage != "queue" || loaded.Steps[1].Stage != "login" {
		t.Fatalf("步骤轨迹顺序异常: %+v", loaded.Steps)
	}
	if len(loaded.VisitedPages) != 2 || loaded.AccountID != accountID {
		t.Fatalf("访问页面或账号 ID 异常: %+v", loaded)
	}
	if loaded.DurationSeconds != 150 || loaded.CaptchaDurationMS != 23000 {
		t.Fatalf("耗时字段异常: %+v", loaded)
	}

	failed := &ExecutionLog{
		AccountID:    accountID,
		AccountName:  "日志账号",
		Trigger:      TriggerManual,
		Status:       StatusFailed,
		ErrorStage:   "login",
		ErrorMessage: "用户名或密码错误",
	}
	if _, err := store.StartLog(ctx, failed); err != nil {
		t.Fatalf("创建失败日志失败: %v", err)
	}
	if err := store.FinishLog(ctx, failed); err != nil {
		t.Fatalf("结束失败日志失败: %v", err)
	}

	onlyFailed, err := store.ListLogs(ctx, LogFilter{OnlyFailed: true})
	if err != nil {
		t.Fatalf("仅看失败查询失败: %v", err)
	}
	if len(onlyFailed) != 1 || onlyFailed[0].ID != failed.ID {
		t.Fatalf("仅看失败过滤异常: %+v", onlyFailed)
	}

	byAccount, err := store.ListLogs(ctx, LogFilter{AccountID: accountID})
	if err != nil {
		t.Fatalf("按账号查询失败: %v", err)
	}
	if len(byAccount) != 2 {
		t.Fatalf("按账号查询期望 2 条，实际 %d", len(byAccount))
	}
	if byAccount[0].ID != failed.ID {
		t.Fatal("日志应按开始时间倒序返回")
	}

	manual, err := store.ListLogs(ctx, LogFilter{Trigger: TriggerManual})
	if err != nil {
		t.Fatalf("按触发方式查询失败: %v", err)
	}
	if len(manual) != 1 {
		t.Fatalf("按触发方式查询期望 1 条，实际 %d", len(manual))
	}

	paged, err := store.ListLogs(ctx, LogFilter{Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("分页查询失败: %v", err)
	}
	if len(paged) != 1 || paged[0].ID != entry.ID {
		t.Fatalf("分页结果异常: %+v", paged)
	}

	total, err := store.CountLogs(ctx, LogFilter{})
	if err != nil || total != 2 {
		t.Fatalf("日志总数期望 2，实际 %d（err=%v）", total, err)
	}
	if filtered, err := store.CountLogs(ctx, LogFilter{OnlyFailed: true}); err != nil || filtered != 1 {
		t.Fatalf("失败日志数期望 1，实际 %d（err=%v）", filtered, err)
	}

	recent, err := store.RecentLogs(ctx, 5)
	if err != nil || len(recent) != 2 {
		t.Fatalf("最近日志查询异常: len=%d err=%v", len(recent), err)
	}

	stats, err := store.SuccessStatsSince(ctx, 0)
	if err != nil {
		t.Fatalf("统计成功率失败: %v", err)
	}
	if stats.Total != 2 || stats.Success != 1 || stats.Failed != 1 {
		t.Fatalf("成功率统计异常: %+v", stats)
	}
	if stats.Rate() != 50 {
		t.Fatalf("成功率期望 50%%，实际 %v", stats.Rate())
	}
	emptyStats := SuccessStats{}
	if emptyStats.Rate() != 0 {
		t.Fatal("无记录时成功率应为 0")
	}

	if err := store.FinishLog(ctx, &ExecutionLog{ID: 9999}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("结束不存在日志期望 ErrNotFound，实际 %v", err)
	}
	if _, err := store.GetLog(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("读取不存在日志期望 ErrNotFound，实际 %v", err)
	}
	if _, err := store.StartLog(ctx, &ExecutionLog{AccountName: " ", Trigger: TriggerManual}); err == nil {
		t.Fatal("空账号名称应被拒绝")
	}
	if _, err := store.StartLog(ctx, &ExecutionLog{AccountName: "x", Trigger: "cron"}); err == nil {
		t.Fatal("非法触发方式应被拒绝")
	}
	if _, err := store.StartLog(ctx, nil); err == nil {
		t.Fatal("空日志对象应被拒绝")
	}

	removed, err := store.DeleteLogsBefore(ctx, time.Now().Unix()+60)
	if err != nil {
		t.Fatalf("清理历史日志失败: %v", err)
	}
	if removed != 2 {
		t.Fatalf("应清理 2 条日志，实际 %d", removed)
	}
	if remaining, err := store.CountLogs(ctx, LogFilter{}); err != nil || remaining != 0 {
		t.Fatalf("清理后剩余日志期望 0，实际 %d（err=%v）", remaining, err)
	}
}

func TestDeletingAccountKeepsLogsWithNullAccountID(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	accountID, err := store.CreateAccount(ctx, sampleAccount("即将删除的账号"))
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	entry := &ExecutionLog{AccountID: accountID, AccountName: "即将删除的账号", Trigger: TriggerManual}
	if _, err := store.StartLog(ctx, entry); err != nil {
		t.Fatalf("创建日志失败: %v", err)
	}
	if err := store.DeleteAccount(ctx, accountID); err != nil {
		t.Fatalf("删除账号失败: %v", err)
	}

	loaded, err := store.GetLog(ctx, entry.ID)
	if err != nil {
		t.Fatalf("账号删除后日志应仍可读取，实际错误: %v", err)
	}
	if loaded.AccountID != 0 {
		t.Fatalf("账号删除后日志 account_id 应为 NULL（读取为 0），实际 %d", loaded.AccountID)
	}
	if loaded.AccountName != "即将删除的账号" {
		t.Fatalf("账号名称快照应保留，实际 %q", loaded.AccountName)
	}
}

func TestStoreRejectsTamperedCiphertext(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tamper.db")

	store, err := Open(ctx, path, testCipher(t))
	if err != nil {
		t.Fatalf("打开数据库失败: %v", err)
	}
	account := sampleAccount("篡改测试")
	id, err := store.CreateAccount(ctx, account)
	if err != nil {
		t.Fatalf("创建账号失败: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("关闭数据库失败: %v", err)
	}

	// 直接破坏落盘密文，模拟数据库被外部篡改或主密钥丢失。
	broken, err := Open(ctx, path, testCipher(t))
	if err != nil {
		t.Fatalf("重新打开数据库失败: %v", err)
	}
	defer broken.Close()
	if _, err := broken.db.ExecContext(ctx,
		`UPDATE accounts SET password_enc = ? WHERE id = ?`, "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", id,
	); err != nil {
		t.Fatalf("篡改密文失败: %v", err)
	}
	if _, err := broken.GetAccount(ctx, id); err == nil {
		t.Fatal("密文被篡改后读取账号应报错，而不是返回垃圾数据")
	}

	// 换一把主密钥后，历史密文必须解密失败而不是静默返回空值。
	otherKey := make([]byte, crypto.KeySize)
	otherKey[0] = 0x5A
	otherCipher, err := crypto.NewCipher(otherKey)
	if err != nil {
		t.Fatalf("构造另一把密钥失败: %v", err)
	}
	otherStore, err := Open(ctx, path, otherCipher)
	if err != nil {
		t.Fatalf("用另一把主密钥打开数据库失败: %v", err)
	}
	defer otherStore.Close()
	if _, err := otherStore.GetAccount(ctx, id); err == nil {
		t.Fatal("主密钥不匹配时应解密失败")
	}
}

func TestLoginAttemptLifecycle(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	if _, err := store.GetLoginAttempt(ctx, "203.0.113.9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("不存在的记录期望 ErrNotFound，实际 %v", err)
	}

	attempt := &LoginAttempt{IP: " 203.0.113.9 ", FailedCount: 3, FirstFailedAt: 1700000000}
	if err := store.SaveLoginAttempt(ctx, attempt); err != nil {
		t.Fatalf("写入登录失败记录失败: %v", err)
	}
	if attempt.IP != "203.0.113.9" {
		t.Fatalf("IP 应被规范化，实际 %q", attempt.IP)
	}
	if attempt.UpdatedAt == 0 {
		t.Fatal("应自动写入更新时间")
	}

	loaded, err := store.GetLoginAttempt(ctx, "203.0.113.9")
	if err != nil {
		t.Fatalf("读取登录失败记录失败: %v", err)
	}
	if loaded.FailedCount != 3 || loaded.FirstFailedAt != 1700000000 {
		t.Fatalf("记录内容异常: %+v", loaded)
	}

	loaded.FailedCount = 5
	loaded.LockedUntil = 1700000900
	if err := store.SaveLoginAttempt(ctx, loaded); err != nil {
		t.Fatalf("更新登录失败记录失败: %v", err)
	}
	reloaded, err := store.GetLoginAttempt(ctx, "203.0.113.9")
	if err != nil {
		t.Fatalf("更新后读取失败: %v", err)
	}
	if reloaded.FailedCount != 5 || reloaded.LockedUntil != 1700000900 {
		t.Fatalf("锁定状态未落盘: %+v", reloaded)
	}

	if err := store.SaveLoginAttempt(ctx, nil); err == nil {
		t.Fatal("空记录应被拒绝")
	}
	if err := store.SaveLoginAttempt(ctx, &LoginAttempt{}); err == nil {
		t.Fatal("缺少 IP 应被拒绝")
	}

	if err := store.DeleteLoginAttempt(ctx, "203.0.113.9"); err != nil {
		t.Fatalf("清除登录失败记录失败: %v", err)
	}
	if _, err := store.GetLoginAttempt(ctx, "203.0.113.9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("清除后期望 ErrNotFound，实际 %v", err)
	}

	if _, err := store.PurgeLoginAttempts(ctx, 0); err == nil {
		t.Fatal("非法截止时间应被拒绝")
	}
	old := &LoginAttempt{IP: "198.51.100.1", FailedCount: 1}
	if err := store.SaveLoginAttempt(ctx, old); err != nil {
		t.Fatalf("写入记录失败: %v", err)
	}
	removed, err := store.PurgeLoginAttempts(ctx, time.Now().Unix()+60)
	if err != nil {
		t.Fatalf("清理登录失败记录失败: %v", err)
	}
	if removed != 1 {
		t.Fatalf("应清理 1 条记录，实际 %d", removed)
	}

	negative := &LoginAttempt{IP: "198.51.100.2", FailedCount: -5}
	if err := store.SaveLoginAttempt(ctx, negative); err != nil {
		t.Fatalf("写入负数记录失败: %v", err)
	}
	normalized, err := store.GetLoginAttempt(ctx, "198.51.100.2")
	if err != nil {
		t.Fatalf("读取记录失败: %v", err)
	}
	if normalized.FailedCount != 0 {
		t.Fatalf("负数失败次数应被纠正为 0，实际 %d", normalized.FailedCount)
	}
}
