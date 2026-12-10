package config

import (
	"encoding/base64"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func fakeEnv(values map[string]string) func(string) string {
	return func(key string) string {
		return values[key]
	}
}

func emptyEnv() func(string) string {
	return fakeEnv(nil)
}

func TestParseArgsDefaults(t *testing.T) {
	opts, err := ParseArgs(nil, emptyEnv())
	if err != nil {
		t.Fatalf("ParseArgs() 失败: %v", err)
	}
	if opts.Addr != DefaultAddr {
		t.Fatalf("默认监听地址期望 %q，实际 %q", DefaultAddr, opts.Addr)
	}
	if DefaultAddr != "127.0.0.1:18080" {
		t.Fatalf("默认监听地址必须为 127.0.0.1:18080，实际 %q", DefaultAddr)
	}
	if opts.DataDir != DefaultDataDir {
		t.Fatalf("默认数据目录期望 %q，实际 %q", DefaultDataDir, opts.DataDir)
	}
	if opts.DisableTurnstile || opts.CheckEnv {
		t.Fatal("默认不应开启 --disable-turnstile 或 --check-env")
	}
}

func TestParseArgsFlags(t *testing.T) {
	args := []string{
		"--addr", "0.0.0.0:9090",
		"--data-dir", filepath.Join("tmp", "keepalive-data"),
		"--disable-turnstile",
		"--check-env",
	}
	opts, err := ParseArgs(args, emptyEnv())
	if err != nil {
		t.Fatalf("ParseArgs() 失败: %v", err)
	}
	if opts.Addr != "0.0.0.0:9090" {
		t.Fatalf("--addr 未生效: %q", opts.Addr)
	}
	if opts.DataDir != filepath.Join("tmp", "keepalive-data") {
		t.Fatalf("--data-dir 未生效: %q", opts.DataDir)
	}
	if !opts.DisableTurnstile {
		t.Fatal("--disable-turnstile 未生效")
	}
	if !opts.CheckEnv {
		t.Fatal("--check-env 未生效")
	}
}

func TestParseArgsEnvAndFlagPriority(t *testing.T) {
	env := fakeEnv(map[string]string{
		EnvAddr:             "127.0.0.1:19999",
		EnvDataDir:          "/srv/keepalive",
		EnvDisableTurnstile: "1",
	})
	opts, err := ParseArgs(nil, env)
	if err != nil {
		t.Fatalf("ParseArgs() 失败: %v", err)
	}
	if opts.Addr != "127.0.0.1:19999" {
		t.Fatalf("环境变量 ADDR 未生效: %q", opts.Addr)
	}
	if opts.DataDir != "/srv/keepalive" {
		t.Fatalf("环境变量 DATA_DIR 未生效: %q", opts.DataDir)
	}
	if !opts.DisableTurnstile {
		t.Fatal("环境变量 DISABLE_TURNSTILE=1 未生效")
	}

	overridden, err := ParseArgs([]string{"--addr", "127.0.0.1:28080"}, env)
	if err != nil {
		t.Fatalf("ParseArgs() 失败: %v", err)
	}
	if overridden.Addr != "127.0.0.1:28080" {
		t.Fatalf("命令行参数应优先于环境变量，实际 %q", overridden.Addr)
	}

	for _, raw := range []string{"", "0", "false", "no"} {
		opts, err := ParseArgs(nil, fakeEnv(map[string]string{EnvDisableTurnstile: raw}))
		if err != nil {
			t.Fatalf("ParseArgs() 失败: %v", err)
		}
		if opts.DisableTurnstile {
			t.Fatalf("DISABLE_TURNSTILE=%q 不应视为开启", raw)
		}
	}
}

func TestParseArgsRejectsInvalidInput(t *testing.T) {
	cases := [][]string{
		{"--addr", "127.0.0.1"},       // 缺少端口
		{"--addr", "127.0.0.1:70000"}, // 端口越界
		{"--addr", "not-an-ip:18080"}, // 主机非法
		{"--addr", ""},                // 空地址
		{"--data-dir", ""},            // 空目录
		{"--not-exist-flag"},          // 未知参数
		{"extra-positional-argument"}, // 多余位置参数
	}
	for _, args := range cases {
		if _, err := ParseArgs(args, emptyEnv()); err == nil {
			t.Fatalf("参数 %v 应解析失败", args)
		}
	}
}

func TestParseArgsHelp(t *testing.T) {
	_, err := ParseArgs([]string{"-h"}, emptyEnv())
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h 期望返回 flag.ErrHelp，实际 %v", err)
	}
}

func TestValidateAddr(t *testing.T) {
	valid := []string{"127.0.0.1:18080", "0.0.0.0:80", "[::1]:18080", "localhost:8080", ":9000"}
	for _, addr := range valid {
		if err := ValidateAddr(addr); err != nil {
			t.Fatalf("地址 %q 应该合法，实际报错: %v", addr, err)
		}
	}
	invalid := []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:abc", "::1:18080"}
	for _, addr := range invalid {
		if err := ValidateAddr(addr); err == nil {
			t.Fatalf("地址 %q 应该非法", addr)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:18080": true,
		"localhost:18080": true,
		"[::1]:18080":     true,
		"0.0.0.0:18080":   false,
		":18080":          false,
		"[::]:18080":      false,
		"192.168.1.10:80": false,
		"invalid":         false,
	}
	for addr, want := range cases {
		if got := IsLoopbackAddr(addr); got != want {
			t.Fatalf("IsLoopbackAddr(%q) 期望 %v，实际 %v", addr, want, got)
		}
	}
}

func TestLoadGeneratesKeyFileAndDirs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	opts := &Options{Addr: DefaultAddr, DataDir: dir}

	cfg, err := Load(opts, emptyEnv())
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if cfg.DataDir != dir {
		t.Fatalf("数据目录期望 %q，实际 %q", dir, cfg.DataDir)
	}
	if len(cfg.MasterKey) != 32 {
		t.Fatalf("主密钥长度期望 32，实际 %d", len(cfg.MasterKey))
	}
	if cfg.MasterKeySource != MasterKeySourceGenerated {
		t.Fatalf("首次启动主密钥来源期望 %q，实际 %q", MasterKeySourceGenerated, cfg.MasterKeySource)
	}
	if cfg.MasterKeyFingerprint == "" {
		t.Fatal("主密钥指纹不应为空")
	}
	if cfg.InitialAdminPassword != "" {
		t.Fatal("未设置 INIT_ADMIN_PASSWORD 时不应有初始密码")
	}

	for _, sub := range []string{"", ScreenshotDirName, TempDirName} {
		info, statErr := os.Stat(filepath.Join(dir, sub))
		if statErr != nil {
			t.Fatalf("目录 %q 未创建: %v", sub, statErr)
		}
		if !info.IsDir() {
			t.Fatalf("路径 %q 不是目录", sub)
		}
	}

	keyPath := cfg.KeyFilePath()
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("主密钥文件未生成: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != KeyFilePerm {
			t.Fatalf("主密钥文件权限期望 %04o，实际 %04o", KeyFilePerm, perm)
		}
	}

	// 二次加载必须复用同一把主密钥，否则历史密文将全部无法解密。
	again, err := Load(opts, emptyEnv())
	if err != nil {
		t.Fatalf("二次 Load() 失败: %v", err)
	}
	if again.MasterKeySource != MasterKeySourceFile {
		t.Fatalf("二次启动主密钥来源期望 %q，实际 %q", MasterKeySourceFile, again.MasterKeySource)
	}
	if string(again.MasterKey) != string(cfg.MasterKey) {
		t.Fatal("二次启动读取到的主密钥与首次不一致")
	}
	if again.MasterKeyFingerprint != cfg.MasterKeyFingerprint {
		t.Fatal("二次启动主密钥指纹与首次不一致")
	}
}

func TestLoadMasterKeyFromEnv(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0xA0 + i)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)

	dir := t.TempDir()
	cfg, err := Load(&Options{Addr: DefaultAddr, DataDir: dir}, fakeEnv(map[string]string{
		EnvMasterKey:         encoded,
		EnvInitAdminPassword: "Init-Admin-Pass!",
	}))
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if cfg.MasterKeySource != MasterKeySourceEnv {
		t.Fatalf("主密钥来源期望 %q，实际 %q", MasterKeySourceEnv, cfg.MasterKeySource)
	}
	if string(cfg.MasterKey) != string(raw) {
		t.Fatal("环境变量主密钥解析结果不一致")
	}
	if cfg.MasterKeyPath != "" {
		t.Fatalf("主密钥来自环境变量时不应绑定文件路径，实际 %q", cfg.MasterKeyPath)
	}
	if cfg.InitialAdminPassword != "Init-Admin-Pass!" {
		t.Fatalf("INIT_ADMIN_PASSWORD 未加载: %q", cfg.InitialAdminPassword)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName)); !os.IsNotExist(err) {
		t.Fatal("主密钥来自环境变量时不应生成密钥文件")
	}
}

func TestLoadRejectsInvalidMasterKeyEnv(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(&Options{Addr: DefaultAddr, DataDir: dir}, fakeEnv(map[string]string{
		EnvMasterKey: "too-short",
	}))
	if err == nil {
		t.Fatal("过短的 MASTER_KEY 应被拒绝")
	}
}

func TestLoadRejectsCorruptedKeyFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, KeyFileName), []byte("garbage"), 0o600); err != nil {
		t.Fatalf("准备损坏密钥文件失败: %v", err)
	}
	if _, err := Load(&Options{Addr: DefaultAddr, DataDir: dir}, emptyEnv()); err == nil {
		t.Fatal("内容损坏的主密钥文件应报错")
	}
}

func TestLoadTightensLooseKeyFilePermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不适用 POSIX 权限位断言")
	}
	dir := t.TempDir()
	raw := make([]byte, 32)
	raw[0] = 7
	keyPath := filepath.Join(dir, KeyFileName)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(raw)), 0o644); err != nil {
		t.Fatalf("准备密钥文件失败: %v", err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("设置宽松权限失败: %v", err)
	}

	cfg, err := Load(&Options{Addr: DefaultAddr, DataDir: dir}, emptyEnv())
	if err != nil {
		t.Fatalf("Load() 失败: %v", err)
	}
	if len(cfg.Notices) == 0 {
		t.Fatal("修正密钥文件权限时应给出提示")
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("读取密钥文件失败: %v", err)
	}
	if perm := info.Mode().Perm(); perm != KeyFilePerm {
		t.Fatalf("权限应被收紧为 %04o，实际 %04o", KeyFilePerm, perm)
	}
}

func TestLoadRejectsSymlinkKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 下创建符号链接需要额外权限")
	}
	dir := t.TempDir()
	realPath := filepath.Join(t.TempDir(), "real.key")
	raw := make([]byte, 32)
	if err := os.WriteFile(realPath, []byte(base64.StdEncoding.EncodeToString(raw)), 0o600); err != nil {
		t.Fatalf("准备真实密钥文件失败: %v", err)
	}
	linkPath := filepath.Join(dir, KeyFileName)
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("当前环境无法创建符号链接: %v", err)
	}
	if _, err := Load(&Options{Addr: DefaultAddr, DataDir: dir}, emptyEnv()); err == nil {
		t.Fatal("主密钥路径为符号链接时应拒绝启动")
	}
}

func TestLoadRejectsNilOptions(t *testing.T) {
	if _, err := Load(nil, emptyEnv()); err == nil {
		t.Fatal("Options 为空时应报错")
	}
}

func TestLoadFromArgs(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadFromArgs([]string{"--data-dir", dir, "--check-env"}, emptyEnv())
	if err != nil {
		t.Fatalf("LoadFromArgs() 失败: %v", err)
	}
	if !cfg.CheckEnv {
		t.Fatal("--check-env 未传递到 Config")
	}
	if !cfg.IsLoopbackListen() {
		t.Fatal("默认监听地址应判定为回环地址")
	}
	if cfg.DBPath() != filepath.Join(dir, DBFileName) {
		t.Fatalf("DBPath() 结果异常: %q", cfg.DBPath())
	}
	if cipher, err := cfg.Cipher(); err != nil || cipher == nil {
		t.Fatalf("Cipher() 构造失败: %v", err)
	}
}

func TestBeijingTimeHelpers(t *testing.T) {
	utc := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := FormatTime(utc); got != "2026-01-02 11:04:05" {
		t.Fatalf("北京时间格式化期望 2026-01-02 11:04:05，实际 %q", got)
	}
	if got := FormatUnix(utc.Unix()); got != "2026-01-02 11:04:05" {
		t.Fatalf("FormatUnix 结果异常: %q", got)
	}
	if got := FormatUnix(0); got != "" {
		t.Fatalf("FormatUnix(0) 期望空串，实际 %q", got)
	}
	if _, offset := Now().Zone(); offset != BeijingOffsetSeconds {
		t.Fatalf("Now() 时区偏移期望 %d，实际 %d", BeijingOffsetSeconds, offset)
	}
	if Now().Location() != Beijing() {
		t.Fatal("Now() 应使用北京时间时区对象")
	}
}
