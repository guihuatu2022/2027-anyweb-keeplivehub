// Package config 负责启动参数与环境变量的解析、数据目录布局以及 AES-256 主密钥的加载。
//
// 依据 SPEC.md 2 与 AGENTS.md 安全红线 1 / 4：
//   - 默认监听 127.0.0.1:18080，绝不默认暴露到 0.0.0.0；
//   - 支持 --addr / --data-dir / --disable-turnstile / --check-env 四个命令行参数；
//   - 数据目录（含 screenshots / tmp 子目录）在本包内自动创建，权限 0700；
//   - 主密钥优先读取环境变量 MASTER_KEY，未配置时自动在数据目录生成权限 0600
//     的本地密钥文件，并支持从既有文件稳定复读。
package config

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"site-keepalive/internal/crypto"
)

const (
	// DefaultAddr 是默认监听地址，只绑定本机回环，符合"默认仅监听本机"红线。
	DefaultAddr = "127.0.0.1:18080"

	// DefaultDataDir 是默认数据目录（相对当前工作目录）。
	DefaultDataDir = "data"

	// KeyFileName 是主密钥文件名，位于数据目录内。
	KeyFileName = "master.key"

	// DBFileName 是 SQLite 数据库文件名，位于数据目录内。
	DBFileName = "keepalive.db"

	// ScreenshotDirName 是失败截图目录名，位于数据目录内。
	ScreenshotDirName = "screenshots"

	// TempDirName 是浏览器临时用户目录的父目录名，位于数据目录内。
	TempDirName = "tmp"

	// DataDirPerm 是数据目录权限：仅属主可读写执行。
	DataDirPerm = 0o700

	// KeyFilePerm 是主密钥文件权限：仅属主可读写。
	KeyFilePerm = 0o600

	// EnvMasterKey 是主密钥环境变量名。
	EnvMasterKey = "MASTER_KEY"

	// EnvDisableTurnstile 是 Turnstile 急救开关环境变量名。
	EnvDisableTurnstile = "DISABLE_TURNSTILE"

	// EnvInitAdminPassword 是首次启动指定初始管理员密码的环境变量名。
	EnvInitAdminPassword = "INIT_ADMIN_PASSWORD"

	// EnvAddr 是监听地址的环境变量名（优先级低于 --addr 参数）。
	EnvAddr = "ADDR"

	// EnvDataDir 是数据目录的环境变量名（优先级低于 --data-dir 参数）。
	EnvDataDir = "DATA_DIR"

	// EnvChromePath 是宿主机 Chromium/Chrome 可执行文件路径的环境变量名。
	EnvChromePath = "CHROME_PATH"
)

// MasterKeySource 表示主密钥的来源，用于启动日志与 --check-env 自检输出。
type MasterKeySource string

const (
	// MasterKeySourceEnv 表示主密钥来自环境变量 MASTER_KEY。
	MasterKeySourceEnv MasterKeySource = "env"
	// MasterKeySourceFile 表示主密钥来自数据目录内的 0600 权限密钥文件。
	MasterKeySourceFile MasterKeySource = "file"
	// MasterKeySourceGenerated 表示本次启动自动生成了新的本地密钥文件。
	MasterKeySourceGenerated MasterKeySource = "generated"
)

// Options 是命令行参数解析结果（尚未创建目录、尚未加载主密钥）。
type Options struct {
	Addr             string
	DataDir          string
	DisableTurnstile bool
	CheckEnv         bool
}

// Config 是程序运行期生效的完整配置。
type Config struct {
	// Addr 是 HTTP 监听地址，默认 127.0.0.1:18080。
	Addr string
	// DataDir 是数据目录绝对路径。
	DataDir string
	// DisableTurnstile 为 true 时强制跳过后台登录的 Turnstile 校验（急救开关）。
	DisableTurnstile bool
	// CheckEnv 为 true 时仅执行环境自检后退出。
	CheckEnv bool
	// MasterKey 是 32 字节 AES-256 主密钥，绝不落盘到数据库、绝不写日志。
	MasterKey []byte
	// MasterKeySource 是主密钥来源。
	MasterKeySource MasterKeySource
	// MasterKeyPath 是主密钥文件路径；当主密钥来自环境变量时为空。
	MasterKeyPath string
	// MasterKeyFingerprint 是主密钥短指纹，用于自检时确认"用的是哪把钥匙"。
	MasterKeyFingerprint string
	// InitialAdminPassword 是首次启动时通过环境变量指定的初始管理员密码，
	// 仅在数据库无管理员时使用一次，绝不写入日志与数据库。
	InitialAdminPassword string
	// Notices 记录加载过程中值得提示用户但不致命的情况（如修正了密钥文件权限）。
	Notices []string
}

// ParseArgs 解析命令行参数，并按"命令行 > 环境变量 > 内置默认值"的优先级合并。
// getenv 传 nil 时使用 os.Getenv，便于单元测试注入。
func ParseArgs(args []string, getenv func(string) string) (*Options, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	opts := &Options{
		Addr:             strings.TrimSpace(getenv(EnvAddr)),
		DataDir:          strings.TrimSpace(getenv(EnvDataDir)),
		DisableTurnstile: envTruthy(getenv(EnvDisableTurnstile)),
	}
	if opts.Addr == "" {
		opts.Addr = DefaultAddr
	}
	if opts.DataDir == "" {
		opts.DataDir = DefaultDataDir
	}

	flags := flag.NewFlagSet("keepalive", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.Addr, "addr", opts.Addr, "HTTP 监听地址，默认 127.0.0.1:18080")
	flags.StringVar(&opts.DataDir, "data-dir", opts.DataDir, "数据目录，存放 SQLite 数据库、主密钥与失败截图")
	flags.BoolVar(&opts.DisableTurnstile, "disable-turnstile", opts.DisableTurnstile, "急救开关：临时跳过后台登录的 Cloudflare Turnstile 校验")
	flags.BoolVar(&opts.CheckEnv, "check-env", false, "执行运行环境自检并退出")

	if err := flags.Parse(args); err != nil {
		return nil, fmt.Errorf("config: 解析命令行参数失败: %w", err)
	}
	if flags.NArg() > 0 {
		return nil, fmt.Errorf("config: 存在无法识别的多余参数: %s", strings.Join(flags.Args(), " "))
	}

	opts.Addr = strings.TrimSpace(opts.Addr)
	opts.DataDir = strings.TrimSpace(opts.DataDir)
	if opts.Addr == "" {
		return nil, errors.New("config: --addr 不能为空")
	}
	if opts.DataDir == "" {
		return nil, errors.New("config: --data-dir 不能为空")
	}
	if err := ValidateAddr(opts.Addr); err != nil {
		return nil, err
	}
	return opts, nil
}

// Load 在 ParseArgs 的结果之上创建数据目录并加载主密钥。
func Load(opts *Options, getenv func(string) string) (*Config, error) {
	if opts == nil {
		return nil, errors.New("config: 配置选项为空")
	}
	if getenv == nil {
		getenv = os.Getenv
	}

	absDataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, fmt.Errorf("config: 解析数据目录 %q 失败: %w", opts.DataDir, err)
	}
	absDataDir = filepath.Clean(absDataDir)

	cfg := &Config{
		Addr:             opts.Addr,
		DataDir:          absDataDir,
		DisableTurnstile: opts.DisableTurnstile,
		CheckEnv:         opts.CheckEnv,
	}
	if err := EnsureDirs(absDataDir); err != nil {
		return nil, err
	}

	key, source, keyPath, notices, err := resolveMasterKey(absDataDir, getenv)
	if err != nil {
		return nil, err
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("config: 主密钥无效: %w", err)
	}

	cfg.MasterKey = key
	cfg.MasterKeySource = source
	cfg.MasterKeyPath = keyPath
	cfg.MasterKeyFingerprint = cipher.Fingerprint()
	cfg.Notices = notices
	cfg.InitialAdminPassword = strings.TrimSpace(getenv(EnvInitAdminPassword))
	return cfg, nil
}

// LoadFromArgs 是 ParseArgs + Load 的便捷组合。
func LoadFromArgs(args []string, getenv func(string) string) (*Config, error) {
	opts, err := ParseArgs(args, getenv)
	if err != nil {
		return nil, err
	}
	return Load(opts, getenv)
}

// EnsureDirs 创建数据目录及截图、浏览器临时目录，权限统一 0700。
func EnsureDirs(dataDir string) error {
	dirs := []string{
		dataDir,
		filepath.Join(dataDir, ScreenshotDirName),
		filepath.Join(dataDir, TempDirName),
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, DataDirPerm); err != nil {
			return fmt.Errorf("config: 创建目录 %q 失败（请检查磁盘空间与目录权限）: %w", dir, err)
		}
	}
	return nil
}

// DBPath 返回 SQLite 数据库文件绝对路径。
func (c *Config) DBPath() string {
	return filepath.Join(c.DataDir, DBFileName)
}

// KeyFilePath 返回主密钥文件绝对路径。
func (c *Config) KeyFilePath() string {
	return filepath.Join(c.DataDir, KeyFileName)
}

// ScreenshotDir 返回失败截图目录绝对路径。
func (c *Config) ScreenshotDir() string {
	return filepath.Join(c.DataDir, ScreenshotDirName)
}

// TempDir 返回浏览器临时用户目录的父目录绝对路径。
func (c *Config) TempDir() string {
	return filepath.Join(c.DataDir, TempDirName)
}

// Cipher 用当前主密钥构造加解密器（每次调用返回新的独立实例）。
func (c *Config) Cipher() (*crypto.Cipher, error) {
	return crypto.NewCipher(c.MasterKey)
}

// IsLoopbackListen 报告监听地址是否只绑定本机回环地址。
// 返回 false 时调用方应打印醒目警告：管理后台已暴露到非回环网卡。
func (c *Config) IsLoopbackListen() bool {
	return IsLoopbackAddr(c.Addr)
}

// ValidateAddr 校验 host:port 形式与端口范围。
func ValidateAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: 监听地址 %q 非法（应为 host:port 形式，例如 127.0.0.1:18080）: %w", addr, err)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("config: 监听端口 %q 非法（应为 1~65535 的整数）", port)
	}
	if host == "" || host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip == nil {
		return fmt.Errorf("config: 监听主机 %q 非法（应为 IP 地址或 localhost）", host)
	}
	return nil
}

// IsLoopbackAddr 判断监听地址是否仅绑定本机回环。
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	switch host {
	case "localhost":
		return true
	case "", "0.0.0.0", "::":
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// envTruthy 解析形如 1/true/yes/on 的布尔环境变量（大小写不敏感）。
func envTruthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on", "y":
		return true
	default:
		return false
	}
}

// resolveMasterKey 依次尝试：环境变量 MASTER_KEY → 数据目录密钥文件 → 自动生成密钥文件。
func resolveMasterKey(dataDir string, getenv func(string) string) ([]byte, MasterKeySource, string, []string, error) {
	if raw := strings.TrimSpace(getenv(EnvMasterKey)); raw != "" {
		key, err := crypto.ParseKey(raw)
		if err != nil {
			return nil, "", "", nil, fmt.Errorf("config: 环境变量 %s 无效: %w", EnvMasterKey, err)
		}
		return key, MasterKeySourceEnv, "", nil, nil
	}

	keyPath := filepath.Join(dataDir, KeyFileName)
	info, statErr := os.Lstat(keyPath)
	switch {
	case statErr == nil:
		key, notices, err := readMasterKeyFile(keyPath, info)
		if err != nil {
			return nil, "", keyPath, nil, err
		}
		return key, MasterKeySourceFile, keyPath, notices, nil

	case errors.Is(statErr, fs.ErrNotExist):
		key, err := crypto.GenerateKey()
		if err != nil {
			return nil, "", keyPath, nil, err
		}
		file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, KeyFilePerm)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				// 并发启动竞争：另一个进程已生成密钥文件，改为读取既有文件。
				existingInfo, lerr := os.Lstat(keyPath)
				if lerr != nil {
					return nil, "", keyPath, nil, fmt.Errorf("config: 读取主密钥文件 %q 失败: %w", keyPath, lerr)
				}
				existingKey, notices, rerr := readMasterKeyFile(keyPath, existingInfo)
				if rerr != nil {
					return nil, "", keyPath, nil, rerr
				}
				return existingKey, MasterKeySourceFile, keyPath, notices, nil
			}
			return nil, "", keyPath, nil, fmt.Errorf("config: 创建主密钥文件 %q 失败: %w", keyPath, err)
		}
		encoded := base64.StdEncoding.EncodeToString(key) + "\n"
		if _, werr := file.WriteString(encoded); werr != nil {
			file.Close()
			return nil, "", keyPath, nil, fmt.Errorf("config: 写入主密钥文件 %q 失败: %w", keyPath, werr)
		}
		if serr := file.Sync(); serr != nil {
			file.Close()
			return nil, "", keyPath, nil, fmt.Errorf("config: 落盘主密钥文件 %q 失败: %w", keyPath, serr)
		}
		if cerr := file.Close(); cerr != nil {
			return nil, "", keyPath, nil, fmt.Errorf("config: 关闭主密钥文件 %q 失败: %w", keyPath, cerr)
		}
		// 即使 umask 放宽，也强制收紧到 0600。
		if cerr := os.Chmod(keyPath, KeyFilePerm); cerr != nil {
			return nil, "", keyPath, nil, fmt.Errorf("config: 设置主密钥文件权限失败: %w", cerr)
		}
		return key, MasterKeySourceGenerated, keyPath, nil, nil

	default:
		return nil, "", keyPath, nil, fmt.Errorf("config: 读取主密钥文件 %q 状态失败: %w", keyPath, statErr)
	}
}

// readMasterKeyFile 读取并校验既有主密钥文件，必要时收紧权限。
func readMasterKeyFile(keyPath string, info fs.FileInfo) ([]byte, []string, error) {
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("config: 主密钥路径 %q 不是普通文件（疑似软链接或目录），拒绝使用", keyPath)
	}
	var notices []string
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		if err := os.Chmod(keyPath, KeyFilePerm); err != nil {
			notices = append(notices, fmt.Sprintf("主密钥文件 %s 权限为 %04o 且无法自动收紧为 0600: %v", keyPath, perm, err))
		} else {
			notices = append(notices, fmt.Sprintf("主密钥文件 %s 权限曾为 %04o，已自动收紧为 0600", keyPath, perm))
		}
	}

	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("config: 读取主密钥文件 %q 失败: %w", keyPath, err)
	}
	key, err := crypto.ParseKey(string(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("config: 主密钥文件 %q 内容无效: %w", keyPath, err)
	}
	return key, notices, nil
}
