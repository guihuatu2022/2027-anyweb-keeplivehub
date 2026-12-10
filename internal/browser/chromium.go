package browser

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ChromiumCandidates 是常见 Linux 发行版与官方安装包提供的 Chromium/Chrome 路径。
var ChromiumCandidates = []string{
	"/usr/bin/chromium",
	"/usr/bin/chromium-browser",
	"/usr/bin/google-chrome",
	"/usr/bin/google-chrome-stable",
	"/snap/bin/chromium",
	"/usr/local/bin/chromium",
	"/opt/google/chrome/chrome",
	"/opt/chromium/chrome",
}

// ChromiumCommandNames 是 PATH 中可能存在的浏览器命令名。
var ChromiumCommandNames = []string{
	"chromium",
	"chromium-browser",
	"google-chrome",
	"google-chrome-stable",
	"chrome",
}

// ChromePathEnv 是显式指定浏览器路径的环境变量名。
const ChromePathEnv = "CHROME_PATH"

// DetectChromium 探测宿主机可用的 Chromium/Chrome 可执行文件。
// 优先级：explicitPath 参数 → 环境变量 CHROME_PATH → PATH 命令 → 标准安装路径。
func DetectChromium(explicitPath string) (string, error) {
	if candidate := strings.TrimSpace(explicitPath); candidate != "" {
		if !IsExecutableFile(candidate) {
			return "", errors.New("指定的 Chromium 路径不存在或不可执行: " + candidate)
		}
		return candidate, nil
	}
	if candidate := strings.TrimSpace(os.Getenv(ChromePathEnv)); candidate != "" {
		if !IsExecutableFile(candidate) {
			return "", errors.New("环境变量 " + ChromePathEnv + " 指向的文件不可执行: " + candidate)
		}
		return candidate, nil
	}
	for _, name := range ChromiumCommandNames {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	for _, candidate := range ChromiumCandidates {
		if IsExecutableFile(candidate) {
			return candidate, nil
		}
	}
	return "", ErrChromiumNotFound
}

// ChromiumVersion 通过 --version 获取浏览器版本号。
func ChromiumVersion(path string) string {
	output, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "无法获取版本号: " + err.Error()
	}
	version := strings.TrimSpace(string(output))
	if index := strings.IndexByte(version, '\n'); index >= 0 {
		version = strings.TrimSpace(version[:index])
	}
	return version
}

// Windows 可执行文件扩展名（Go 的 os.Stat 在 Windows 上不会给出 Unix 的执行位）。
var windowsExecutableExtensions = map[string]struct{}{
	".exe": {},
	".bat": {},
	".cmd": {},
	".com": {},
}

// IsExecutableFile 判断路径是否为可执行普通文件。
//
// Windows 无 Unix 执行位语义，改按可执行扩展名判定；其它平台要求至少一个执行位，
// 避免把普通文件误判为浏览器可执行文件。
func IsExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		_, ok := windowsExecutableExtensions[strings.ToLower(filepath.Ext(path))]
		return ok
	}
	return info.Mode().Perm()&0o111 != 0
}

// ResolveTempRoot 确保浏览器临时目录存在并返回绝对路径。
func ResolveTempRoot(root string) (string, error) {
	trimmed := strings.TrimSpace(root)
	if trimmed == "" {
		return "", errors.New("browser: 未配置浏览器临时目录")
	}
	absolute, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absolute, 0o700); err != nil {
		return "", err
	}
	return absolute, nil
}
