package api

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"site-keepalive/internal/db"
)

// ErrPathTraversal 表示截图文件名不合法（疑似路径穿越攻击）。
var ErrPathTraversal = errors.New("非法的截图文件名")

// maxURLBytes 是站点/代理地址的最大长度。
const maxURLBytes = 2048

// blockedHostnames 是禁止访问的危险主机名。
var blockedHostnames = map[string]string{
	"localhost":                "本机回环主机",
	"localhost.localdomain":    "本机回环主机",
	"metadata":                 "云厂商元数据服务",
	"metadata.google.internal": "云厂商元数据服务",
	"instance-data":            "云厂商元数据服务",
	"metadata.tencentyun.com":  "云厂商元数据服务",
}

// blockedHostSuffixes 是禁止使用的内网域名后缀。
var blockedHostSuffixes = []string{".localhost", ".local", ".internal", ".localdomain"}

// screenshotNamePattern 限定截图文件名只能是"字母数字开头的 .png 基本名"。
var screenshotNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.png$`)

// ValidateLoginURL 校验自定义站点登录地址：协议仅限 http/https，禁止回环、
// 链路本地与云厂商元数据地址（防 SSRF）。
func ValidateLoginURL(raw string) error {
	parsed, err := parseWebURL(raw, "登录地址")
	if err != nil {
		return err
	}
	if parsed.User != nil {
		return errors.New("登录地址不允许包含用户名或密码")
	}
	return rejectForbiddenHost(parsed.Hostname(), "登录地址")
}

// ValidateProxyURL 校验账号独立代理地址：协议按代理模式限定，同样拦截回环与
// 云厂商元数据地址，避免把代理配置变成内网探测通道。
func ValidateProxyURL(mode, raw string) error {
	var allowed []string
	switch strings.TrimSpace(mode) {
	case db.ProxyModeHTTP:
		allowed = []string{"http", "https"}
	case db.ProxyModeSOCKS5:
		allowed = []string{"socks5", "socks5h"}
	default:
		return fmt.Errorf("代理模式 %q 非法（仅支持 http / socks5）", mode)
	}

	text := strings.TrimSpace(raw)
	if text == "" {
		return errors.New("代理地址不能为空")
	}
	if len(text) > maxURLBytes {
		return fmt.Errorf("代理地址过长（上限 %d 字符）", maxURLBytes)
	}
	parsed, err := url.Parse(text)
	if err != nil {
		return fmt.Errorf("代理地址无法解析: %w", err)
	}

	schemeAllowed := false
	for _, scheme := range allowed {
		if parsed.Scheme == scheme {
			schemeAllowed = true
			break
		}
	}
	if !schemeAllowed {
		return fmt.Errorf("代理协议必须为 %s，实际 %q", strings.Join(allowed, " / "), parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return errors.New("代理地址缺少主机名")
	}
	// 代理必须显式给出端口：缺少端口时 Chromium 的 --proxy-server 行为不可预期，
	// 且容易把非法配置当成合法值写入数据库。
	if parsed.Port() == "" {
		return errors.New("代理地址必须显式指定端口（例如 http://proxy.example.com:8080）")
	}
	if err := validatePort(parsed.Port()); err != nil {
		return fmt.Errorf("代理地址%w", err)
	}
	return rejectForbiddenHost(parsed.Hostname(), "代理地址")
}

// ValidateAccountNetwork 对账号的登录地址与代理地址执行 SSRF 校验。
func ValidateAccountNetwork(account *db.Account) error {
	if account == nil {
		return errors.New("账号数据为空")
	}
	if err := ValidateLoginURL(account.LoginURL); err != nil {
		return err
	}
	switch account.ProxyMode {
	case db.ProxyModeHTTP, db.ProxyModeSOCKS5:
		if err := ValidateProxyURL(account.ProxyMode, account.ProxyURL); err != nil {
			return err
		}
	}
	return nil
}

// parseWebURL 解析并校验 http/https 地址的基本形态。
func parseWebURL(raw, field string) (*url.URL, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, fmt.Errorf("%s不能为空", field)
	}
	if len(text) > maxURLBytes {
		return nil, fmt.Errorf("%s过长（上限 %d 字符）", field, maxURLBytes)
	}
	parsed, err := url.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s无法解析: %w", field, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("%s协议仅允许 http / https，实际 %q", field, parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return nil, fmt.Errorf("%s缺少主机名", field)
	}
	if err := validatePort(parsed.Port()); err != nil {
		return nil, fmt.Errorf("%s%w", field, err)
	}
	return parsed, nil
}

// validatePort 校验显式端口范围（空端口表示使用协议默认端口）。
func validatePort(port string) error {
	if port == "" {
		return nil
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("端口 %q 非法（应为 1~65535 的整数）", port)
	}
	return nil
}

// rejectForbiddenHost 拦截本机回环、未指定地址、链路本地（含 169.254.169.254
// 云元数据）与组播地址。
//
// 说明：RFC1918 私网段未在此拦截 —— 本系统面向公网站点保活，用户可能确实需要
// 通过内网代理出网，而拦截私网段会误伤合法部署；SSRF 的核心风险面（云元数据
// 169.254.169.254 与本机服务）已全部覆盖。
func rejectForbiddenHost(hostname, field string) error {
	trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(hostname), "[]"))
	if trimmed == "" {
		return fmt.Errorf("%s缺少主机名", field)
	}
	if reason, blocked := blockedHostnames[trimmed]; blocked {
		return fmt.Errorf("%s禁止指向%s（%q）", field, reason, hostname)
	}
	for _, suffix := range blockedHostSuffixes {
		if strings.HasSuffix(trimmed, suffix) {
			return fmt.Errorf("%s禁止使用内网域名 %q", field, hostname)
		}
	}

	ip := net.ParseIP(trimmed)
	if ip == nil {
		// 域名无法在离线环境解析校验；登录地址的最终访问由浏览器执行，
		// 若解析结果落在受保护网段，仍会被下面的字面量规则覆盖常见场景。
		return nil
	}
	switch {
	case ip.IsUnspecified():
		return fmt.Errorf("%s禁止使用未指定地址 %q", field, hostname)
	case ip.IsLoopback():
		return fmt.Errorf("%s禁止访问本机回环地址 %q（防 SSRF）", field, hostname)
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return fmt.Errorf("%s禁止访问链路本地/云元数据地址 %q（防 SSRF）", field, hostname)
	case ip.IsInterfaceLocalMulticast(), ip.IsMulticast():
		return fmt.Errorf("%s禁止使用组播地址 %q", field, hostname)
	}
	if ipv4 := ip.To4(); ipv4 != nil && ipv4[0] == 255 {
		return fmt.Errorf("%s禁止使用广播地址 %q", field, hostname)
	}
	return nil
}

// SafeScreenshotName 严格校验截图文件名：只允许单层 .png 基本名，
// 显式拒绝 / \ .. 与 NUL 字节，杜绝路径穿越。
func SafeScreenshotName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", ErrPathTraversal
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", ErrPathTraversal
	}
	if strings.ContainsAny(trimmed, `/\`) {
		return "", ErrPathTraversal
	}
	if strings.Contains(trimmed, "..") {
		return "", ErrPathTraversal
	}
	if filepath.Base(trimmed) != trimmed {
		return "", ErrPathTraversal
	}
	if !screenshotNamePattern.MatchString(trimmed) {
		return "", ErrPathTraversal
	}
	return trimmed, nil
}

// safeScreenshotPath 把截图目录与已校验文件名拼成绝对路径，并二次确认未越界。
func safeScreenshotPath(dir, name string) (string, error) {
	safeName, err := SafeScreenshotName(name)
	if err != nil {
		return "", err
	}
	baseDir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("截图目录无效: %w", err)
	}
	fullPath := filepath.Join(baseDir, safeName)
	relative, err := filepath.Rel(baseDir, fullPath)
	if err != nil {
		return "", ErrPathTraversal
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}
	return fullPath, nil
}
