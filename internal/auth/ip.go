package auth

import (
	"net"
	"net/http"
	"strings"
)

// 本文件实现"可信代理头真实 IP 提取"（SPEC 3.1 与 AGENTS 安全红线 5）。
//
// 唯一可信场景：反代与程序运行在同一台机器上，TCP 直连来源必然是
// 127.0.0.1 / ::1。只有此时才允许采信 X-Forwarded-For / X-Real-IP；
// 公网直连一律以 RemoteAddr 为准，杜绝攻击者伪造请求头绕过登录限流。

// ForwardedHeaderNames 是会被信任的转发头名称（仅在直连来源为本机回环时生效）。
var ForwardedHeaderNames = []string{"X-Forwarded-For", "X-Real-IP"}

// ClientIP 返回本次请求的真实客户端 IP，用于登录限流与会话审计。
// 无法解析时返回空字符串，调用方应自行回落为 "unknown"。
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peer := DirectPeerIP(r)
	if peer == "" {
		return ""
	}
	if !isLoopbackIP(peer) {
		// 非本机直连：无条件忽略转发头，防止伪造绕过限流。
		return peer
	}
	if forwarded := leftmostValidIP(r.Header.Get("X-Forwarded-For")); forwarded != "" {
		return forwarded
	}
	if realIP := normalizeIP(r.Header.Get("X-Real-IP")); realIP != "" {
		return realIP
	}
	return peer
}

// DirectPeerIP 返回 TCP 直连来源 IP（不含端口，不做任何转发头解析）。
func DirectPeerIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	return normalizeIP(hostFromAddr(r.RemoteAddr))
}

// DirectPeerIsLoopback 判断 TCP 直连来源是否为 127.0.0.1 / ::1。
func DirectPeerIsLoopback(r *http.Request) bool {
	peer := DirectPeerIP(r)
	return peer != "" && isLoopbackIP(peer)
}

// HasForwardingHeaders 判断请求是否携带任一转发头（用于 SSH 隧道免检判定：
// 只有"直连本机且完全没有转发头"才认定为真实的本机访问）。
func HasForwardingHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, name := range ForwardedHeaderNames {
		if strings.TrimSpace(r.Header.Get(name)) != "" {
			return true
		}
	}
	if strings.TrimSpace(r.Header.Get("Forwarded")) != "" {
		return true
	}
	return false
}

// DirectLoopbackWithoutForwarding 判断请求是否为"本机直连且无任何转发头"，
// 即 SPEC 3.3 中 SSH 隧道场景的特征。
func DirectLoopbackWithoutForwarding(r *http.Request) bool {
	return DirectPeerIsLoopback(r) && !HasForwardingHeaders(r)
}

// hostFromAddr 从 "ip:port" / "[::1]:port" / 纯 IP 中取出主机部分。
func hostFromAddr(addr string) string {
	text := strings.TrimSpace(addr)
	if text == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(text); err == nil {
		return host
	}
	// 没有端口（或格式异常）时按纯地址处理，交由 normalizeIP 校验。
	return text
}

// normalizeIP 规范化 IP 文本：去空白、去方括号、去 IPv6 zone，非法时返回空串。
func normalizeIP(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	text = strings.TrimPrefix(text, "[")
	text = strings.TrimSuffix(text, "]")
	if zone := strings.Index(text, "%"); zone >= 0 {
		text = text[:zone]
	}
	ip := net.ParseIP(text)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// isLoopbackIP 判断规范化后的 IP 是否为回环地址。
func isLoopbackIP(ipText string) bool {
	ip := net.ParseIP(ipText)
	return ip != nil && ip.IsLoopback()
}

// leftmostValidIP 解析 X-Forwarded-For 链，返回最左侧的合法 IP。
// 非法片段（如攻击者塞入的垃圾文本）会被跳过。
func leftmostValidIP(header string) string {
	if strings.TrimSpace(header) == "" {
		return ""
	}
	for _, part := range strings.Split(header, ",") {
		if ip := normalizeIP(part); ip != "" {
			return ip
		}
	}
	return ""
}
