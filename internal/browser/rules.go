package browser

import (
	"net/url"
	"strings"
)

// DangerousKeywords 是只读浏览阶段必须硬屏蔽的危险关键词
// （AGENTS 安全红线 7：文本、ID、class、aria-label 命中即屏蔽）。
var DangerousKeywords = []string{
	"delete", "remove", "reset", "suspend", "cancel", "stop", "restart", "edit", "save",
	"create", "add", "logout", "log out", "sign out", "signout", "unsubscribe",
	"deactivate", "terminate", "revoke", "disable", "upgrade", "purchase", "submit",
	"删除", "注销", "重置", "停用", "取消", "编辑", "保存", "新建", "删除账号",
	"退出登录", "退出", "提交", "升级", "购买", "禁用", "解绑",
}

// ContainsDangerousKeyword 判断给定文本集合是否命中危险关键词。
// 命中时返回命中的关键词，便于日志与截图排查。
func ContainsDangerousKeyword(values ...string) (string, bool) {
	for _, value := range values {
		if value == "" {
			continue
		}
		lowered := strings.ToLower(value)
		for _, keyword := range DangerousKeywords {
			if strings.Contains(lowered, strings.ToLower(keyword)) {
				return keyword, true
			}
		}
	}
	return "", false
}

// NormalizeWhitelistEntry 规范化只读白名单条目：去掉协议头、末尾斜杠并转小写。
func NormalizeWhitelistEntry(entry string) string {
	trimmed := strings.ToLower(strings.TrimSpace(entry))
	trimmed = strings.TrimPrefix(trimmed, "https://")
	trimmed = strings.TrimPrefix(trimmed, "http://")
	trimmed = strings.TrimSuffix(trimmed, "/")
	return trimmed
}

// MatchReadonlyWhitelist 判断 URL 是否命中只读白名单。
// 白名单为空时返回 false —— 未配置白名单的账号绝不点击任何链接。
func MatchReadonlyWhitelist(rawURL string, whitelist []string) bool {
	if len(whitelist) == 0 {
		return false
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return false
	}
	target := strings.ToLower(parsed.Host + parsed.Path)
	if parsed.RawQuery != "" {
		target += "?" + parsed.RawQuery
	}
	target = strings.TrimSuffix(target, "/")

	for _, entry := range whitelist {
		normalized := NormalizeWhitelistEntry(entry)
		if normalized == "" {
			continue
		}
		if strings.Contains(target, normalized) {
			return true
		}
	}
	return false
}

// BrowseRequestAllowed 判断只读浏览阶段的网络请求是否放行。
//
// 规则（SPEC 4.3 红线 3）：
//   - GET / HEAD / OPTIONS 等只读方法放行；
//   - DELETE / PUT / PATCH 等写方法一律阻断；
//   - POST 仅当目标 URL 命中只读白名单时放行，其余一律阻断；
//   - 非 HTTP(S) 协议（data: / blob: / chrome-extension:）放行，避免破坏页面渲染。
func BrowseRequestAllowed(method, rawURL string, whitelist []string) (bool, string) {
	normalizedMethod := strings.ToUpper(strings.TrimSpace(method))
	trimmedURL := strings.TrimSpace(rawURL)

	loweredURL := strings.ToLower(trimmedURL)
	if !strings.HasPrefix(loweredURL, "http://") && !strings.HasPrefix(loweredURL, "https://") {
		return true, "非网络协议请求放行"
	}

	switch normalizedMethod {
	case "GET", "HEAD", "OPTIONS":
		return true, "只读方法放行"
	case "POST":
		if MatchReadonlyWhitelist(trimmedURL, whitelist) {
			return true, "命中只读白名单的 POST 放行"
		}
		return false, "非白名单 POST 已阻断"
	case "DELETE", "PUT", "PATCH":
		return false, normalizedMethod + " 写请求已阻断"
	case "":
		return true, "缺失方法按只读处理"
	default:
		return false, "未知方法 " + normalizedMethod + " 已阻断"
	}
}

// ChooseBrowseSeconds 在账号配置区间内随机选择本次浏览时长。
// 区间会被收敛到 10~3600 秒，且保证 min <= max。
func ChooseBrowseSeconds(minSeconds, maxSeconds int, intn func(int) int) int {
	minValue := minSeconds
	maxValue := maxSeconds
	if minValue < 10 {
		minValue = 10
	}
	if maxValue < minValue {
		maxValue = minValue
	}
	if maxValue > 3600 {
		maxValue = 3600
	}
	if minValue > 3600 {
		minValue = 3600
	}
	if maxValue <= minValue || intn == nil {
		return minValue
	}
	return minValue + intn(maxValue-minValue+1)
}
