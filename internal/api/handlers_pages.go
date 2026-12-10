package api

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	"site-keepalive/web"
)

// assetContentTypes 覆盖常见静态资源的 Content-Type，避免依赖系统 MIME 库差异。
var assetContentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".jpg":   "image/jpeg",
	".jpeg":  "image/jpeg",
	".ico":   "image/x-icon",
	".webp":  "image/webp",
	".woff":  "font/woff",
	".woff2": "font/woff2",
	".map":   "application/json; charset=utf-8",
}

// handleIndex 返回内置的管理后台单页入口，并按 Turnstile 状态设置严格 CSP。
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	page, err := web.IndexHTML()
	if err != nil {
		s.logger().Error("读取内嵌管理后台页面失败", "错误", err)
		writeError(w, http.StatusInternalServerError, "internal", "管理后台资源缺失，请重新编译程序")
		return
	}

	header := w.Header()
	header.Set("Content-Security-Policy", s.pageCSP(r))
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-cache")
	header.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page)
}

// pageCSP 计算后台页面 CSP：
// 后台已启用 Turnstile，或带 ?turnstile_setup=1 首次配置标记时，放行 Cloudflare 官方域名。
func (s *Server) pageCSP(r *http.Request) string {
	enabled := false
	if s.deps.Turnstile != nil {
		if settings, err := s.deps.Turnstile.Settings(r.Context()); err == nil {
			enabled = settings.Enabled
		}
	}
	setup := strings.TrimSpace(r.URL.Query().Get("turnstile_setup")) == "1"
	return CSPForPage(enabled || setup)
}

// handleAsset 返回内嵌的静态资源。
//
// 安全要点：路径先做 Clean 归一化并强制限定在 assets/ 目录下，
// 显式拒绝路径穿越（..、反斜杠）与绝对路径。
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("path")
	normalized := strings.ReplaceAll(raw, "\\", "/")
	clean := path.Clean(strings.TrimPrefix(normalized, "/"))
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		writeError(w, http.StatusNotFound, "not_found", "资源不存在")
		return
	}

	fullPath := path.Join("assets", clean)
	data, err := fs.ReadFile(web.FS(), fullPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "资源不存在")
		return
	}

	extension := strings.ToLower(path.Ext(fullPath))
	contentType := assetContentTypes[extension]
	if contentType == "" {
		contentType = mime.TypeByExtension(extension)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	header := w.Header()
	header.Set("Content-Type", contentType)
	header.Set("Cache-Control", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleRoot 是根路径兜底：GET / 返回后台页面，其余返回统一 JSON 404。
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "") {
		s.handleIndex(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "接口不存在")
}
