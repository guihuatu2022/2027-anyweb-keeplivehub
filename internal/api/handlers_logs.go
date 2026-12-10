package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/db"
)

const (
	// defaultLogPageSize 是执行日志列表默认分页大小。
	defaultLogPageSize = 20
	// maxLogPageSize 是执行日志列表最大分页大小。
	maxLogPageSize = 100
	// maxScreenshotBytes 是允许返回的截图文件大小上限。
	maxScreenshotBytes = 10 << 20
)

// handleListLogs 分页查询执行日志，支持按账号与"仅看失败"过滤。
func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	ctx := r.Context()
	query := r.URL.Query()

	filter := db.LogFilter{}
	if raw := strings.TrimSpace(query.Get("account_id")); raw != "" {
		accountID, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || accountID <= 0 {
			writeBadRequest(w, fmt.Sprintf("account_id %q 非法", raw))
			return
		}
		filter.AccountID = accountID
	}
	switch strings.ToLower(strings.TrimSpace(query.Get("only_failed"))) {
	case "1", "true", "yes":
		filter.OnlyFailed = true
	}

	page := parsePositiveInt(query.Get("page"), 1)
	pageSize := parsePositiveInt(query.Get("page_size"), defaultLogPageSize)
	if pageSize > maxLogPageSize {
		pageSize = maxLogPageSize
	}
	filter.Limit = pageSize
	filter.Offset = (page - 1) * pageSize

	entries, err := s.deps.Store.ListLogs(ctx, filter)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	total, err := s.deps.Store.CountLogs(ctx, filter)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	items := make([]logSummaryView, 0, len(entries))
	for _, entry := range entries {
		items = append(items, newLogSummaryView(entry))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// handleGetLog 返回单条执行日志详情（含步骤轨迹与访问页面清单）。
func (s *Server) handleGetLog(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := logIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	entry, err := s.deps.Store.GetLog(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, newLogDetailView(entry))
}

// handleScreenshot 通过鉴权接口返回失败截图二进制流。
//
// 安全要点（AGENTS 安全红线 2、9）：
//   - 必须携带 Bearer 令牌，绝不暴露无鉴权静态目录；
//   - 文件名严格白名单校验，拒绝路径穿越；
//   - 响应带 nosniff、no-store，前端需转 Blob URL 渲染。
func (s *Server) handleScreenshot(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	id, err := logIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	entry, err := s.deps.Store.GetLog(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	if strings.TrimSpace(entry.ScreenshotPath) == "" {
		writeError(w, http.StatusNotFound, "no_screenshot", "该执行记录没有失败截图")
		return
	}

	safeName, err := SafeScreenshotName(entry.ScreenshotPath)
	if err != nil {
		s.logger().Warn("检测到可疑的截图文件名，已拒绝访问",
			"日志ID", id,
			"文件名", entry.ScreenshotPath,
			"操作员", identity.Admin.Username,
		)
		writeError(w, http.StatusBadRequest, "invalid_screenshot_name", "截图文件名非法")
		return
	}
	fullPath, err := safeScreenshotPath(s.deps.ScreenshotsDir, safeName)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_screenshot_name", "截图文件名非法")
		return
	}

	file, err := os.Open(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "no_screenshot", "截图文件不存在或已被清理")
			return
		}
		s.logger().Error("打开截图文件失败", "错误", err, "日志ID", id)
		writeError(w, http.StatusInternalServerError, "internal", "读取截图失败")
		return
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.IsDir() {
		s.logger().Error("读取截图文件信息失败", "错误", err, "日志ID", id)
		writeError(w, http.StatusInternalServerError, "internal", "读取截图失败")
		return
	}
	if info.Size() > maxScreenshotBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "screenshot_too_large", "截图文件过大")
		return
	}

	head := make([]byte, 512)
	read, readErr := io.ReadFull(file, head)
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) && !errors.Is(readErr, io.EOF) {
		s.logger().Error("读取截图文件头失败", "错误", readErr, "日志ID", id)
		writeError(w, http.StatusInternalServerError, "internal", "读取截图失败")
		return
	}
	contentType := http.DetectContentType(head[:read])
	if !strings.HasPrefix(contentType, "image/") {
		s.logger().Warn("截图文件内容不是图片，已拒绝返回", "日志ID", id, "类型", contentType)
		writeError(w, http.StatusUnsupportedMediaType, "invalid_screenshot", "截图文件格式非法")
		return
	}

	header := w.Header()
	header.Set("Content-Type", contentType)
	header.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	header.Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", safeName))
	header.Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(head[:read]); err != nil {
		return
	}
	_, _ = io.Copy(w, file)
}

// handleNotFound 对未注册路径返回统一 JSON 404。
func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "接口不存在")
}

// logIDFromRequest 从路径参数解析日志 ID。
func logIDFromRequest(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.PathValue("id"))
	logID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || logID <= 0 {
		return 0, fmt.Errorf("日志 ID %q 非法", raw)
	}
	return logID, nil
}

// parsePositiveInt 解析正整数查询参数，非法或缺失时返回 fallback。
func parsePositiveInt(raw string, fallback int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	value, err := strconv.Atoi(trimmed)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}
