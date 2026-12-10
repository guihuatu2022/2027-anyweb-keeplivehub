package api

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"site-keepalive/internal/auth"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
	"site-keepalive/internal/scheduler"
)

// handleEnqueueTest 受理"立即测试"：异步入队并立即返回任务 ID，避免反代 504。
func (s *Server) handleEnqueueTest(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if s.deps.Scheduler == nil {
		writeError(w, http.StatusServiceUnavailable, "scheduler_unavailable", "调度器尚未就绪")
		return
	}
	accountID, err := accountIDFromRequest(r)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	task, err := s.deps.Scheduler.EnqueueTest(r.Context(), accountID)
	if err != nil {
		switch {
		case errors.Is(err, scheduler.ErrAlreadyQueued):
			writeError(w, http.StatusConflict, "already_queued", err.Error())
		case errors.Is(err, scheduler.ErrQueueFull):
			writeError(w, http.StatusTooManyRequests, "queue_full", err.Error())
		case errors.Is(err, scheduler.ErrClosed):
			writeError(w, http.StatusServiceUnavailable, "scheduler_closed", err.Error())
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "账号不存在")
		default:
			s.logger().Error("受理立即测试失败", "错误", err)
			writeError(w, http.StatusInternalServerError, "internal", "服务内部错误")
		}
		return
	}
	s.logger().Info("已受理立即测试任务",
		"账号ID", accountID,
		"任务ID", task.ID,
		"操作员", identity.Admin.Username,
	)
	writeJSON(w, http.StatusAccepted, task)
}

// handleTask 返回任务实时进度（前端短轮询）。
func (s *Server) handleTask(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if s.deps.Scheduler == nil {
		writeError(w, http.StatusServiceUnavailable, "scheduler_unavailable", "调度器尚未就绪")
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeBadRequest(w, "任务 ID 不能为空")
		return
	}
	view, ok := s.deps.Scheduler.Task(taskID)
	if !ok {
		writeError(w, http.StatusNotFound, "task_not_found", "任务不存在或已过期")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleSchedulerStatus 返回串行队列当前状态。
func (s *Server) handleSchedulerStatus(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if s.deps.Scheduler == nil {
		writeError(w, http.StatusServiceUnavailable, "scheduler_unavailable", "调度器尚未就绪")
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Scheduler.Status(r.Context()))
}

// captchaBalanceView 是打码平台余额视图。
type captchaBalanceView struct {
	Provider   string  `json:"provider"`
	Configured bool    `json:"configured"`
	Balance    float64 `json:"balance"`
	Currency   string  `json:"currency"`
	Threshold  float64 `json:"low_balance_threshold"`
	Low        bool    `json:"low_balance"`
	Error      string  `json:"error,omitempty"`
}

// handleCaptchaBalance 实时查询打码平台余额。
func (s *Server) handleCaptchaBalance(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if s.deps.Captcha == nil {
		writeError(w, http.StatusServiceUnavailable, "captcha_unavailable", "打码服务尚未就绪")
		return
	}
	ctx := r.Context()
	kind, configured, err := s.deps.Captcha.ProviderKindOf(ctx)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	threshold, err := s.deps.Captcha.LowBalanceThreshold(ctx)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	view := captchaBalanceView{
		Provider:   string(kind),
		Configured: configured,
		Currency:   "USD",
		Threshold:  threshold,
	}
	if !configured {
		writeJSON(w, http.StatusOK, view)
		return
	}
	balance, err := s.deps.Captcha.Balance(ctx)
	if err != nil {
		view.Error = err.Error()
		writeJSON(w, http.StatusOK, view)
		return
	}
	view.Balance = balance.Amount
	if balance.Currency != "" {
		view.Currency = balance.Currency
	}
	view.Low = balance.Amount < threshold
	writeJSON(w, http.StatusOK, view)
}

// handleSendTestEmail 发送一封 SMTP 配置测试邮件。
func (s *Server) handleSendTestEmail(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	if s.deps.Notify == nil {
		writeError(w, http.StatusServiceUnavailable, "notify_unavailable", "邮件服务尚未就绪")
		return
	}
	if err := s.deps.Notify.SendTest(r.Context()); err != nil {
		if errors.Is(err, notify.ErrNotConfigured) {
			writeError(w, http.StatusBadRequest, "smtp_not_configured", err.Error())
			return
		}
		s.logger().Error("发送测试邮件失败", "错误", err)
		writeError(w, http.StatusBadGateway, "smtp_send_failed", "发送测试邮件失败："+err.Error())
		return
	}
	s.logger().Info("已发送 SMTP 测试邮件", "操作员", identity.Admin.Username)
	writeJSON(w, http.StatusOK, map[string]any{"message": "测试邮件已发送，请检查收件箱"})
}

// overviewResponse 是总览面板数据。
type overviewResponse struct {
	EnabledAccounts int                      `json:"enabled_accounts"`
	TotalAccounts   int                      `json:"total_accounts"`
	SuccessRate     float64                  `json:"success_rate_30d"`
	Stats           db.SuccessStats          `json:"stats_30d"`
	Scheduler       scheduler.StatusSnapshot `json:"scheduler"`
	Captcha         *captchaBalanceView      `json:"captcha,omitempty"`
	Upcoming        []accountView            `json:"upcoming"`
	RecentLogs      []logSummaryView         `json:"recent_logs"`
}

// handleOverview 聚合总览面板所需的四张状态卡与最近简报。
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, identity *auth.Identity) {
	ctx := r.Context()
	now := s.now()

	accounts, err := s.deps.Store.ListAccounts(ctx)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	response := overviewResponse{
		TotalAccounts: len(accounts),
		Upcoming:      make([]accountView, 0, 5),
		RecentLogs:    make([]logSummaryView, 0, 5),
	}

	enabled := make([]*db.Account, 0, len(accounts))
	for _, account := range accounts {
		if account.Enabled {
			enabled = append(enabled, account)
		}
	}
	response.EnabledAccounts = len(enabled)

	stats, err := s.deps.Store.SuccessStatsSince(ctx, now.AddDate(0, 0, -30).Unix())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	response.Stats = stats
	response.SuccessRate = stats.Rate()

	sort.SliceStable(enabled, func(i, j int) bool {
		left := enabled[i].NextRunAt
		right := enabled[j].NextRunAt
		if left == 0 {
			return false
		}
		if right == 0 {
			return true
		}
		return left < right
	})
	for index, account := range enabled {
		if index >= 5 {
			break
		}
		response.Upcoming = append(response.Upcoming, newAccountView(account))
	}

	recent, err := s.deps.Store.RecentLogs(ctx, 5)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}
	for _, entry := range recent {
		response.RecentLogs = append(response.RecentLogs, newLogSummaryView(entry))
	}

	if s.deps.Scheduler != nil {
		response.Scheduler = s.deps.Scheduler.Status(ctx)
	} else {
		response.Scheduler = scheduler.StatusSnapshot{MaxConcurrency: 1}
	}

	if s.deps.Captcha != nil {
		view := s.captchaBalanceView(ctx)
		response.Captcha = &view
	}

	writeJSON(w, http.StatusOK, response)
}

// captchaBalanceView 汇总打码平台余额信息。
func (s *Server) captchaBalanceView(ctx context.Context) captchaBalanceView {
	kind, configured, err := s.deps.Captcha.ProviderKindOf(ctx)
	if err != nil {
		return captchaBalanceView{Configured: false, Error: err.Error()}
	}
	threshold, err := s.deps.Captcha.LowBalanceThreshold(ctx)
	if err != nil {
		threshold = 0
	}
	view := captchaBalanceView{
		Provider:   string(kind),
		Configured: configured,
		Currency:   "USD",
		Threshold:  threshold,
	}
	if !configured {
		return view
	}
	balance, err := s.deps.Captcha.Balance(ctx)
	if err != nil {
		view.Error = err.Error()
		return view
	}
	view.Balance = balance.Amount
	if balance.Currency != "" {
		view.Currency = balance.Currency
	}
	view.Low = balance.Amount < threshold
	return view
}
