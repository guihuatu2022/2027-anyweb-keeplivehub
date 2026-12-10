package scheduler

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"site-keepalive/internal/browser"
	"site-keepalive/internal/config"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
)

// 默认参数。
const (
	// DefaultScanInterval 是周期扫描间隔。
	DefaultScanInterval = 20 * time.Second
	// DefaultQueueSize 是串行队列容量。
	DefaultQueueSize = 32
	// DefaultTaskRetention 是已完成任务在内存中的保留时长。
	DefaultTaskRetention = 30 * time.Minute
	// MaxScreenshotBytes 是邮件内嵌截图的大小上限。
	MaxScreenshotBytes = 8 << 20
)

// StatusSnapshot 是调度器整体状态。
type StatusSnapshot struct {
	Running         bool      `json:"running"`
	CurrentTask     *TaskView `json:"current_task,omitempty"`
	Queued          int       `json:"queued"`
	Completed       int       `json:"completed"`
	MaxConcurrency  int       `json:"max_concurrency"`
	LastRunAt       int64     `json:"last_run_at"`
	LastRunAtText   string    `json:"last_run_at_text"`
	NextRunAt       int64     `json:"next_run_at"`
	NextRunAtText   string    `json:"next_run_at_text"`
	ScanIntervalSec int       `json:"scan_interval_seconds"`
}

// Service 是严格单任务串行调度器。
type Service struct {
	options Options
	logger  Logger
	now     func() time.Time
	intn    func(int) int

	queue chan *Task

	mu             sync.Mutex
	tasks          map[string]*Task
	order          []string
	activeAccounts map[int64]string
	currentTaskID  string
	completed      int
	lastRunAt      int64
	started        bool
	baseCtx        context.Context

	stopped  chan struct{}
	stopOnce sync.Once
}

// New 构造调度器。
func New(options Options) (*Service, error) {
	if options.Store == nil {
		return nil, errors.New("scheduler: 缺少数据层")
	}
	if options.Runner == nil {
		return nil, errors.New("scheduler: 缺少浏览器执行器")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	intn := options.Intn
	if intn == nil {
		rng := mathrand.New(mathrand.NewSource(time.Now().UnixNano()))
		intn = rng.Intn
	}
	if options.ScanInterval <= 0 {
		options.ScanInterval = DefaultScanInterval
	}
	if options.QueueSize <= 0 {
		options.QueueSize = DefaultQueueSize
	}
	if options.TaskRetention <= 0 {
		options.TaskRetention = DefaultTaskRetention
	}
	return &Service{
		options:        options,
		logger:         logger,
		now:            clock,
		intn:           intn,
		queue:          make(chan *Task, options.QueueSize),
		tasks:          make(map[string]*Task),
		activeAccounts: make(map[int64]string),
		stopped:        make(chan struct{}),
	}, nil
}

// Start 启动串行工作协程与周期扫描协程。
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.baseCtx = ctx
	s.mu.Unlock()

	go s.worker()
	go s.scanLoop(ctx)

	s.logger.Info("串行调度器已启动",
		"最大并发", 1,
		"队列容量", s.options.QueueSize,
		"扫描间隔", s.options.ScanInterval.String(),
	)
}

// Stop 停止调度器（幂等）。
func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
	})
}

// worker 是唯一的执行协程，保证同一时刻最多只运行 1 个浏览器。
func (s *Service) worker() {
	for {
		select {
		case <-s.stopped:
			return
		case task := <-s.queue:
			s.runTask(task)
		}
	}
}

// scanLoop 周期性扫描到期账号。
func (s *Service) scanLoop(ctx context.Context) {
	ticker := time.NewTicker(s.options.ScanInterval)
	defer ticker.Stop()

	if count, err := s.ScanDue(ctx); err != nil {
		s.logger.Warn("首次扫描到期账号失败", "错误", err)
	} else if count > 0 {
		s.logger.Info("已入队到期账号", "数量", count)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopped:
			return
		case <-ticker.C:
			if count, err := s.ScanDue(ctx); err != nil {
				s.logger.Warn("扫描到期账号失败", "错误", err)
			} else if count > 0 {
				s.logger.Info("已入队到期账号", "数量", count)
			}
			s.pruneTasks()
		}
	}
}

// ScanDue 扫描到期账号并入队，返回本次入队数量。
func (s *Service) ScanDue(ctx context.Context) (int, error) {
	accounts, err := s.options.Store.DueAccounts(ctx, s.now().Unix(), 20)
	if err != nil {
		return 0, err
	}
	enqueued := 0
	for _, account := range accounts {
		task, enqueueErr := s.enqueue(account.ID, account.Name, db.TriggerSchedule)
		if enqueueErr != nil {
			if errors.Is(enqueueErr, ErrAlreadyQueued) {
				continue
			}
			s.logger.Warn("账号入队失败", "账号", account.Name, "错误", enqueueErr)
			continue
		}
		s.logger.Info("账号已加入保活队列", "账号", account.Name, "任务ID", task.Snapshot().ID)
		enqueued++
	}
	return enqueued, nil
}

// EnqueueTest 受理"立即测试"请求，异步入队并立即返回任务视图。
func (s *Service) EnqueueTest(ctx context.Context, accountID int64) (TaskView, error) {
	account, err := s.options.Store.GetAccount(ctx, accountID)
	if err != nil {
		return TaskView{}, err
	}
	task, err := s.enqueue(account.ID, account.Name, db.TriggerManual)
	if err != nil {
		return TaskView{}, err
	}
	s.logger.Info("已受理立即测试任务", "账号", account.Name, "任务ID", task.ID)
	return task.Snapshot(), nil
}

// enqueue 在持有锁的情况下完成去重与入队。
func (s *Service) enqueue(accountID int64, accountName, trigger string) (*Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	select {
	case <-s.stopped:
		return nil, ErrClosed
	default:
	}

	if taskID, ok := s.activeAccounts[accountID]; ok {
		if existing, exists := s.tasks[taskID]; exists {
			status := existing.Snapshot().Status
			if status == TaskQueued || status == TaskRunning {
				return nil, ErrAlreadyQueued
			}
		}
		delete(s.activeAccounts, accountID)
	}

	task := &Task{
		ID:          newTaskID(),
		AccountID:   accountID,
		AccountName: accountName,
		Trigger:     trigger,
		Status:      TaskQueued,
		Stage:       browser.StageQueue,
		Message:     "已进入串行队列，等待前序任务完成",
		CreatedAt:   s.now().Unix(),
	}

	select {
	case s.queue <- task:
		s.tasks[task.ID] = task
		s.order = append(s.order, task.ID)
		s.activeAccounts[accountID] = task.ID
		return task, nil
	default:
		return nil, ErrQueueFull
	}
}

// Task 按 ID 查询任务视图。
func (s *Service) Task(taskID string) (TaskView, bool) {
	s.mu.Lock()
	task, ok := s.tasks[strings.TrimSpace(taskID)]
	s.mu.Unlock()
	if !ok {
		return TaskView{}, false
	}
	return task.Snapshot(), true
}

// Status 返回调度器整体状态。
func (s *Service) Status(ctx context.Context) StatusSnapshot {
	s.mu.Lock()
	currentID := s.currentTaskID
	snapshot := StatusSnapshot{
		Running:         currentID != "",
		Queued:          len(s.queue),
		Completed:       s.completed,
		MaxConcurrency:  1,
		LastRunAt:       s.lastRunAt,
		LastRunAtText:   config.FormatUnix(s.lastRunAt),
		ScanIntervalSec: int(s.options.ScanInterval / time.Second),
	}
	s.mu.Unlock()

	if currentID != "" {
		if view, ok := s.Task(currentID); ok {
			snapshot.CurrentTask = &view
		}
	}
	snapshot.NextRunAt, snapshot.NextRunAtText = s.nextScheduled(ctx)
	return snapshot
}

// nextScheduled 返回最近一个未来排期时间。
func (s *Service) nextScheduled(ctx context.Context) (int64, string) {
	accounts, err := s.options.Store.ListAccounts(ctx)
	if err != nil {
		return 0, ""
	}
	now := s.now().Unix()
	var next int64
	for _, account := range accounts {
		if !account.Enabled || account.NextRunAt <= now {
			continue
		}
		if next == 0 || account.NextRunAt < next {
			next = account.NextRunAt
		}
	}
	return next, config.FormatUnix(next)
}

// runTask 执行单个任务，全程串行。
func (s *Service) runTask(task *Task) {
	view := task.Snapshot()
	startedAt := s.now()

	ctx := s.baseCtx
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	s.currentTaskID = view.ID
	s.mu.Unlock()

	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("任务执行发生 panic", "任务ID", view.ID, "panic", recovered)
			task.setFinished(browser.Result{
				ErrorStage:   browser.StageBrowse,
				ErrorMessage: fmt.Sprintf("任务执行 panic: %v", recovered),
			}, s.now().Unix())
		}
		s.mu.Lock()
		s.currentTaskID = ""
		delete(s.activeAccounts, view.AccountID)
		s.completed++
		s.lastRunAt = s.now().Unix()
		s.mu.Unlock()
	}()

	entry := &db.ExecutionLog{
		AccountID:   view.AccountID,
		AccountName: view.AccountName,
		Trigger:     view.Trigger,
		Status:      db.StatusRunning,
		StartedAt:   startedAt.Unix(),
	}
	if logID, err := s.options.Store.StartLog(ctx, entry); err != nil {
		s.logger.Warn("创建执行日志失败", "任务ID", view.ID, "错误", err)
	} else {
		task.setLogID(logID)
	}

	account, err := s.options.Store.GetAccount(ctx, view.AccountID)
	if err != nil {
		result := browser.Result{
			ErrorStage:   browser.StageQueue,
			ErrorMessage: fmt.Sprintf("读取账号配置失败: %v", err),
		}
		s.finishTask(ctx, task, entry, nil, result, startedAt)
		return
	}

	task.setRunning(startedAt.Unix())

	var stepsMu sync.Mutex
	steps := make([]db.LogStep, 0, 16)
	job := browser.Job{
		Account: account,
		Trigger: view.Trigger,
		Progress: func(stage, message string) {
			task.setProgress(stage, message)
		},
		OnStep: func(step browser.Step) {
			stepsMu.Lock()
			steps = append(steps, db.LogStep{At: step.At, Stage: step.Stage, Message: step.Message})
			stepsMu.Unlock()
		},
	}

	result := s.safeRun(ctx, job)

	stepsMu.Lock()
	entry.Steps = steps
	stepsMu.Unlock()

	s.finishTask(ctx, task, entry, account, result, startedAt)
}

// safeRun 调用执行器并兜住其 panic。
func (s *Service) safeRun(ctx context.Context, job browser.Job) (result browser.Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.logger.Error("浏览器执行器 panic", "panic", recovered)
			result = browser.Result{
				ErrorStage:   browser.StageBrowse,
				ErrorMessage: fmt.Sprintf("浏览器执行器 panic: %v", recovered),
			}
		}
	}()
	return s.options.Runner.Run(ctx, job)
}

// finishTask 落盘执行日志、更新排期并发送邮件通知。
func (s *Service) finishTask(ctx context.Context, task *Task, entry *db.ExecutionLog, account *db.Account, result browser.Result, startedAt time.Time) {
	finishedAt := s.now()
	task.setFinished(result, finishedAt.Unix())

	status := db.StatusSuccess
	if !result.Success {
		status = db.StatusFailed
	}

	entry.Status = status
	entry.FinishedAt = finishedAt.Unix()
	entry.DurationSeconds = int(finishedAt.Sub(startedAt).Seconds())
	entry.BrowseSeconds = result.BrowseSeconds
	entry.VisitedPages = result.VisitedPages
	entry.CaptchaType = result.CaptchaType
	entry.CaptchaDurationMS = result.CaptchaDurationMS
	entry.ErrorStage = result.ErrorStage
	entry.ErrorMessage = result.ErrorMessage
	entry.ScreenshotPath = result.ScreenshotPath
	if entry.ID > 0 {
		if err := s.options.Store.FinishLog(ctx, entry); err != nil {
			s.logger.Warn("更新执行日志失败", "错误", err)
		}
	}

	var nextRunAt time.Time
	if account != nil {
		nextRunAt = NextRunAt(finishedAt, account.IntervalDays, account.IntervalJitterHours, s.intn)
		if err := s.options.Store.MarkAccountRun(ctx, account.ID, startedAt.Unix(), nextRunAt.Unix(), status, result.ErrorMessage); err != nil {
			s.logger.Warn("更新账号排期失败", "账号", account.Name, "错误", err)
		}
	}

	s.logger.Info("保活任务结束",
		"账号", task.Snapshot().AccountName,
		"成功", result.Success,
		"浏览秒数", result.BrowseSeconds,
		"失败阶段", result.ErrorStage,
		"下次保活", config.FormatUnix(nextRunAt.Unix()),
	)

	if account != nil {
		s.notifyReport(ctx, account, task, result, startedAt, finishedAt, nextRunAt)
	}
}

// notifyReport 发送邮件通知（失败仅记录日志，不影响任务结果）。
func (s *Service) notifyReport(ctx context.Context, account *db.Account, task *Task, result browser.Result, startedAt, finishedAt, nextRunAt time.Time) {
	if s.options.Notifier == nil {
		return
	}
	view := task.Snapshot()
	report := notify.Report{
		AccountName:       account.Name,
		Site:              account.Site,
		Success:           result.Success,
		Trigger:           view.Trigger,
		StartedAt:         startedAt.Unix(),
		FinishedAt:        finishedAt.Unix(),
		DurationSeconds:   int(finishedAt.Sub(startedAt).Seconds()),
		BrowseSeconds:     result.BrowseSeconds,
		CaptchaType:       result.CaptchaType,
		CaptchaDurationMS: result.CaptchaDurationMS,
		VisitedPages:      result.VisitedPages,
		NextRunAt:         nextRunAt.Unix(),
		ErrorStage:        result.ErrorStage,
		ErrorMessage:      result.ErrorMessage,
	}
	if !result.Success {
		report.Screenshot = s.readScreenshot(result.ScreenshotPath)
	}
	report.LowBalance = s.lowBalance(ctx)

	if err := s.options.Notifier.SendReport(ctx, report); err != nil {
		if errors.Is(err, notify.ErrNotConfigured) {
			s.logger.Info("SMTP 未配置，跳过邮件通知")
			return
		}
		s.logger.Warn("发送保活邮件失败", "账号", account.Name, "错误", err)
	}
}

// lowBalance 查询打码平台余额并在低于阈值时返回提醒信息。
func (s *Service) lowBalance(ctx context.Context) *notify.LowBalanceInfo {
	if s.options.Balance == nil {
		return nil
	}
	balance, err := s.options.Balance.Balance(ctx)
	if err != nil {
		return nil
	}
	threshold, err := s.options.Balance.LowBalanceThreshold(ctx)
	if err != nil {
		return nil
	}
	if balance.Amount >= threshold {
		return nil
	}
	return &notify.LowBalanceInfo{
		Provider:  string(balance.Provider),
		Amount:    balance.Amount,
		Threshold: threshold,
		Currency:  balance.Currency,
	}
}

// readScreenshot 读取失败截图用于邮件 CID 内嵌（严格校验文件名）。
func (s *Service) readScreenshot(name string) []byte {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || s.options.ScreenshotsDir == "" {
		return nil
	}
	if filepath.Base(trimmed) != trimmed {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(s.options.ScreenshotsDir, trimmed))
	if err != nil || len(data) == 0 || len(data) > MaxScreenshotBytes {
		return nil
	}
	return data
}

// pruneTasks 清理内存中过期的已完成任务。
func (s *Service) pruneTasks() {
	cutoff := s.now().Add(-s.options.TaskRetention).Unix()

	s.mu.Lock()
	defer s.mu.Unlock()

	kept := s.order[:0]
	for _, id := range s.order {
		task, ok := s.tasks[id]
		if !ok {
			continue
		}
		view := task.Snapshot()
		finished := view.Status == TaskSuccess || view.Status == TaskFailed
		if finished && view.FinishedAt > 0 && view.FinishedAt < cutoff {
			delete(s.tasks, id)
			continue
		}
		kept = append(kept, id)
	}
	s.order = kept
}

// NextRunAt 计算下一次保活时间：现在 + 周期天数 + 随机抖动（±jitterHours 小时）。
func NextRunAt(from time.Time, intervalDays, jitterHours int, intn func(int) int) time.Time {
	days := intervalDays
	if days <= 0 {
		days = 15
	}
	base := from.AddDate(0, 0, days)
	if jitterHours <= 0 || intn == nil {
		return base
	}
	span := jitterHours * 3600
	offset := intn(2*span+1) - span
	return base.Add(time.Duration(offset) * time.Second)
}

// newTaskID 生成随机任务 ID。
func newTaskID() string {
	buffer := make([]byte, 8)
	if _, err := cryptorand.Read(buffer); err != nil {
		return fmt.Sprintf("task-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buffer)
}
