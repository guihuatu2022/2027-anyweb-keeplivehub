// Package scheduler 实现严格单任务串行队列、周期调度与"立即测试"异步任务管理。
package scheduler

import (
	"context"
	"errors"
	"sync"
	"time"

	"site-keepalive/internal/browser"
	"site-keepalive/internal/captcha"
	"site-keepalive/internal/config"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
)

// 任务状态。
const (
	// TaskQueued 表示任务已入队等待执行。
	TaskQueued = "queued"
	// TaskRunning 表示任务正在执行。
	TaskRunning = "running"
	// TaskSuccess 表示任务执行成功。
	TaskSuccess = "success"
	// TaskFailed 表示任务执行失败。
	TaskFailed = "failed"
)

var (
	// ErrQueueFull 表示串行队列已满。
	ErrQueueFull = errors.New("scheduler: 任务队列已满，请稍后重试")
	// ErrAlreadyQueued 表示该账号已有任务在排队或执行中。
	ErrAlreadyQueued = errors.New("scheduler: 该账号已有任务在队列中")
	// ErrClosed 表示调度器已停止。
	ErrClosed = errors.New("scheduler: 调度器已停止")
)

// Runner 是浏览器执行能力抽象（由 browser.Engine 实现，测试可注入假实现）。
type Runner interface {
	Run(ctx context.Context, job browser.Job) browser.Result
}

// Notifier 是邮件通知能力抽象（由 notify.Service 实现）。
type Notifier interface {
	SendReport(ctx context.Context, report notify.Report) error
}

// BalanceProvider 是打码平衡能力抽象（由 captcha.Service 实现）。
type BalanceProvider interface {
	Balance(ctx context.Context) (captcha.Balance, error)
	LowBalanceThreshold(ctx context.Context) (float64, error)
}

// Options 是调度器构造参数。
type Options struct {
	// Store 是数据层。
	Store *db.Store
	// Runner 是浏览器执行器。
	Runner Runner
	// Notifier 是邮件通知器（可为空）。
	Notifier Notifier
	// Balance 是打码余额查询器（可为空）。
	Balance BalanceProvider
	// ScreenshotsDir 是失败截图目录，用于邮件 CID 内嵌。
	ScreenshotsDir string
	// Logger 是日志器（可为空）。
	Logger Logger
	// Clock 允许测试注入时钟。
	Clock func() time.Time
	// Intn 是随机数函数（抖动与时长）。
	Intn func(int) int
	// ScanInterval 是周期扫描间隔，默认 20 秒。
	ScanInterval time.Duration
	// QueueSize 是队列容量，默认 32。
	QueueSize int
	// TaskRetention 是已完成任务在内存中的保留时长，默认 30 分钟。
	TaskRetention time.Duration
}

// Logger 是调度器使用的最小日志接口。
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// Task 是一次入队任务。字段由调度器内部加锁维护，外部请通过 Snapshot 读取。
type Task struct {
	mu sync.Mutex

	ID          string
	AccountID   int64
	AccountName string
	Trigger     string
	Status      string

	Stage   string
	Message string

	CreatedAt  int64
	StartedAt  int64
	FinishedAt int64

	Result browser.Result
	LogID  int64
}

// TaskView 是任务的前端视图。
type TaskView struct {
	ID             string `json:"id"`
	AccountID      int64  `json:"account_id"`
	AccountName    string `json:"account_name"`
	Trigger        string `json:"trigger"`
	Status         string `json:"status"`
	Stage          string `json:"stage"`
	Message        string `json:"message"`
	CreatedAt      int64  `json:"created_at"`
	CreatedAtText  string `json:"created_at_text"`
	StartedAt      int64  `json:"started_at"`
	StartedAtText  string `json:"started_at_text"`
	FinishedAt     int64  `json:"finished_at"`
	FinishedAtText string `json:"finished_at_text"`
	LogID          int64  `json:"log_id"`
	BrowseSeconds  int    `json:"browse_seconds"`
	ErrorStage     string `json:"error_stage"`
	ErrorMessage   string `json:"error_message"`
	HasScreenshot  bool   `json:"has_screenshot"`
}

// Snapshot 返回任务的安全副本。
func (t *Task) Snapshot() TaskView {
	if t == nil {
		return TaskView{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	view := TaskView{
		ID:             t.ID,
		AccountID:      t.AccountID,
		AccountName:    t.AccountName,
		Trigger:        t.Trigger,
		Status:         t.Status,
		Stage:          t.Stage,
		Message:        t.Message,
		CreatedAt:      t.CreatedAt,
		CreatedAtText:  config.FormatUnix(t.CreatedAt),
		StartedAt:      t.StartedAt,
		StartedAtText:  config.FormatUnix(t.StartedAt),
		FinishedAt:     t.FinishedAt,
		FinishedAtText: config.FormatUnix(t.FinishedAt),
		LogID:          t.LogID,
		BrowseSeconds:  t.Result.BrowseSeconds,
		ErrorStage:     t.Result.ErrorStage,
		ErrorMessage:   t.Result.ErrorMessage,
		HasScreenshot:  t.Result.ScreenshotPath != "",
	}
	return view
}

// setProgress 更新实时阶段进度。
func (t *Task) setProgress(stage, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Stage = stage
	t.Message = message
}

// setRunning 标记任务开始执行。
func (t *Task) setRunning(startedAt int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Status = TaskRunning
	t.StartedAt = startedAt
}

// setLogID 记录执行日志 ID。
func (t *Task) setLogID(logID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.LogID = logID
}

// setFinished 标记任务结束。
func (t *Task) setFinished(result browser.Result, finishedAt int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Result = result
	t.FinishedAt = finishedAt
	t.Stage = browser.StageDone
	if result.Success {
		t.Status = TaskSuccess
		t.Message = "保活成功"
		return
	}
	t.Status = TaskFailed
	if result.ErrorMessage != "" {
		t.Message = result.ErrorMessage
	} else {
		t.Message = "保活失败"
	}
}
