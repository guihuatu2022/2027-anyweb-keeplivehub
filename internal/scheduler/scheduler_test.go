package scheduler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"site-keepalive/internal/browser"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
)

const testAccountPassword = "Site-Pass-123456"

// quietLogger 丢弃日志输出。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestStore 创建临时数据库。
func newTestStore(t *testing.T) *db.Store {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 13)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "scheduler-test.db"), cipher)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	if err := store.SeedDefaultSettings(context.Background()); err != nil {
		t.Fatalf("写入默认配置失败: %v", err)
	}
	return store
}

// createTestAccount 创建用于调度的测试账号。
func createTestAccount(t *testing.T, store *db.Store, name string, nextRunAt int64) *db.Account {
	t.Helper()
	account := &db.Account{
		Name:                name,
		Site:                db.SiteCustom,
		Enabled:             true,
		LoginURL:            "https://panel.example.com/login",
		LoginMode:           db.LoginModeSingle,
		Username:            "user@example.com",
		Password:            testAccountPassword,
		BrowseMinSeconds:    30,
		BrowseMaxSeconds:    120,
		IntervalDays:        15,
		IntervalJitterHours: 6,
		ProxyMode:           db.ProxyModeDirect,
		NotifyPolicy:        db.NotifyPolicyAll,
		NextRunAt:           nextRunAt,
	}
	if _, err := store.CreateAccount(context.Background(), account); err != nil {
		t.Fatalf("创建测试账号失败: %v", err)
	}
	return account
}

// fakeRunner 是可编程的假执行器。
type fakeRunner struct {
	mu             sync.Mutex
	calls          int
	concurrency    int
	maxConcurrency int
	order          []int64
	delay          time.Duration
	result         browser.Result
	onRun          func(job browser.Job)
}

func (f *fakeRunner) Run(ctx context.Context, job browser.Job) browser.Result {
	f.mu.Lock()
	f.calls++
	f.concurrency++
	if f.concurrency > f.maxConcurrency {
		f.maxConcurrency = f.concurrency
	}
	if job.Account != nil {
		f.order = append(f.order, job.Account.ID)
	}
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.concurrency--
		f.mu.Unlock()
	}()

	if f.onRun != nil {
		f.onRun(job)
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	return f.result
}

// stats 返回调用次数与最大并发。
func (f *fakeRunner) stats() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.maxConcurrency
}

// callOrder 返回执行顺序。
func (f *fakeRunner) callOrder() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := make([]int64, len(f.order))
	copy(copied, f.order)
	return copied
}

// fakeNotifier 记录邮件通知。
type fakeNotifier struct {
	mu      sync.Mutex
	reports []notify.Report
	err     error
}

func (f *fakeNotifier) SendReport(ctx context.Context, report notify.Report) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, report)
	return f.err
}

func (f *fakeNotifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reports)
}

func (f *fakeNotifier) last(t *testing.T) notify.Report {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 {
		t.Fatal("未收到邮件通知")
	}
	return f.reports[len(f.reports)-1]
}

// newTestService 构造调度器。
func newTestService(t *testing.T, runner Runner, notifier Notifier, options Options) *Service {
	t.Helper()
	options.Runner = runner
	options.Notifier = notifier
	if options.Logger == nil {
		options.Logger = quietLogger()
	}
	if options.ScanInterval <= 0 {
		options.ScanInterval = time.Hour
	}
	if options.ScreenshotsDir == "" {
		options.ScreenshotsDir = t.TempDir()
	}
	service, err := New(options)
	if err != nil {
		t.Fatalf("构造调度器失败: %v", err)
	}
	return service
}

// waitFor 轮询等待条件成立。
func waitFor(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待超时：%s", description)
}

func TestNewRequiresStoreAndRunner(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("缺少数据层应报错")
	}
	store := newTestStore(t)
	if _, err := New(Options{Store: store}); err == nil {
		t.Fatal("缺少执行器应报错")
	}
}

func TestSerialQueueRunsOneAtATime(t *testing.T) {
	store := newTestStore(t)
	future := time.Now().Add(time.Hour).Unix()
	first := createTestAccount(t, store, "账号 A", future)
	second := createTestAccount(t, store, "账号 B", future)
	third := createTestAccount(t, store, "账号 C", future)

	runner := &fakeRunner{delay: 40 * time.Millisecond, result: browser.Result{Success: true, BrowseSeconds: 30}}
	service := newTestService(t, runner, nil, Options{Store: store})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	for _, account := range []*db.Account{first, second, third} {
		if _, err := service.EnqueueTest(ctx, account.ID); err != nil {
			t.Fatalf("入队失败: %v", err)
		}
	}

	waitFor(t, "三个任务全部完成", func() bool {
		return service.Status(ctx).Completed == 3
	})

	calls, maxConcurrency := runner.stats()
	if calls != 3 {
		t.Fatalf("执行器应被调用 3 次，实际 %d", calls)
	}
	if maxConcurrency != 1 {
		t.Fatalf("严格串行队列要求最大并发为 1，实际 %d", maxConcurrency)
	}
	order := runner.callOrder()
	if len(order) != 3 || order[0] != first.ID || order[1] != second.ID || order[2] != third.ID {
		t.Fatalf("任务应按入队顺序串行执行，实际顺序 %v", order)
	}

	status := service.Status(ctx)
	if status.MaxConcurrency != 1 {
		t.Fatalf("状态中的最大并发应为 1，实际 %d", status.MaxConcurrency)
	}
	if status.Queued != 0 {
		t.Fatalf("队列应已清空，实际 %d", status.Queued)
	}
}

func TestTaskProgressIsVisibleWhileRunning(t *testing.T) {
	store := newTestStore(t)
	account := createTestAccount(t, store, "进度账号", time.Now().Add(time.Hour).Unix())

	started := make(chan struct{})
	release := make(chan struct{})
	runner := &fakeRunner{
		onRun: func(job browser.Job) {
			if job.Progress != nil {
				job.Progress(browser.StageLogin, "正在输入凭据")
			}
			close(started)
			<-release
		},
		result: browser.Result{Success: true, BrowseSeconds: 30},
	}
	service := newTestService(t, runner, nil, Options{Store: store})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	view, err := service.EnqueueTest(ctx, account.ID)
	if err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	if view.Status != TaskQueued {
		t.Fatalf("入队后状态应为 queued，实际 %q", view.Status)
	}

	<-started
	var running TaskView
	waitFor(t, "任务进入执行中", func() bool {
		current, ok := service.Task(view.ID)
		if !ok {
			return false
		}
		running = current
		return current.Status == TaskRunning && current.Stage == browser.StageLogin
	})
	if running.Message != "正在输入凭据" {
		t.Fatalf("实时进度消息异常: %q", running.Message)
	}
	if status := service.Status(ctx); status.CurrentTask == nil || status.CurrentTask.ID != view.ID {
		t.Fatalf("状态中的当前任务异常: %+v", status.CurrentTask)
	}

	close(release)
	waitFor(t, "任务完成", func() bool {
		return service.Status(ctx).Completed == 1
	})
	final, _ := service.Task(view.ID)
	if final.Status != TaskSuccess {
		t.Fatalf("任务最终状态应为 success，实际 %q", final.Status)
	}
	if final.LogID <= 0 {
		t.Fatal("任务应绑定执行日志 ID")
	}
}

func TestEnqueueRejectsDuplicateAccount(t *testing.T) {
	store := newTestStore(t)
	account := createTestAccount(t, store, "重复账号", time.Now().Add(time.Hour).Unix())

	runner := &fakeRunner{delay: 30 * time.Millisecond, result: browser.Result{Success: true}}
	service := newTestService(t, runner, nil, Options{Store: store})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	if _, err := service.EnqueueTest(ctx, account.ID); err != nil {
		t.Fatalf("首次入队应成功: %v", err)
	}
	if _, err := service.EnqueueTest(ctx, account.ID); !errors.Is(err, ErrAlreadyQueued) {
		t.Fatalf("重复入队期望 ErrAlreadyQueued，实际 %v", err)
	}

	waitFor(t, "首个任务完成", func() bool {
		return service.Status(ctx).Completed == 1
	})
	// 完成之后可以再次入队。
	if _, err := service.EnqueueTest(ctx, account.ID); err != nil {
		t.Fatalf("任务完成后应可再次入队: %v", err)
	}
}

func TestEnqueueRejectsWhenQueueFull(t *testing.T) {
	store := newTestStore(t)
	future := time.Now().Add(time.Hour).Unix()
	first := createTestAccount(t, store, "队列账号 A", future)
	second := createTestAccount(t, store, "队列账号 B", future)

	runner := &fakeRunner{delay: 20 * time.Millisecond, result: browser.Result{Success: true}}
	service := newTestService(t, runner, nil, Options{Store: store, QueueSize: 1})

	// 不启动 worker，队列容量 1。
	if _, err := service.enqueue(first.ID, first.Name, db.TriggerManual); err != nil {
		t.Fatalf("首个任务入队失败: %v", err)
	}
	if _, err := service.enqueue(second.ID, second.Name, db.TriggerManual); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("队列已满期望 ErrQueueFull，实际 %v", err)
	}
}

func TestRunPersistsLogScheduleAndNotification(t *testing.T) {
	store := newTestStore(t)
	screenshotsDir := t.TempDir()
	account := createTestAccount(t, store, "通知账号", time.Now().Add(time.Hour).Unix())

	screenshotName := "shot-1-2-0001.png"
	if err := os.WriteFile(filepath.Join(screenshotsDir, screenshotName), []byte("PNG-DATA"), 0o600); err != nil {
		t.Fatalf("准备截图失败: %v", err)
	}

	runner := &fakeRunner{result: browser.Result{
		Success:        false,
		ErrorStage:     browser.StageLogin,
		ErrorMessage:   "用户名或密码错误",
		ScreenshotPath: screenshotName,
		VisitedPages:   []string{"https://panel.example.com/home"},
	}}
	notifier := &fakeNotifier{}
	service := newTestService(t, runner, notifier, Options{Store: store, ScreenshotsDir: screenshotsDir})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	view, err := service.EnqueueTest(ctx, account.ID)
	if err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	waitFor(t, "任务完成", func() bool {
		return service.Status(ctx).Completed == 1
	})

	final, _ := service.Task(view.ID)
	if final.Status != TaskFailed {
		t.Fatalf("失败任务状态应为 failed，实际 %q", final.Status)
	}
	if !final.HasScreenshot {
		t.Fatal("失败任务应标记有截图")
	}

	// 执行日志已落盘。
	entry, err := store.GetLog(ctx, final.LogID)
	if err != nil {
		t.Fatalf("读取执行日志失败: %v", err)
	}
	if entry.Status != db.StatusFailed || entry.ErrorStage != browser.StageLogin {
		t.Fatalf("执行日志内容异常: %+v", entry)
	}
	if entry.ScreenshotPath != screenshotName {
		t.Fatalf("日志截图路径异常: %q", entry.ScreenshotPath)
	}

	// 账号排期已更新。
	reloaded, err := store.GetAccount(ctx, account.ID)
	if err != nil {
		t.Fatalf("读取账号失败: %v", err)
	}
	if reloaded.LastStatus != db.StatusFailed {
		t.Fatalf("账号状态应更新为 failed，实际 %q", reloaded.LastStatus)
	}
	if reloaded.NextRunAt <= time.Now().Unix() {
		t.Fatalf("下次保活时间应晚于当前时间，实际 %d", reloaded.NextRunAt)
	}
	if reloaded.LastRunAt == 0 {
		t.Fatal("上次执行时间未写入")
	}

	// 邮件通知内容与安全约束。
	if notifier.count() != 1 {
		t.Fatalf("应发送 1 封邮件，实际 %d", notifier.count())
	}
	report := notifier.last(t)
	if report.Success {
		t.Fatal("失败任务邮件应标记失败")
	}
	if string(report.Screenshot) != "PNG-DATA" {
		t.Fatalf("邮件应携带失败截图字节，实际 %q", string(report.Screenshot))
	}
	if report.AccountName != "通知账号" || report.ErrorStage != browser.StageLogin {
		t.Fatalf("邮件内容异常: %+v", report)
	}
	// 严禁泄露任何凭据。
	serialized := strings.Join([]string{
		report.AccountName, report.Site, report.ErrorMessage, report.ErrorStage,
		report.CaptchaType, strings.Join(report.VisitedPages, ","),
	}, "|")
	if strings.Contains(serialized, testAccountPassword) {
		t.Fatalf("邮件报告泄露了账号密码: %s", serialized)
	}
}

func TestNotificationNotConfiguredIsNotFatal(t *testing.T) {
	store := newTestStore(t)
	account := createTestAccount(t, store, "未配置 SMTP", time.Now().Add(time.Hour).Unix())

	runner := &fakeRunner{result: browser.Result{Success: true, BrowseSeconds: 30}}
	notifier := &fakeNotifier{err: notify.ErrNotConfigured}
	service := newTestService(t, runner, notifier, Options{Store: store})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	view, err := service.EnqueueTest(ctx, account.ID)
	if err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	waitFor(t, "任务完成", func() bool {
		return service.Status(ctx).Completed == 1
	})
	final, _ := service.Task(view.ID)
	if final.Status != TaskSuccess {
		t.Fatalf("SMTP 未配置不应影响任务结果，实际 %q", final.Status)
	}
	if notifier.count() != 1 {
		t.Fatalf("仍应尝试调用通知器，实际 %d", notifier.count())
	}
}

func TestRunnerPanicIsContained(t *testing.T) {
	store := newTestStore(t)
	account := createTestAccount(t, store, "panic 账号", time.Now().Add(time.Hour).Unix())

	runner := &panicRunner{}
	service := newTestService(t, runner, nil, Options{Store: store})
	ctx := context.Background()
	service.Start(ctx)
	defer service.Stop()

	view, err := service.EnqueueTest(ctx, account.ID)
	if err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	waitFor(t, "任务完成", func() bool {
		return service.Status(ctx).Completed == 1
	})
	final, _ := service.Task(view.ID)
	if final.Status != TaskFailed {
		t.Fatalf("panic 应被兜住并标记失败，实际 %q", final.Status)
	}
	if !strings.Contains(final.ErrorMessage, "panic") {
		t.Fatalf("错误信息应包含 panic，实际 %q", final.ErrorMessage)
	}
}

// panicRunner 模拟执行器 panic。
type panicRunner struct{}

func (p *panicRunner) Run(ctx context.Context, job browser.Job) browser.Result {
	panic("boom")
}

func TestScanDueEnqueuesOnlyDueAccounts(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Unix()
	createTestAccount(t, store, "到期账号", now-60)
	createTestAccount(t, store, "未来账号", now+3600)

	runner := &fakeRunner{result: browser.Result{Success: true}}
	service := newTestService(t, runner, nil, Options{Store: store})

	count, err := service.ScanDue(context.Background())
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if count != 1 {
		t.Fatalf("应只入队 1 个到期账号，实际 %d", count)
	}

	// 再次扫描：同一账号已在队列中，不应重复入队。
	count, err = service.ScanDue(context.Background())
	if err != nil {
		t.Fatalf("二次扫描失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("重复扫描不应再次入队，实际 %d", count)
	}
	if status := service.Status(context.Background()); status.Queued != 1 {
		t.Fatalf("队列中应有 1 个任务，实际 %d", status.Queued)
	}

	// 从未排期（next_run_at = 0）的账号也应视为到期。
	never := createTestAccount(t, store, "从未排期", 0)
	if never.NextRunAt != 0 {
		t.Fatalf("测试账号 NextRunAt 期望 0，实际 %d", never.NextRunAt)
	}
	if count, err = service.ScanDue(context.Background()); err != nil || count != 1 {
		t.Fatalf("从未排期账号应入队 1 个，实际 %d（err=%v）", count, err)
	}
}

func TestTaskNotFound(t *testing.T) {
	store := newTestStore(t)
	service := newTestService(t, &fakeRunner{}, nil, Options{Store: store})
	if _, ok := service.Task("not-exists"); ok {
		t.Fatal("不存在的任务应返回 false")
	}
}

func TestNextRunAtJitter(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// 无抖动：精确增加周期天数。
	plain := NextRunAt(from, 15, 0, nil)
	if plain.Sub(from) != 15*24*time.Hour {
		t.Fatalf("无抖动时周期异常: %v", plain.Sub(from))
	}

	// 抖动下界与上界。
	minOffset := func(n int) int { return 0 }
	maxOffset := func(n int) int { return n - 1 }
	lower := NextRunAt(from, 30, 6, minOffset)
	if lower.Sub(from) != 30*24*time.Hour-6*time.Hour {
		t.Fatalf("抖动下界异常: %v", lower.Sub(from))
	}
	upper := NextRunAt(from, 30, 6, maxOffset)
	if upper.Sub(from) != 30*24*time.Hour+6*time.Hour {
		t.Fatalf("抖动上界异常: %v", upper.Sub(from))
	}

	// 周期非法时回落到默认值。
	fallback := NextRunAt(from, 0, 0, nil)
	if fallback.Sub(from) != 15*24*time.Hour {
		t.Fatalf("周期非法时应回落为 15 天，实际 %v", fallback.Sub(from))
	}
}

func TestStopIsIdempotent(t *testing.T) {
	store := newTestStore(t)
	service := newTestService(t, &fakeRunner{}, nil, Options{Store: store})
	service.Start(context.Background())
	service.Stop()
	service.Stop()
	if _, err := service.enqueue(1, "任意账号", db.TriggerManual); !errors.Is(err, ErrClosed) {
		t.Fatalf("停止后入队期望 ErrClosed，实际 %v", err)
	}
}

func TestStatusReportsNextScheduledTime(t *testing.T) {
	store := newTestStore(t)
	future := time.Now().Add(2 * time.Hour).Unix()
	createTestAccount(t, store, "未来排期", future)

	service := newTestService(t, &fakeRunner{}, nil, Options{Store: store})
	status := service.Status(context.Background())
	if status.NextRunAt != future {
		t.Fatalf("应报告最近的未来排期 %d，实际 %d", future, status.NextRunAt)
	}
	if status.NextRunAtText == "" {
		t.Fatal("应返回北京时间文本")
	}
	if status.MaxConcurrency != 1 || status.Running {
		t.Fatalf("初始状态异常: %+v", status)
	}
}
