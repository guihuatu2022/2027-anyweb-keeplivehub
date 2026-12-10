package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"site-keepalive/internal/browser"
	"site-keepalive/internal/captcha"
	"site-keepalive/internal/db"
	"site-keepalive/internal/notify"
	"site-keepalive/internal/scheduler"
)

// testRunner 是假浏览器执行器。
type testRunner struct {
	mu     sync.Mutex
	calls  int
	gate   chan struct{}
	result browser.Result
}

func (r *testRunner) Run(ctx context.Context, job browser.Job) browser.Result {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()

	if job.Progress != nil {
		job.Progress(browser.StageBrowse, "正在只读浏览")
	}
	if job.OnStep != nil {
		job.OnStep(browser.Step{At: time.Now().Unix(), Stage: browser.StageBrowse, Message: "浏览中"})
	}
	r.mu.Lock()
	gate := r.gate
	r.mu.Unlock()
	if gate != nil {
		<-gate
	}
	return r.result
}

func (r *testRunner) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// testCaptchaProvider 是假打码平台。
type testCaptchaProvider struct {
	balance float64
}

func (p *testCaptchaProvider) Kind() captcha.ProviderKind { return captcha.ProviderTwoCaptcha }

func (p *testCaptchaProvider) Create(ctx context.Context, request captcha.SolveRequest) (string, error) {
	return "fake-task", nil
}

func (p *testCaptchaProvider) Fetch(ctx context.Context, taskID string) (captcha.Solution, bool, error) {
	return captcha.Solution{Token: "FAKE-TOKEN"}, true, nil
}

func (p *testCaptchaProvider) Balance(ctx context.Context) (captcha.Balance, error) {
	return captcha.Balance{Provider: captcha.ProviderTwoCaptcha, Amount: p.balance, Currency: "USD"}, nil
}

// testSender 记录测试邮件发送次数。
type testSender struct {
	mu    sync.Mutex
	calls int
}

func (s *testSender) Send(ctx context.Context, config notify.Config, message *notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return nil
}

func (s *testSender) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// newRuntimeEnv 构造带调度器、打码与邮件服务的 API 测试环境。
func newRuntimeEnv(t *testing.T) (*testEnv, *testRunner, *testSender) {
	t.Helper()
	runner := &testRunner{result: browser.Result{
		Success:           true,
		BrowseSeconds:     42,
		VisitedPages:      []string{"https://panel.example.com/home"},
		CaptchaType:       "recaptcha_v2",
		CaptchaDurationMS: 1200,
	}}
	sender := &testSender{}

	env := newTestEnv(t, envOptions{disableTurnstile: true}, func(deps *Deps) {
		provider := &testCaptchaProvider{balance: 0.25}
		captchaService, err := captcha.New(deps.Store, captcha.Options{
			Logger: quietLogger(),
			ProviderFactory: func(kind captcha.ProviderKind, apiKey string) (captcha.Provider, error) {
				return provider, nil
			},
		})
		if err != nil {
			t.Fatalf("构造打码服务失败: %v", err)
		}
		notifyService, err := notify.New(deps.Store, notify.Options{Sender: sender, Logger: quietLogger()})
		if err != nil {
			t.Fatalf("构造邮件服务失败: %v", err)
		}
		schedulerService, err := scheduler.New(scheduler.Options{
			Store:          deps.Store,
			Runner:         runner,
			Notifier:       notifyService,
			Balance:        captchaService,
			ScreenshotsDir: deps.ScreenshotsDir,
			Logger:         quietLogger(),
			ScanInterval:   time.Hour,
		})
		if err != nil {
			t.Fatalf("构造调度器失败: %v", err)
		}
		schedulerService.Start(context.Background())
		t.Cleanup(schedulerService.Stop)

		deps.Scheduler = schedulerService
		deps.Captcha = captchaService
		deps.Notify = notifyService
	})
	return env, runner, sender
}

// createAccountForTest 通过 API 创建账号并返回 ID。
func (e *testEnv) createAccountForTest(token, name string) int64 {
	e.t.Helper()
	recorder := e.request(http.MethodPost, "/api/accounts", accountPayloadForTest(name), token, nil)
	if recorder.Code != http.StatusCreated {
		e.t.Fatalf("创建账号失败: %d %s", recorder.Code, recorder.Body.String())
	}
	var view accountView
	decodeJSONBodyForTest(e.t, recorder, &view)
	return view.ID
}

func TestEnqueueTestTaskLifecycle(t *testing.T) {
	env, runner, _ := newRuntimeEnv(t)
	token := env.mustToken()
	accountID := env.createAccountForTest(token, "立即测试账号")

	accepted := env.request(http.MethodPost, fmt.Sprintf("/api/accounts/%d/test", accountID), nil, token, nil)
	if accepted.Code != http.StatusAccepted {
		t.Fatalf("立即测试期望 202，实际 %d（%s）", accepted.Code, accepted.Body.String())
	}
	var task scheduler.TaskView
	decodeJSONBodyForTest(t, accepted, &task)
	if task.ID == "" {
		t.Fatal("应立即返回 task_id")
	}
	if task.AccountID != accountID || task.Trigger != db.TriggerManual {
		t.Fatalf("任务信息异常: %+v", task)
	}

	var final scheduler.TaskView
	deadline := time.Now().Add(5 * time.Second)
	for {
		recorder := env.request(http.MethodGet, "/api/tasks/"+task.ID, nil, token, nil)
		if recorder.Code != http.StatusOK {
			t.Fatalf("查询任务期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
		}
		decodeJSONBodyForTest(t, recorder, &final)
		if final.Status == scheduler.TaskSuccess || final.Status == scheduler.TaskFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("任务未在预期时间内完成: %+v", final)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if final.Status != scheduler.TaskSuccess {
		t.Fatalf("任务应成功，实际 %q（%s）", final.Status, final.ErrorMessage)
	}
	if final.BrowseSeconds != 42 || final.LogID <= 0 {
		t.Fatalf("任务结果异常: %+v", final)
	}
	if runner.callCount() != 1 {
		t.Fatalf("执行器应被调用 1 次，实际 %d", runner.callCount())
	}
}

func TestEnqueueTestDuplicateReturns409(t *testing.T) {
	env, runner, _ := newRuntimeEnv(t)
	token := env.mustToken()
	accountID := env.createAccountForTest(token, "重复测试账号")

	gate := make(chan struct{})
	runner.mu.Lock()
	runner.gate = gate
	runner.mu.Unlock()

	first := env.request(http.MethodPost, fmt.Sprintf("/api/accounts/%d/test", accountID), nil, token, nil)
	if first.Code != http.StatusAccepted {
		t.Fatalf("首次入队期望 202，实际 %d", first.Code)
	}
	second := env.request(http.MethodPost, fmt.Sprintf("/api/accounts/%d/test", accountID), nil, token, nil)
	if second.Code != http.StatusConflict {
		t.Fatalf("重复入队期望 409，实际 %d（%s）", second.Code, second.Body.String())
	}
	if code := errorCodeForTest(t, second); code != "already_queued" {
		t.Fatalf("错误码期望 already_queued，实际 %q", code)
	}

	close(gate)
}

func TestSchedulerStatusEndpointAndOverview(t *testing.T) {
	env, _, _ := newRuntimeEnv(t)
	token := env.mustToken()
	accountID := env.createAccountForTest(token, "总览账号")

	statusRecorder := env.request(http.MethodGet, "/api/scheduler/status", nil, token, nil)
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("调度状态期望 200，实际 %d（%s）", statusRecorder.Code, statusRecorder.Body.String())
	}
	var status scheduler.StatusSnapshot
	decodeJSONBodyForTest(t, statusRecorder, &status)
	if status.MaxConcurrency != 1 {
		t.Fatalf("最大并发应为 1，实际 %d", status.MaxConcurrency)
	}

	// 造一条成功日志，验证 30 天成功率统计。
	ctx := context.Background()
	entry := &db.ExecutionLog{
		AccountID:   accountID,
		AccountName: "总览账号",
		Trigger:     db.TriggerSchedule,
		Status:      db.StatusSuccess,
	}
	if _, err := env.store.StartLog(ctx, entry); err != nil {
		t.Fatalf("创建日志失败: %v", err)
	}
	entry.FinishedAt = entry.StartedAt + 60
	if err := env.store.FinishLog(ctx, entry); err != nil {
		t.Fatalf("结束日志失败: %v", err)
	}

	overviewRecorder := env.request(http.MethodGet, "/api/overview", nil, token, nil)
	if overviewRecorder.Code != http.StatusOK {
		t.Fatalf("总览期望 200，实际 %d（%s）", overviewRecorder.Code, overviewRecorder.Body.String())
	}
	var overview overviewResponse
	decodeJSONBodyForTest(t, overviewRecorder, &overview)
	if overview.EnabledAccounts != 1 || overview.TotalAccounts != 1 {
		t.Fatalf("账号统计异常: %+v", overview)
	}
	if overview.Stats.Total != 1 || overview.SuccessRate != 100 {
		t.Fatalf("成功率统计异常: %+v", overview.Stats)
	}
	if len(overview.RecentLogs) != 1 {
		t.Fatalf("最近日志应返回 1 条，实际 %d", len(overview.RecentLogs))
	}
	if len(overview.Upcoming) != 1 {
		t.Fatalf("即将执行任务应返回 1 条，实际 %d", len(overview.Upcoming))
	}
	if overview.Upcoming[0].NextRunAtText == "" {
		t.Fatal("即将执行任务应带北京时间文本")
	}
	if overview.Captcha == nil || overview.Captcha.Configured {
		t.Fatalf("未配置打码平台时应返回未配置状态: %+v", overview.Captcha)
	}
	if overview.Scheduler.MaxConcurrency != 1 {
		t.Fatalf("总览中的调度状态异常: %+v", overview.Scheduler)
	}
}

func TestCaptchaBalanceEndpoint(t *testing.T) {
	env, _, _ := newRuntimeEnv(t)
	token := env.mustToken()
	ctx := context.Background()

	unconfigured := env.request(http.MethodGet, "/api/captcha/balance", nil, token, nil)
	if unconfigured.Code != http.StatusOK {
		t.Fatalf("余额接口期望 200，实际 %d", unconfigured.Code)
	}
	var view captchaBalanceView
	decodeJSONBodyForTest(t, unconfigured, &view)
	if view.Configured {
		t.Fatal("未配置 API Key 时应返回 configured=false")
	}

	if err := env.store.SetValue(ctx, db.SettingCaptchaProvider, string(captcha.ProviderTwoCaptcha)); err != nil {
		t.Fatalf("写入打码平台失败: %v", err)
	}
	if err := env.store.SetValue(ctx, db.SettingCaptchaAPIKey, "test-api-key"); err != nil {
		t.Fatalf("写入 API Key 失败: %v", err)
	}
	if err := env.store.SetValue(ctx, db.SettingCaptchaLowBalanceThreshold, "0.50"); err != nil {
		t.Fatalf("写入阈值失败: %v", err)
	}

	recorder := env.request(http.MethodGet, "/api/captcha/balance", nil, token, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("余额查询期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	decodeJSONBodyForTest(t, recorder, &view)
	if !view.Configured || view.Balance != 0.25 || view.Threshold != 0.5 {
		t.Fatalf("余额视图异常: %+v", view)
	}
	if !view.Low {
		t.Fatal("余额低于阈值应标记 low_balance")
	}
	if view.Provider != string(captcha.ProviderTwoCaptcha) {
		t.Fatalf("平台标识异常: %q", view.Provider)
	}
}

func TestSendTestEmailEndpoint(t *testing.T) {
	env, _, sender := newRuntimeEnv(t)
	token := env.mustToken()
	ctx := context.Background()

	notConfigured := env.request(http.MethodPost, "/api/notify/test", nil, token, nil)
	if notConfigured.Code != http.StatusBadRequest {
		t.Fatalf("未配置 SMTP 期望 400，实际 %d（%s）", notConfigured.Code, notConfigured.Body.String())
	}
	if code := errorCodeForTest(t, notConfigured); code != "smtp_not_configured" {
		t.Fatalf("错误码期望 smtp_not_configured，实际 %q", code)
	}

	writes := []db.SettingWrite{
		{Key: db.SettingSMTPHost, Value: "smtp.example.com", Category: "smtp"},
		{Key: db.SettingSMTPPort, Value: "465", Category: "smtp"},
		{Key: db.SettingSMTPEncryption, Value: "ssl", Category: "smtp"},
		{Key: db.SettingSMTPFrom, Value: "notify@example.com", Category: "smtp"},
		{Key: db.SettingSMTPTo, Value: "admin@example.com", Category: "smtp"},
	}
	if err := env.store.SetSettingsBatch(ctx, writes); err != nil {
		t.Fatalf("写入 SMTP 配置失败: %v", err)
	}

	recorder := env.request(http.MethodPost, "/api/notify/test", nil, token, nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("测试邮件期望 200，实际 %d（%s）", recorder.Code, recorder.Body.String())
	}
	if sender.callCount() != 1 {
		t.Fatalf("应发送 1 封测试邮件，实际 %d", sender.callCount())
	}
}

func TestRuntimeEndpointsRequireAuth(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/accounts/1/test"},
		{http.MethodGet, "/api/tasks/abc"},
		{http.MethodGet, "/api/scheduler/status"},
		{http.MethodGet, "/api/captcha/balance"},
		{http.MethodGet, "/api/overview"},
		{http.MethodPost, "/api/notify/test"},
	}
	for _, route := range routes {
		recorder := env.request(route.method, route.path, nil, "", nil)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s 未带令牌期望 401，实际 %d", route.method, route.path, recorder.Code)
		}
	}
}

func TestRuntimeEndpointsWithoutServicesReturn503(t *testing.T) {
	env := newTestEnv(t, envOptions{disableTurnstile: true})
	token := env.mustToken()

	cases := []struct {
		method string
		path   string
		code   string
	}{
		{http.MethodPost, "/api/accounts/1/test", "scheduler_unavailable"},
		{http.MethodGet, "/api/tasks/abc", "scheduler_unavailable"},
		{http.MethodGet, "/api/scheduler/status", "scheduler_unavailable"},
		{http.MethodGet, "/api/captcha/balance", "captcha_unavailable"},
		{http.MethodPost, "/api/notify/test", "notify_unavailable"},
	}
	for _, item := range cases {
		recorder := env.request(item.method, item.path, nil, token, nil)
		if recorder.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s 期望 503，实际 %d", item.method, item.path, recorder.Code)
		}
		if code := errorCodeForTest(t, recorder); code != item.code {
			t.Fatalf("%s %s 错误码期望 %q，实际 %q", item.method, item.path, item.code, code)
		}
	}
}
