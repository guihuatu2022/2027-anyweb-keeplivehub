package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// quietLogger 丢弃日志输出。
func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestStore 创建带默认配置的临时数据库。
func newTestStore(t *testing.T) *db.Store {
	t.Helper()
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 11)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("构造加解密器失败: %v", err)
	}
	store, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "captcha-test.db"), cipher)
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

// configureCaptcha 写入打码平台配置。
func configureCaptcha(t *testing.T, store *db.Store, provider, apiKey string, threshold float64) {
	t.Helper()
	ctx := context.Background()
	if err := store.SetValue(ctx, db.SettingCaptchaProvider, provider); err != nil {
		t.Fatalf("写入打码平台失败: %v", err)
	}
	if apiKey != "" {
		if err := store.SetValue(ctx, db.SettingCaptchaAPIKey, apiKey); err != nil {
			t.Fatalf("写入 API Key 失败: %v", err)
		}
	}
	if threshold > 0 {
		if err := store.SetSetting(ctx, db.SettingCaptchaLowBalanceThreshold, strconv.FormatFloat(threshold, 'f', 2, 64), "captcha", false); err != nil {
			t.Fatalf("写入阈值失败: %v", err)
		}
	}
}

func TestSolveRequestNormalize(t *testing.T) {
	valid := SolveRequest{Type: TypeRecaptchaV2, SiteKey: " site ", PageURL: " https://example.com/login "}
	normalized, err := valid.Normalize()
	if err != nil {
		t.Fatalf("合法请求不应报错: %v", err)
	}
	if normalized.SiteKey != "site" || normalized.PageURL != "https://example.com/login" {
		t.Fatalf("规范化结果异常: %+v", normalized)
	}

	if _, err := (SolveRequest{Type: "unknown", SiteKey: "a", PageURL: "https://x"}).Normalize(); !errors.Is(err, ErrUnsupportedTask) {
		t.Fatalf("未知类型期望 ErrUnsupportedTask，实际 %v", err)
	}
	if _, err := (SolveRequest{Type: TypeHCaptcha, SiteKey: "", PageURL: "https://x"}).Normalize(); err == nil {
		t.Fatal("缺少 sitekey 应报错")
	}
	if _, err := (SolveRequest{Type: TypeHCaptcha, SiteKey: "k", PageURL: ""}).Normalize(); err == nil {
		t.Fatal("缺少页面地址应报错")
	}
	clamped, err := (SolveRequest{Type: TypeRecaptchaV3, SiteKey: "k", PageURL: "https://x", MinScore: 5}).Normalize()
	if err != nil || clamped.MinScore != 0 {
		t.Fatalf("非法分数应被收敛为 0: %+v / %v", clamped, err)
	}
}

func TestTwoCaptchaCreateTaskTypes(t *testing.T) {
	cases := []struct {
		name     string
		request  SolveRequest
		expected map[string]string
	}{
		{
			name:    "reCAPTCHA v2",
			request: SolveRequest{Type: TypeRecaptchaV2, SiteKey: "site-v2", PageURL: "https://panel.example.com/login"},
			expected: map[string]string{
				"method":    "userrecaptcha",
				"googlekey": "site-v2",
				"pageurl":   "https://panel.example.com/login",
				"key":       "test-key",
				"json":      "1",
			},
		},
		{
			name:    "reCAPTCHA v3",
			request: SolveRequest{Type: TypeRecaptchaV3, SiteKey: "site-v3", PageURL: "https://panel.example.com/login", Action: "login", MinScore: 0.7},
			expected: map[string]string{
				"method":    "userrecaptcha",
				"version":   "v3",
				"googlekey": "site-v3",
				"action":    "login",
				"min_score": "0.70",
			},
		},
		{
			name:    "Turnstile",
			request: SolveRequest{Type: TypeTurnstile, SiteKey: "turnstile-site", PageURL: "https://panel.example.com/login", Action: "managed"},
			expected: map[string]string{
				"method":  "turnstile",
				"sitekey": "turnstile-site",
				"action":  "managed",
			},
		},
		{
			name:    "hCaptcha",
			request: SolveRequest{Type: TypeHCaptcha, SiteKey: "hcaptcha-site", PageURL: "https://panel.example.com/login"},
			expected: map[string]string{
				"method":  "hcaptcha",
				"sitekey": "hcaptcha-site",
			},
		},
	}

	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			var recorded map[string]string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/in.php" {
					t.Errorf("请求路径期望 /in.php，实际 %s", r.URL.Path)
				}
				if err := r.ParseForm(); err != nil {
					t.Errorf("解析表单失败: %v", err)
				}
				recorded = map[string]string{}
				for key, values := range r.PostForm {
					recorded[key] = values[0]
				}
				_, _ = io.WriteString(w, `{"status":1,"request":"task-123"}`)
			}))
			defer server.Close()

			client := NewTwoCaptcha("test-key", server.URL, server.Client())
			taskID, err := client.Create(context.Background(), item.request)
			if err != nil {
				t.Fatalf("提交任务失败: %v", err)
			}
			if taskID != "task-123" {
				t.Fatalf("任务 ID 期望 task-123，实际 %q", taskID)
			}
			for key, want := range item.expected {
				if recorded[key] != want {
					t.Fatalf("表单字段 %s 期望 %q，实际 %q", key, want, recorded[key])
				}
			}
		})
	}
}

func TestTwoCaptchaCreateErrorStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"status":0,"request":"ERROR_WRONG_USER_KEY"}`)
	}))
	defer server.Close()

	client := NewTwoCaptcha("bad-key", server.URL, server.Client())
	_, err := client.Create(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "k", PageURL: "https://x"})
	var providerError *ProviderError
	if !errors.As(err, &providerError) {
		t.Fatalf("期望 ProviderError，实际 %v", err)
	}
	if providerError.Code != "ERROR_WRONG_USER_KEY" {
		t.Fatalf("错误码异常: %+v", providerError)
	}
}

func TestTwoCaptchaFetchStates(t *testing.T) {
	var mu sync.Mutex
	state := "not-ready"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/res.php" {
			t.Errorf("请求路径期望 /res.php，实际 %s", r.URL.Path)
		}
		if got := r.URL.Query().Get("action"); got != "get" {
			t.Errorf("action 期望 get，实际 %q", got)
		}
		if got := r.URL.Query().Get("id"); got != "task-1" {
			t.Errorf("id 期望 task-1，实际 %q", got)
		}
		mu.Lock()
		current := state
		mu.Unlock()
		switch current {
		case "not-ready":
			_, _ = io.WriteString(w, `{"status":0,"request":"CAPCHA_NOT_READY"}`)
		case "ready":
			_, _ = io.WriteString(w, `{"status":1,"request":"TOKEN-ABC"}`)
		case "turnstile":
			_, _ = io.WriteString(w, `{"status":1,"request":{"token":"TT-TOKEN","userAgent":"UA/1.0"}}`)
		default:
			_, _ = io.WriteString(w, `{"status":0,"request":"ERROR_CAPTCHA_UNSOLVABLE"}`)
		}
	}))
	defer server.Close()

	client := NewTwoCaptcha("test-key", server.URL, server.Client())

	solution, ready, err := client.Fetch(context.Background(), "task-1")
	if err != nil || ready || solution.Token != "" {
		t.Fatalf("未就绪时应返回 (空, false, nil)，实际 %+v ready=%v err=%v", solution, ready, err)
	}

	mu.Lock()
	state = "ready"
	mu.Unlock()
	solution, ready, err = client.Fetch(context.Background(), "task-1")
	if err != nil || !ready || solution.Token != "TOKEN-ABC" {
		t.Fatalf("就绪结果异常: %+v ready=%v err=%v", solution, ready, err)
	}

	mu.Lock()
	state = "turnstile"
	mu.Unlock()
	solution, ready, err = client.Fetch(context.Background(), "task-1")
	if err != nil || !ready || solution.Token != "TT-TOKEN" || solution.UserAgent != "UA/1.0" {
		t.Fatalf("Turnstile 对象结果异常: %+v ready=%v err=%v", solution, ready, err)
	}

	mu.Lock()
	state = "error"
	mu.Unlock()
	if _, _, err := client.Fetch(context.Background(), "task-1"); !errors.As(err, new(*ProviderError)) {
		t.Fatalf("平台错误应返回 ProviderError，实际 %v", err)
	}
}

func TestTwoCaptchaBalance(t *testing.T) {
	responses := []string{`{"status":1,"request":12.34}`, `{"status":1,"request":"7.89"}`, `{"status":0,"request":"ERROR"}`}
	index := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("action"); got != "getbalance" {
			t.Errorf("action 期望 getbalance，实际 %q", got)
		}
		_, _ = io.WriteString(w, responses[index])
	}))
	defer server.Close()

	client := NewTwoCaptcha("test-key", server.URL, server.Client())
	balance, err := client.Balance(context.Background())
	if err != nil || balance.Amount != 12.34 || balance.Currency != "USD" {
		t.Fatalf("数字型余额解析异常: %+v err=%v", balance, err)
	}

	index = 1
	balance, err = client.Balance(context.Background())
	if err != nil || balance.Amount != 7.89 {
		t.Fatalf("字符串型余额解析异常: %+v err=%v", balance, err)
	}

	index = 2
	if _, err := client.Balance(context.Background()); err == nil {
		t.Fatal("余额查询失败应返回错误")
	}
}

func TestCapSolverCreateAndFetch(t *testing.T) {
	var createPayload map[string]any
	var resultState = "processing"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/createTask":
			_ = json.Unmarshal(body, &createPayload)
			_, _ = io.WriteString(w, `{"errorId":0,"taskId":"cs-task-1"}`)
		case "/getTaskResult":
			if resultState == "processing" {
				_, _ = io.WriteString(w, `{"errorId":0,"status":"processing"}`)
				return
			}
			_, _ = io.WriteString(w, `{"errorId":0,"status":"ready","solution":{"gRecaptchaResponse":"G-TOKEN","userAgent":"UA/2.0"}}`)
		case "/getBalance":
			_, _ = io.WriteString(w, `{"errorId":0,"balance":3.5}`)
		default:
			t.Errorf("未知路径 %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client := NewCapSolver("cap-key", server.URL, server.Client())
	ctx := context.Background()

	taskID, err := client.Create(ctx, SolveRequest{
		Type: TypeRecaptchaV3, SiteKey: "site-key", PageURL: "https://panel.example.com/login",
		Action: "login", MinScore: 0.5,
	})
	if err != nil || taskID != "cs-task-1" {
		t.Fatalf("提交任务异常: %q err=%v", taskID, err)
	}
	if createPayload["clientKey"] != "cap-key" {
		t.Fatalf("clientKey 未提交: %+v", createPayload)
	}
	task, ok := createPayload["task"].(map[string]any)
	if !ok {
		t.Fatalf("task 字段缺失: %+v", createPayload)
	}
	if task["type"] != "ReCaptchaV3TaskProxyLess" {
		t.Fatalf("任务类型期望 ReCaptchaV3TaskProxyLess，实际 %v", task["type"])
	}
	if task["websiteKey"] != "site-key" || task["pageAction"] != "login" {
		t.Fatalf("任务参数异常: %+v", task)
	}
	if task["minScore"] != 0.5 {
		t.Fatalf("minScore 未提交: %+v", task)
	}

	solution, ready, err := client.Fetch(ctx, "cs-task-1")
	if err != nil || ready {
		t.Fatalf("处理中应返回 ready=false: %+v err=%v", solution, err)
	}

	resultState = "ready"
	solution, ready, err = client.Fetch(ctx, "cs-task-1")
	if err != nil || !ready || solution.Token != "G-TOKEN" || solution.UserAgent != "UA/2.0" {
		t.Fatalf("结果解析异常: %+v ready=%v err=%v", solution, ready, err)
	}

	balance, err := client.Balance(ctx)
	if err != nil || balance.Amount != 3.5 || balance.Provider != ProviderCapSolver {
		t.Fatalf("余额解析异常: %+v err=%v", balance, err)
	}
}

func TestCapSolverTaskTypeMapping(t *testing.T) {
	cases := map[TaskType]string{
		TypeRecaptchaV2: "ReCaptchaV2TaskProxyLess",
		TypeTurnstile:   "AntiTurnstileTaskProxyLess",
		TypeHCaptcha:    "HCaptchaTaskProxyLess",
	}
	for taskType, want := range cases {
		var captured map[string]any
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &captured)
			_, _ = io.WriteString(w, `{"errorId":0,"taskId":"t"}`)
		}))
		client := NewCapSolver("k", server.URL, server.Client())
		if _, err := client.Create(context.Background(), SolveRequest{
			Type: taskType, SiteKey: "site", PageURL: "https://x",
		}); err != nil {
			server.Close()
			t.Fatalf("%s 提交失败: %v", taskType, err)
		}
		task, _ := captured["task"].(map[string]any)
		if task["type"] != want {
			server.Close()
			t.Fatalf("%s 期望任务类型 %q，实际 %v", taskType, want, task["type"])
		}
		server.Close()
	}
}

func TestCapSolverErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"errorId":1,"errorCode":"ERROR_KEY_DENIED_ACCESS","errorDescription":"key denied"}`)
	}))
	defer server.Close()

	client := NewCapSolver("bad", server.URL, server.Client())
	_, err := client.Create(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "k", PageURL: "https://x"})
	var providerError *ProviderError
	if !errors.As(err, &providerError) || providerError.Code != "ERROR_KEY_DENIED_ACCESS" {
		t.Fatalf("错误解析异常: %v", err)
	}
	if !strings.Contains(err.Error(), "key denied") {
		t.Fatalf("错误信息应包含平台描述: %v", err)
	}
}

// fakeProvider 是可编程的假打码平台，用于验证 Service 的轮询逻辑。
type fakeProvider struct {
	kind        ProviderKind
	createCalls int
	fetchCalls  int
	readyAfter  int
	token       string
	balance     float64
	createErr   error
	fetchErr    error
}

func (f *fakeProvider) Kind() ProviderKind { return f.kind }

func (f *fakeProvider) Create(ctx context.Context, request SolveRequest) (string, error) {
	f.createCalls++
	if f.createErr != nil {
		return "", f.createErr
	}
	return "fake-task", nil
}

func (f *fakeProvider) Fetch(ctx context.Context, taskID string) (Solution, bool, error) {
	f.fetchCalls++
	if f.fetchErr != nil {
		return Solution{}, false, f.fetchErr
	}
	if f.fetchCalls >= f.readyAfter {
		return Solution{Token: f.token}, true, nil
	}
	return Solution{}, false, nil
}

func (f *fakeProvider) Balance(ctx context.Context) (Balance, error) {
	return Balance{Provider: f.kind, Amount: f.balance, Currency: "USD"}, nil
}

func newTestService(t *testing.T, fake *fakeProvider, options Options) (*Service, *db.Store) {
	t.Helper()
	store := newTestStore(t)
	if options.Logger == nil {
		options.Logger = quietLogger()
	}
	if options.PollInterval <= 0 {
		options.PollInterval = time.Millisecond
	}
	if options.PollTimeout <= 0 {
		options.PollTimeout = 2 * time.Second
	}
	if fake != nil && options.ProviderFactory == nil {
		options.ProviderFactory = func(kind ProviderKind, apiKey string) (Provider, error) {
			return fake, nil
		}
	}
	service, err := New(store, options)
	if err != nil {
		t.Fatalf("构造打码服务失败: %v", err)
	}
	return service, store
}

func TestServiceSolvePollsUntilReady(t *testing.T) {
	fake := &fakeProvider{kind: ProviderCapSolver, readyAfter: 3, token: "TOKEN-OK"}
	service, store := newTestService(t, fake, Options{})
	configureCaptcha(t, store, string(ProviderCapSolver), "cap-key", 0.5)

	solution, err := service.Solve(context.Background(), SolveRequest{
		Type: TypeTurnstile, SiteKey: "site", PageURL: "https://x",
	})
	if err != nil {
		t.Fatalf("打码失败: %v", err)
	}
	if solution.Token != "TOKEN-OK" {
		t.Fatalf("令牌异常: %+v", solution)
	}
	if solution.Provider != ProviderCapSolver || solution.TaskID != "fake-task" {
		t.Fatalf("结果元信息异常: %+v", solution)
	}
	if fake.fetchCalls != 3 {
		t.Fatalf("应轮询 3 次，实际 %d", fake.fetchCalls)
	}
}

func TestServiceSolveRequiresAPIKey(t *testing.T) {
	fake := &fakeProvider{kind: ProviderTwoCaptcha, readyAfter: 1, token: "T"}
	service, store := newTestService(t, fake, Options{})
	configureCaptcha(t, store, string(ProviderTwoCaptcha), "", 0)

	if _, err := service.Solve(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "s", PageURL: "https://x"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("未配置 API Key 期望 ErrNotConfigured，实际 %v", err)
	}
	if fake.createCalls != 0 {
		t.Fatal("未配置时不应提交任务")
	}
}

func TestServiceSolveTimeoutAndEmptyToken(t *testing.T) {
	never := &fakeProvider{kind: ProviderTwoCaptcha, readyAfter: 9999, token: "T"}
	service, store := newTestService(t, never, Options{PollInterval: time.Millisecond, PollTimeout: 30 * time.Millisecond})
	configureCaptcha(t, store, string(ProviderTwoCaptcha), "key", 0)

	if _, err := service.Solve(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "s", PageURL: "https://x"}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("轮询超时期望 ErrTimeout，实际 %v", err)
	}

	empty := &fakeProvider{kind: ProviderTwoCaptcha, readyAfter: 1, token: "   "}
	service, store = newTestService(t, empty, Options{})
	configureCaptcha(t, store, string(ProviderTwoCaptcha), "key", 0)
	if _, err := service.Solve(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "s", PageURL: "https://x"}); !errors.Is(err, ErrEmptySolution) {
		t.Fatalf("空令牌期望 ErrEmptySolution，实际 %v", err)
	}
}

func TestServiceSolvePropagatesProviderErrors(t *testing.T) {
	failing := &fakeProvider{kind: ProviderCapSolver, createErr: &ProviderError{Provider: ProviderCapSolver, Code: "ERR", Message: "boom"}}
	service, store := newTestService(t, failing, Options{})
	configureCaptcha(t, store, string(ProviderCapSolver), "key", 0)

	_, err := service.Solve(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "s", PageURL: "https://x"})
	var providerError *ProviderError
	if !errors.As(err, &providerError) || providerError.Code != "ERR" {
		t.Fatalf("应透传平台错误，实际 %v", err)
	}
}

func TestServiceBalanceAndConfiguration(t *testing.T) {
	fake := &fakeProvider{kind: ProviderCapSolver, balance: 1.25}
	service, store := newTestService(t, fake, Options{})
	configureCaptcha(t, store, string(ProviderCapSolver), "cap-key", 0.5)
	ctx := context.Background()

	configured, err := service.Configured(ctx)
	if err != nil || !configured {
		t.Fatalf("应识别为已配置: %v %v", configured, err)
	}
	kind, configured, err := service.ProviderKindOf(ctx)
	if err != nil || !configured || kind != ProviderCapSolver {
		t.Fatalf("平台识别异常: %s %v %v", kind, configured, err)
	}
	threshold, err := service.LowBalanceThreshold(ctx)
	if err != nil || threshold != 0.5 {
		t.Fatalf("阈值读取异常: %v %v", threshold, err)
	}
	balance, err := service.Balance(ctx)
	if err != nil || balance.Amount != 1.25 || balance.Provider != ProviderCapSolver {
		t.Fatalf("余额查询异常: %+v %v", balance, err)
	}

	// 未配置 API Key 时 Balance 应返回 ErrNotConfigured。
	configureCaptcha(t, store, string(ProviderCapSolver), "", 0)
	if err := store.SetValue(ctx, db.SettingCaptchaAPIKey, ""); err != nil {
		t.Fatalf("清空 API Key 失败: %v", err)
	}
	if _, err := service.Balance(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("未配置时期望 ErrNotConfigured，实际 %v", err)
	}
}

func TestServiceRejectsUnknownProvider(t *testing.T) {
	fake := &fakeProvider{kind: ProviderTwoCaptcha, readyAfter: 1, token: "T"}
	service, store := newTestService(t, fake, Options{})
	configureCaptcha(t, store, "unknown-platform", "key", 0)

	if _, err := service.Solve(context.Background(), SolveRequest{Type: TypeRecaptchaV2, SiteKey: "s", PageURL: "https://x"}); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("未知平台期望 ErrUnknownProvider，实际 %v", err)
	}
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Fatal("缺少数据层应报错")
	}
}

// failingDoer 让所有请求以携带完整 URL 的 *url.Error 失败，模拟 DNS/连接失败场景。
type failingDoer struct{}

func (failingDoer) Do(request *http.Request) (*http.Response, error) {
	return nil, &url.Error{
		Op:  request.Method,
		URL: request.URL.String(),
		Err: errors.New("dial tcp: connection refused"),
	}
}

// TestErrorsNeverLeakAPIKey 回归验证：2Captcha 把 API Key 放在查询串里，
// 传输层错误若把完整 URL 带进错误文本，就会经 API 响应 / last_error / 邮件泄露密钥。
func TestErrorsNeverLeakAPIKey(t *testing.T) {
	const apiKey = "SUPER-SECRET-2CAPTCHA-KEY"
	client := &TwoCaptcha{
		apiKey:  apiKey,
		baseURL: "https://2captcha.example.com",
		client:  failingDoer{},
	}
	ctx := context.Background()

	checks := []struct {
		name string
		call func() error
	}{
		{"余额查询", func() error { _, err := client.Balance(ctx); return err }},
		{"结果轮询", func() error { _, _, err := client.Fetch(ctx, "task-1"); return err }},
		{"任务提交", func() error {
			_, err := client.Create(ctx, SolveRequest{
				Type: TypeRecaptchaV2, SiteKey: "site-key", PageURL: "https://panel.example.com/login",
			})
			return err
		}},
	}
	for _, check := range checks {
		err := check.call()
		if err == nil {
			t.Fatalf("%s 应返回错误", check.name)
		}
		if strings.Contains(err.Error(), apiKey) {
			t.Fatalf("%s 的错误信息泄露了 API Key: %v", check.name, err)
		}
		if strings.Contains(err.Error(), "key=") {
			t.Fatalf("%s 的错误信息包含带查询串的 URL: %v", check.name, err)
		}
	}
}
