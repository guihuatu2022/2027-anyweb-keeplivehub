package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"

	"site-keepalive/internal/captcha"
	"site-keepalive/internal/crypto"
	"site-keepalive/internal/db"
)

// 自动表单定位候选选择器（智能识别，命中即用）。
var (
	emailCandidates = []string{
		`input[type="email"]`,
		`input[name="email"]`,
		`input[name="username"]`,
		`input[name="login"]`,
		`input[name="login_email"]`,
		`input[id*="email" i]`,
		`input[id*="user" i]`,
		`input[autocomplete="username"]`,
		`form input[type="text"]`,
	}
	passwordCandidates = []string{
		`input[type="password"]`,
		`input[name="password"]`,
		`input[autocomplete="current-password"]`,
		`input[id*="password" i]`,
	}
	nextCandidates = []string{
		`button[type="submit"]`,
		`input[type="submit"]`,
		`button[id*="next" i]`,
		`button[name="next"]`,
		`a[id*="next" i]`,
		`button`,
	}
	submitCandidates = []string{
		`button[type="submit"]`,
		`input[type="submit"]`,
		`button[name="submit"]`,
		`button[id*="login" i]`,
		`button[id*="submit" i]`,
		`form button`,
	}
	otpCandidates = []string{
		`input[autocomplete="one-time-code"]`,
		`input[name*="otp" i]`,
		`input[name*="code" i]`,
		`input[id*="otp" i]`,
		`input[id*="code" i]`,
		`input[type="tel"]`,
	}
)

// anchorCandidate 是页面上的候选链接。
type anchorCandidate struct {
	Href      string `json:"href"`
	Text      string `json:"text"`
	ID        string `json:"id"`
	ClassName string `json:"className"`
	Aria      string `json:"aria"`
}

// runState 持有单次任务运行期的浏览器状态。
//
// 注意：类型名不可为 runtime —— 本包 chromium.go / engine.go 引用了标准库 runtime，
// 同包内文件块的导入名与包块的类型名冲突会直接导致编译失败。
type runState struct {
	engine  *Engine
	account *db.Account
	page    *rod.Page
	report  *reporter
	ctx     context.Context

	targetSeconds int
	browseSeconds int
	visitedPages  []string
	homeURL       string

	detection         Detection
	captchaType       string
	captchaDurationMS int

	dialogMu      sync.Mutex
	dialogMessage string

	// blockedRequests 由网络层拦截回调（独立 goroutine）写入、由浏览主循环读取，
	// 必须用原子计数，否则 -race 下是数据竞争。
	blockedRequests atomic.Int64
}

// installDialogGuard 监听 alert / confirm / prompt 并一律以"取消"方式关闭，
// 绝不允许点击确认（AGENTS 安全红线 7 第 4 条）。
func (rt *runState) installDialogGuard() {
	page := rt.page
	go page.EachEvent(func(event *proto.PageJavascriptDialogOpening) {
		rt.dialogMu.Lock()
		if rt.dialogMessage == "" {
			rt.dialogMessage = fmt.Sprintf("%s：%s", event.Type, event.Message)
		}
		rt.dialogMu.Unlock()
		_ = proto.PageHandleJavaScriptDialog{Accept: false, PromptText: ""}.Call(page)
	})()
}

// dialogDetected 返回最近一次弹窗描述。
func (rt *runState) dialogDetected() (string, bool) {
	rt.dialogMu.Lock()
	defer rt.dialogMu.Unlock()
	return rt.dialogMessage, rt.dialogMessage != ""
}

// wait 在 ctx 取消时提前返回。
func (rt *runState) wait(duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-rt.ctx.Done():
		return rt.ctx.Err()
	case <-timer.C:
		return nil
	}
}

// navigate 打开目标页面并等待加载。
func (rt *runState) navigate(targetURL string) error {
	trimmed := strings.TrimSpace(targetURL)
	if trimmed == "" {
		return errors.New("登录地址为空")
	}
	rt.report.step(StageNavigate, "正在打开登录页："+trimmed)
	if err := rt.page.Navigate(trimmed); err != nil {
		return fmt.Errorf("打开登录页失败: %w", err)
	}
	_ = rt.page.WaitLoad()
	if err := rt.wait(1200 * time.Millisecond); err != nil {
		return err
	}
	if message, detected := rt.dialogDetected(); detected {
		return fmt.Errorf("%w（%s）", ErrDialogDetected, message)
	}
	current, infoErr := rt.currentURL()
	if infoErr != nil {
		current = trimmed
	}
	rt.report.step(StageNavigate, "登录页已打开："+current)
	return nil
}

// currentURL 返回当前页面地址。
func (rt *runState) currentURL() (string, error) {
	info, err := rt.page.Info()
	if err != nil {
		return "", err
	}
	return info.URL, nil
}

// evalString 执行 JS 并返回字符串结果。
func (rt *runState) evalString(script string, args ...any) (string, error) {
	result, err := rt.page.Eval(script, args...)
	if err != nil {
		return "", err
	}
	return result.Value.Str(), nil
}

// evalBool 执行 JS 并返回布尔结果。
func (rt *runState) evalBool(script string, args ...any) bool {
	result, err := rt.page.Eval(script, args...)
	if err != nil {
		return false
	}
	return result.Value.Bool()
}

// exists 判断选择器是否命中且可见。
func (rt *runState) exists(selector string) bool {
	trimmed := strings.TrimSpace(selector)
	if trimmed == "" {
		return false
	}
	return rt.evalBool(`(sel) => { try { const el = document.querySelector(sel); if (!el) return false; return el.getClientRects().length > 0; } catch (error) { return false; } }`, trimmed)
}

// findSelector 在超时时间内定位目标元素：手动选择器优先，失效时回落自动识别。
func (rt *runState) findSelector(candidates []string, manual string, timeout time.Duration) (string, error) {
	if manual := strings.TrimSpace(manual); manual != "" {
		if rt.waitFor(manual, 3*time.Second) {
			return manual, nil
		}
		rt.engine.logger.Warn("手动 CSS 选择器未命中，回落到智能自动识别", "选择器", manual)
	}
	deadline := time.Now().Add(timeout)
	for {
		for _, candidate := range candidates {
			if rt.exists(candidate) {
				return candidate, nil
			}
		}
		if time.Now().After(deadline) {
			return "", errors.New("未找到目标表单元素（可尝试填写手动 CSS 选择器）")
		}
		if err := rt.wait(250 * time.Millisecond); err != nil {
			return "", err
		}
	}
}

// waitFor 在超时时间内等待选择器出现。
func (rt *runState) waitFor(selector string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if rt.exists(selector) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		if err := rt.wait(250 * time.Millisecond); err != nil {
			return false
		}
	}
}

// waitForSubmitEnabled 等待按钮解除 disabled 状态（打码回调后解锁）。
// 超时仍处于禁用状态时记录警告日志，便于远程排错时定位"回调未生效"。
func (rt *runState) waitForSubmitEnabled(selector string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		enabled := rt.evalBool(`(sel) => { try { const el = document.querySelector(sel); if (!el) return false; if (el.disabled) return false; if ((el.getAttribute('aria-disabled') || '') === 'true') return false; return true; } catch (error) { return false; } }`, selector)
		if enabled {
			return
		}
		if time.Now().After(deadline) {
			rt.engine.logger.Warn("登录按钮在超时后仍为禁用状态（打码回调可能未生效），仍将尝试点击",
				"选择器", selector,
				"超时", timeout.String(),
			)
			return
		}
		if err := rt.wait(400 * time.Millisecond); err != nil {
			return
		}
	}
}

// typeText 按人类打字节奏逐字符输入（触发 input / keyup / change 事件）。
func (rt *runState) typeText(selector, text string) error {
	focused := rt.evalBool(`(sel) => {
  const el = document.querySelector(sel);
  if (!el) return false;
  el.focus();
  const descriptor = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
  if (descriptor && descriptor.set) { descriptor.set.call(el, ''); } else { el.value = ''; }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  return true;
}`, selector)
	if !focused {
		return errors.New("文本框不可用: " + selector)
	}

	for _, character := range text {
		inserted := rt.evalBool(`(sel, value) => {
  const el = document.querySelector(sel);
  if (!el) return false;
  const descriptor = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
  if (descriptor && descriptor.set) { descriptor.set.call(el, el.value + value); } else { el.value = el.value + value; }
  el.dispatchEvent(new InputEvent('input', { bubbles: true, data: value }));
  el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, key: value }));
  return true;
}`, selector, string(character))
		if !inserted {
			return errors.New("输入文本失败: " + selector)
		}
		if err := rt.wait(time.Duration(40+rt.engine.intn(60)) * time.Millisecond); err != nil {
			return err
		}
	}

	rt.evalBool(`(sel) => {
  const el = document.querySelector(sel);
  if (!el) return false;
  el.dispatchEvent(new Event('change', { bubbles: true }));
  el.blur();
  return true;
}`, selector)
	return nil
}

// clickSelector 滚动到元素并点击。
func (rt *runState) clickSelector(selector string) error {
	clicked := rt.evalBool(`(sel) => {
  const el = document.querySelector(sel);
  if (!el) return false;
  el.scrollIntoView({ block: 'center' });
  el.click();
  return true;
}`, selector)
	if !clicked {
		return errors.New("无法点击元素: " + selector)
	}
	return nil
}

// detectCaptcha 扫描页面特征识别验证码类型并提取 sitekey。
func (rt *runState) detectCaptcha() error {
	raw, err := rt.evalString(DetectionScript)
	if err != nil {
		return fmt.Errorf("执行验证码嗅探脚本失败: %w", err)
	}
	detection, err := ParseDetection(raw)
	if err != nil {
		return err
	}
	rt.detection = detection
	if !detection.Detected() {
		rt.report.step(StageDetect, "未检测到人机验证")
		return nil
	}
	rt.report.step(StageDetect, fmt.Sprintf("检测到 %s（sitekey=%s）", captchaLabel(detection.Type), maskSiteKey(detection.SiteKey)))
	return nil
}

// solveCaptchaIfNeeded 按站点策略执行打码并注入令牌。
func (rt *runState) solveCaptchaIfNeeded() error {
	strategy := strings.TrimSpace(rt.account.CaptchaStrategy)
	if strategy == db.CaptchaStrategyDisabled {
		rt.report.step(StageCaptcha, "打码策略为禁用，跳过人机验证直接提交")
		return nil
	}

	captchaType := strings.TrimSpace(rt.account.CaptchaType)
	siteKey := strings.TrimSpace(rt.account.CaptchaSiteKey)
	if strategy == db.CaptchaStrategyAuto || captchaType == "" {
		captchaType = rt.detection.Type
		if siteKey == "" {
			siteKey = rt.detection.SiteKey
		}
	}
	if captchaType == "" {
		rt.report.step(StageCaptcha, "自动识别未发现验证码，直接提交登录表单")
		return nil
	}
	if siteKey == "" {
		return fmt.Errorf("%w: 未提取到 sitekey", ErrCaptchaUnsolved)
	}
	if rt.engine.options.Solver == nil {
		return fmt.Errorf("%w: 未配置打码平台", ErrCaptchaUnsolved)
	}

	pageURL, err := rt.currentURL()
	if err != nil {
		pageURL = rt.account.LoginURL
	}
	rt.report.step(StageCaptcha, fmt.Sprintf("提交打码任务：%s", captchaLabel(captchaType)))
	startedAt := time.Now()
	solution, err := rt.engine.options.Solver.Solve(rt.ctx, captcha.SolveRequest{
		Type:    captcha.TaskType(captchaType),
		SiteKey: siteKey,
		PageURL: pageURL,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCaptchaUnsolved, err)
	}
	rt.captchaType = captchaType
	rt.captchaDurationMS = int(time.Since(startedAt).Milliseconds())

	// 注入令牌并主动触发页面回调。
	// 验证组件可能尚未渲染完成（首次注入触发 0 个回调），此时做有限次重试，
	// 避免"注入看似成功但按钮仍锁定"的假成功，提升 x10Hosting 等两步登录的健壮性。
	const maxInjectAttempts = 3
	callbackCount := 0
	for attempt := 1; attempt <= maxInjectAttempts; attempt++ {
		result, injectErr := rt.page.Eval(TokenInjectionScript, solution.Token)
		if injectErr != nil {
			return fmt.Errorf("注入验证令牌失败: %w", injectErr)
		}
		if result != nil {
			if called := result.Value.Int(); called > callbackCount {
				callbackCount = called
			}
		}
		if callbackCount > 0 || attempt == maxInjectAttempts {
			break
		}
		rt.report.step(StageCaptcha, fmt.Sprintf("页面回调尚未就绪，400 毫秒后重试注入（第 %d/%d 次）", attempt+1, maxInjectAttempts))
		if err := rt.wait(400 * time.Millisecond); err != nil {
			return err
		}
	}
	if callbackCount == 0 {
		rt.engine.logger.Warn("令牌已注入但未触发任何页面回调，登录按钮可能仍处于禁用状态",
			"账号", rt.account.Name,
			"验证类型", captchaType,
		)
	}
	rt.report.step(StageCaptcha, fmt.Sprintf("令牌已注入并触发页面回调 %d 个（耗时 %.1f 秒）", callbackCount, float64(rt.captchaDurationMS)/1000))
	return rt.wait(800 * time.Millisecond)
}

// loginX10 执行 x10Hosting 两步登录。
func (rt *runState) loginX10() Result {
	rt.report.step(StageLogin, "使用 x10Hosting 内置模板（两步登录）")
	return rt.loginTwoStep()
}

// loginAlwaysdata 执行 Alwaysdata 仿真登录（可选 2FA）。
func (rt *runState) loginAlwaysdata() Result {
	rt.report.step(StageLogin, "使用 Alwaysdata 内置模板（单步登录 + 可选 2FA）")
	return rt.loginSingleStep()
}

// loginCustom 执行自定义站点模板。
func (rt *runState) loginCustom() Result {
	if rt.account.LoginMode == db.LoginModeTwoStep {
		rt.report.step(StageLogin, "使用自定义站点模板（两步登录）")
		return rt.loginTwoStep()
	}
	rt.report.step(StageLogin, "使用自定义站点模板（单步登录）")
	return rt.loginSingleStep()
}

// loginTwoStep 执行"先邮箱后密码"的两步登录流程。
func (rt *runState) loginTwoStep() Result {
	emailSelector, err := rt.findSelector(emailCandidates, rt.account.Selectors.Email, 25*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位邮箱输入框失败: %w", err))
	}
	if err := rt.typeText(emailSelector, rt.account.Username); err != nil {
		return rt.fail(StageLogin, err)
	}
	nextSelector, err := rt.findSelector(nextCandidates, rt.account.Selectors.NextButton, 8*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位下一步按钮失败: %w", err))
	}
	rt.report.step(StageLogin, "第一步：提交登录邮箱")
	if err := rt.clickSelector(nextSelector); err != nil {
		return rt.fail(StageLogin, err)
	}

	passwordSelector, err := rt.findSelector(passwordCandidates, rt.account.Selectors.Password, 30*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("等待密码页失败（可能邮箱不被识别）: %w", err))
	}
	rt.report.step(StageLogin, "已进入密码页")

	if err := rt.detectCaptcha(); err != nil {
		rt.engine.logger.Warn("密码页验证码嗅探失败", "错误", err)
	}
	if err := rt.solveCaptchaIfNeeded(); err != nil {
		return rt.fail(StageCaptcha, err)
	}

	if err := rt.typeText(passwordSelector, rt.account.Password); err != nil {
		return rt.fail(StageLogin, err)
	}
	submitSelector, err := rt.findSelector(submitCandidates, rt.account.Selectors.SubmitButton, 8*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位登录按钮失败: %w", err))
	}
	rt.waitForSubmitEnabled(submitSelector, 15*time.Second)
	rt.report.step(StageLogin, "提交登录表单")
	if err := rt.clickSelector(submitSelector); err != nil {
		return rt.fail(StageLogin, err)
	}

	if result := rt.maybeHandleTwoFactor(); result != nil {
		return *result
	}
	return rt.waitLoginSuccess(rt.successPredicate(), 60*time.Second)
}

// loginSingleStep 执行"邮箱与密码同页提交"的单步登录流程。
func (rt *runState) loginSingleStep() Result {
	emailSelector, err := rt.findSelector(emailCandidates, rt.account.Selectors.Email, 25*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位邮箱输入框失败: %w", err))
	}
	if err := rt.typeText(emailSelector, rt.account.Username); err != nil {
		return rt.fail(StageLogin, err)
	}

	passwordSelector, err := rt.findSelector(passwordCandidates, rt.account.Selectors.Password, 15*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位密码输入框失败: %w", err))
	}
	if err := rt.typeText(passwordSelector, rt.account.Password); err != nil {
		return rt.fail(StageLogin, err)
	}

	if err := rt.detectCaptcha(); err != nil {
		rt.engine.logger.Warn("登录页验证码嗅探失败", "错误", err)
	}
	if err := rt.solveCaptchaIfNeeded(); err != nil {
		return rt.fail(StageCaptcha, err)
	}

	submitSelector, err := rt.findSelector(submitCandidates, rt.account.Selectors.SubmitButton, 8*time.Second)
	if err != nil {
		return rt.fail(StageLogin, fmt.Errorf("定位登录按钮失败: %w", err))
	}
	rt.waitForSubmitEnabled(submitSelector, 15*time.Second)
	rt.report.step(StageLogin, "提交登录表单")
	if err := rt.clickSelector(submitSelector); err != nil {
		return rt.fail(StageLogin, err)
	}

	if result := rt.maybeHandleTwoFactor(); result != nil {
		return *result
	}
	return rt.waitLoginSuccess(rt.successPredicate(), 60*time.Second)
}

// maybeHandleTwoFactor 在检测到 2FA 输入框时自动填入 TOTP 动态码。
// 返回 nil 表示没有 2FA 步骤。
func (rt *runState) maybeHandleTwoFactor() *Result {
	if strings.TrimSpace(rt.account.TOTPSecret) == "" {
		return nil
	}
	otpSelector, err := rt.findSelector(otpCandidates, rt.account.Selectors.TwoFactor, 12*time.Second)
	if err != nil {
		return nil
	}
	rt.report.step(StageTwoFactor, "检测到两步验证输入框，正在生成 6 位动态码")
	code, err := crypto.TOTPCode(rt.account.TOTPSecret, rt.engine.now())
	if err != nil {
		result := rt.fail(StageTwoFactor, fmt.Errorf("生成 TOTP 动态码失败: %w", err))
		return &result
	}
	if err := rt.typeText(otpSelector, code); err != nil {
		result := rt.fail(StageTwoFactor, err)
		return &result
	}
	submitSelector, err := rt.findSelector(submitCandidates, rt.account.Selectors.SubmitButton, 8*time.Second)
	if err != nil {
		result := rt.fail(StageTwoFactor, fmt.Errorf("定位两步验证提交按钮失败: %w", err))
		return &result
	}
	if err := rt.clickSelector(submitSelector); err != nil {
		result := rt.fail(StageTwoFactor, err)
		return &result
	}
	rt.report.step(StageTwoFactor, "已提交动态验证码")
	return nil
}

// standardSuccessPredicate 是内置模板的登录成功判据：URL 已离开登录页。
func (rt *runState) standardSuccessPredicate() func(string) bool {
	return func(currentURL string) bool {
		lowered := strings.ToLower(strings.TrimSpace(currentURL))
		if lowered == "" {
			return false
		}
		return !strings.Contains(lowered, "/login") && !strings.Contains(lowered, "signin")
	}
}

// successPredicate 选择最终登录成功判据：
// 用户显式配置了"URL 关键词"和/或"必现元素"时以配置为准，否则使用内置"离开登录页"判据。
func (rt *runState) successPredicate() func(string) bool {
	keyword := strings.ToLower(strings.TrimSpace(rt.account.SuccessURLKeyword))
	selector := strings.TrimSpace(rt.account.SuccessSelector)
	if keyword == "" && selector == "" {
		return rt.standardSuccessPredicate()
	}
	return func(currentURL string) bool {
		if keyword != "" && strings.Contains(strings.ToLower(currentURL), keyword) {
			return true
		}
		if selector != "" && rt.exists(selector) {
			return true
		}
		return false
	}
}

// waitLoginSuccess 轮询等待登录成功。
func (rt *runState) waitLoginSuccess(predicate func(string) bool, timeout time.Duration) Result {
	deadline := time.Now().Add(timeout)
	for {
		if message, detected := rt.dialogDetected(); detected {
			return rt.fail(StageVerify, fmt.Errorf("%w（%s）", ErrDialogDetected, message))
		}
		currentURL, err := rt.currentURL()
		if err == nil && predicate(currentURL) {
			rt.homeURL = currentURL
			rt.report.step(StageVerify, "登录成功："+currentURL)
			return Result{Success: true}
		}
		if time.Now().After(deadline) {
			currentText := ""
			if currentURL != "" {
				currentText = "（当前地址：" + currentURL + "）"
			}
			return rt.fail(StageVerify, fmt.Errorf("%w%s", ErrLoginFailed, currentText))
		}
		if err := rt.wait(700 * time.Millisecond); err != nil {
			return rt.fail(StageVerify, err)
		}
	}
}

// browse 执行 30~600 秒只读仿真浏览。
func (rt *runState) browse() Result {
	router := rt.page.HijackRequests()
	if router != nil {
		addErr := router.Add("*", "", func(hijack *rod.Hijack) {
			method := hijack.Request.Method()
			target := ""
			if parsed := hijack.Request.URL(); parsed != nil {
				target = parsed.String()
			}
			allowed, reason := BrowseRequestAllowed(method, target, rt.account.ReadonlyWhitelist)
			if !allowed {
				rt.blockedRequests.Add(1)
				rt.engine.logger.Warn("已阻断浏览阶段的写请求",
					"方法", method,
					"地址", target,
					"原因", reason,
					"账号", rt.account.Name,
				)
				hijack.Response.Fail(proto.NetworkErrorReasonBlockedByClient)
				return
			}
			hijack.ContinueRequest(&proto.FetchContinueRequest{})
		})
		if addErr != nil {
			_ = router.Stop()
			rt.engine.logger.Warn("启动网络层拦截失败，仅依赖页面级只读策略", "错误", addErr)
		} else {
			go router.Run()
			defer func() {
				_ = router.Stop()
			}()
			rt.report.step(StageBrowse, "已启用网络层拦截：阻断 DELETE/PUT/PATCH 与非白名单 POST")
		}
	}

	startedAt := time.Now()
	deadline := startedAt.Add(time.Duration(rt.targetSeconds) * time.Second)
	rt.report.step(StageBrowse, fmt.Sprintf("进入只读仿真浏览，目标 %d 秒", rt.targetSeconds))
	lastReportAt := time.Now()

	for time.Now().Before(deadline) {
		if err := rt.ctx.Err(); err != nil {
			return rt.fail(StageBrowse, err)
		}
		if message, detected := rt.dialogDetected(); detected {
			return rt.fail(StageBrowse, fmt.Errorf("%w（%s）", ErrDialogDetected, message))
		}

		rt.scrollStep()
		rt.mouseJiggle()
		if rt.engine.intn(100) < 55 {
			if target, err := rt.pickReadonlyLink(); err == nil && target != "" {
				rt.followReadonlyLink(target)
			}
		}

		rt.browseSeconds = int(time.Since(startedAt).Seconds())
		if rt.browseSeconds > rt.targetSeconds {
			rt.browseSeconds = rt.targetSeconds
		}
		if time.Since(lastReportAt) >= 5*time.Second {
			lastReportAt = time.Now()
			rt.report.step(StageBrowse, fmt.Sprintf("正在只读浏览 %d/%d 秒（已访问 %d 个白名单页面，阻断 %d 个写请求）",
				rt.browseSeconds, rt.targetSeconds, len(rt.visitedPages), rt.blockedRequests.Load()))
		}
		if err := rt.wait(time.Duration(1000+rt.engine.intn(1200)) * time.Millisecond); err != nil {
			return rt.fail(StageBrowse, err)
		}
	}

	rt.browseSeconds = rt.targetSeconds
	rt.report.step(StageBrowse, fmt.Sprintf("只读浏览结束：停留 %d 秒，访问白名单页面 %d 个", rt.browseSeconds, len(rt.visitedPages)))
	return rt.success()
}

// scrollStep 平滑分段滚动页面。
func (rt *runState) scrollStep() {
	_, _ = rt.page.Eval(`(delta) => { window.scrollBy({ top: delta, left: 0, behavior: 'smooth' }); return window.scrollY; }`, 180+rt.engine.intn(420))
}

// mouseJiggle 在空白处产生轻微的鼠标移动事件。
func (rt *runState) mouseJiggle() {
	_, _ = rt.page.Eval(`(x, y) => { document.dispatchEvent(new MouseEvent('mousemove', { bubbles: true, clientX: x, clientY: y })); return true; }`, 60+rt.engine.intn(900), 80+rt.engine.intn(560))
}

// pickReadonlyLink 从页面链接中挑选一个符合白名单且无危险关键词的目标。
func (rt *runState) pickReadonlyLink() (string, error) {
	raw, err := rt.evalString(`() => {
  const items = [];
  const links = document.querySelectorAll('a[href]');
  for (const link of links) {
    items.push({
      href: link.href || '',
      text: (link.innerText || link.textContent || '').trim().slice(0, 120),
      id: link.id || '',
      className: String(link.className || ''),
      aria: link.getAttribute('aria-label') || ''
    });
    if (items.length >= 200) { break; }
  }
  return JSON.stringify(items);
}`)
	if err != nil {
		return "", err
	}
	var candidates []anchorCandidate
	if err := json.Unmarshal([]byte(raw), &candidates); err != nil {
		return "", fmt.Errorf("解析页面链接失败: %w", err)
	}

	allowed := make([]string, 0, 8)
	for _, candidate := range candidates {
		href := strings.TrimSpace(candidate.Href)
		if href == "" {
			continue
		}
		lowered := strings.ToLower(href)
		if strings.HasPrefix(lowered, "javascript:") || strings.HasPrefix(lowered, "mailto:") || strings.HasPrefix(lowered, "tel:") {
			continue
		}
		if !MatchReadonlyWhitelist(href, rt.account.ReadonlyWhitelist) {
			continue
		}
		if _, dangerous := ContainsDangerousKeyword(candidate.Text, candidate.Href, candidate.ID, candidate.ClassName, candidate.Aria); dangerous {
			continue
		}
		if rt.visited(href) {
			continue
		}
		allowed = append(allowed, href)
	}
	if len(allowed) == 0 {
		return "", nil
	}
	return allowed[rt.engine.intn(len(allowed))], nil
}

// visited 判断链接是否已经访问过。
func (rt *runState) visited(href string) bool {
	for _, existing := range rt.visitedPages {
		if existing == href {
			return true
		}
	}
	return false
}

// followReadonlyLink 点击白名单链接、记录访问并在浏览后返回首页。
func (rt *runState) followReadonlyLink(href string) {
	clicked := rt.evalBool(`(target) => {
  const links = Array.from(document.querySelectorAll('a[href]'));
  const found = links.find((link) => link.href === target);
  if (!found) return false;
  found.removeAttribute('target');
  found.scrollIntoView({ block: 'center' });
  found.click();
  return true;
}`, href)
	if !clicked {
		return
	}
	rt.visitedPages = append(rt.visitedPages, href)
	rt.report.step(StageBrowse, "访问只读页面："+href)
	if err := rt.wait(time.Duration(1500+rt.engine.intn(1500)) * time.Millisecond); err != nil {
		return
	}
	if rt.homeURL != "" {
		if err := rt.page.Navigate(rt.homeURL); err == nil {
			_ = rt.page.WaitLoad()
			_ = rt.wait(600 * time.Millisecond)
		}
	}
}

// captureScreenshot 截取完整页面并落盘，返回文件名（失败返回空串）。
func (rt *runState) captureScreenshot() string {
	if rt.page == nil {
		return ""
	}
	data, err := rt.page.Screenshot(true, nil)
	if err != nil || len(data) == 0 {
		rt.engine.logger.Warn("失败截图采集失败", "错误", err)
		return ""
	}
	name := fmt.Sprintf("shot-%d-%d-%04d.png", rt.account.ID, rt.engine.now().Unix(), rt.engine.intn(10000))
	fullPath := filepath.Join(rt.engine.screenshotsDir, name)
	if err := os.WriteFile(fullPath, data, 0o600); err != nil {
		rt.engine.logger.Warn("保存失败截图失败", "错误", err)
		return ""
	}
	return name
}

// success 构造成功结果。
func (rt *runState) success() Result {
	rt.report.step(StageDone, "任务完成")
	return Result{
		Success:           true,
		BrowseSeconds:     rt.browseSeconds,
		VisitedPages:      rt.visitedPages,
		CaptchaType:       rt.captchaType,
		CaptchaDurationMS: rt.captchaDurationMS,
		Steps:             rt.report.stepsSnapshot(),
	}
}

// fail 构造失败结果（销毁浏览器前先截图）。
func (rt *runState) fail(stage string, err error) Result {
	message := "未知错误"
	if err != nil {
		message = err.Error()
	}
	rt.report.step(stage, "失败："+message)

	screenshot := rt.captureScreenshot()
	if screenshot != "" {
		rt.report.step(StageScreenshot, "已保存失败截图："+screenshot)
	}

	visited := rt.visitedPages
	if visited == nil {
		visited = []string{}
	}
	return Result{
		Success:           false,
		BrowseSeconds:     rt.browseSeconds,
		VisitedPages:      visited,
		CaptchaType:       rt.captchaType,
		CaptchaDurationMS: rt.captchaDurationMS,
		ErrorStage:        stage,
		ErrorMessage:      message,
		ScreenshotPath:    screenshot,
		Steps:             rt.report.stepsSnapshot(),
	}
}

// captchaLabel 返回验证码类型中文名。
func captchaLabel(captchaType string) string {
	switch strings.TrimSpace(captchaType) {
	case "recaptcha_v2":
		return "reCAPTCHA v2"
	case "recaptcha_v3":
		return "reCAPTCHA v3"
	case "turnstile":
		return "Cloudflare Turnstile"
	case "hcaptcha":
		return "hCaptcha"
	default:
		return "未检测到人机验证"
	}
}

// maskSiteKey 对 sitekey 做脱敏展示。
func maskSiteKey(siteKey string) string {
	return crypto.Mask(siteKey)
}
