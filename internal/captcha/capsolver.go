package captcha

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// DefaultCapSolverBaseURL 是 CapSolver 官方接口地址。
	DefaultCapSolverBaseURL = "https://api.capsolver.com"

	// CapSolver 任务类型。
	capSolverReCaptchaV2 = "ReCaptchaV2TaskProxyLess"
	capSolverReCaptchaV3 = "ReCaptchaV3TaskProxyLess"
	capSolverHCaptcha    = "HCaptchaTaskProxyLess"
	capSolverTurnstile   = "AntiTurnstileTaskProxyLess"
)

// CapSolver 是 CapSolver 平台客户端。
type CapSolver struct {
	apiKey  string
	baseURL string
	client  httpDoer
}

// NewCapSolver 构造 CapSolver 客户端；baseURL 为空时使用官方地址。
func NewCapSolver(apiKey, baseURL string, client httpDoer) *CapSolver {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = DefaultCapSolverBaseURL
	}
	if client == nil {
		client = newDefaultHTTPClient()
	}
	return &CapSolver{apiKey: strings.TrimSpace(apiKey), baseURL: trimmed, client: client}
}

// Kind 返回平台标识。
func (c *CapSolver) Kind() ProviderKind {
	return ProviderCapSolver
}

// capSolverCreateResponse 是 createTask 的响应。
type capSolverCreateResponse struct {
	ErrorID          int    `json:"errorId"`
	ErrorCode        string `json:"errorCode"`
	ErrorDescription string `json:"errorDescription"`
	TaskID           string `json:"taskId"`
}

// capSolverResultResponse 是 getTaskResult 的响应。
type capSolverResultResponse struct {
	ErrorID          int    `json:"errorId"`
	ErrorCode        string `json:"errorCode"`
	ErrorDescription string `json:"errorDescription"`
	Status           string `json:"status"`
	Solution         struct {
		Token              string `json:"token"`
		GRecaptchaResponse string `json:"gRecaptchaResponse"`
		HCaptchaToken      string `json:"hcaptchaToken"`
		UserAgent          string `json:"userAgent"`
	} `json:"solution"`
}

// capSolverBalanceResponse 是 getBalance 的响应。
type capSolverBalanceResponse struct {
	ErrorID          int     `json:"errorId"`
	ErrorCode        string  `json:"errorCode"`
	ErrorDescription string  `json:"errorDescription"`
	Balance          float64 `json:"balance"`
}

// Create 提交打码任务。
func (c *CapSolver) Create(ctx context.Context, request SolveRequest) (string, error) {
	task := map[string]any{
		"websiteURL": request.PageURL,
		"websiteKey": request.SiteKey,
	}
	taskType := ""
	switch request.Type {
	case TypeRecaptchaV2:
		taskType = capSolverReCaptchaV2
	case TypeRecaptchaV3:
		taskType = capSolverReCaptchaV3
		if request.Action != "" {
			task["pageAction"] = request.Action
		}
		if request.MinScore > 0 {
			task["minScore"] = request.MinScore
		}
	case TypeTurnstile:
		taskType = capSolverTurnstile
		if request.Action != "" {
			task["action"] = request.Action
		}
	case TypeHCaptcha:
		taskType = capSolverHCaptcha
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedTask, request.Type)
	}
	task["type"] = taskType

	payload := map[string]any{
		"clientKey": c.apiKey,
		"task":      task,
	}
	body, status, err := postJSON(ctx, c.client, c.baseURL+"/createTask", payload)
	if err != nil {
		return "", err
	}
	if err := checkHTTPStatus(c.Kind(), status, "createTask"); err != nil {
		return "", err
	}

	var response capSolverCreateResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return "", fmt.Errorf("captcha: 解析 CapSolver 响应失败: %w", err)
	}
	if response.ErrorID != 0 {
		return "", c.providerError(response.ErrorCode, response.ErrorDescription)
	}
	if strings.TrimSpace(response.TaskID) == "" {
		return "", &ProviderError{Provider: c.Kind(), Message: "任务提交成功但未返回 taskId"}
	}
	return response.TaskID, nil
}

// Fetch 查询任务结果。
func (c *CapSolver) Fetch(ctx context.Context, taskID string) (Solution, bool, error) {
	payload := map[string]any{
		"clientKey": c.apiKey,
		"taskId":    taskID,
	}
	body, status, err := postJSON(ctx, c.client, c.baseURL+"/getTaskResult", payload)
	if err != nil {
		return Solution{}, false, err
	}
	if err := checkHTTPStatus(c.Kind(), status, "getTaskResult"); err != nil {
		return Solution{}, false, err
	}

	var response capSolverResultResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Solution{}, false, fmt.Errorf("captcha: 解析 CapSolver 响应失败: %w", err)
	}
	if response.ErrorID != 0 {
		return Solution{}, false, c.providerError(response.ErrorCode, response.ErrorDescription)
	}
	switch strings.ToLower(strings.TrimSpace(response.Status)) {
	case "processing", "idle", "":
		return Solution{}, false, nil
	case "ready":
		token := firstNonEmpty(
			response.Solution.Token,
			response.Solution.GRecaptchaResponse,
			response.Solution.HCaptchaToken,
		)
		if token == "" {
			return Solution{}, false, &ProviderError{Provider: c.Kind(), Message: "任务完成但未返回令牌"}
		}
		return Solution{Token: token, UserAgent: response.Solution.UserAgent}, true, nil
	default:
		return Solution{}, false, &ProviderError{
			Provider: c.Kind(),
			Code:     response.Status,
			Message:  "任务状态未知",
		}
	}
}

// Balance 查询账户余额。
func (c *CapSolver) Balance(ctx context.Context) (Balance, error) {
	payload := map[string]any{"clientKey": c.apiKey}
	body, status, err := postJSON(ctx, c.client, c.baseURL+"/getBalance", payload)
	if err != nil {
		return Balance{}, err
	}
	if err := checkHTTPStatus(c.Kind(), status, "getBalance"); err != nil {
		return Balance{}, err
	}

	var response capSolverBalanceResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return Balance{}, fmt.Errorf("captcha: 解析 CapSolver 余额响应失败: %w", err)
	}
	if response.ErrorID != 0 {
		return Balance{}, c.providerError(response.ErrorCode, response.ErrorDescription)
	}
	return Balance{Provider: c.Kind(), Amount: response.Balance, Currency: "USD"}, nil
}

// providerError 构造带错误码的平台错误。
func (c *CapSolver) providerError(code, description string) error {
	message := strings.TrimSpace(description)
	if message == "" {
		message = "任务处理失败"
	}
	return &ProviderError{Provider: c.Kind(), Code: strings.TrimSpace(code), Message: message}
}

// firstNonEmpty 返回第一个非空字符串。
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// 编译期断言：两个平台都满足 Provider 接口。
var (
	_ Provider = (*TwoCaptcha)(nil)
	_ Provider = (*CapSolver)(nil)
)
