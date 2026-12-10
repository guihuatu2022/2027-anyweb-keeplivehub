package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// accountColumns 是账号表的完整列清单，保证 SELECT 与 scanAccount 字段顺序严格一致。
const accountColumns = `id, name, site, enabled, login_url, login_mode, username,
	password_enc, totp_secret_enc, selectors_json, captcha_strategy, captcha_type, captcha_sitekey,
	success_url_keyword, success_selector, browse_min_seconds, browse_max_seconds,
	interval_days, interval_jitter_hours, readonly_whitelist, proxy_mode, proxy_url, proxy_username,
	proxy_password_enc, notify_policy, last_run_at, next_run_at, last_status, last_error,
	created_at, updated_at`

// rowScanner 抽象 *sql.Row 与 *sql.Rows 的公共 Scan 方法。
type rowScanner interface {
	Scan(dest ...any) error
}

// scanAccount 把一行账号数据读入 Account。
// includeSecrets 为 false 时不执行解密，仅填充 Has* 标记，避免列表接口无谓地
// 把全部账号密码解密进内存。
func (s *Store) scanAccount(scanner rowScanner, includeSecrets bool) (*Account, error) {
	var (
		account          Account
		enabled          int
		passwordEnc      string
		totpEnc          string
		proxyPasswordEnc string
		selectorsJSON    string
		whitelistJSON    string
		lastRunAt        sql.NullInt64
	)
	if err := scanner.Scan(
		&account.ID, &account.Name, &account.Site, &enabled, &account.LoginURL, &account.LoginMode,
		&account.Username, &passwordEnc, &totpEnc, &selectorsJSON, &account.CaptchaStrategy,
		&account.CaptchaType, &account.CaptchaSiteKey, &account.SuccessURLKeyword,
		&account.SuccessSelector, &account.BrowseMinSeconds, &account.BrowseMaxSeconds,
		&account.IntervalDays, &account.IntervalJitterHours, &whitelistJSON, &account.ProxyMode,
		&account.ProxyURL, &account.ProxyUsername, &proxyPasswordEnc, &account.NotifyPolicy,
		&lastRunAt, &account.NextRunAt, &account.LastStatus, &account.LastError,
		&account.CreatedAt, &account.UpdatedAt,
	); err != nil {
		return nil, err
	}

	account.Enabled = enabled == 1
	if lastRunAt.Valid {
		account.LastRunAt = lastRunAt.Int64
	}
	account.HasPassword = passwordEnc != ""
	account.HasTOTPSecret = totpEnc != ""
	account.HasProxyPassword = proxyPasswordEnc != ""

	account.Selectors = Selectors{}
	if trimmed := strings.TrimSpace(selectorsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &account.Selectors); err != nil {
			return nil, fmt.Errorf("db: 账号 %d 的表单选择器 JSON 已损坏: %w", account.ID, err)
		}
	}

	account.ReadonlyWhitelist = []string{}
	if trimmed := strings.TrimSpace(whitelistJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &account.ReadonlyWhitelist); err != nil {
			return nil, fmt.Errorf("db: 账号 %d 的只读白名单 JSON 已损坏: %w", account.ID, err)
		}
	}
	if account.ReadonlyWhitelist == nil {
		account.ReadonlyWhitelist = []string{}
	}

	if includeSecrets {
		plaintext, err := s.openField(passwordEnc)
		if err != nil {
			return nil, err
		}
		account.Password = plaintext

		plaintext, err = s.openField(totpEnc)
		if err != nil {
			return nil, err
		}
		account.TOTPSecret = plaintext

		plaintext, err = s.openField(proxyPasswordEnc)
		if err != nil {
			return nil, err
		}
		account.ProxyPassword = plaintext
	}
	return &account, nil
}

// CreateAccount 新建保活账号，敏感字段加密后落盘，返回自增 ID。
func (s *Store) CreateAccount(ctx context.Context, account *Account) (int64, error) {
	if account == nil {
		return 0, fmt.Errorf("db: 账号对象为空")
	}
	account.Normalize()
	if err := account.Validate(); err != nil {
		return 0, err
	}

	now := time.Now().Unix()
	if account.CreatedAt == 0 {
		account.CreatedAt = now
	}
	account.UpdatedAt = now
	if account.LastStatus == "" {
		account.LastStatus = StatusPending
	}

	selectorsJSON, whitelistJSON, err := encodeAccountJSON(account)
	if err != nil {
		return 0, err
	}
	passwordEnc, totpEnc, proxyPasswordEnc, err := s.sealAccountSecrets(account)
	if err != nil {
		return 0, err
	}

	const insert = `INSERT INTO accounts(
		name, site, enabled, login_url, login_mode, username, password_enc, totp_secret_enc,
		selectors_json, captcha_strategy, captcha_type, captcha_sitekey, success_url_keyword,
		success_selector, browse_min_seconds, browse_max_seconds, interval_days,
		interval_jitter_hours, readonly_whitelist, proxy_mode, proxy_url, proxy_username,
		proxy_password_enc, notify_policy, last_run_at, next_run_at, last_status, last_error,
		created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	result, err := s.db.ExecContext(ctx, insert,
		account.Name, account.Site, boolToInt(account.Enabled), account.LoginURL, account.LoginMode,
		account.Username, passwordEnc, totpEnc, selectorsJSON, account.CaptchaStrategy,
		account.CaptchaType, account.CaptchaSiteKey, account.SuccessURLKeyword,
		account.SuccessSelector, account.BrowseMinSeconds, account.BrowseMaxSeconds,
		account.IntervalDays, account.IntervalJitterHours, whitelistJSON, account.ProxyMode,
		account.ProxyURL, account.ProxyUsername, proxyPasswordEnc, account.NotifyPolicy,
		nullableUnix(account.LastRunAt), account.NextRunAt, account.LastStatus, account.LastError,
		account.CreatedAt, account.UpdatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%w: 账号名称 %q 已存在", ErrDuplicate, account.Name)
		}
		return 0, fmt.Errorf("db: 创建保活账号失败: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("db: 获取账号 ID 失败: %w", err)
	}
	account.ID = id
	return id, nil
}

// UpdateAccount 全量更新保活账号（含敏感字段）。
//
// 注意：本方法不会保留旧密码。后台编辑接口若希望"密码留空则保持原值"，
// 必须先把旧值读入 account 再提交，这一合并语义由 API 层负责。
func (s *Store) UpdateAccount(ctx context.Context, account *Account) error {
	if account == nil {
		return fmt.Errorf("db: 账号对象为空")
	}
	if account.ID <= 0 {
		return fmt.Errorf("db: 更新账号时必须提供有效 ID")
	}
	account.Normalize()
	if err := account.Validate(); err != nil {
		return err
	}
	account.UpdatedAt = time.Now().Unix()

	selectorsJSON, whitelistJSON, err := encodeAccountJSON(account)
	if err != nil {
		return err
	}
	passwordEnc, totpEnc, proxyPasswordEnc, err := s.sealAccountSecrets(account)
	if err != nil {
		return err
	}

	const update = `UPDATE accounts SET
		name = ?, site = ?, enabled = ?, login_url = ?, login_mode = ?, username = ?,
		password_enc = ?, totp_secret_enc = ?, selectors_json = ?, captcha_strategy = ?,
		captcha_type = ?, captcha_sitekey = ?, success_url_keyword = ?, success_selector = ?,
		browse_min_seconds = ?, browse_max_seconds = ?, interval_days = ?,
		interval_jitter_hours = ?, readonly_whitelist = ?, proxy_mode = ?, proxy_url = ?,
		proxy_username = ?, proxy_password_enc = ?, notify_policy = ?, last_run_at = ?,
		next_run_at = ?, last_status = ?, last_error = ?, updated_at = ?
		WHERE id = ?`

	result, err := s.db.ExecContext(ctx, update,
		account.Name, account.Site, boolToInt(account.Enabled), account.LoginURL, account.LoginMode,
		account.Username, passwordEnc, totpEnc, selectorsJSON, account.CaptchaStrategy,
		account.CaptchaType, account.CaptchaSiteKey, account.SuccessURLKeyword,
		account.SuccessSelector, account.BrowseMinSeconds, account.BrowseMaxSeconds,
		account.IntervalDays, account.IntervalJitterHours, whitelistJSON, account.ProxyMode,
		account.ProxyURL, account.ProxyUsername, proxyPasswordEnc, account.NotifyPolicy,
		nullableUnix(account.LastRunAt), account.NextRunAt, account.LastStatus, account.LastError,
		account.UpdatedAt, account.ID,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: 账号名称 %q 已存在", ErrDuplicate, account.Name)
		}
		return fmt.Errorf("db: 更新保活账号失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 更新账号后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 账号 %d 不存在", ErrNotFound, account.ID)
	}
	return nil
}

// GetAccount 按 ID 读取账号，包含解密后的凭据明文（仅限内存使用）。
func (s *Store) GetAccount(ctx context.Context, id int64) (*Account, error) {
	query := `SELECT ` + accountColumns + ` FROM accounts WHERE id = ?`
	account, err := s.scanAccount(s.db.QueryRowContext(ctx, query, id), true)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, fmt.Errorf("%w: 账号 %d 不存在", ErrNotFound, id)
		}
		return nil, fmt.Errorf("db: 查询账号 %d 失败: %w", id, err)
	}
	return account, nil
}

// GetAccountByName 按账号名称读取账号，包含解密后的凭据明文。
func (s *Store) GetAccountByName(ctx context.Context, name string) (*Account, error) {
	query := `SELECT ` + accountColumns + ` FROM accounts WHERE name = ?`
	account, err := s.scanAccount(s.db.QueryRowContext(ctx, query, strings.TrimSpace(name)), true)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, fmt.Errorf("%w: 账号 %q 不存在", ErrNotFound, name)
		}
		return nil, fmt.Errorf("db: 查询账号 %q 失败: %w", name, err)
	}
	return account, nil
}

// ListAccounts 列出全部账号，出于最小权限原则不解密任何凭据，
// 仅以 HasPassword / HasTOTPSecret / HasProxyPassword 表明是否已配置。
func (s *Store) ListAccounts(ctx context.Context) ([]*Account, error) {
	query := `SELECT ` + accountColumns + ` FROM accounts ORDER BY id ASC`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("db: 列出保活账号失败: %w", err)
	}
	defer rows.Close()

	return collectAccounts(s, rows)
}

// DeleteAccount 删除账号；其历史执行日志保留（account_id 置空），便于事后审计。
func (s *Store) DeleteAccount(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("db: 删除账号 %d 失败: %w", id, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 删除账号后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 账号 %d 不存在", ErrNotFound, id)
	}
	return nil
}

// SetAccountEnabled 启用或停用账号。
func (s *Store) SetAccountEnabled(ctx context.Context, id int64, enabled bool) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE accounts SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled), time.Now().Unix(), id,
	)
	if err != nil {
		return fmt.Errorf("db: 切换账号 %d 启停状态失败: %w", id, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 切换启停后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 账号 %d 不存在", ErrNotFound, id)
	}
	return nil
}

// MarkAccountRun 记录一次执行结果并写入下一次计划执行时间。
func (s *Store) MarkAccountRun(ctx context.Context, id, lastRunAt, nextRunAt int64, status, lastError string) error {
	status = strings.TrimSpace(status)
	if status == "" {
		status = StatusPending
	}
	result, err := s.db.ExecContext(ctx,
		`UPDATE accounts SET last_run_at = ?, next_run_at = ?, last_status = ?, last_error = ?, updated_at = ?
		 WHERE id = ?`,
		nullableUnix(lastRunAt), nextRunAt, status, lastError, time.Now().Unix(), id,
	)
	if err != nil {
		return fmt.Errorf("db: 更新账号 %d 执行状态失败: %w", id, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 更新执行状态后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 账号 %d 不存在", ErrNotFound, id)
	}
	return nil
}

// SetAccountSchedule 仅更新下一次计划执行时间。
func (s *Store) SetAccountSchedule(ctx context.Context, id, nextRunAt int64) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE accounts SET next_run_at = ?, updated_at = ? WHERE id = ?`,
		nextRunAt, time.Now().Unix(), id,
	); err != nil {
		return fmt.Errorf("db: 更新账号 %d 计划时间失败: %w", id, err)
	}
	return nil
}

// DueAccounts 返回当前到期的启用账号（next_run_at 为 0 视为从未排期、立即到期）。
// 出于最小权限原则不解密凭据，调用方需要凭据时再用 GetAccount 单独读取。
func (s *Store) DueAccounts(ctx context.Context, now int64, limit int) ([]*Account, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT ` + accountColumns + ` FROM accounts
		WHERE enabled = 1 AND (next_run_at = 0 OR next_run_at <= ?)
		ORDER BY next_run_at ASC, id ASC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, now, limit)
	if err != nil {
		return nil, fmt.Errorf("db: 查询到期账号失败: %w", err)
	}
	defer rows.Close()

	return collectAccounts(s, rows)
}

// CountAccounts 统计账号总数与启用数。
func (s *Store) CountAccounts(ctx context.Context) (total int64, enabled int64, err error) {
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0) FROM accounts`,
	).Scan(&total, &enabled); err != nil {
		return 0, 0, fmt.Errorf("db: 统计账号数量失败: %w", err)
	}
	return total, enabled, nil
}

// Normalize 规范化账号字段并填充站点模板默认值，保证入库数据稳定一致。
func (a *Account) Normalize() {
	a.Name = strings.TrimSpace(a.Name)
	a.Site = strings.TrimSpace(a.Site)
	a.LoginURL = strings.TrimSpace(a.LoginURL)
	a.LoginMode = strings.TrimSpace(a.LoginMode)
	a.Username = strings.TrimSpace(a.Username)
	a.TOTPSecret = strings.TrimSpace(a.TOTPSecret)
	a.CaptchaStrategy = strings.TrimSpace(a.CaptchaStrategy)
	a.CaptchaType = strings.TrimSpace(a.CaptchaType)
	a.CaptchaSiteKey = strings.TrimSpace(a.CaptchaSiteKey)
	a.SuccessURLKeyword = strings.TrimSpace(a.SuccessURLKeyword)
	a.SuccessSelector = strings.TrimSpace(a.SuccessSelector)
	a.ProxyMode = strings.TrimSpace(a.ProxyMode)
	a.ProxyURL = strings.TrimSpace(a.ProxyURL)
	a.ProxyUsername = strings.TrimSpace(a.ProxyUsername)
	a.NotifyPolicy = strings.TrimSpace(a.NotifyPolicy)
	a.LastStatus = strings.TrimSpace(a.LastStatus)
	a.LastError = strings.TrimSpace(a.LastError)

	if a.Site == "" {
		a.Site = SiteCustom
	}
	template := DefaultAccount(a.Site)
	if a.LoginURL == "" {
		a.LoginURL = template.LoginURL
	}
	if a.LoginMode == "" {
		a.LoginMode = template.LoginMode
	}
	if a.CaptchaStrategy == "" {
		a.CaptchaStrategy = CaptchaStrategyAuto
	}
	if a.NotifyPolicy == "" {
		a.NotifyPolicy = NotifyPolicyAll
	}
	if a.ProxyMode == "" {
		a.ProxyMode = ProxyModeDirect
	}
	if a.BrowseMinSeconds == 0 {
		a.BrowseMinSeconds = DefaultBrowseMinSeconds
	}
	if a.BrowseMaxSeconds == 0 {
		a.BrowseMaxSeconds = DefaultBrowseMaxSeconds
	}
	if a.IntervalDays == 0 {
		a.IntervalDays = template.IntervalDays
	}
	if a.LastStatus == "" {
		a.LastStatus = StatusPending
	}
	if a.ReadonlyWhitelist == nil && len(template.ReadonlyWhitelist) > 0 {
		a.ReadonlyWhitelist = append([]string{}, template.ReadonlyWhitelist...)
	}
	a.ReadonlyWhitelist = normalizeWhitelist(a.ReadonlyWhitelist)

	// 直连模式下清空代理配置，避免残留的代理凭据被误用或泄露。
	if a.ProxyMode == ProxyModeDirect {
		a.ProxyURL = ""
		a.ProxyUsername = ""
		a.ProxyPassword = ""
	}
}

// Validate 校验账号字段完整性。结构化校验只保证数据自洽，
// 针对 SSRF 的地址黑名单策略由 API 层在接收请求时执行。
func (a *Account) Validate() error {
	if a.Name == "" {
		return fmt.Errorf("db: 账号名称不能为空")
	}
	if len([]rune(a.Name)) > 100 {
		return fmt.Errorf("db: 账号名称过长（最多 100 个字符）")
	}

	switch a.Site {
	case SiteX10, SiteAlwaysdata, SiteCustom:
	default:
		return fmt.Errorf("db: 未知站点模板 %q（可选 x10 / alwaysdata / custom）", a.Site)
	}
	switch a.LoginMode {
	case LoginModeSingle, LoginModeTwoStep:
	default:
		return fmt.Errorf("db: 账号 %q 的登录步骤模式 %q 非法（可选 single / two_step）", a.Name, a.LoginMode)
	}
	if a.Username == "" {
		return fmt.Errorf("db: 账号 %q 的登录用户名不能为空", a.Name)
	}
	if err := validateWebURL(a.LoginURL); err != nil {
		return fmt.Errorf("db: 账号 %q 的登录地址非法: %w", a.Name, err)
	}

	if a.BrowseMinSeconds < MinBrowseSeconds || a.BrowseMinSeconds > MaxBrowseSeconds {
		return fmt.Errorf("db: 账号 %q 的浏览时长下限必须在 %d~%d 秒之间", a.Name, MinBrowseSeconds, MaxBrowseSeconds)
	}
	if a.BrowseMaxSeconds < MinBrowseSeconds || a.BrowseMaxSeconds > MaxBrowseSeconds {
		return fmt.Errorf("db: 账号 %q 的浏览时长上限必须在 %d~%d 秒之间", a.Name, MinBrowseSeconds, MaxBrowseSeconds)
	}
	if a.BrowseMinSeconds > a.BrowseMaxSeconds {
		return fmt.Errorf("db: 账号 %q 的浏览时长下限不能大于上限", a.Name)
	}
	if a.IntervalDays < 1 || a.IntervalDays > MaxIntervalDays {
		return fmt.Errorf("db: 账号 %q 的保活周期必须在 1~%d 天之间", a.Name, MaxIntervalDays)
	}
	if a.IntervalJitterHours < 0 || a.IntervalJitterHours > MaxJitterHours {
		return fmt.Errorf("db: 账号 %q 的随机抖动必须在 0~%d 小时之间", a.Name, MaxJitterHours)
	}

	switch a.CaptchaStrategy {
	case CaptchaStrategyAuto, CaptchaStrategyDisabled:
	case CaptchaStrategyManual:
		switch a.CaptchaType {
		case CaptchaTypeRecaptchaV2, CaptchaTypeRecaptchaV3, CaptchaTypeTurnstile, CaptchaTypeHCaptcha:
		default:
			return fmt.Errorf("db: 账号 %q 手动指定打码时必须提供合法验证类型", a.Name)
		}
	default:
		return fmt.Errorf("db: 账号 %q 的打码策略 %q 非法（可选 auto / manual / disabled）", a.Name, a.CaptchaStrategy)
	}

	switch a.ProxyMode {
	case ProxyModeDirect:
	case ProxyModeHTTP:
		if err := validateProxyURL(a.ProxyURL, "http", "https"); err != nil {
			return fmt.Errorf("db: 账号 %q 的 HTTP 代理地址非法: %w", a.Name, err)
		}
	case ProxyModeSOCKS5:
		if err := validateProxyURL(a.ProxyURL, "socks5", "socks5h"); err != nil {
			return fmt.Errorf("db: 账号 %q 的 SOCKS5 代理地址非法: %w", a.Name, err)
		}
	default:
		return fmt.Errorf("db: 账号 %q 的代理模式 %q 非法（可选 direct / http / socks5）", a.Name, a.ProxyMode)
	}

	if len(a.ReadonlyWhitelist) > MaxWhitelistEntries {
		return fmt.Errorf("db: 账号 %q 的只读白名单条目过多（最多 %d 条）", a.Name, MaxWhitelistEntries)
	}

	switch a.NotifyPolicy {
	case NotifyPolicyAll, NotifyPolicyFailureOnly:
	default:
		return fmt.Errorf("db: 账号 %q 的通知策略 %q 非法（可选 all / failure_only）", a.Name, a.NotifyPolicy)
	}
	return nil
}

// encodeAccountJSON 序列化结构化字段。
func encodeAccountJSON(account *Account) (selectorsJSON string, whitelistJSON string, err error) {
	selectors, err := json.Marshal(account.Selectors)
	if err != nil {
		return "", "", fmt.Errorf("db: 序列化表单选择器失败: %w", err)
	}
	whitelist := account.ReadonlyWhitelist
	if whitelist == nil {
		whitelist = []string{}
	}
	encodedWhitelist, err := json.Marshal(whitelist)
	if err != nil {
		return "", "", fmt.Errorf("db: 序列化只读白名单失败: %w", err)
	}
	return string(selectors), string(encodedWhitelist), nil
}

// sealAccountSecrets 加密账号的三个敏感字段。
func (s *Store) sealAccountSecrets(account *Account) (passwordEnc, totpEnc, proxyPasswordEnc string, err error) {
	if passwordEnc, err = s.sealField(account.Password); err != nil {
		return "", "", "", err
	}
	if totpEnc, err = s.sealField(account.TOTPSecret); err != nil {
		return "", "", "", err
	}
	if proxyPasswordEnc, err = s.sealField(account.ProxyPassword); err != nil {
		return "", "", "", err
	}
	return passwordEnc, totpEnc, proxyPasswordEnc, nil
}

// collectAccounts 遍历结果集并关闭游标。
func collectAccounts(s *Store, rows *sql.Rows) ([]*Account, error) {
	var accounts []*Account
	for rows.Next() {
		account, err := s.scanAccount(rows, false)
		if err != nil {
			return nil, fmt.Errorf("db: 读取账号记录失败: %w", err)
		}
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: 遍历账号记录失败: %w", err)
	}
	return accounts, nil
}

// normalizeWhitelist 清理只读白名单：去空白、去空项、去重并保持顺序。
func normalizeWhitelist(entries []string) []string {
	if len(entries) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(entries))
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		result = append(result, trimmed)
	}
	return result
}

// validateWebURL 校验站点地址为 http/https 且带主机名。
func validateWebURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("无法解析 URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("协议仅允许 http / https，实际 %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return fmt.Errorf("缺少主机名")
	}
	return nil
}

// validateProxyURL 校验代理地址为指定协议且带主机与端口。
func validateProxyURL(raw string, allowedSchemes ...string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("无法解析代理地址: %w", err)
	}
	allowed := false
	for _, scheme := range allowedSchemes {
		if parsed.Scheme == scheme {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("代理协议仅允许 %s，实际 %q", strings.Join(allowedSchemes, " / "), parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("代理地址缺少主机名")
	}
	if parsed.Port() == "" {
		return fmt.Errorf("代理地址缺少端口")
	}
	return nil
}

// boolToInt 把布尔值转成 SQLite 的 0/1 整数。
func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// nullableUnix 把 0 值转换为 SQL NULL，避免"从未执行"被误读为 1970-01-01。
func nullableUnix(seconds int64) any {
	if seconds <= 0 {
		return nil
	}
	return seconds
}
