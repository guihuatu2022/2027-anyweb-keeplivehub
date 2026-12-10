package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// logColumns 是执行日志表的完整列清单。
const logColumns = `id, account_id, account_name, trigger_kind, status, started_at, finished_at,
	duration_seconds, browse_seconds, captcha_type, captcha_duration_ms, visited_pages, steps,
	error_stage, error_message, screenshot_path, created_at`

// StartLog 创建一条执行中日志，返回日志 ID。
func (s *Store) StartLog(ctx context.Context, entry *ExecutionLog) (int64, error) {
	if entry == nil {
		return 0, fmt.Errorf("db: 执行日志对象为空")
	}
	entry.AccountName = strings.TrimSpace(entry.AccountName)
	if entry.AccountName == "" {
		return 0, fmt.Errorf("db: 执行日志缺少账号名称快照")
	}
	entry.Trigger = strings.TrimSpace(entry.Trigger)
	switch entry.Trigger {
	case TriggerSchedule, TriggerManual:
	default:
		return 0, fmt.Errorf("db: 执行日志触发方式 %q 非法（可选 schedule / manual）", entry.Trigger)
	}
	entry.Status = strings.TrimSpace(entry.Status)
	if entry.Status == "" {
		entry.Status = StatusRunning
	}
	now := time.Now().Unix()
	if entry.StartedAt <= 0 {
		entry.StartedAt = now
	}
	entry.CreatedAt = now

	visitedJSON, stepsJSON, err := encodeLogJSON(entry)
	if err != nil {
		return 0, err
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT INTO execution_logs(
			account_id, account_name, trigger_kind, status, started_at, finished_at,
			duration_seconds, browse_seconds, captcha_type, captcha_duration_ms,
			visited_pages, steps, error_stage, error_message, screenshot_path, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nullableAccountID(entry.AccountID), entry.AccountName, entry.Trigger, entry.Status,
		entry.StartedAt, entry.FinishedAt, entry.DurationSeconds, entry.BrowseSeconds,
		entry.CaptchaType, entry.CaptchaDurationMS, visitedJSON, stepsJSON,
		entry.ErrorStage, entry.ErrorMessage, entry.ScreenshotPath, entry.CreatedAt,
	)
	if err != nil {
		return 0, fmt.Errorf("db: 创建执行日志失败: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("db: 获取执行日志 ID 失败: %w", err)
	}
	entry.ID = id
	return id, nil
}

// FinishLog 结束一条执行日志，写入最终状态、耗时、步骤轨迹与截图路径。
// 未提供 FinishedAt 时取当前时间，未提供 DurationSeconds 时自动按起止时间计算。
//
// 需要特别小心 steps / visited_pages：调用方（尤其是先 AppendLogStep 再收尾的场景）
// 可能并未在内存里持有完整轨迹。此时若直接写入空数组会把已落盘的轨迹抹掉，
// 因此仅当本次确实提供了非空数据时才覆盖这两列。
func (s *Store) FinishLog(ctx context.Context, entry *ExecutionLog) error {
	if entry == nil {
		return fmt.Errorf("db: 执行日志对象为空")
	}
	if entry.ID <= 0 {
		return fmt.Errorf("db: 结束执行日志时必须提供有效 ID")
	}
	if entry.FinishedAt <= 0 {
		entry.FinishedAt = time.Now().Unix()
	}
	if entry.DurationSeconds <= 0 && entry.StartedAt > 0 && entry.FinishedAt > entry.StartedAt {
		entry.DurationSeconds = int(entry.FinishedAt - entry.StartedAt)
	}
	entry.Status = strings.TrimSpace(entry.Status)
	if entry.Status == "" {
		entry.Status = StatusFailed
	}

	sets := []string{
		"status = ?", "finished_at = ?", "duration_seconds = ?", "browse_seconds = ?",
		"captcha_type = ?", "captcha_duration_ms = ?",
		"error_stage = ?", "error_message = ?", "screenshot_path = ?",
	}
	args := []any{
		entry.Status, entry.FinishedAt, entry.DurationSeconds, entry.BrowseSeconds,
		entry.CaptchaType, entry.CaptchaDurationMS,
		entry.ErrorStage, entry.ErrorMessage, entry.ScreenshotPath,
	}

	if len(entry.VisitedPages) > 0 {
		encoded, err := json.Marshal(entry.VisitedPages)
		if err != nil {
			return fmt.Errorf("db: 序列化访问页面失败: %w", err)
		}
		sets = append(sets, "visited_pages = ?")
		args = append(args, string(encoded))
	}
	if len(entry.Steps) > 0 {
		encoded, err := json.Marshal(entry.Steps)
		if err != nil {
			return fmt.Errorf("db: 序列化执行步骤失败: %w", err)
		}
		sets = append(sets, "steps = ?")
		args = append(args, string(encoded))
	}
	args = append(args, entry.ID)

	result, err := s.db.ExecContext(ctx,
		`UPDATE execution_logs SET `+strings.Join(sets, ", ")+` WHERE id = ?`,
		args...,
	)
	if err != nil {
		return fmt.Errorf("db: 更新执行日志失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 更新执行日志后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 执行日志 %d 不存在", ErrNotFound, entry.ID)
	}
	return nil
}

// AppendLogStep 向指定日志追加一条执行步骤（事务内读改写，保证顺序不丢）。
func (s *Store) AppendLogStep(ctx context.Context, id int64, step LogStep) error {
	if id <= 0 {
		return fmt.Errorf("db: 追加步骤时日志 ID 非法")
	}
	step.Stage = strings.TrimSpace(step.Stage)
	step.Message = strings.TrimSpace(step.Message)
	if step.At <= 0 {
		step.At = time.Now().Unix()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: 开始追加步骤事务失败: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT steps FROM execution_logs WHERE id = ?`, id).Scan(&raw); err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return fmt.Errorf("%w: 执行日志 %d 不存在", ErrNotFound, id)
		}
		return fmt.Errorf("db: 读取执行日志步骤失败: %w", err)
	}

	steps := []LogStep{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &steps); err != nil {
			return fmt.Errorf("db: 执行日志 %d 的步骤 JSON 已损坏: %w", id, err)
		}
	}
	steps = append(steps, step)
	encoded, err := json.Marshal(steps)
	if err != nil {
		return fmt.Errorf("db: 序列化执行步骤失败: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE execution_logs SET steps = ? WHERE id = ?`, string(encoded), id); err != nil {
		return fmt.Errorf("db: 写入执行步骤失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: 提交执行步骤失败: %w", err)
	}
	return nil
}

// GetLog 按 ID 查询执行日志。
func (s *Store) GetLog(ctx context.Context, id int64) (*ExecutionLog, error) {
	query := `SELECT ` + logColumns + ` FROM execution_logs WHERE id = ?`
	entry, err := s.scanLog(s.db.QueryRowContext(ctx, query, id))
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, fmt.Errorf("%w: 执行日志 %d 不存在", ErrNotFound, id)
		}
		return nil, fmt.Errorf("db: 查询执行日志 %d 失败: %w", id, err)
	}
	return entry, nil
}

// ListLogs 按条件分页查询执行日志，默认按开始时间倒序。
func (s *Store) ListLogs(ctx context.Context, filter LogFilter) ([]*ExecutionLog, error) {
	where, args := filter.where()
	query := `SELECT ` + logColumns + ` FROM execution_logs` + where +
		` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.normalizedLimit(), filter.normalizedOffset())

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("db: 查询执行日志列表失败: %w", err)
	}
	defer rows.Close()

	var entries []*ExecutionLog
	for rows.Next() {
		entry, err := s.scanLog(rows)
		if err != nil {
			return nil, fmt.Errorf("db: 读取执行日志失败: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: 遍历执行日志失败: %w", err)
	}
	return entries, nil
}

// CountLogs 统计满足条件的执行日志条数，用于分页。
func (s *Store) CountLogs(ctx context.Context, filter LogFilter) (int64, error) {
	where, args := filter.where()
	var count int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM execution_logs`+where, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("db: 统计执行日志失败: %w", err)
	}
	return count, nil
}

// RecentLogs 返回最近若干条执行日志，供总览面板"最近 5 条执行简报"使用。
func (s *Store) RecentLogs(ctx context.Context, limit int) ([]*ExecutionLog, error) {
	if limit <= 0 {
		limit = 5
	}
	return s.ListLogs(ctx, LogFilter{Limit: limit})
}

// SuccessStatsSince 统计指定时间之后已结束任务的成功与失败数量。
func (s *Store) SuccessStatsSince(ctx context.Context, since int64) (SuccessStats, error) {
	var stats SuccessStats
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN status = ? THEN 1 ELSE 0 END), 0)
		 FROM execution_logs WHERE started_at >= ? AND status IN (?, ?)`,
		StatusSuccess, since, StatusSuccess, StatusFailed,
	).Scan(&stats.Total, &stats.Success)
	if err != nil {
		return SuccessStats{}, fmt.Errorf("db: 统计执行成功率失败: %w", err)
	}
	stats.Failed = stats.Total - stats.Success
	return stats, nil
}

// DeleteLogsBefore 删除指定时间之前的执行日志，返回删除条数。
func (s *Store) DeleteLogsBefore(ctx context.Context, before int64) (int64, error) {
	if before <= 0 {
		return 0, fmt.Errorf("db: 清理日志的截止时间非法")
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM execution_logs WHERE started_at < ? AND started_at > 0`, before)
	if err != nil {
		return 0, fmt.Errorf("db: 清理历史执行日志失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("db: 清理日志后读取影响行数失败: %w", err)
	}
	return affected, nil
}

// scanLog 读取一行执行日志。
func (s *Store) scanLog(scanner rowScanner) (*ExecutionLog, error) {
	var (
		entry       ExecutionLog
		accountID   sql.NullInt64
		visitedJSON string
		stepsJSON   string
	)
	if err := scanner.Scan(
		&entry.ID, &accountID, &entry.AccountName, &entry.Trigger, &entry.Status,
		&entry.StartedAt, &entry.FinishedAt, &entry.DurationSeconds, &entry.BrowseSeconds,
		&entry.CaptchaType, &entry.CaptchaDurationMS, &visitedJSON, &stepsJSON,
		&entry.ErrorStage, &entry.ErrorMessage, &entry.ScreenshotPath, &entry.CreatedAt,
	); err != nil {
		return nil, err
	}
	if accountID.Valid {
		entry.AccountID = accountID.Int64
	}

	entry.VisitedPages = []string{}
	if trimmed := strings.TrimSpace(visitedJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &entry.VisitedPages); err != nil {
			return nil, fmt.Errorf("db: 执行日志 %d 的访问页面 JSON 已损坏: %w", entry.ID, err)
		}
	}
	if entry.VisitedPages == nil {
		entry.VisitedPages = []string{}
	}
	entry.Steps = []LogStep{}
	if trimmed := strings.TrimSpace(stepsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &entry.Steps); err != nil {
			return nil, fmt.Errorf("db: 执行日志 %d 的步骤 JSON 已损坏: %w", entry.ID, err)
		}
	}
	if entry.Steps == nil {
		entry.Steps = []LogStep{}
	}
	return &entry, nil
}

// encodeLogJSON 序列化日志中的两个 JSON 字段。
func encodeLogJSON(entry *ExecutionLog) (visitedJSON, stepsJSON string, err error) {
	visited := entry.VisitedPages
	if visited == nil {
		visited = []string{}
	}
	encodedVisited, err := json.Marshal(visited)
	if err != nil {
		return "", "", fmt.Errorf("db: 序列化访问页面失败: %w", err)
	}
	steps := entry.Steps
	if steps == nil {
		steps = []LogStep{}
	}
	encodedSteps, err := json.Marshal(steps)
	if err != nil {
		return "", "", fmt.Errorf("db: 序列化执行步骤失败: %w", err)
	}
	return string(encodedVisited), string(encodedSteps), nil
}

// where 把过滤条件编译为 SQL 片段与参数。
func (f LogFilter) where() (string, []any) {
	clauses := make([]string, 0, 5)
	args := make([]any, 0, 5)
	if f.AccountID > 0 {
		clauses = append(clauses, "account_id = ?")
		args = append(args, f.AccountID)
	}
	if f.OnlyFailed {
		clauses = append(clauses, "status = ?")
		args = append(args, StatusFailed)
	}
	if trigger := strings.TrimSpace(f.Trigger); trigger != "" {
		clauses = append(clauses, "trigger_kind = ?")
		args = append(args, trigger)
	}
	if f.Since > 0 {
		clauses = append(clauses, "started_at >= ?")
		args = append(args, f.Since)
	}
	if f.Until > 0 {
		clauses = append(clauses, "started_at <= ?")
		args = append(args, f.Until)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

// normalizedLimit 把分页大小限制在 1~200，默认 20。
func (f LogFilter) normalizedLimit() int {
	if f.Limit <= 0 {
		return 20
	}
	if f.Limit > 200 {
		return 200
	}
	return f.Limit
}

// normalizedOffset 保证分页偏移非负。
func (f LogFilter) normalizedOffset() int {
	if f.Offset < 0 {
		return 0
	}
	return f.Offset
}

// nullableAccountID 把 0 值转换为 SQL NULL，避免外键指向不存在的账号。
func nullableAccountID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}
