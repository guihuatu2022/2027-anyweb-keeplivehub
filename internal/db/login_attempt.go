package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// LoginAttempt 记录单个来源 IP 的连续登录失败情况，用于防爆破锁定。
type LoginAttempt struct {
	// IP 是客户端来源 IP（可信代理头已由 internal/auth 解析）。
	IP string `json:"ip"`
	// FailedCount 是当前窗口内的连续失败次数。
	FailedCount int `json:"failed_count"`
	// LockedUntil 是锁定截止时间（Unix 秒），0 表示未锁定。
	LockedUntil int64 `json:"locked_until"`
	// FirstFailedAt 是本轮连续失败中第一次失败的时间（Unix 秒）。
	FirstFailedAt int64 `json:"first_failed_at"`
	// UpdatedAt 是最后一次更新时间（Unix 秒）。
	UpdatedAt int64 `json:"updated_at"`
}

// GetLoginAttempt 读取指定 IP 的登录失败记录。
func (s *Store) GetLoginAttempt(ctx context.Context, ip string) (*LoginAttempt, error) {
	const query = `SELECT ip, failed_count, locked_until, first_failed_at, updated_at
		FROM login_attempts WHERE ip = ?`
	attempt := &LoginAttempt{}
	err := s.db.QueryRowContext(ctx, query, strings.TrimSpace(ip)).Scan(
		&attempt.IP, &attempt.FailedCount, &attempt.LockedUntil,
		&attempt.FirstFailedAt, &attempt.UpdatedAt,
	)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("db: 查询登录失败记录失败: %w", err)
	}
	return attempt, nil
}

// SaveLoginAttempt 写入或更新指定 IP 的登录失败记录。
func (s *Store) SaveLoginAttempt(ctx context.Context, attempt *LoginAttempt) error {
	if attempt == nil {
		return fmt.Errorf("db: 登录失败记录为空")
	}
	ip := strings.TrimSpace(attempt.IP)
	if ip == "" {
		return fmt.Errorf("db: 登录失败记录缺少来源 IP")
	}
	if attempt.FailedCount < 0 {
		attempt.FailedCount = 0
	}
	attempt.IP = ip
	attempt.UpdatedAt = time.Now().Unix()

	const upsert = `INSERT INTO login_attempts(ip, failed_count, locked_until, first_failed_at, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			failed_count = excluded.failed_count,
			locked_until = excluded.locked_until,
			first_failed_at = excluded.first_failed_at,
			updated_at = excluded.updated_at`
	if _, err := s.db.ExecContext(ctx, upsert,
		attempt.IP, attempt.FailedCount, attempt.LockedUntil, attempt.FirstFailedAt, attempt.UpdatedAt,
	); err != nil {
		return fmt.Errorf("db: 写入登录失败记录失败: %w", err)
	}
	return nil
}

// DeleteLoginAttempt 清除指定 IP 的登录失败记录（登录成功或锁定到期时调用）。
func (s *Store) DeleteLoginAttempt(ctx context.Context, ip string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM login_attempts WHERE ip = ?`, strings.TrimSpace(ip)); err != nil {
		return fmt.Errorf("db: 清除登录失败记录失败: %w", err)
	}
	return nil
}

// PurgeLoginAttempts 清理长期未更新的登录失败记录，返回清理条数。
func (s *Store) PurgeLoginAttempts(ctx context.Context, updatedBefore int64) (int64, error) {
	if updatedBefore <= 0 {
		return 0, fmt.Errorf("db: 清理登录失败记录的截止时间非法")
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM login_attempts WHERE updated_at < ?`, updatedBefore)
	if err != nil {
		return 0, fmt.Errorf("db: 清理登录失败记录失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("db: 清理登录失败记录后读取影响行数失败: %w", err)
	}
	return affected, nil
}
