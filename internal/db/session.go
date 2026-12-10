package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// CreateSession 创建后台会话记录。TokenHash 必须是明文的 SHA-256 十六进制哈希，
// 明文 Token 绝不允许写入数据库。
func (s *Store) CreateSession(ctx context.Context, session *Session) (int64, error) {
	if session == nil {
		return 0, fmt.Errorf("db: 会话对象为空")
	}
	if session.AdminID <= 0 {
		return 0, fmt.Errorf("db: 会话缺少管理员 ID")
	}
	session.TokenHash = strings.TrimSpace(session.TokenHash)
	if session.TokenHash == "" {
		return 0, fmt.Errorf("db: 会话缺少令牌哈希")
	}
	if session.CreatedAt <= 0 {
		session.CreatedAt = time.Now().Unix()
	}
	if session.LastSeenAt <= 0 {
		session.LastSeenAt = session.CreatedAt
	}
	if session.ExpiresAt <= session.LastSeenAt {
		return 0, fmt.Errorf("db: 会话过期时间必须晚于最近活跃时间")
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(admin_id, token_hash, ip, user_agent, created_at, last_seen_at, expires_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?)`,
		session.AdminID, session.TokenHash, session.IP, session.UserAgent,
		session.CreatedAt, session.LastSeenAt, session.ExpiresAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%w: 会话令牌已存在", ErrDuplicate)
		}
		return 0, fmt.Errorf("db: 创建会话失败: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("db: 获取会话 ID 失败: %w", err)
	}
	session.ID = id
	return id, nil
}

// SessionByTokenHash 按令牌哈希查询会话（不做过期判断，由上层 auth 逻辑裁决）。
func (s *Store) SessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	const query = `SELECT id, admin_id, token_hash, ip, user_agent, created_at, last_seen_at, expires_at
		FROM sessions WHERE token_hash = ?`
	session := &Session{}
	err := s.db.QueryRowContext(ctx, query, strings.TrimSpace(tokenHash)).Scan(
		&session.ID, &session.AdminID, &session.TokenHash, &session.IP, &session.UserAgent,
		&session.CreatedAt, &session.LastSeenAt, &session.ExpiresAt,
	)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("db: 查询会话失败: %w", err)
	}
	return session, nil
}

// TouchSession 实施滑动空闲超时：刷新最近活跃时间与过期时间。
func (s *Store) TouchSession(ctx context.Context, tokenHash string, lastSeenAt, expiresAt int64) error {
	if expiresAt <= lastSeenAt {
		return fmt.Errorf("db: 会话过期时间必须晚于最近活跃时间")
	}
	result, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`,
		lastSeenAt, expiresAt, strings.TrimSpace(tokenHash),
	)
	if err != nil {
		return fmt.Errorf("db: 刷新会话活跃时间失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 刷新会话后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSession 注销单个会话（退出登录）；会话不存在时视为已注销，返回 nil。
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, strings.TrimSpace(tokenHash)); err != nil {
		return fmt.Errorf("db: 删除会话失败: %w", err)
	}
	return nil
}

// DeleteSessionsByAdmin 注销指定管理员的全部会话，返回删除条数。
func (s *Store) DeleteSessionsByAdmin(ctx context.Context, adminID int64) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id = ?`, adminID)
	if err != nil {
		return 0, fmt.Errorf("db: 按管理员删除会话失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("db: 删除会话后读取影响行数失败: %w", err)
	}
	return affected, nil
}

// PurgeExpiredSessions 清理已过期会话，返回清理条数。
func (s *Store) PurgeExpiredSessions(ctx context.Context, now int64) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("db: 清理过期会话失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("db: 清理会话后读取影响行数失败: %w", err)
	}
	return affected, nil
}

// CountSessionsByAdmin 统计指定管理员的有效会话数量。
func (s *Store) CountSessionsByAdmin(ctx context.Context, adminID int64) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE admin_id = ?`, adminID).Scan(&count); err != nil {
		return 0, fmt.Errorf("db: 统计管理员会话失败: %w", err)
	}
	return count, nil
}
