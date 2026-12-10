package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// CountAdmins 返回管理员账号数量，用于首次启动初始化判断。
func (s *Store) CountAdmins(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&count); err != nil {
		return 0, fmt.Errorf("db: 统计管理员数量失败: %w", err)
	}
	return count, nil
}

// CreateAdmin 创建管理员。passwordHash 必须是 bcrypt 哈希，明文密码禁止入库。
func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash string) (int64, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return 0, fmt.Errorf("db: 管理员用户名不能为空")
	}
	if passwordHash == "" {
		return 0, fmt.Errorf("db: 管理员密码哈希不能为空")
	}

	now := time.Now().Unix()
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO admins(username, password_hash, created_at, updated_at) VALUES(?, ?, ?, ?)`,
		username, passwordHash, now, now,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return 0, fmt.Errorf("%w: 管理员 %q 已存在", ErrDuplicate, username)
		}
		return 0, fmt.Errorf("db: 创建管理员失败: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("db: 获取管理员 ID 失败: %w", err)
	}
	return id, nil
}

// AdminByUsername 按用户名查询管理员。
func (s *Store) AdminByUsername(ctx context.Context, username string) (*Admin, error) {
	const query = `SELECT id, username, password_hash, created_at, updated_at FROM admins WHERE username = ?`
	return s.scanAdmin(ctx, query, strings.TrimSpace(username))
}

// AdminByID 按主键查询管理员。
func (s *Store) AdminByID(ctx context.Context, id int64) (*Admin, error) {
	const query = `SELECT id, username, password_hash, created_at, updated_at FROM admins WHERE id = ?`
	return s.scanAdmin(ctx, query, id)
}

// scanAdmin 查询单条管理员记录。
func (s *Store) scanAdmin(ctx context.Context, query string, args ...any) (*Admin, error) {
	admin := &Admin{}
	err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&admin.ID, &admin.Username, &admin.PasswordHash, &admin.CreatedAt, &admin.UpdatedAt,
	)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return nil, fmt.Errorf("%w: 管理员不存在", ErrNotFound)
		}
		return nil, fmt.Errorf("db: 查询管理员失败: %w", err)
	}
	return admin, nil
}

// UpdateAdminPassword 更新管理员密码哈希，不注销既有会话。
func (s *Store) UpdateAdminPassword(ctx context.Context, id int64, passwordHash string) error {
	if passwordHash == "" {
		return fmt.Errorf("db: 管理员密码哈希不能为空")
	}
	result, err := s.db.ExecContext(ctx,
		`UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ?`,
		passwordHash, time.Now().Unix(), id,
	)
	if err != nil {
		return fmt.Errorf("db: 更新管理员密码失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 更新管理员密码后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 管理员 %d 不存在", ErrNotFound, id)
	}
	return nil
}

// UpdateAdminPasswordAndRevokeSessions 在同一事务内更新密码并注销该管理员的所有会话，
// 对应 SPEC 3.1"修改密码后自动注销所有旧会话"。
func (s *Store) UpdateAdminPasswordAndRevokeSessions(ctx context.Context, id int64, passwordHash string) error {
	if passwordHash == "" {
		return fmt.Errorf("db: 管理员密码哈希不能为空")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: 开始修改密码事务失败: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	now := time.Now().Unix()
	result, err := tx.ExecContext(ctx,
		`UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ?`,
		passwordHash, now, id,
	)
	if err != nil {
		return fmt.Errorf("db: 更新管理员密码失败: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: 更新管理员密码后读取影响行数失败: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: 管理员 %d 不存在", ErrNotFound, id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id = ?`, id); err != nil {
		return fmt.Errorf("db: 注销旧会话失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: 提交修改密码事务失败: %w", err)
	}
	return nil
}
