package db

import (
	"database/sql"
	"errors"
	"strings"
)

var (
	// ErrNotFound 表示目标记录不存在。
	ErrNotFound = errors.New("db: 记录不存在")
	// ErrDuplicate 表示违反唯一约束（如账号名称、管理员用户名重复）。
	ErrDuplicate = errors.New("db: 记录已存在（唯一约束冲突）")
	// ErrCipherRequired 表示打开数据库时未提供加解密器。
	ErrCipherRequired = errors.New("db: 必须提供加解密器，敏感字段禁止明文落盘")
	// ErrPathRequired 表示数据库路径为空。
	ErrPathRequired = errors.New("db: 数据库文件路径不能为空")
)

// isUniqueViolation 判断错误是否由唯一约束冲突引起。
// modernc.org/sqlite 的错误文本形如：
// "constraint failed: UNIQUE constraint failed: accounts.name (2067)"。
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "constraint failed: unique")
}

// wrapNoRows 把 sql.ErrNoRows 统一转换为 ErrNotFound，便于上层 errors.Is 判断。
func wrapNoRows(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
