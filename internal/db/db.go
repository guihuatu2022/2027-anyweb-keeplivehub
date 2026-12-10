// Package db 实现纯 Go SQLite（modernc.org/sqlite）数据层：建表迁移、加密持久化 DAO。
//
// 依据 SPEC.md 2 与 3.4：
//   - 驱动固定为 modernc.org/sqlite，保证 CGO_ENABLED=0 下可交叉编译到
//     linux/amd64 与 linux/arm64；
//   - 表结构覆盖四类核心数据：系统配置、管理员与会话、保活账号、执行日志；
//   - 站点密码、2FA TOTP 密钥、代理密码、SMTP 授权码、打码 API Key、
//     Turnstile Secret Key 在写入前一律经 AES-256-GCM 加密，读取时解密；
//   - 数据库连接串内置 busy_timeout / WAL / foreign_keys 等稳定性 PRAGMA，
//     并把连接池限制为单连接，彻底避免 SQLite 写锁竞争。
package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	// 纯 Go SQLite 驱动，注册驱动名 "sqlite"；禁止替换为依赖 CGO 的 mattn/go-sqlite3。
	_ "modernc.org/sqlite"

	"site-keepalive/internal/crypto"
)

// driverName 是 modernc.org/sqlite 注册的驱动名。
const driverName = "sqlite"

// dsnPragmas 是每个连接生效的 SQLite PRAGMA：
//   - busy_timeout：写锁最长等待 5 秒，避免瞬时 "database is locked"；
//   - journal_mode=WAL：读写不互相阻塞，异常断电后可恢复；
//   - foreign_keys=1：启用外键约束，删除管理员时级联清理会话；
//   - synchronous=NORMAL：WAL 模式下的性能与安全折中；
//   - temp_store=MEMORY：临时表放内存，减少磁盘 IO。
const dsnPragmas = "_pragma=busy_timeout(5000)" +
	"&_pragma=journal_mode(WAL)" +
	"&_pragma=foreign_keys(1)" +
	"&_pragma=synchronous(NORMAL)" +
	"&_pragma=temp_store(MEMORY)"

// Store 是加密持久化数据层入口，所有 DAO 方法都挂在它上面。
type Store struct {
	db     *sql.DB
	cipher *crypto.Cipher
	path   string
}

// Open 打开（必要时创建）SQLite 数据库，执行迁移，并绑定加解密器。
// cipher 必须非空：缺少加密器时拒绝启动，杜绝敏感字段明文落盘。
func Open(ctx context.Context, path string, cipher *crypto.Cipher) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, ErrPathRequired
	}
	if cipher == nil {
		return nil, ErrCipherRequired
	}

	dsn, err := buildDSN(path)
	if err != nil {
		return nil, err
	}
	handle, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("db: 打开 SQLite 数据库失败: %w", err)
	}
	// 单连接串行化所有读写：本系统为单管理员 + 单任务串行队列，无需并发写。
	handle.SetMaxOpenConns(1)
	handle.SetMaxIdleConns(1)
	handle.SetConnMaxLifetime(0)

	if err := handle.PingContext(ctx); err != nil {
		handle.Close()
		return nil, fmt.Errorf("db: 连接 SQLite 数据库失败（文件 %s）: %w", path, err)
	}

	store := &Store{db: handle, cipher: cipher, path: path}
	if err := store.migrate(ctx); err != nil {
		handle.Close()
		return nil, err
	}
	return store, nil
}

// buildDSN 把文件路径转换为带 PRAGMA 参数的 modernc.org/sqlite 连接串。
func buildDSN(path string) (string, error) {
	if path == ":memory:" {
		return path, nil
	}
	if strings.ContainsAny(path, "?#") {
		return "", fmt.Errorf("db: 数据库路径不支持包含 ? 或 # 字符: %s", path)
	}
	return strings.ReplaceAll(path, "\\", "/") + "?" + dsnPragmas, nil
}

// Close 关闭数据库连接。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("db: 关闭数据库失败: %w", err)
	}
	return nil
}

// Path 返回数据库文件路径。
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Ping 检查数据库是否可用。
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("db: 数据库尚未初始化")
	}
	return s.db.PingContext(ctx)
}

// sealField 加密单个敏感字段；空值保持空串以表达"未设置"。
func (s *Store) sealField(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	sealed, err := s.cipher.EncryptString(plaintext)
	if err != nil {
		return "", fmt.Errorf("db: 敏感字段加密失败: %w", err)
	}
	return sealed, nil
}

// openField 解密单个敏感字段；空值保持空串。
func (s *Store) openField(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	plaintext, err := s.cipher.DecryptString(sealed)
	if err != nil {
		return "", fmt.Errorf("db: 敏感字段解密失败（主密钥是否已更换？）: %w", err)
	}
	return plaintext, nil
}
