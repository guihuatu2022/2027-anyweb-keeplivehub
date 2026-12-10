package db

import (
	"context"
	"fmt"
	"time"
)

// migration 描述一次不可回退的表结构升级。
type migration struct {
	version int
	name    string
	stmts   []string
}

// migrations 是按版本号升序排列的迁移脚本。新增表结构时只能在末尾追加新版本，
// 严禁修改已发布版本的语句，否则既有数据库与代码会不一致。
var migrations = []migration{
	{
		version: 1,
		name:    "初始表结构：系统配置 / 管理员与会话 / 保活账号 / 执行日志",
		stmts: []string{
			// 系统配置：键值对 + 是否加密标记，敏感值（SMTP 授权码、打码 API Key、
			// Turnstile Secret Key）以 AES-256-GCM 密文形式存放。
			`CREATE TABLE IF NOT EXISTS settings (
				key         TEXT PRIMARY KEY,
				value       TEXT NOT NULL DEFAULT '',
				encrypted   INTEGER NOT NULL DEFAULT 0,
				category    TEXT NOT NULL DEFAULT 'general',
				updated_at  INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_settings_category ON settings(category)`,

			// 管理员：密码只保存 bcrypt 哈希，绝不保存明文。
			`CREATE TABLE IF NOT EXISTS admins (
				id             INTEGER PRIMARY KEY AUTOINCREMENT,
				username       TEXT NOT NULL UNIQUE,
				password_hash  TEXT NOT NULL,
				created_at     INTEGER NOT NULL DEFAULT 0,
				updated_at     INTEGER NOT NULL DEFAULT 0
			)`,

			// 会话：只保存 Bearer Token 的 SHA-256 哈希，实现"关页即重登"与滑动超时。
			`CREATE TABLE IF NOT EXISTS sessions (
				id            INTEGER PRIMARY KEY AUTOINCREMENT,
				admin_id      INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
				token_hash    TEXT NOT NULL UNIQUE,
				ip            TEXT NOT NULL DEFAULT '',
				user_agent    TEXT NOT NULL DEFAULT '',
				created_at    INTEGER NOT NULL DEFAULT 0,
				last_seen_at  INTEGER NOT NULL DEFAULT 0,
				expires_at    INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_admin ON sessions(admin_id)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`,

			// 保活账号：*_enc 列为 AES-256-GCM 密文；JSON 列存放结构化配置。
			`CREATE TABLE IF NOT EXISTS accounts (
				id                      INTEGER PRIMARY KEY AUTOINCREMENT,
				name                    TEXT NOT NULL UNIQUE,
				site                    TEXT NOT NULL DEFAULT 'custom',
				enabled                 INTEGER NOT NULL DEFAULT 1,
				login_url               TEXT NOT NULL DEFAULT '',
				login_mode              TEXT NOT NULL DEFAULT 'single',
				username                TEXT NOT NULL DEFAULT '',
				password_enc            TEXT NOT NULL DEFAULT '',
				totp_secret_enc         TEXT NOT NULL DEFAULT '',
				selectors_json          TEXT NOT NULL DEFAULT '{}',
				captcha_strategy        TEXT NOT NULL DEFAULT 'auto',
				captcha_type            TEXT NOT NULL DEFAULT '',
				captcha_sitekey         TEXT NOT NULL DEFAULT '',
				success_url_keyword     TEXT NOT NULL DEFAULT '',
				success_selector        TEXT NOT NULL DEFAULT '',
				browse_min_seconds      INTEGER NOT NULL DEFAULT 30,
				browse_max_seconds      INTEGER NOT NULL DEFAULT 600,
				interval_days           INTEGER NOT NULL DEFAULT 15,
				interval_jitter_hours   INTEGER NOT NULL DEFAULT 6,
				readonly_whitelist      TEXT NOT NULL DEFAULT '[]',
				proxy_mode              TEXT NOT NULL DEFAULT 'direct',
				proxy_url               TEXT NOT NULL DEFAULT '',
				proxy_username          TEXT NOT NULL DEFAULT '',
				proxy_password_enc      TEXT NOT NULL DEFAULT '',
				notify_policy           TEXT NOT NULL DEFAULT 'all',
				last_run_at             INTEGER,
				next_run_at             INTEGER NOT NULL DEFAULT 0,
				last_status             TEXT NOT NULL DEFAULT 'pending',
				last_error              TEXT NOT NULL DEFAULT '',
				created_at              INTEGER NOT NULL DEFAULT 0,
				updated_at              INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_accounts_schedule ON accounts(enabled, next_run_at)`,
			`CREATE INDEX IF NOT EXISTS idx_accounts_site ON accounts(site)`,

			// 执行日志：account_name 冗余快照，账号被删除后历史日志仍可读；
			// account_id 置空而不删除日志，保留完整审计轨迹。
			`CREATE TABLE IF NOT EXISTS execution_logs (
				id                    INTEGER PRIMARY KEY AUTOINCREMENT,
				account_id            INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
				account_name          TEXT NOT NULL DEFAULT '',
				trigger_kind          TEXT NOT NULL DEFAULT 'schedule',
				status                TEXT NOT NULL DEFAULT 'running',
				started_at            INTEGER NOT NULL DEFAULT 0,
				finished_at           INTEGER NOT NULL DEFAULT 0,
				duration_seconds      INTEGER NOT NULL DEFAULT 0,
				browse_seconds        INTEGER NOT NULL DEFAULT 0,
				captcha_type          TEXT NOT NULL DEFAULT '',
				captcha_duration_ms   INTEGER NOT NULL DEFAULT 0,
				visited_pages         TEXT NOT NULL DEFAULT '[]',
				steps                 TEXT NOT NULL DEFAULT '[]',
				error_stage           TEXT NOT NULL DEFAULT '',
				error_message         TEXT NOT NULL DEFAULT '',
				screenshot_path       TEXT NOT NULL DEFAULT '',
				created_at            INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_logs_account_started ON execution_logs(account_id, started_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_logs_started ON execution_logs(started_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_logs_status ON execution_logs(status)`,
		},
	},
	{
		version: 2,
		name:    "登录失败限流表（同 IP 连续失败锁定）",
		stmts: []string{
			// 登录失败计数以来源 IP 为主键，locked_until 为锁定截止时间（Unix 秒）。
			// 落盘而非仅驻留内存，保证进程重启后锁定状态依然有效。
			`CREATE TABLE IF NOT EXISTS login_attempts (
				ip              TEXT PRIMARY KEY,
				failed_count    INTEGER NOT NULL DEFAULT 0,
				locked_until    INTEGER NOT NULL DEFAULT 0,
				first_failed_at INTEGER NOT NULL DEFAULT 0,
				updated_at      INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX IF NOT EXISTS idx_login_attempts_updated ON login_attempts(updated_at)`,
		},
	},
}

// CurrentSchemaVersion 返回代码期望的最高迁移版本号。
func CurrentSchemaVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].version
}

// migrate 创建迁移记录表并按版本号增量执行迁移，可重复安全调用。
func (s *Store) migrate(ctx context.Context) error {
	const createMigrations = `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		name       TEXT NOT NULL,
		applied_at INTEGER NOT NULL DEFAULT 0
	)`
	if _, err := s.db.ExecContext(ctx, createMigrations); err != nil {
		return fmt.Errorf("db: 创建迁移记录表失败: %w", err)
	}

	var current int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("db: 查询当前数据库版本失败: %w", err)
	}

	for _, item := range migrations {
		if item.version <= current {
			continue
		}
		if err := s.applyMigration(ctx, item); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration 在单个事务内执行一条迁移及其版本记录。
func (s *Store) applyMigration(ctx context.Context, item migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: 开始迁移事务失败: %w", err)
	}
	defer func() {
		// Commit 成功后 Rollback 返回 sql.ErrTxDone，属预期情况。
		_ = tx.Rollback()
	}()

	for index, statement := range item.stmts {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("db: 执行迁移 v%d 第 %d 条语句失败: %w", item.version, index+1, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`,
		item.version, item.name, time.Now().Unix(),
	); err != nil {
		return fmt.Errorf("db: 记录迁移版本 v%d 失败: %w", item.version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: 提交迁移 v%d 失败: %w", item.version, err)
	}
	return nil
}

// SchemaVersion 返回当前数据库已应用的最高迁移版本号，供 --check-env 自检使用。
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, fmt.Errorf("db: 读取数据库版本失败: %w", err)
	}
	return version, nil
}
