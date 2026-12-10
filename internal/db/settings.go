package db

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SettingWrite 描述一次设置写入。
type SettingWrite struct {
	Key       string
	Value     string
	Category  string
	Sensitive bool
}

// SetSetting 写入一条系统配置。sensitive 为 true 时先用 AES-256-GCM 加密再落盘。
func (s *Store) SetSetting(ctx context.Context, key, value, category string, sensitive bool) error {
	return s.SetSettingsBatch(ctx, []SettingWrite{{
		Key:       key,
		Value:     value,
		Category:  category,
		Sensitive: sensitive,
	}})
}

// SetSettingsBatch 在同一事务内批量写入多条配置，避免部分写入造成的配置不一致。
func (s *Store) SetSettingsBatch(ctx context.Context, writes []SettingWrite) error {
	if len(writes) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: 开始设置写入事务失败: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	const upsert = `INSERT INTO settings(key, value, encrypted, category, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value = excluded.value,
			encrypted = excluded.encrypted,
			category = excluded.category,
			updated_at = excluded.updated_at`

	now := time.Now().Unix()
	for _, write := range writes {
		key := strings.TrimSpace(write.Key)
		if key == "" {
			return fmt.Errorf("db: 设置键名不能为空")
		}
		category := strings.TrimSpace(write.Category)
		if category == "" {
			category = "general"
		}

		stored := write.Value
		encrypted := 0
		if write.Sensitive {
			encrypted = 1
			sealed, err := s.sealField(write.Value)
			if err != nil {
				return err
			}
			stored = sealed
		}
		if _, err := tx.ExecContext(ctx, upsert, key, stored, encrypted, category, now); err != nil {
			return fmt.Errorf("db: 写入设置项 %q 失败: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: 提交设置写入事务失败: %w", err)
	}
	return nil
}

// SetValue 按默认元数据写入配置项：敏感键自动加密，分类自动匹配。
func (s *Store) SetValue(ctx context.Context, key, value string) error {
	return s.SetSetting(ctx, key, value, settingCategory(key), IsSensitiveSettingKey(key))
}

// GetSetting 读取配置项并自动解密。第二个返回值表示该键是否存在。
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var (
		stored    string
		encrypted int
	)
	err := s.db.QueryRowContext(ctx, `SELECT value, encrypted FROM settings WHERE key = ?`, strings.TrimSpace(key)).Scan(&stored, &encrypted)
	if err != nil {
		if wrapped := wrapNoRows(err); wrapped == ErrNotFound {
			return "", false, nil
		}
		return "", false, fmt.Errorf("db: 读取设置项 %q 失败: %w", key, err)
	}
	if encrypted == 1 {
		plaintext, err := s.openField(stored)
		if err != nil {
			return "", false, err
		}
		return plaintext, true, nil
	}
	return stored, true, nil
}

// GetSettingDefault 读取配置项，不存在时返回 defaultValue。
func (s *Store) GetSettingDefault(ctx context.Context, key, defaultValue string) (string, error) {
	value, found, err := s.GetSetting(ctx, key)
	if err != nil {
		return "", err
	}
	if !found {
		return defaultValue, nil
	}
	return value, nil
}

// GetIntSetting 读取整型配置项，不存在或为空时返回 defaultValue。
func (s *Store) GetIntSetting(ctx context.Context, key string, defaultValue int) (int, error) {
	raw, err := s.GetSettingDefault(ctx, key, "")
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(raw) == "" {
		return defaultValue, nil
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("db: 设置项 %q 的值 %q 不是合法整数: %w", key, raw, err)
	}
	return parsed, nil
}

// GetBoolSetting 读取布尔配置项，不存在或为空时返回 defaultValue。
// 支持 1/true/yes/on 与 0/false/no/off（大小写不敏感）。
func (s *Store) GetBoolSetting(ctx context.Context, key string, defaultValue bool) (bool, error) {
	raw, err := s.GetSettingDefault(ctx, key, "")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return defaultValue, nil
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("db: 设置项 %q 的值 %q 不是合法布尔值", key, raw)
	}
}

// GetFloatSetting 读取浮点配置项，不存在或为空时返回 defaultValue。
func (s *Store) GetFloatSetting(ctx context.Context, key string, defaultValue float64) (float64, error) {
	raw, err := s.GetSettingDefault(ctx, key, "")
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(raw) == "" {
		return defaultValue, nil
	}
	parsed, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil {
		return 0, fmt.Errorf("db: 设置项 %q 的值 %q 不是合法数字: %w", key, raw, err)
	}
	return parsed, nil
}

// ListSettings 按分类列出配置项（category 为空表示全部），Value 已解密。
func (s *Store) ListSettings(ctx context.Context, category string) ([]Setting, error) {
	query := `SELECT key, value, encrypted, category, updated_at FROM settings`
	args := make([]any, 0, 1)
	category = strings.TrimSpace(category)
	if category != "" {
		query += ` WHERE category = ?`
		args = append(args, category)
	}
	query += ` ORDER BY category ASC, key ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("db: 列出设置项失败: %w", err)
	}
	defer rows.Close()

	var result []Setting
	for rows.Next() {
		var (
			item      Setting
			stored    string
			encrypted int
		)
		if err := rows.Scan(&item.Key, &stored, &encrypted, &item.Category, &item.UpdatedAt); err != nil {
			return nil, fmt.Errorf("db: 读取设置项失败: %w", err)
		}
		item.Encrypted = encrypted == 1
		if item.Encrypted {
			plaintext, err := s.openField(stored)
			if err != nil {
				return nil, err
			}
			item.Value = plaintext
		} else {
			item.Value = stored
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("db: 遍历设置项失败: %w", err)
	}
	return result, nil
}

// DeleteSetting 删除配置项，键不存在时不报错。
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, strings.TrimSpace(key)); err != nil {
		return fmt.Errorf("db: 删除设置项 %q 失败: %w", key, err)
	}
	return nil
}

// SeedDefaultSettings 写入缺失的默认配置，已存在的键保持不变，可重复调用。
func (s *Store) SeedDefaultSettings(ctx context.Context) error {
	const insertIfAbsent = `INSERT INTO settings(key, value, encrypted, category, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(key) DO NOTHING`
	now := time.Now().Unix()
	for _, item := range defaultSettings {
		stored := item.Value
		encrypted := 0
		if item.Sensitive {
			encrypted = 1
			sealed, err := s.sealField(item.Value)
			if err != nil {
				return err
			}
			stored = sealed
		}
		if _, err := s.db.ExecContext(ctx, insertIfAbsent, item.Key, stored, encrypted, item.Category, now); err != nil {
			return fmt.Errorf("db: 写入默认设置项 %q 失败: %w", item.Key, err)
		}
	}
	return nil
}

// settingCategory 返回设置键所属分类，未登记的键归入 general。
func settingCategory(key string) string {
	for _, item := range defaultSettings {
		if item.Key == key {
			return item.Category
		}
	}
	if index := strings.Index(key, "."); index > 0 {
		return key[:index]
	}
	return "general"
}
