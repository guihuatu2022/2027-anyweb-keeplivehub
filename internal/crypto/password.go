package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/bcrypt"
)

const (
	// BcryptCost 是 bcrypt 计算成本。12 在 1 核小内存 VPS 上约需 200~400ms，
	// 足以抵御离线爆破，又不会拖慢后台登录体验。
	BcryptCost = 12

	// MinPasswordLength 是管理员密码的最小长度。
	MinPasswordLength = 10

	// MaxPasswordLength 是 bcrypt 允许的最大密码字节数，超过则必须截断或拒绝。
	MaxPasswordLength = 72

	// GeneratedPasswordLength 是首次启动自动生成初始管理员密码的长度。
	GeneratedPasswordLength = 20
)

// passwordAlphabet 剔除了容易混淆的 I/l/O/0/1，且包含大小写、数字与符号。
var passwordAlphabet = []byte("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+")

// ErrEmptyPassword 表示密码为空。
var ErrEmptyPassword = errors.New("crypto: 密码不能为空")

// ValidatePasswordPolicy 校验管理员密码是否符合强度策略（长度 10~72 字节）。
func ValidatePasswordPolicy(password string) error {
	if password == "" {
		return ErrEmptyPassword
	}
	if len(password) < MinPasswordLength {
		return fmt.Errorf("crypto: 密码长度不得少于 %d 个字符", MinPasswordLength)
	}
	if len(password) > MaxPasswordLength {
		return fmt.Errorf("crypto: 密码长度不得超过 %d 字节（bcrypt 限制）", MaxPasswordLength)
	}
	return nil
}

// HashPassword 用 bcrypt 加盐哈希密码，返回形如 $2a$12$... 的哈希串。
// 数据库只保存该哈希，任何情况下都不保存明文密码。
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", ErrEmptyPassword
	}
	if len(password) > MaxPasswordLength {
		return "", fmt.Errorf("crypto: 密码长度不得超过 %d 字节（bcrypt 限制）", MaxPasswordLength)
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return "", fmt.Errorf("crypto: 生成密码哈希失败: %w", err)
	}
	return string(hashed), nil
}

// VerifyPassword 校验明文密码与 bcrypt 哈希是否匹配，内部比较为常数时间。
func VerifyPassword(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// GeneratePassword 用 crypto/rand 生成高强度随机密码（默认 20 位），
// 用于首次启动自动生成初始管理员密码。
func GeneratePassword() (string, error) {
	out := make([]byte, GeneratedPasswordLength)
	upper := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		index, err := rand.Int(rand.Reader, upper)
		if err != nil {
			return "", fmt.Errorf("crypto: 生成随机密码失败: %w", err)
		}
		out[i] = passwordAlphabet[index.Int64()]
	}
	return string(out), nil
}
