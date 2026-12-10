// Package crypto 提供本系统全部密码学基础能力：AES-256-GCM 敏感字段加解密、
// bcrypt 管理员密码哈希、标准 TOTP（6 位 / 30 秒）动态口令生成与校验。
//
// 设计约束（见 SPEC.md 3.4 与 AGENTS.md 安全红线 4）：
//   - 站点密码、2FA TOTP 密钥、代理密码、SMTP 授权码、打码平台 API Key、
//     Cloudflare Turnstile Secret Key 一律先经本包的 AES-256-GCM 信封加密再落盘；
//   - 主密钥为 32 字节（AES-256），由 internal/config 从环境变量或独立 0600
//     权限密钥文件加载，绝不写入数据库与日志；
//   - 全部实现仅依赖 Go 标准库与 golang.org/x/crypto，可在 CGO_ENABLED=0 下
//     交叉编译到 linux/amd64 与 linux/arm64。
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// KeySize 是 AES-256 主密钥的字节长度。
	KeySize = 32

	// MinPassphraseLen 是把任意口令经 SHA-256 派生为主密钥时允许的最短字符数。
	// 低于该长度的口令拒绝使用，避免用户设置形同虚设的主密钥。
	MinPassphraseLen = 16

	// MaskedValue 用于日志、API 响应与邮件正文中替换敏感值。
	MaskedValue = "********"

	// envelopePrefix 标记信封格式版本，便于未来平滑轮换算法而无需迁移失败。
	envelopePrefix = "v1:"

	// nonceSize 是 AES-GCM 推荐的 96 位随机 nonce 长度。
	nonceSize = 12

	// gcmTagSize 是 GCM 认证标签长度，用于密文长度下限校验。
	gcmTagSize = 16
)

var (
	// ErrKeySize 表示主密钥长度不是 32 字节。
	ErrKeySize = fmt.Errorf("crypto: 主密钥必须为 %d 字节（AES-256）", KeySize)
	// ErrPassphraseLen 表示主密钥口令过短。
	ErrPassphraseLen = fmt.Errorf("crypto: 主密钥口令长度不得少于 %d 个字符", MinPassphraseLen)
	// ErrEmptyKey 表示未提供主密钥。
	ErrEmptyKey = errors.New("crypto: 主密钥为空")
	// ErrMalformed 表示密文信封格式非法（缺少版本前缀、base64 损坏或长度不足）。
	ErrMalformed = errors.New("crypto: 密文格式非法")
	// ErrDecrypt 表示解密失败：密文被篡改或主密钥不匹配。
	ErrDecrypt = errors.New("crypto: 解密失败（密文被篡改或主密钥不匹配）")
)

// Cipher 是绑定单个 AES-256 主密钥的加解密器，可安全地被多个 goroutine 并发使用。
type Cipher struct {
	aead cipher.AEAD
	key  []byte
}

// NewCipher 用 32 字节主密钥构造加解密器。密钥长度非法时返回 ErrKeySize。
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	// 复制一份，避免调用方后续修改底层数组导致密钥漂移。
	copied := make([]byte, KeySize)
	copy(copied, key)

	block, err := aes.NewCipher(copied)
	if err != nil {
		return nil, fmt.Errorf("crypto: 初始化 AES 分组密码失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: 初始化 GCM 模式失败: %w", err)
	}
	return &Cipher{aead: aead, key: copied}, nil
}

// GenerateKey 用 crypto/rand 生成 32 字节高强度主密钥。
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("crypto: 生成随机主密钥失败: %w", err)
	}
	return key, nil
}

// GenerateKeyString 生成 base64 编码的主密钥，便于写入 0600 权限的本地密钥文件。
func GenerateKeyString() (string, error) {
	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// ParseKey 把外部提供的主密钥文本规范化为 32 字节 AES-256 密钥。
//
// 支持以下形式（按优先级匹配）：
//  1. 64 位十六进制字符串；
//  2. 标准 / URL-safe、带或不带 padding 的 base64 字符串，且解码后恰为 32 字节；
//  3. 长度不少于 MinPassphraseLen 的任意口令，取其 SHA-256 摘要作为密钥。
func ParseKey(raw string) ([]byte, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, ErrEmptyKey
	}

	if len(text) == hex.EncodedLen(KeySize) {
		if decoded, err := hex.DecodeString(text); err == nil {
			return decoded, nil
		}
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(text)
		if err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}

	if len([]rune(text)) < MinPassphraseLen {
		return nil, ErrPassphraseLen
	}
	sum := sha256.Sum256([]byte(text))
	return sum[:], nil
}

// Encrypt 加密任意明文字节，返回带版本前缀的 base64 信封字符串。
// 每次调用都使用独立随机 nonce，因此同一明文两次加密的结果必定不同。
func (c *Cipher) Encrypt(plaintext []byte) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("crypto: 加解密器未初始化")
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("crypto: 生成随机 nonce 失败: %w", err)
	}
	sealed := c.aead.Seal(nil, nonce, plaintext, nil)

	payload := make([]byte, 0, nonceSize+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return envelopePrefix + base64.StdEncoding.EncodeToString(payload), nil
}

// Decrypt 解密 Encrypt 生成的密文信封。
func (c *Cipher) Decrypt(encoded string) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("crypto: 加解密器未初始化")
	}
	if !strings.HasPrefix(encoded, envelopePrefix) {
		return nil, fmt.Errorf("%w: 缺少 %q 版本前缀", ErrMalformed, envelopePrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded[len(envelopePrefix):])
	if err != nil {
		return nil, fmt.Errorf("%w: base64 解码失败: %v", ErrMalformed, err)
	}
	if len(raw) < nonceSize+gcmTagSize {
		return nil, fmt.Errorf("%w: 密文长度不足", ErrMalformed)
	}
	nonce := raw[:nonceSize]
	body := raw[nonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// EncryptString 加密字符串。空字符串直接返回空串，表示"该字段未设置"，
// 数据库层据此可以把未设置的敏感字段存为空列而不是一段无意义密文。
func (c *Cipher) EncryptString(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return c.Encrypt([]byte(plaintext))
}

// DecryptString 解密字符串。空字符串直接返回空串，与 EncryptString 对称。
func (c *Cipher) DecryptString(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	plaintext, err := c.Decrypt(encoded)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// Fingerprint 返回主密钥的短指纹（12 位十六进制），便于 --check-env 与启动日志
// 校验"程序当前使用的密钥是哪一把"，同时不泄露密钥本身。
func (c *Cipher) Fingerprint() string {
	if c == nil {
		return ""
	}
	digest := sha256.New()
	digest.Write([]byte("site-keepalive/master-key-fingerprint\x00"))
	digest.Write(c.key)
	return hex.EncodeToString(digest.Sum(nil)[:6])
}

// IsEncrypted 判断字符串是否为有效的密文信封（仅做格式判断，不校验密钥）。
func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, envelopePrefix)
}

// Mask 对敏感值做脱敏展示：长度不足 9 的整段替换为 ********，
// 否则保留首 4 位与末 4 位。用于 API 响应、日志与邮件正文。
func Mask(secret string) string {
	if secret == "" {
		return ""
	}
	runes := []rune(secret)
	if len(runes) <= 8 {
		return MaskedValue
	}
	return string(runes[:4]) + "****" + string(runes[len(runes)-4:])
}
