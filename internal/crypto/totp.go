package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// TOTPSecretSize 是随机 TOTP 密钥的字节长度（160 bit），与 Google Authenticator 一致。
	TOTPSecretSize = 20

	// TOTPSecretChars 是 base32 编码后的密钥字符数。
	TOTPSecretChars = 32

	// TOTPDigits 是动态验证码位数，标准实现为 6 位。
	TOTPDigits = 6

	// TOTPPeriod 是动态验证码有效时间步长（秒），标准实现为 30 秒。
	TOTPPeriod = 30

	// TOTPSkew 是校验时允许前后容忍的时间步数，用于吸收服务器时钟漂移。
	TOTPSkew = 1

	// TOTPAlgorithm 是 RFC 6238 默认算法，绝大多数站点只接受 SHA1。
	TOTPAlgorithm = "SHA1"
)

// ErrTOTPSecret 表示 TOTP 密钥为空或不是合法 base32。
var ErrTOTPSecret = errors.New("crypto: TOTP 密钥非法（必须为 base32 字符串）")

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret 生成可直接录入 Google Authenticator 的 base32 密钥。
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, TOTPSecretSize)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("crypto: 生成 TOTP 密钥失败: %w", err)
	}
	return totpEncoding.EncodeToString(raw), nil
}

// NormalizeTOTPSecret 规范化用户手工录入的 TOTP 密钥：
// 去除空白与连字符、转大写、去掉 base32 padding，并校验可解码。
func NormalizeTOTPSecret(secret string) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	normalized = strings.ReplaceAll(normalized, " ", "")
	normalized = strings.ReplaceAll(normalized, "-", "")
	normalized = strings.TrimRight(normalized, "=")
	if normalized == "" {
		return "", ErrTOTPSecret
	}
	if _, err := totpEncoding.DecodeString(normalized); err != nil {
		return "", fmt.Errorf("%w: %v", ErrTOTPSecret, err)
	}
	return normalized, nil
}

// decodeTOTPSecret 把规范化后的 base32 密钥解码为原始字节。
func decodeTOTPSecret(secret string) ([]byte, error) {
	normalized, err := NormalizeTOTPSecret(secret)
	if err != nil {
		return nil, err
	}
	key, err := totpEncoding.DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTOTPSecret, err)
	}
	if len(key) == 0 {
		return nil, ErrTOTPSecret
	}
	return key, nil
}

// TOTPCode 按 RFC 6238 生成当前时间所在时间步的 6 位动态验证码。
func TOTPCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	counter := at.Unix() / TOTPPeriod
	// 时间早于 Unix 纪元属于异常配置，统一回落到 0 号时间步，避免负计数器溢出。
	if counter < 0 {
		counter = 0
	}
	return hotp(key, uint64(counter), TOTPDigits)
}

// TOTPCodeAtUnix 是 TOTPCode 的 Unix 时间戳版本。
func TOTPCodeAtUnix(secret string, unixSeconds int64) (string, error) {
	return TOTPCode(secret, time.Unix(unixSeconds, 0))
}

// ValidateTOTP 校验用户输入的动态验证码，允许前后各 TOTPSkew 个时间步的时钟漂移。
// 校验输入格式非法或密钥非法时返回 false，比较过程使用常数时间避免时序侧信道。
func ValidateTOTP(secret, code string, at time.Time) bool {
	expectedInput := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(expectedInput) != TOTPDigits || !isAllDigits(expectedInput) {
		return false
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return false
	}
	base := at.Unix() / TOTPPeriod
	if base < 0 {
		base = 0
	}
	for offset := -TOTPSkew; offset <= TOTPSkew; offset++ {
		counter := base + int64(offset)
		if counter < 0 {
			continue
		}
		candidate, err := hotp(key, uint64(counter), TOTPDigits)
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(expectedInput)) == 1 {
			return true
		}
	}
	return false
}

// OTPAuthURL 生成可被认证器 App 扫码录入的 otpauth:// 链接。
func OTPAuthURL(issuer, account, secret string) string {
	label := url.PathEscape(strings.TrimSpace(issuer) + ":" + strings.TrimSpace(account))
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", strings.TrimSpace(issuer))
	query.Set("algorithm", TOTPAlgorithm)
	query.Set("digits", strconv.Itoa(TOTPDigits))
	query.Set("period", strconv.Itoa(TOTPPeriod))
	return "otpauth://totp/" + label + "?" + query.Encode()
}

// hotp 实现 RFC 4226 HOTP：HMAC-SHA1 + 动态截断 + 取模。
func hotp(key []byte, counter uint64, digits int) (string, error) {
	if len(key) == 0 {
		return "", ErrTOTPSecret
	}
	if digits <= 0 || digits > 10 {
		return "", fmt.Errorf("crypto: TOTP 位数 %d 非法", digits)
	}

	var counterBytes [8]byte
	binary.BigEndian.PutUint64(counterBytes[:], counter)

	mac := hmac.New(sha1.New, key)
	if _, err := mac.Write(counterBytes[:]); err != nil {
		return "", fmt.Errorf("crypto: 计算 HMAC 失败: %w", err)
	}
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	if int(offset)+4 > len(sum) {
		return "", errors.New("crypto: TOTP 动态截断偏移越界")
	}
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	modulo := uint32(1)
	for i := 0; i < digits; i++ {
		modulo *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%modulo), nil
}

func isAllDigits(text string) bool {
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
