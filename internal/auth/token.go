package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// SessionTokenBytes 是会话令牌的随机字节数（256 bit 熵）。
const SessionTokenBytes = 32

// NewSessionToken 生成高熵随机会话令牌。
// 返回的明文令牌只下发给前端 sessionStorage，数据库仅保存其 SHA-256 哈希。
func NewSessionToken() (string, error) {
	buffer := make([]byte, SessionTokenBytes)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", fmt.Errorf("auth: 生成会话令牌失败: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// HashSessionToken 计算会话令牌的 SHA-256 十六进制摘要，用于数据库存取比对。
// 即使数据库泄露，攻击者也无法据此还原出可用的 Bearer 令牌。
func HashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}
