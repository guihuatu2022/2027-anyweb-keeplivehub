package crypto

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func mustCipher(t *testing.T, key []byte) *Cipher {
	t.Helper()
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher() 失败: %v", err)
	}
	return c
}

func testKey() []byte {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestNewCipherRejectsWrongKeySize(t *testing.T) {
	for _, size := range []int{0, 16, 24, 31, 33, 64} {
		if _, err := NewCipher(make([]byte, size)); !errors.Is(err, ErrKeySize) {
			t.Fatalf("NewCipher(%d 字节) 期望 ErrKeySize，实际 %v", size, err)
		}
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	c := mustCipher(t, testKey())
	cases := []string{
		"",
		"a",
		"站点登录密码 P@ssw0rd!",
		"JBSWY3DPEHPK3PXP",
		strings.Repeat("长文本敏感数据", 200),
	}
	for _, plaintext := range cases {
		sealed, err := c.EncryptString(plaintext)
		if err != nil {
			t.Fatalf("EncryptString(%q) 失败: %v", plaintext, err)
		}
		if plaintext == "" {
			if sealed != "" {
				t.Fatalf("空明文应加密为空串，实际 %q", sealed)
			}
		} else if !IsEncrypted(sealed) {
			t.Fatalf("密文 %q 缺少版本前缀", sealed)
		}
		opened, err := c.DecryptString(sealed)
		if err != nil {
			t.Fatalf("DecryptString(%q) 失败: %v", sealed, err)
		}
		if opened != plaintext {
			t.Fatalf("往返结果不一致：期望 %q，实际 %q", plaintext, opened)
		}
	}
}

func TestEncryptUsesUniqueNonce(t *testing.T) {
	c := mustCipher(t, testKey())
	first, err := c.EncryptString("same-plaintext")
	if err != nil {
		t.Fatalf("首次加密失败: %v", err)
	}
	second, err := c.EncryptString("same-plaintext")
	if err != nil {
		t.Fatalf("二次加密失败: %v", err)
	}
	if first == second {
		t.Fatal("相同明文两次加密结果相同，说明 nonce 未随机化")
	}
}

func TestDecryptWithWrongKeyFails(t *testing.T) {
	sender := mustCipher(t, testKey())
	sealed, err := sender.EncryptString("secret-value")
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	otherKey := testKey()
	otherKey[0] ^= 0xff
	receiver := mustCipher(t, otherKey)
	if _, err := receiver.DecryptString(sealed); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("错误主密钥应返回 ErrDecrypt，实际 %v", err)
	}
}

func TestDecryptTamperedCiphertextFails(t *testing.T) {
	c := mustCipher(t, testKey())
	sealed, err := c.EncryptString("tamper-me")
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	payload := sealed[len(envelopePrefix):]
	index := len(payload) / 2
	replacement := byte('A')
	if payload[index] == 'A' {
		replacement = 'B'
	}
	tampered := envelopePrefix + payload[:index] + string(replacement) + payload[index+1:]
	if _, err := c.DecryptString(tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("被篡改密文应返回 ErrDecrypt，实际 %v", err)
	}
}

func TestDecryptMalformedEnvelope(t *testing.T) {
	c := mustCipher(t, testKey())
	cases := []string{
		"plain-text-without-prefix",
		"v2:AAAA",
		"v1:",
		"v1:not-base64-@@@",
		"v1:QUJD", // 长度不足（缺 nonce 与认证标签）
	}
	for _, encoded := range cases {
		if _, err := c.DecryptString(encoded); !errors.Is(err, ErrMalformed) {
			t.Fatalf("DecryptString(%q) 期望 ErrMalformed，实际 %v", encoded, err)
		}
	}
	if _, err := c.DecryptString(""); err != nil {
		t.Fatalf("空串应返回空串，实际 %v", err)
	}
}

func TestParseKeyForms(t *testing.T) {
	raw := testKey()

	hexForm := hex.EncodeToString(raw)
	parsed, err := ParseKey(hexForm)
	if err != nil || string(parsed) != string(raw) {
		t.Fatalf("十六进制主密钥解析失败: %v", err)
	}

	base64Form := base64.StdEncoding.EncodeToString(raw)
	parsed, err = ParseKey("  " + base64Form + "  ")
	if err != nil || string(parsed) != string(raw) {
		t.Fatalf("base64 主密钥解析失败: %v", err)
	}

	passphrase := "this-is-a-long-enough-master-passphrase"
	parsed, err = ParseKey(passphrase)
	if err != nil {
		t.Fatalf("口令派生主密钥失败: %v", err)
	}
	if len(parsed) != KeySize {
		t.Fatalf("口令派生密钥长度期望 %d，实际 %d", KeySize, len(parsed))
	}
	if again, _ := ParseKey(passphrase); string(again) != string(parsed) {
		t.Fatal("同一口令两次派生结果不一致")
	}

	if _, err := ParseKey("   "); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("空主密钥期望 ErrEmptyKey，实际 %v", err)
	}
	if _, err := ParseKey("short"); !errors.Is(err, ErrPassphraseLen) {
		t.Fatalf("过短口令期望 ErrPassphraseLen，实际 %v", err)
	}
}

func TestGenerateKeyAndFingerprint(t *testing.T) {
	first, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() 失败: %v", err)
	}
	if len(first) != KeySize {
		t.Fatalf("密钥长度期望 %d，实际 %d", KeySize, len(first))
	}
	second, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() 失败: %v", err)
	}
	if string(first) == string(second) {
		t.Fatal("两次生成的密钥相同")
	}

	encoded, err := GenerateKeyString()
	if err != nil {
		t.Fatalf("GenerateKeyString() 失败: %v", err)
	}
	decoded, err := ParseKey(encoded)
	if err != nil || len(decoded) != KeySize {
		t.Fatalf("GenerateKeyString 结果无法回读: %v", err)
	}

	cipherA := mustCipher(t, first)
	cipherB := mustCipher(t, second)
	if cipherA.Fingerprint() == cipherB.Fingerprint() {
		t.Fatal("不同主密钥的指纹相同")
	}
	if len(cipherA.Fingerprint()) != 12 {
		t.Fatalf("指纹长度期望 12，实际 %d", len(cipherA.Fingerprint()))
	}
	if strings.Contains(cipherA.Fingerprint(), hex.EncodeToString(first)[:8]) {
		t.Fatal("指纹疑似直接暴露密钥内容")
	}
}

func TestMask(t *testing.T) {
	cases := map[string]string{
		"":                   "",
		"12345678":           MaskedValue,
		"sk-live-abcdefghij": "sk-l****ghij",
		"中文密码长度足够长一些的":       "中文密码****长一些的",
	}
	for input, want := range cases {
		if got := Mask(input); got != want {
			t.Fatalf("Mask(%q) 期望 %q，实际 %q", input, want, got)
		}
	}
}

func TestIsEncrypted(t *testing.T) {
	c := mustCipher(t, testKey())
	sealed, err := c.EncryptString("x")
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	if !IsEncrypted(sealed) {
		t.Fatal("IsEncrypted 未识别密文")
	}
	if IsEncrypted("plain") {
		t.Fatal("IsEncrypted 误判明文")
	}
}

func TestPasswordHashAndVerify(t *testing.T) {
	const password = "Str0ng-Admin-Pass!"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() 失败: %v", err)
	}
	if !strings.HasPrefix(hash, "$2a$12$") {
		t.Fatalf("bcrypt 哈希前缀异常: %q", hash)
	}
	if strings.Contains(hash, password) {
		t.Fatal("哈希串包含明文密码")
	}
	if !VerifyPassword(hash, password) {
		t.Fatal("正确密码校验失败")
	}
	if VerifyPassword(hash, password+"x") {
		t.Fatal("错误密码校验通过了")
	}
	if VerifyPassword("", password) || VerifyPassword(hash, "") {
		t.Fatal("空哈希或空密码应校验失败")
	}

	second, err := HashPassword(password)
	if err != nil {
		t.Fatalf("二次 HashPassword 失败: %v", err)
	}
	if second == hash {
		t.Fatal("bcrypt 未加盐：两次哈希结果相同")
	}
}

func TestHashPasswordRejectsInvalidLength(t *testing.T) {
	if _, err := HashPassword(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("空密码期望 ErrEmptyPassword，实际 %v", err)
	}
	if _, err := HashPassword(strings.Repeat("a", MaxPasswordLength+1)); err == nil {
		t.Fatal("超长密码应被拒绝")
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if err := ValidatePasswordPolicy(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("空密码期望 ErrEmptyPassword，实际 %v", err)
	}
	if err := ValidatePasswordPolicy("123456789"); err == nil {
		t.Fatal("9 位密码应被拒绝")
	}
	if err := ValidatePasswordPolicy("1234567890"); err != nil {
		t.Fatalf("10 位密码应通过，实际 %v", err)
	}
	if err := ValidatePasswordPolicy(strings.Repeat("a", MaxPasswordLength+1)); err == nil {
		t.Fatal("超长密码应被拒绝")
	}
}

func TestGeneratePassword(t *testing.T) {
	first, err := GeneratePassword()
	if err != nil {
		t.Fatalf("GeneratePassword() 失败: %v", err)
	}
	if len(first) != GeneratedPasswordLength {
		t.Fatalf("密码长度期望 %d，实际 %d", GeneratedPasswordLength, len(first))
	}
	if err := ValidatePasswordPolicy(first); err != nil {
		t.Fatalf("生成的密码不满足策略: %v", err)
	}
	for _, ambiguous := range []string{"I", "l", "O", "0", "1"} {
		if strings.Contains(first, ambiguous) {
			t.Fatalf("生成密码包含易混淆字符 %q", ambiguous)
		}
	}
	second, err := GeneratePassword()
	if err != nil {
		t.Fatalf("GeneratePassword() 失败: %v", err)
	}
	if first == second {
		t.Fatal("两次生成的密码相同")
	}
}

// TestHOTPRFC6238Vectors 使用 RFC 6238 附录 B 的官方测试向量校验算法实现
// （种子为 ASCII "12345678901234567890"，SHA1，8 位码）。
func TestHOTPRFC6238Vectors(t *testing.T) {
	key := []byte("12345678901234567890")
	vectors := []struct {
		unix   int64
		expect string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, vector := range vectors {
		counter := uint64(vector.unix / TOTPPeriod)
		got, err := hotp(key, counter, 8)
		if err != nil {
			t.Fatalf("hotp(%d) 失败: %v", vector.unix, err)
		}
		if got != vector.expect {
			t.Fatalf("RFC 6238 向量 T=%d 期望 %s，实际 %s", vector.unix, vector.expect, got)
		}
	}
}

func TestTOTPCodeSixDigits(t *testing.T) {
	secret := base32Encode([]byte("12345678901234567890"))
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("TOTPCode() 失败: %v", err)
	}
	if code != "287082" {
		t.Fatalf("T=59 的 6 位动态码期望 287082，实际 %s", code)
	}
	if len(code) != TOTPDigits {
		t.Fatalf("动态码长度期望 %d，实际 %d", TOTPDigits, len(code))
	}
}

func TestValidateTOTP(t *testing.T) {
	secret := base32Encode([]byte("12345678901234567890"))
	now := time.Unix(1600000000, 0)

	code, err := TOTPCode(secret, now)
	if err != nil {
		t.Fatalf("TOTPCode() 失败: %v", err)
	}
	if !ValidateTOTP(secret, code, now) {
		t.Fatal("当前时间步的动态码应校验通过")
	}
	if !ValidateTOTP(secret, " "+code+" ", now) {
		t.Fatal("带空白的动态码应被容忍")
	}
	if !ValidateTOTP(secret, code, now.Add(TOTPPeriod*time.Second)) {
		t.Fatal("相邻时间步（+30s）应在容忍范围内")
	}
	if ValidateTOTP(secret, code, now.Add(4*TOTPPeriod*time.Second)) {
		t.Fatal("跨越 4 个时间步的动态码不应通过")
	}
	if ValidateTOTP(secret, "12345", now) {
		t.Fatal("5 位数字不应通过")
	}
	if ValidateTOTP(secret, "abcdef", now) {
		t.Fatal("非数字不应通过")
	}
	if ValidateTOTP("", code, now) {
		t.Fatal("空密钥不应通过")
	}
}

func TestGenerateAndNormalizeTOTPSecret(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret() 失败: %v", err)
	}
	if len(secret) != TOTPSecretChars {
		t.Fatalf("密钥长度期望 %d，实际 %d", TOTPSecretChars, len(secret))
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret); err != nil {
		t.Fatalf("生成的密钥不是合法 base32: %v", err)
	}
	if _, err := TOTPCode(secret, time.Now()); err != nil {
		t.Fatalf("生成的密钥无法生成动态码: %v", err)
	}

	other, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret() 失败: %v", err)
	}
	if secret == other {
		t.Fatal("两次生成的 TOTP 密钥相同")
	}

	const messy = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq"
	normalized, err := NormalizeTOTPSecret(messy)
	if err != nil {
		t.Fatalf("NormalizeTOTPSecret() 失败: %v", err)
	}
	if normalized != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Fatalf("规范化结果异常: %s", normalized)
	}

	if _, err := NormalizeTOTPSecret("   "); !errors.Is(err, ErrTOTPSecret) {
		t.Fatalf("空密钥期望 ErrTOTPSecret，实际 %v", err)
	}
	if _, err := NormalizeTOTPSecret("!!!not-base32!!!"); !errors.Is(err, ErrTOTPSecret) {
		t.Fatalf("非法 base32 期望 ErrTOTPSecret，实际 %v", err)
	}
}

func TestOTPAuthURL(t *testing.T) {
	secret := base32Encode([]byte("12345678901234567890"))
	link := OTPAuthURL("AnyWeb Keepalive", "admin@example.com", secret)
	if !strings.HasPrefix(link, "otpauth://totp/") {
		t.Fatalf("otpauth 链接前缀异常: %s", link)
	}
	for _, want := range []string{"secret=" + secret, "issuer=", "digits=6", "period=30", "algorithm=SHA1"} {
		if !strings.Contains(link, want) {
			t.Fatalf("otpauth 链接缺少 %q: %s", want, link)
		}
	}
}

func base32Encode(raw []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}
