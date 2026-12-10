package auth

import (
	"errors"
	"fmt"
	"time"

	"site-keepalive/internal/config"
)

var (
	// ErrInvalidCredentials 表示用户名或密码错误。
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	// ErrLocked 表示该来源 IP 因连续登录失败被临时锁定。
	ErrLocked = errors.New("登录失败次数过多，已临时锁定")
	// ErrUnauthenticated 表示缺少令牌、令牌无效或会话已被注销。
	ErrUnauthenticated = errors.New("未登录或会话已失效，请重新登录")
	// ErrSessionExpired 表示会话因空闲超时被判定失效。
	ErrSessionExpired = errors.New("会话已过期，请重新登录")
	// ErrWrongPassword 表示修改密码时原密码不正确。
	ErrWrongPassword = errors.New("原密码不正确")
	// ErrPasswordUnchanged 表示新密码与原密码相同。
	ErrPasswordUnchanged = errors.New("新密码不能与原密码相同")
	// ErrInvalidIdleMinutes 表示会话空闲超时不在允许区间内。
	ErrInvalidIdleMinutes = fmt.Errorf("会话空闲超时必须在 %d~%d 分钟之间", MinIdleMinutes, MaxIdleMinutes)
)

// LockedError 表示来源 IP 处于锁定状态，并携带解锁时间与来源信息。
type LockedError struct {
	// IP 是触发锁定的来源 IP。
	IP string
	// Until 是锁定截止时间。
	Until time.Time
}

// Error 实现 error 接口，时间统一按北京时间展示。
func (e *LockedError) Error() string {
	if e == nil {
		return ErrLocked.Error()
	}
	return fmt.Sprintf("%s，请于 %s 后重试", ErrLocked.Error(), config.FormatTime(e.Until))
}

// Is 支持 errors.Is(err, ErrLocked) 判断。
func (e *LockedError) Is(target error) bool {
	return target == ErrLocked
}

// InvalidCredentialsError 携带剩余可尝试次数，便于前端提示但不会泄露账号是否存在。
type InvalidCredentialsError struct {
	// RemainingAttempts 是锁定前剩余的可尝试次数。
	RemainingAttempts int
}

// Error 实现 error 接口；对未知用户与错误密码返回完全相同的文案。
func (e *InvalidCredentialsError) Error() string {
	return ErrInvalidCredentials.Error()
}

// Is 支持 errors.Is(err, ErrInvalidCredentials) 判断。
func (e *InvalidCredentialsError) Is(target error) bool {
	return target == ErrInvalidCredentials
}
