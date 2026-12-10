package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"site-keepalive/internal/db"
)

const (
	// MaxLoginFailures 是触发锁定前允许的连续登录失败次数。
	MaxLoginFailures = 5
	// LoginLockDuration 是触发锁定后的锁定时长。
	LoginLockDuration = 15 * time.Minute
	// LoginAttemptRetention 是登录失败记录的保留时长，过期记录会被清理。
	LoginAttemptRetention = 24 * time.Hour
	// unknownIPKey 是无法解析来源 IP 时使用的限流键。
	unknownIPKey = "unknown"
)

// LockState 描述某个来源 IP 的锁定状态。
type LockState struct {
	// Locked 表示当前是否处于锁定期。
	Locked bool
	// LockedUntil 是锁定截止时间（仅 Locked 为 true 时有效）。
	LockedUntil time.Time
	// RemainingAttempts 是锁定前剩余的可尝试次数。
	RemainingAttempts int
}

// Limiter 实现"同 IP 连续失败 N 次锁定 M 分钟"的登录限流。
// 计数持久化在 SQLite 中，进程重启后依然生效。
type Limiter struct {
	store        *db.Store
	now          func() time.Time
	maxFailures  int
	lockDuration time.Duration
}

// NewLimiter 构造限流器；maxFailures / lockDuration 非正数时回落到默认值。
func NewLimiter(store *db.Store, now func() time.Time, maxFailures int, lockDuration time.Duration) *Limiter {
	if now == nil {
		now = time.Now
	}
	if maxFailures <= 0 {
		maxFailures = MaxLoginFailures
	}
	if lockDuration <= 0 {
		lockDuration = LoginLockDuration
	}
	return &Limiter{
		store:        store,
		now:          now,
		maxFailures:  maxFailures,
		lockDuration: lockDuration,
	}
}

// Check 查询来源 IP 当前的锁定状态；锁定已到期时会自动清零重置。
func (l *Limiter) Check(ctx context.Context, ip string) (LockState, error) {
	key := normalizeLimiterKey(ip)
	attempt, err := l.store.GetLoginAttempt(ctx, key)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			return LockState{RemainingAttempts: l.maxFailures}, nil
		}
		return LockState{}, err
	}

	now := l.now().Unix()
	if attempt.LockedUntil > now {
		return LockState{
			Locked:            true,
			LockedUntil:       time.Unix(attempt.LockedUntil, 0),
			RemainingAttempts: 0,
		}, nil
	}
	if attempt.LockedUntil > 0 {
		// 锁定期已结束，直接清零，给用户全新的尝试窗口。
		if err := l.store.DeleteLoginAttempt(ctx, key); err != nil {
			return LockState{}, err
		}
		return LockState{RemainingAttempts: l.maxFailures}, nil
	}
	return LockState{RemainingAttempts: remainingAttempts(l.maxFailures, attempt.FailedCount)}, nil
}

// Fail 记录一次登录失败并返回更新后的锁定状态。
func (l *Limiter) Fail(ctx context.Context, ip string) (LockState, error) {
	key := normalizeLimiterKey(ip)
	now := l.now().Unix()

	attempt, err := l.store.GetLoginAttempt(ctx, key)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return LockState{}, err
	}
	if attempt == nil {
		attempt = &db.LoginAttempt{IP: key}
	}

	if attempt.LockedUntil > now {
		return LockState{
			Locked:      true,
			LockedUntil: time.Unix(attempt.LockedUntil, 0),
		}, nil
	}
	if attempt.LockedUntil > 0 {
		// 上一轮锁定已过期，重新计数。
		attempt.FailedCount = 0
		attempt.LockedUntil = 0
		attempt.FirstFailedAt = 0
	}

	attempt.FailedCount++
	if attempt.FirstFailedAt == 0 {
		attempt.FirstFailedAt = now
	}
	if attempt.FailedCount >= l.maxFailures {
		attempt.LockedUntil = now + int64(l.lockDuration/time.Second)
	}
	if err := l.store.SaveLoginAttempt(ctx, attempt); err != nil {
		return LockState{}, err
	}

	if attempt.LockedUntil > now {
		return LockState{
			Locked:            true,
			LockedUntil:       time.Unix(attempt.LockedUntil, 0),
			RemainingAttempts: 0,
		}, nil
	}
	return LockState{RemainingAttempts: remainingAttempts(l.maxFailures, attempt.FailedCount)}, nil
}

// Reset 清除来源 IP 的失败计数（登录成功时调用）。
func (l *Limiter) Reset(ctx context.Context, ip string) error {
	return l.store.DeleteLoginAttempt(ctx, normalizeLimiterKey(ip))
}

// normalizeLimiterKey 把来源 IP 规范化为限流键。
func normalizeLimiterKey(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return unknownIPKey
	}
	return trimmed
}

// remainingAttempts 计算剩余可尝试次数，最小为 0。
func remainingAttempts(maxFailures, failedCount int) int {
	remaining := maxFailures - failedCount
	if remaining < 0 {
		return 0
	}
	return remaining
}
