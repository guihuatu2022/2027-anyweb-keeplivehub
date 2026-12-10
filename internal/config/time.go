package config

import "time"

const (
	// TimeLayout 是全系统统一的时间展示格式（北京时间 UTC+8）。
	TimeLayout = "2006-01-02 15:04:05"

	// DateLayout 是日期展示格式。
	DateLayout = "2006-01-02"

	// BeijingOffsetSeconds 是北京时间相对 UTC 的固定偏移（中国现行无夏令时）。
	BeijingOffsetSeconds = 8 * 60 * 60
)

// beijingZone 采用固定偏移而非 time.LoadLocation("Asia/Shanghai")，
// 避免精简容器镜像缺少 tzdata 时回落到 UTC 导致全站时间错 8 小时。
var beijingZone = time.FixedZone("CST", BeijingOffsetSeconds)

// Beijing 返回北京时间时区对象。
func Beijing() *time.Location {
	return beijingZone
}

// Now 返回北京时间当前时间。
func Now() time.Time {
	return time.Now().In(beijingZone)
}

// FormatTime 把任意时间格式化为北京时间字符串（YYYY-MM-DD HH:mm:ss）。
func FormatTime(t time.Time) string {
	return t.In(beijingZone).Format(TimeLayout)
}

// FormatUnix 把 Unix 秒格式化为北京时间字符串；非正数返回空字符串（表示"未执行/未设置"）。
func FormatUnix(seconds int64) string {
	if seconds <= 0 {
		return ""
	}
	return FormatTime(time.Unix(seconds, 0))
}
