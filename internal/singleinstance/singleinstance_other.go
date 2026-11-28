//go:build !windows

package singleinstance

// 非 Windows 平台暂不做单实例限制(本项目当前仅适配 Windows)

// Acquire 总是放行
func Acquire(name string) bool {
	return true
}
