//go:build windows

package singleinstance

// Windows 单实例保护:命名互斥体。已存在同名互斥体时弹提示并返回 false。
//
// 注意:CreateMutexW 在互斥体已存在时仍返回有效句柄,必须用 GetLastError
// (ERROR_ALREADY_EXISTS=183)判断,不能用返回句柄或包装后的 err 判定。

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const errAlreadyExists = syscall.Errno(183) // ERROR_ALREADY_EXISTS

// Acquire 尝试创建单实例互斥体;返回 false 表示已有实例在运行(并已弹窗提示)。
func Acquire(name string) bool {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	procCreateMutexW := kernel32.NewProc("CreateMutexW")

	namePtr, _ := windows.UTF16PtrFromString(name)
	r0, _, e1 := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(namePtr)))
	if r0 == 0 {
		// 创建失败(权限等):放行,不影响正常启动
		return true
	}
	if e1 == errAlreadyExists {
		messageBox("ECH Workers Client", "ECH Workers Client 已在运行,请检查系统托盘。")
		return false
	}
	return true
}

// messageBox 原生 MessageBoxW(不依赖任何 GUI 框架)
func messageBox(title, text string) {
	user32 := windows.NewLazySystemDLL("user32.dll")
	mb := user32.NewProc("MessageBoxW")
	textPtr, titlePtr := windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title)
	mb.Call(
		0,
		uintptr(unsafe.Pointer(textPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0x00000040, // MB_ICONINFORMATION
	)
}
