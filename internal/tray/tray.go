package tray

// 系统托盘集成(Wails v2 无内置托盘,经 fyne.io/systray 提供)。
// Run 阻塞运行,应在独立 goroutine 中调用;Windows 下与 Wails 消息循环并存。
//
// 交互:
//   - 左键单击托盘图标 → showCallback(显示/隐藏主窗口切换)
//   - 右键托盘图标     → 菜单(显示/隐藏、退出)

import (
	"sync"

	"fyne.io/systray"
)

var (
	mu      sync.Mutex
	started bool
	showFn  func()
	quitFn  func()
)

// Run 启动托盘(阻塞)。showCallback 显示/隐藏主窗口切换,quitCallback 退出程序。
func Run(iconData []byte, showCallback, quitCallback func()) {
	mu.Lock()
	showFn, quitFn = showCallback, quitCallback
	mu.Unlock()

	systray.Run(func() {
		systray.SetIcon(iconData)
		systray.SetTitle("ECH Workers")
		systray.SetTooltip("ECH Workers Client")

		// 左键单击图标:切换主窗口显示/隐藏(未设置回调时库默认弹菜单,这里显式接管)
		systray.SetOnTapped(func() {
			mu.Lock()
			f := showFn
			mu.Unlock()
			if f != nil {
				f()
			}
		})

		mShowItem := systray.AddMenuItem("显示/隐藏", "显示或隐藏主窗口")
		systray.AddSeparator()
		mQuitItem := systray.AddMenuItem("退出", "退出程序")

		go func() {
			for range mShowItem.ClickedCh {
				mu.Lock()
				f := showFn
				mu.Unlock()
				if f != nil {
					f()
				}
			}
		}()
		go func() {
			for range mQuitItem.ClickedCh {
				mu.Lock()
				f := quitFn
				mu.Unlock()
				if f != nil {
					f()
				}
			}
		}()

		mu.Lock()
		started = true
		mu.Unlock()
	}, nil)
}

// SetStatus 更新托盘提示文字(托盘未就绪时安全忽略)
func SetStatus(running bool) {
	mu.Lock()
	s := started
	mu.Unlock()
	if !s {
		return
	}
	if running {
		systray.SetTooltip("ECH Workers Client - 运行中")
	} else {
		systray.SetTooltip("ECH Workers Client - 已停止")
	}
}
