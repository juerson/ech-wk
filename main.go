package main

// ECH Workers Client — Wails v2 版 GUI。
// 前端为原生 HTML/CSS/JS(无构建工具,go:embed 直接嵌入),
// 后端绑定在 app.go;core 为 ech-wk 移植的代理内核。

import (
	"embed"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/juerson/ech-wk/client-gui-go/internal/singleinstance"
	"github.com/juerson/ech-wk/client-gui-go/internal/tray"
)

//go:embed all:frontend
var frontendFS embed.FS

//go:embed app.ico
var trayIconData []byte

func main() {
	// 单实例:已有实例运行时弹提示并退出
	if !singleinstance.Acquire("ECHWorkersClient-GUI-Mutex") {
		return
	}

	// 确保工作目录为可执行文件目录(配置/规则文件/资源相对路径依赖)
	if exe, err := os.Executable(); err == nil {
		log.Printf("切换到工作目录: %s", filepath.Dir(exe))
		if err := os.Chdir(filepath.Dir(exe)); err != nil {
			log.Printf("警告: 无法切换到工作目录: %v", err)
		}
	}

	app := NewApp()

	frontendRoot, err := fs.Sub(frontendFS, "frontend")
	if err != nil {
		log.Fatalf("嵌入前端资源失败: %v", err)
	}

	// 系统托盘(Wails v2 无内置托盘,经 systray 集成;主窗口 隐藏/显示 由托盘菜单控制)
	go tray.Run(trayIconData, app.toggleWindow, app.requestQuit)

	log.Printf("启动 Wails 应用...")
	err = wails.Run(&options.App{
		Title:     "ECH Workers Client",
		Width:     780,
		Height:    820,
		MinWidth:  780,
		MinHeight: 700,
		AssetServer: &assetserver.Options{
			Assets: frontendRoot,
		},
		BackgroundColour: &options.RGBA{R: 13, G: 15, B: 20, A: 1},
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			// 跟随 Windows 系统深浅色(标题栏/边框随系统主题实时变化)
			Theme: windows.SystemDefault,
		},
	})
	if err != nil {
		log.Fatalf("运行失败: %v", err)
	}
}
