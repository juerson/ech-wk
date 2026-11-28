package main

// app.go — Wails 绑定层:前端通过 window.go.main.App.* 调用以下导出方法。

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/juerson/ech-wk/client-gui-go/internal/autostart"
	"github.com/juerson/ech-wk/client-gui-go/internal/config"
	"github.com/juerson/ech-wk/client-gui-go/internal/process"
	"github.com/juerson/ech-wk/client-gui-go/internal/sysproxy"
	"github.com/juerson/ech-wk/client-gui-go/internal/tray"
)

// StateView 前端一次性获取的完整状态
type StateView struct {
	Servers            []config.Server `json:"servers"`
	CurrentID          string          `json:"currentId"`
	Running            bool            `json:"running"`
	SystemProxyEnabled bool            `json:"systemProxyEnabled"`
	AutoStartEnabled   bool            `json:"autoStartEnabled"`
	Listen             string          `json:"listen"`
	RoutingMode        string          `json:"routingMode"`
}

type App struct {
	ctx context.Context
	cfg *config.Manager
	run *process.Runner

	mu                sync.Mutex // 保护 cfg 与以下状态字段
	systemProxyEnabled bool
	windowVisible     bool
	quitting          bool
}

func NewApp() *App {
	return &App{
		run: process.NewRunner(),
	}
}

// ======================== 生命周期 ========================

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	a.mu.Lock()
	a.windowVisible = true
	a.mu.Unlock()

	log.Printf("加载配置...")
	cfg, err := config.NewManager()
	if err != nil {
		log.Printf("创建配置管理器失败: %v", err)
		return
	}
	a.cfg = cfg
	if err := cfg.Load(); err != nil {
		log.Printf("加载配置失败(使用默认): %v", err)
	}
	a.ensureAtLeastOneServer()

	// 恢复上次状态:开机自启且上次在运行 → 延迟自动启动代理
	a.mu.Lock()
	wasRunning := a.cfg.Model.LastState.WasRunning
	autoStart := a.cfg.Model.LastState.AutoStartChecked
	a.mu.Unlock()

	if autoStart && wasRunning {
		go func() {
			time.Sleep(2 * time.Second)
			a.mu.Lock()
			if a.quitting {
				a.mu.Unlock()
				return
			}
			a.mu.Unlock()
			log.Printf("[系统] 检测到上次运行状态,自动启动代理")
			if err := a.StartProxy(); err != nil {
				log.Printf("[系统] 自动启动失败: %v", err)
				a.emitLog("[系统] 自动启动失败: " + err.Error() + "\n")
			}
		}()
	}
}

// shutdown 应用退出前清理(OnShutdown)
func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()

	if a.run != nil && a.run.IsRunning() {
		a.run.Stop()
	}
	a.cleanupSystemProxy()

	a.mu.Lock()
	if a.cfg != nil {
		a.cfg.Model.LastState.WasRunning = false
		a.cfg.Model.LastState.SystemProxyEnabled = false
		_ = a.cfg.Save()
	}
	a.mu.Unlock()
}

// beforeClose 托盘启用时点关闭 = 隐藏到托盘;主动退出(quitting)时放行
func (a *App) beforeClose(ctx context.Context) bool {
	a.mu.Lock()
	quitting := a.quitting
	a.mu.Unlock()
	if quitting {
		return false // 允许关闭
	}
	a.mu.Lock()
	a.windowVisible = false
	a.mu.Unlock()
	runtime.WindowHide(ctx)
	return true
}

// ======================== 托盘动作 ========================

// toggleWindow 托盘图标单击/菜单:在显示与隐藏之间真实切换
func (a *App) toggleWindow() {
	if a.ctx == nil {
		return
	}
	a.mu.Lock()
	visible := a.windowVisible
	a.windowVisible = !visible
	a.mu.Unlock()

	if visible {
		runtime.WindowHide(a.ctx)
	} else {
		runtime.WindowShow(a.ctx)
	}
}

// requestQuit 托盘菜单:退出(停代理、清系统代理、落盘)
func (a *App) requestQuit() {
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()

	a.emitLog("[系统] 正在退出...\n")
	if a.run != nil && a.run.IsRunning() {
		a.run.Stop()
	}
	a.cleanupSystemProxy()

	a.mu.Lock()
	if a.cfg != nil {
		a.cfg.Model.LastState.WasRunning = false
		a.cfg.Model.LastState.SystemProxyEnabled = false
		_ = a.cfg.Save()
	}
	a.mu.Unlock()

	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
}

// ======================== 状态查询 ========================

// GetState 返回完整状态(前端加载时调用)
func (a *App) GetState() StateView {
	a.mu.Lock()
	defer a.mu.Unlock()

	v := StateView{
		Servers:            []config.Server{},
		Running:            a.run.IsRunning(),
		SystemProxyEnabled: a.systemProxyEnabled,
		Listen:             "",
		RoutingMode:        "bypass_cn",
	}
	if a.cfg == nil {
		return v
	}
	v.Servers = append(v.Servers, a.cfg.Model.Servers...)
	v.CurrentID = a.cfg.Model.CurrentServerID
	v.AutoStartEnabled = a.cfg.Model.LastState.AutoStartChecked
	if cur, ok := a.cfg.GetCurrentServer(); ok {
		v.Listen = cur.Listen
		v.RoutingMode = cur.RoutingMode
	}
	if len(v.Servers) > 0 && v.CurrentID == "" {
		v.CurrentID = v.Servers[0].ID
	}
	return v
}

// ======================== 服务器配置管理 ========================

// SaveServer 保存当前表单(前端先组装完整 Server 对象)
func (a *App) SaveServer(s config.Server) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return errors.New("配置未初始化")
	}

	s.Name = strings.TrimSpace(s.Name)
	s.Server = strings.TrimSpace(s.Server)
	s.Listen = strings.TrimSpace(s.Listen)
	// DoH 地址自动补 https:// 前缀(用户可直接填 dns.alidns.com/dns-query)
	if s.DNS != "" && !strings.Contains(s.DNS, "://") {
		s.DNS = "https://" + s.DNS
	}
	if s.Name == "" {
		return errors.New("服务器名称不能为空")
	}
	if s.Server == "" {
		return errors.New("服务地址不能为空")
	}
	if s.Listen == "" {
		return errors.New("监听地址不能为空")
	}
	// 名称唯一
	for _, o := range a.cfg.Model.Servers {
		if o.ID != s.ID && o.Name == s.Name {
			return fmt.Errorf("服务器名称 \"%s\" 已存在", s.Name)
		}
	}
	a.cfg.UpsertServer(s)
	a.cfg.SetCurrentServer(s.ID)
	if err := a.cfg.Save(); err != nil {
		return err
	}
	return nil
}

// AddServer 新增服务器(其余参数复制当前配置,监听地址分配随机 4 位可用端口)
func (a *App) AddServer(name string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return errors.New("配置未初始化")
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("服务器名称不能为空")
	}
	for _, s := range a.cfg.Model.Servers {
		if s.Name == name {
			return fmt.Errorf("服务器名称 \"%s\" 已存在", name)
		}
	}

	cur, _ := a.cfg.GetCurrentServer()
	newS := config.Server{
		ID:          newID(),
		Name:        name,
		Server:      cur.Server,
		Listen:      fmt.Sprintf("127.0.0.1:%d", pickFreePort()),
		Token:       cur.Token,
		IP:          cur.IP,
		DNS:         cur.DNS,
		ECH:         cur.ECH,
		RoutingMode: cur.RoutingMode,
		UseECH:      cur.UseECH,
	}
	a.cfg.UpsertServer(newS)
	a.cfg.SetCurrentServer(newS.ID)
	return a.cfg.Save()
}

// pickFreePort 随机挑一个可用的 4 位端口(1024~9999)
func pickFreePort() int {
	for i := 0; i < 32; i++ {
		port := 1024 + rand.IntN(9000)
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err == nil {
			l.Close()
			return port
		}
	}
	return 30000 // 兜底
}

// SwitchServer 切换当前服务器:先宽松保存当前表单(不校验,避免空字段阻断切换),再切换
func (a *App) SwitchServer(id string, draft config.Server) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return errors.New("配置未初始化")
	}

	found := false
	for _, s := range a.cfg.Model.Servers {
		if s.ID == id {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("服务器不存在: %s", id)
	}

	// 静默保存当前表单(宽松:仅在 id 存在时更新,不校验必填)
	if draft.ID != "" {
		for i := range a.cfg.Model.Servers {
			if a.cfg.Model.Servers[i].ID == draft.ID {
				draft.Name = strings.TrimSpace(draft.Name)
				if draft.Name == "" {
					draft.Name = a.cfg.Model.Servers[i].Name
				}
				a.cfg.Model.Servers[i] = draft
			}
		}
	}

	a.cfg.SetCurrentServer(id)
	return a.cfg.Save()
}

// DeleteServer 删除指定服务器(至少保留一个)
func (a *App) DeleteServer(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return errors.New("配置未初始化")
	}
	if len(a.cfg.Model.Servers) <= 1 {
		return errors.New("至少需要保留一个服务器配置")
	}
	a.cfg.DeleteServer(id)
	return a.cfg.Save()
}

// SetCurrentServer 切换当前服务器
func (a *App) SetCurrentServer(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return errors.New("配置未初始化")
	}
	a.cfg.SetCurrentServer(id)
	return a.cfg.Save()
}

// ensureAtLeastOneServer startup 时保证至少一个服务器配置(需持锁)
func (a *App) ensureAtLeastOneServer() {
	if len(a.cfg.Model.Servers) > 0 {
		return
	}
	def := config.Server{
		ID:          newID(),
		Name:        "默认服务器",
		Server:      "example.com:443",
		Listen:      "127.0.0.1:30000",
		Token:       "",
		IP:          "saas.sin.fan",
		DNS:         "dns.alidns.com/dns-query",
		ECH:         "cloudflare-ech.com",
		RoutingMode: "bypass_cn",
	}
	a.cfg.Model.Servers = []config.Server{def}
	a.cfg.Model.CurrentServerID = def.ID
	_ = a.cfg.Save()
}

// ======================== 代理启停 ========================

// StartProxy 启动代理(模式检测与旧 GUI 一致:自动优先外部 exe)
func (a *App) StartProxy() error {
	a.mu.Lock()
	cfg := a.cfg
	if cfg == nil {
		a.mu.Unlock()
		return errors.New("配置未初始化")
	}
	if a.run.IsRunning() {
		a.mu.Unlock()
		return errors.New("代理已在运行中")
	}
	cur, ok := cfg.GetCurrentServer()
	if !ok {
		a.mu.Unlock()
		return errors.New("无可用服务器配置")
	}
	if strings.TrimSpace(cur.Server) == "" {
		a.mu.Unlock()
		return errors.New("请先填写服务地址")
	}
	if strings.TrimSpace(cur.Listen) == "" {
		a.mu.Unlock()
		return errors.New("请先填写监听地址")
	}

	// 运行模式:0=自动检测(外部 exe 存在则外部),1=内嵌,2=外部
	mode := process.ModeEmbedded
	preferredMode := cfg.Model.LastState.PreferredMode
	if preferredMode == 2 {
		if _, err := process.FindEchWorkersExe(); err != nil {
			a.mu.Unlock()
			return errors.New("外部程序文件不存在,请将 ech-workers.exe 放在同一目录下")
		}
		mode = process.ModeExternal
		a.emitLog("[系统] 使用外部进程模式\n")
	} else if preferredMode == 0 {
		if _, err := process.FindEchWorkersExe(); err == nil {
			mode = process.ModeExternal
			a.emitLog("[系统] 检测到外部程序,使用外部进程模式\n")
		} else {
			a.emitLog("[系统] 未检测到外部程序,使用内嵌模式\n")
		}
	} else {
		a.emitLog("[系统] 使用内嵌模式\n")
	}

	a.emitLog(fmt.Sprintf("[系统] 正在启动服务器: %s\n", cur.Name))
	err := a.run.Start(process.Config{
		Server:      cur.Server,
		Listen:      cur.Listen,
		Token:       cur.Token,
		IP:          cur.IP,
		DNS:         cur.DNS,
		ECH:         cur.ECH,
		RoutingMode: cur.RoutingMode,
		UseECH:      cur.EffectiveUseECH(),
		Mode:        mode,
	}, a.emitLog)
	if err != nil {
		a.mu.Unlock()
		a.emitLog("[系统] 错误: 启动失败: " + err.Error() + "\n")
		return err
	}

	cfg.Model.LastState.WasRunning = true
	saveErr := cfg.Save()
	proxyWanted := a.systemProxyEnabled || cfg.Model.LastState.SystemProxyEnabled
	listen := cur.Listen
	routing := cur.RoutingMode
	a.mu.Unlock()

	if saveErr != nil {
		log.Printf("保存状态失败: %v", saveErr)
	}

	// 勾选了系统代理则尝试设置(none 模式除外)
	if proxyWanted {
		a.applySystemProxy(true, listen, routing)
	}

	tray.SetStatus(true)
	runtime.EventsEmit(a.ctx, "proxy:status", map[string]interface{}{"running": true})
	return nil
}

// StopProxy 停止代理并清理系统代理
func (a *App) StopProxy() error {
	a.mu.Lock()
	if !a.run.IsRunning() {
		a.mu.Unlock()
		return nil
	}
	a.run.Stop()
	a.cleanupSystemProxyLocked()
	if a.cfg != nil {
		a.cfg.Model.LastState.WasRunning = false
		a.cfg.Model.LastState.SystemProxyEnabled = false
		_ = a.cfg.Save()
	}
	a.mu.Unlock()

	tray.SetStatus(false)
	runtime.EventsEmit(a.ctx, "proxy:status", map[string]interface{}{"running": false})
	a.emitLog("[系统] 代理已停止\n")
	return nil
}

// ======================== 开关 ========================

// SetSystemProxy 系统代理开关(未运行时仅持久化偏好)
func (a *App) SetSystemProxy(enabled bool) error {
	a.mu.Lock()
	if a.cfg != nil {
		a.cfg.Model.LastState.SystemProxyEnabled = enabled
		_ = a.cfg.Save()
	}
	running := a.run.IsRunning()
	var cur config.Server
	if a.cfg != nil {
		cur, _ = a.cfg.GetCurrentServer()
	}
	a.mu.Unlock()

	if !running {
		return nil // 未运行只记住偏好,下次启动生效
	}
	return a.applySystemProxy(enabled, cur.Listen, cur.RoutingMode)
}

// applySystemProxy 实际设置/清理系统代理(带 none 模式守卫 + 被其他程序覆盖检测)
func (a *App) applySystemProxy(enabled bool, listen, routing string) error {
	if !enabled {
		a.cleanupSystemProxy()
		return nil
	}
	if routing == "none" {
		a.emitLog("[系统] 当前分流模式为 none,不设置系统代理\n")
		a.mu.Lock()
		a.systemProxyEnabled = false
		if a.cfg != nil {
			a.cfg.Model.LastState.SystemProxyEnabled = false
			_ = a.cfg.Save()
		}
		a.mu.Unlock()
		return errors.New("当前分流模式为 none,不设置系统代理")
	}
	if err := sysproxy.Set(true, listen); err != nil {
		return err
	}
	a.mu.Lock()
	a.systemProxyEnabled = true
	a.mu.Unlock()
	a.emitLog("[系统] 已设置系统代理 " + listen + "\n")

	// 回读检测:v2rayN/xray 等常驻代理软件会立刻把 ProxyServer 改回自己的端口,
	// 明确提示用户,避免"设置了却看不到监听地址"的困惑
	want := sysproxy.NormalizeListen(listen)
	go func() {
		time.Sleep(1200 * time.Millisecond)
		got, _ := sysproxy.CurrentServer()
		enabledNow, _ := sysproxy.IsEnabled()
		if enabledNow && got != "" && got != want {
			a.emitLog("[警告] 系统代理已被其他程序改为 " + got + "(本程序写入的是 " + want +
				")。请检查 v2rayN/xray 等软件的系统代理设置,二选一,否则流量不会走本程序\n")
		}
	}()
	return nil
}

// cleanupSystemProxy 清理系统代理(幂等)
func (a *App) cleanupSystemProxy() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanupSystemProxyLocked()
}

func (a *App) cleanupSystemProxyLocked() {
	if !a.systemProxyEnabled {
		return
	}
	if err := sysproxy.Set(false, ""); err == nil {
		a.emitLog("[系统] 已自动清理系统代理\n")
	} else {
		log.Printf("清理系统代理失败: %v", err)
	}
	a.systemProxyEnabled = false
}

// SetAutoStart 开机启动开关
func (a *App) SetAutoStart(enabled bool) error {
	var err error
	if enabled {
		err = autostart.Enable()
	} else {
		err = autostart.Disable()
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.cfg != nil {
		a.cfg.Model.LastState.AutoStartChecked = enabled
		_ = a.cfg.Save()
	}
	a.mu.Unlock()
	if enabled {
		a.emitLog("[系统] 已设置开机启动\n")
	} else {
		a.emitLog("[系统] 已取消开机启动\n")
	}
	return nil
}

// ======================== 辅助 ========================

// emitLog 向前端推送日志行
func (a *App) emitLog(line string) {
	if a.ctx == nil {
		log.Printf("%s", strings.TrimRight(line, "\n"))
		return
	}
	runtime.EventsEmit(a.ctx, "log", line)
}

func newID() string {
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		// 退化:时间戳兜底
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
