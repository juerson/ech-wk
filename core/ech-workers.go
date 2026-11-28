package core

// ech-wk 客户端核心(GUI 内嵌版):本地 SOCKS5/HTTP 代理,经 WebSocket + ECH 连接 Cloudflare Worker。
//
// 由独立客户端 ech-wk 移植而来,去全局化改造:
//   ech-workers.go  代理服务器(SOCKS5/HTTP/UDP) + 隧道/直连 + WebSocket 拨号
//   ech.go          ECH 管理器(开关/缓存/到期刷新/熔断降级)
//   doh.go          DoH 客户端 + DNS 防泄漏解析器(fail-closed/缓存/守卫)
//   router.go       分流规则引擎(clash 风格文本规则)
//   ws_pool.go      WebSocket 预建池
//
// 对外接口保持不变:NewProxyServer(config, logCallback) / Start / Stop / IsRunning。
// 与旧版差异:Start 非阻塞(ECH/规则后台加载,绝不因此启动失败)、Stop 联动关闭
// 连接池/ECH 循环/规则热更新,并修复直连路径未清除 deadline 导致的长连接超时。

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// logFn 子模块日志函数(带时间戳后经回调上抛 GUI)
type logFn func(format string, args ...interface{})

// ======================== 全局参数 ========================

// ProxyConfig 代理配置
type ProxyConfig struct {
	ListenAddr  string
	ServerAddr  string
	ServerIP    string // 优选地址池(逗号分隔:字面 IP / IPv4/IPv6 CIDR 段 / 域名,每次连接随机取 IP 竞速)
	Token       string
	DNSServer   string // ECH 查询 DoH 服务器(建议字面 IP)
	ECHDomain   string // ECH 查询域名
	RoutingMode string // 分流模式: rule(规则分流)/global(全局代理)/none(直连); bypass_cn 为 rule 兼容别名

	// 以下字段留空时使用合理默认值(GUI 无需关心)
	UseECH         bool   // 启用 ECH(查询/握手失败自动降级普通 TLS)
	RuleConfigPath string // 分流规则文件(clash 风格 YAML;相对可执行文件目录)
	DirectDNS      string // 直连域名解析 DoH(空则复用 DNSServer)
	ClassifyDNS    string // 分类判定/UDP 中继 DoH(经 Worker 隧道在出口侧解析;端点不能是 Cloudflare 自家)
	FallbackSystem bool   // DoH 失败时回退系统 DNS(有泄漏风险,默认关闭)
	WSPoolSize     int    // WebSocket 预建池大小(0 用默认 2,负数禁用)
}

// ProxyServer 代理服务器
type ProxyServer struct {
	config ProxyConfig
	exeDir string

	listener  net.Listener
	stopChan  chan struct{}
	stopOnce  sync.Once
	mu        sync.RWMutex
	isRunning bool

	routingMode string // 归一化后的分流模式

	// 活动连接跟踪(Stop 时统一关闭)
	activeConns map[net.Conn]bool
	connMu      sync.Mutex

	// 模块句柄(Start 中按依赖顺序初始化)
	ech       *echManager
	directDoh *dohClient
	tunnelDns *tunneledDoh
	resolver  *dnsResolver
	router    atomic.Pointer[router]
	wsPool    *wsPool

	// -ip 优选池解析缓存(配置在 Start 后不再变化;域名在拨号时才解析)
	poolOnce sync.Once
	pool     *ipPool

	// 服务端类型(Worker/DO)与额度熔断
	serverMode        atomic.Int32
	quotaBlockedUntil atomic.Int64

	logCallback func(string)
}

// NewProxyServer 创建新的代理服务器
func NewProxyServer(config ProxyConfig, logCallback func(string)) *ProxyServer {
	if config.ListenAddr == "" {
		config.ListenAddr = "127.0.0.1:30000"
	}
	return &ProxyServer{
		config:      config,
		stopChan:    make(chan struct{}),
		activeConns: make(map[net.Conn]bool),
		logCallback: logCallback,
	}
}

// logf 内部日志函数(内核层面统一添加时间戳)
func (ps *ProxyServer) logf(format string, args ...interface{}) {
	message := fmt.Sprintf(format, args...)

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	timestampedMessage := fmt.Sprintf("[%s] %s", timestamp, message)

	if ps.logCallback != nil {
		ps.logCallback(timestampedMessage)
	} else {
		log.Printf("%s", timestampedMessage)
	}
}

// Start 启动代理服务器(非阻塞:ECH 配置与分流规则均后台加载,仅监听失败时返回错误)
func (ps *ProxyServer) Start() error {
	ps.mu.Lock()
	if ps.isRunning {
		ps.mu.Unlock()
		return errors.New("server is already running")
	}
	if ps.config.ServerAddr == "" {
		ps.mu.Unlock()
		return errors.New("server address is required")
	}
	ps.mu.Unlock()

	// 统一日志出口:分级/标签/限频由 log.go 处理,这里只负责时间戳与上抛 GUI
	setLogSink(func(line string) {
		msg := fmt.Sprintf("[%s] %s", time.Now().Format("2006-01-02 15:04:05"), line)
		if ps.logCallback != nil {
			ps.logCallback(msg)
		} else {
			log.Printf("%s", msg)
		}
	})

	// 记录可执行文件目录(规则文件/规则集缓存基于此)
	ps.exeDir, _ = os.Getwd()
	if exePath, err := os.Executable(); err == nil {
		ps.exeDir = filepath.Dir(exePath)
	}

	// 缺省配置(保持旧 GUI 字段语义:DNS 字段即 ECH 查询 DoH,并复用为直连 DoH)
	if ps.config.DNSServer == "" {
		ps.config.DNSServer = "https://223.5.5.5/dns-query"
	}
	if ps.config.ECHDomain == "" {
		ps.config.ECHDomain = "cloudflare-ech.com"
	}
	if ps.config.DirectDNS == "" {
		ps.config.DirectDNS = ps.config.DNSServer
	}
	if ps.config.ClassifyDNS == "" {
		ps.config.ClassifyDNS = "https://dns.google/dns-query"
	}
	if ps.config.RuleConfigPath == "" {
		ps.config.RuleConfigPath = "rules.yaml"
	}
	if ps.config.WSPoolSize == 0 {
		ps.config.WSPoolSize = 2
	}

	// 模式归一化:bypass_cn 保留为 rule 的兼容别名(GUI 默认值)
	switch ps.config.RoutingMode {
	case "rule", "global", "none":
		ps.routingMode = ps.config.RoutingMode
	case "bypass_cn":
		ps.routingMode = "rule"
		logInfo("分流", "bypass_cn 已并入 rule 模式(默认规则即中国大陆分流)")
	case "":
		ps.routingMode = "global"
	default:
		logWarn("分流", "未知的分流模式: %s,使用 rule", ps.config.RoutingMode)
		ps.routingMode = "rule"
	}

	// 1. 直连 DoH(先建,ECH 查询端点引导也用它;建议字面 IP,零引导)
	ps.directDoh = newDohClient("direct-dns", normalizeDoHURL(ps.config.DirectDNS), false, "", ps, ps.logf)

	// 2. ECH(后台初始化,开启后查询/刷新失败自动降级,不阻塞启动)
	ps.ech = newECHManager(ps.config.UseECH, ps.config.ECHDomain, ps.config.DNSServer, ps, ps.logf)
	go func() {
		if err := ps.ech.init(); err != nil {
			logWarn("启动", "ECH 初始化失败,已降级普通 TLS(后台将持续重试): %v", err)
		}
	}()

	// 3. DoH 客户端与防泄漏解析器
	//    分类判定/UDP 中继的 DNS 经 Worker 隧道在出口侧解析(不落本地/国内 DNS)
	ps.tunnelDns = newTunneledDoh("tunnel-dns", normalizeDoHURL(ps.config.ClassifyDNS), ps, ps.logf)
	ps.resolver = newDNSResolver(ps.directDoh, ps.tunnelDns, ps.config.FallbackSystem, ps.logf)

	// 3.5 服务端类型探测:仅根据地址做轻量 HTTP 探测(非 WS,不进 DO);
	//     探测不明确时按保守模式(无预建池、单候选)运行,避免误判 DO 烧额度。
	ps.setServerMode(ps.resolveServerMode())
	logInfo("连接", "部署类型: %s", ps.getServerMode())

	// 4. 规则引擎(rule 模式,后台加载:加载完成前未命中规则的流量按代理处理)
	switch ps.routingMode {
	case "rule":
		go func() {
			rt, err := loadRouter(ps.resolveExeRelative(ps.config.RuleConfigPath), ps.exeDir, ps.logf, ps.rulePinnedIP)
			if err != nil {
				logWarn("规则", "规则加载失败,所有目标走代理: %v", err)
				return
			}
			ps.router.Store(rt)
			logInfo("启动", "分流模式: 规则分流(%s)", rt.stats())
			ps.ruleRefreshLoop()
		}()
	case "global":
		logInfo("启动", "分流模式: 全局代理")
	default:
		logInfo("启动", "分流模式: 全部直连")
	}

	// 5. WebSocket 预建池(后台维持已握手空闲连接,新隧道取用即发 CONNECT)
	//    DO 模式禁用预建池:同一路径落到同一个 DO,空闲池连接既占会话又可能冲突。
	if ps.routingMode != "none" && ps.config.WSPoolSize > 0 {
		switch ps.getServerMode() {
		case modeWorker:
			poolSize := ps.config.WSPoolSize
			ps.wsPool = newWSPool(poolSize, func() (*websocket.Conn, error) {
				return ps.dialWebSocketWithECH(1)
			}, ps.logf)
			logInfo("连接", "WebSocket 预建池已启用(空闲目标 %d 条,负值关闭)", poolSize)
		case modeDO:
			logInfo("连接", "检测到 DO 部署: 已关闭预建池，候选竞速降为 1")
		default:
			logInfo("连接", "部署类型未识别: 使用保守模式(无预建池, 单候选)")
		}
	}

	// 6. 监听(唯一的同步失败点)
	listener, err := net.Listen("tcp", ps.config.ListenAddr)
	if err != nil {
		ps.stopModules()
		return fmt.Errorf("监听失败: %v", err)
	}
	ps.listener = listener

	ps.mu.Lock()
	ps.isRunning = true
	ps.mu.Unlock()

	go ps.acceptLoop()

	logInfo("代理", "服务器启动: %s (支持 SOCKS5 和 HTTP)", ps.config.ListenAddr)
	logInfo("代理", "后端服务器: %s", ps.config.ServerAddr)
	if ps.config.ServerIP != "" {
		logInfo("代理", "使用优选 IP/域名池: %s", ps.config.ServerIP)
	}
	return nil
}

// Stop 停止代理服务器(幂等)
func (ps *ProxyServer) Stop() {
	ps.mu.Lock()
	if !ps.isRunning {
		ps.mu.Unlock()
		return
	}
	ps.isRunning = false
	ps.mu.Unlock()

	logInfo("系统", "正在停止代理服务器...")

	ps.stopOnce.Do(func() { close(ps.stopChan) })

	// 关闭监听器
	if ps.listener != nil {
		ps.listener.Close()
		logInfo("系统", "已关闭监听器")
	}

	// 关闭所有活动连接
	ps.connMu.Lock()
	connCount := len(ps.activeConns)
	for conn := range ps.activeConns {
		if conn != nil {
			conn.Close()
		}
	}
	ps.activeConns = make(map[net.Conn]bool)
	ps.connMu.Unlock()
	if connCount > 0 {
		logInfo("系统", "已关闭 %d 个活动连接", connCount)
	}

	ps.stopModules()
	logInfo("系统", "代理服务器已完全停止")
}

// stopModules 关闭后台模块(连接池/ECH 循环/空闲连接)
func (ps *ProxyServer) stopModules() {
	if ps.wsPool != nil {
		ps.wsPool.close()
		ps.wsPool = nil
	}
	if ps.ech != nil {
		ps.ech.Stop()
	}
	if ps.tunnelDns != nil {
		ps.tunnelDns.close()
	}
	if ps.directDoh != nil {
		ps.directDoh.close()
	}
}

// ruleRefreshLoop 规则集后台热更新:每小时检查一次 URL 规则集是否超过 interval,
// 有更新则重建路由器并原子替换(旧 router 自行废弃)
func (ps *ProxyServer) ruleRefreshLoop() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ps.stopChan:
			return
		case <-ticker.C:
		}
		rt := ps.router.Load()
		if rt == nil {
			continue
		}
		if !rt.refreshProviders() {
			continue
		}
		logInfo("规则", "规则集已更新,重新加载...")
		nrt, err := loadRouter(ps.resolveExeRelative(ps.config.RuleConfigPath), ps.exeDir, ps.logf, ps.rulePinnedIP)
		if err != nil {
			logWarn("规则", "热更新重载失败,沿用旧规则: %v", err)
			continue
		}
		ps.router.Store(nrt)
		logInfo("规则", "热更新完成: %s", nrt.stats())
	}
}

// IsRunning 检查服务器是否正在运行
func (ps *ProxyServer) IsRunning() bool {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.isRunning
}

// ======================== 工具函数 ========================

// addConnection 添加连接到跟踪列表
func (ps *ProxyServer) addConnection(conn net.Conn) {
	ps.connMu.Lock()
	defer ps.connMu.Unlock()
	ps.activeConns[conn] = true
}

// removeConnection 从跟踪列表移除连接
func (ps *ProxyServer) removeConnection(conn net.Conn) {
	ps.connMu.Lock()
	defer ps.connMu.Unlock()
	delete(ps.activeConns, conn)
}

// resolveExeRelative 相对路径基于可执行文件目录,绝对路径直用
func (ps *ProxyServer) resolveExeRelative(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(ps.exeDir, path)
}

// rulePinnedIP 规则集下载用的端点钉住解析(避免系统 DNS 泄漏)
func (ps *ProxyServer) rulePinnedIP(host string) (string, error) {
	return ps.resolvePinnedIP(host, nil)
}

func isNormalCloseError(err error) bool {
	if err == nil {
		return false
	}
	if err == io.EOF {
		return true
	}
	errStr := err.Error()
	return strings.Contains(errStr, "use of closed network connection") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "connection reset by peer") ||
		strings.Contains(errStr, "normal closure")
}

// ======================== 分流判定 ========================

// routeDecision 统一分流入口:global/none 短路,rule 走规则引擎
func (ps *ProxyServer) routeDecision(host string) ruleAction {
	a, _ := ps.routeDecisionEx(host)
	return a
}

// routeDecisionEx 额外返回是否命中广告过滤来源(仅用于日志展示)
func (ps *ProxyServer) routeDecisionEx(host string) (ruleAction, bool) {
	switch ps.routingMode {
	case "global":
		return actionProxy, false
	case "none":
		return actionDirect, false
	}
	rt := ps.router.Load()
	if rt == nil {
		return actionProxy, false
	}
	return rt.routeDomainEx(host, ps.resolver)
}

// resolveHostIPs 解析直连目标(fail-closed:只走加密 DoH,不触碰系统 DNS)
func (ps *ProxyServer) resolveHostIPs(host string) ([]net.IP, error) {
	if ps.resolver == nil {
		return nil, errors.New("DNS 解析器未初始化")
	}
	return ps.resolver.ResolveFor(host, groupDirect)
}

// dialIPRacing 并行竞速拨号:首个成功立即返回并中断其余候选。
// TCP DialContext 感知 ctx 取消立即中止拨号;已成功的落选连接由 drain 协程关闭。
func dialIPRacing(ips []net.IP, port string) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, errors.New("无可拨号 IP")
	}
	type result struct {
		idx  int
		conn net.Conn
		err  error
	}
	ch := make(chan result, len(ips))
	cancels := make([]context.CancelFunc, len(ips))
	for i, ip := range ips {
		ctx, cancel := context.WithCancel(context.Background())
		cancels[i] = cancel
		go func(idx int, ip net.IP, ctx context.Context) {
			d := &net.Dialer{Timeout: 10 * time.Second}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			ch <- result{idx: idx, conn: conn, err: err}
		}(i, ip, ctx)
	}

	var firstErr error
	for i := 0; i < len(ips); i++ {
		r := <-ch
		if r.err != nil {
			cancels[r.idx]()
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		// 首个成功:中断其余候选,并后台收尾(关闭迟到的成功连接)
		for j, cancel := range cancels {
			if j != r.idx {
				cancel()
			}
		}
		cancels[r.idx]()
		if tc, ok := r.conn.(*net.TCPConn); ok {
			tc.SetNoDelay(true)
		}
		go func(remaining int) {
			for k := 0; k < remaining; k++ {
				if rr := <-ch; rr.conn != nil {
					rr.conn.Close()
				}
			}
		}(len(ips) - i - 1)
		return r.conn, nil
	}
	return nil, firstErr
}

// ======================== 服务端类型(Worker / DO) ========================

type serverMode int32

const (
	modeUnknown serverMode = iota
	modeWorker
	modeDO
)

func (m serverMode) String() string {
	switch m {
	case modeWorker:
		return "Worker"
	case modeDO:
		return "DO"
	default:
		return "未知"
	}
}

func (ps *ProxyServer) getServerMode() serverMode  { return serverMode(ps.serverMode.Load()) }
func (ps *ProxyServer) setServerMode(m serverMode) { ps.serverMode.Store(int32(m)) }

// resolveServerMode 支持 ECH_SERVER_MODE=worker|do 手动覆盖;auto 时按地址做轻量探测。
func (ps *ProxyServer) resolveServerMode() serverMode {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ECH_SERVER_MODE"))) {
	case "worker":
		return modeWorker
	case "do":
		return modeDO
	}
	host, port, _, err := parseServerAddr(ps.config.ServerAddr)
	if err != nil {
		return modeUnknown
	}
	return ps.probeServerMode(host, port)
}

// probeServerMode 用轻量 HTTP GET 判断部署类型(非 WS 请求,不会进入 DO)。
// 这是启发式判断:服务端改响应后可能失效,此时返回 unknown,调用方走保守模式。
func (ps *ProxyServer) probeServerMode(host, port string) serverMode {
	ips := ps.workerCandidateIPs(host)
	if len(ips) == 0 {
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return modeUnknown
		}
	}
	if ps.ech == nil {
		return modeUnknown
	}
	for i, ip := range ips {
		if i >= 2 {
			break
		}
		status, ctype, body, err := ps.probeHTTPOnce(host, port, ip.String(), "/ping")
		if err != nil {
			continue
		}
		if m := classifyProbe(status, ctype, body); m != modeUnknown {
			return m
		}
		status, ctype, body, err = ps.probeHTTPOnce(host, port, ip.String(), "/")
		if err == nil {
			if m := classifyProbe(status, ctype, body); m != modeUnknown {
				return m
			}
		}
	}
	return modeUnknown
}

func (ps *ProxyServer) probeHTTPOnce(host, port, ip, path string) (status int, contentType, body string, err error) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, port), ps.ech.tlsConfigFor(host))
	if err != nil {
		return 0, "", "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ech-probe\r\nConnection: close\r\n\r\n", path, host)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, "", "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(raw), nil
}

func classifyProbe(status int, contentType, body string) serverMode {
	if strings.Contains(body, "Durable Object") {
		return modeDO
	}
	if status != http.StatusOK {
		return modeUnknown
	}
	b := strings.TrimSpace(body)
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "application/json") &&
		strings.Contains(b, `"status"`) && strings.Contains(b, `"ok"`) {
		return modeWorker
	}
	if strings.Contains(b, "Hello World!") {
		return modeWorker
	}
	if strings.Contains(b, "hello world!") {
		return modeDO
	}
	if strings.Contains(b, "Not found") || strings.Contains(b, "not found") {
		return modeDO
	}
	return modeUnknown
}

// noteServerModeHeaders 用 101 响应头兜底确认 Worker 模式(不覆盖已确定的 DO)。
func (ps *ProxyServer) noteServerModeHeaders(h http.Header) {
	if ps.getServerMode() != modeUnknown {
		return
	}
	if h.Get("Access-Control-Allow-Origin") != "" || h.Get("Sec-WebSocket-Protocol") != "" {
		ps.setServerMode(modeWorker)
		logInfo("连接", "部署类型已确认为 Worker")
	}
}

// ======================== DO 额度熔断 ========================

func nextUTCMidnight() time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
}

func formatCST(t time.Time) string {
	return t.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04")
}

func (ps *ProxyServer) quotaBlocked() bool {
	until := ps.quotaBlockedUntil.Load()
	if until == 0 {
		return false
	}
	if time.Now().Unix() >= until {
		ps.quotaBlockedUntil.Store(0)
		return false
	}
	return true
}

func (ps *ProxyServer) quotaError() error {
	until := ps.quotaBlockedUntil.Load()
	return fmt.Errorf("DO 免费额度已用尽，暂停自动重拨至 %s（北京时间）", formatCST(time.Unix(until, 0)))
}

func isQuotaError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "exceeded allowed duration") ||
		strings.Contains(s, "durable objects free tier")
}

func (ps *ProxyServer) blockQuota() {
	until := nextUTCMidnight().Unix()
	if !ps.quotaBlockedUntil.CompareAndSwap(0, until) {
		return
	}
	logError("额度", "DO 免费时长已用尽，已暂停自动重拨至 %s（北京时间）；建议改用普通 Worker", formatCST(time.Unix(until, 0)))
	if ps.wsPool != nil {
		ps.wsPool.close()
		ps.wsPool = nil
	}
}

// ======================== WebSocket 客户端 ========================

// parseServerAddr 解析服务器地址
func parseServerAddr(addr string) (host, port, path string, err error) {
	path = "/"
	slashIdx := strings.Index(addr, "/")
	if slashIdx != -1 {
		path = addr[slashIdx:]
		addr = addr[:slashIdx]
	}

	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", "", fmt.Errorf("无效的服务器地址格式: %v", err)
	}

	return host, port, path, nil
}

// workerMaxCandidates 单次拨号并行握手的候选上限(首个成功即中断其余)
const workerMaxCandidates = 4

// wsDialTimeout 单候选握手超时(含 TCP/TLS/HTTP 101)
const wsDialTimeout = 10 * time.Second

// ipPool 优选地址参数解析结果:字面 IP + 域名 + CIDR 优选池
// 字面 IP / CIDR 直接参与候选;域名在每次拨号时经加密 DoH 解析(兼容旧版 -ip 传域名的用法)
type ipPool struct {
	literals []net.IP
	hosts    []string
	cidrs    []*net.IPNet
}

// getPreferredPool 缓存 -ip 解析结果(配置在启动后不再变化)
func (ps *ProxyServer) getPreferredPool() *ipPool {
	ps.poolOnce.Do(func() { ps.pool = parseIPPool(ps.config.ServerIP) })
	return ps.pool
}

func parseIPPool(spec string) *ipPool {
	p := &ipPool{}
	for _, s := range strings.Split(spec, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipnet, err := net.ParseCIDR(s); err == nil {
				p.cidrs = append(p.cidrs, ipnet)
			} else {
				logWarn("连接", "无效的 CIDR 段: %s", s)
			}
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			p.literals = append(p.literals, ip)
			continue
		}
		if h, ok := validHostEntry(s); ok {
			p.hosts = append(p.hosts, h)
		} else {
			logWarn("连接", "无效的 IP/域名: %s", s)
		}
	}
	return p
}

// validHostEntry 校验 -ip 中的域名条目(去空格/尾点;必须是含点的合法主机名,不带端口)
func validHostEntry(s string) (string, bool) {
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t/\\?#@[]:") {
		return "", false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return "", false
		}
	}
	return s, true
}

// resolveHostIPs 解析 -ip 中的域名:优先加密 DoH(不经系统 DNS),失败回退系统 DNS 并提示
func (p *ipPool) resolveHostIPs(limit int, r *dnsResolver) []net.IP {
	var out []net.IP
	for _, h := range p.hosts {
		if len(out) >= limit {
			break
		}
		var ips []net.IP
		if r != nil {
			if got, err := r.ResolveFor(h, groupDirect); err == nil {
				ips = got
			} else {
				logWarn("DNS", "-ip 域名 %s 经加密 DoH 解析失败: %v", h, err)
			}
		}
		if len(ips) == 0 {
			if sys, err := net.LookupIP(h); err == nil && len(sys) > 0 {
				logWarn("DNS", "-ip 域名 %s 回退系统 DNS 解析(一次性;建议配置字面 IP 的 -direct-dns)", h)
				ips = sys
			}
		}
		for _, ip := range ips {
			if len(out) >= limit {
				break
			}
			out = appendUniqueIP(out, ip)
		}
	}
	return out
}

// appendUniqueIP 去重追加
func appendUniqueIP(dst []net.IP, ip net.IP) []net.IP {
	for _, e := range dst {
		if e.Equal(ip) {
			return dst
		}
	}
	return append(dst, ip)
}

// candidates 生成候选列表:字面 IP 优先,再从各 CIDR 轮询随机补齐(上限 limit)
func (p *ipPool) candidates(limit int) []net.IP {
	return p.candidatesWithHostIPs(limit, nil)
}

// candidatesWithHostIPs 生成候选列表:字面 IP → 已解析的 -ip 域名 IP → 各 CIDR 轮询随机补齐(上限 limit)
func (p *ipPool) candidatesWithHostIPs(limit int, hostIPs []net.IP) []net.IP {
	out := make([]net.IP, 0, limit)
	for _, ip := range p.literals {
		if len(out) >= limit {
			break
		}
		out = appendUniqueIP(out, ip)
	}
	for _, ip := range hostIPs {
		if len(out) >= limit {
			break
		}
		out = appendUniqueIP(out, ip)
	}
	for len(out) < limit {
		before := len(out)
		for _, ipnet := range p.cidrs {
			if len(out) >= limit {
				break
			}
			if ip := randomIPFromIPNet(ipnet); ip != nil {
				out = appendUniqueIP(out, ip)
			}
		}
		if len(out) == before {
			break // 所有 CIDR 都无法生成,防死循环
		}
	}
	return out
}

// randomIPFromIPNet 在 CIDR 网段内随机取一个主机 IP(排除网络/广播地址)
func randomIPFromIPNet(ipnet *net.IPNet) net.IP {
	if v4 := ipnet.IP.To4(); v4 != nil && len(ipnet.Mask) == 4 {
		start := binary.BigEndian.Uint32(v4)
		m := binary.BigEndian.Uint32(ipnet.Mask)
		end := start | ^m
		lo, hi := start, end
		if hi-lo > 2 {
			lo++
			hi--
		}
		u := lo + uint32(rand.Int64N(int64(hi-lo+1)))
		return net.IPv4(byte(u>>24), byte(u>>16), byte(u>>8), byte(u)).To4()
	}
	// IPv6:按掩码随机化主机位
	ip16 := ipnet.IP.To16()
	if ip16 == nil || len(ipnet.Mask) != 16 {
		return nil
	}
	out := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		out[i] = (ip16[i] & ipnet.Mask[i]) | (byte(rand.IntN(256)) & ^ipnet.Mask[i])
	}
	return out
}

// workerCandidateIPs 服务端连接候选 IP(按优先级):
//  1. -ip 优选池(逗号分隔:字面 IP / CIDR 段 / 域名;域名经加密 DoH 解析后参与竞速)
//  2. 服务端域名经加密 DoH 解析(带缓存,不经系统 DNS)
//  3. 兜底系统解析(一次性残余泄漏,日志明示)
func (ps *ProxyServer) workerCandidateIPs(host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}
	}
	if strings.TrimSpace(ps.config.ServerIP) != "" {
		p := ps.getPreferredPool()
		var hostIPs []net.IP
		if remaining := workerMaxCandidates - len(p.literals); remaining > 0 && len(p.hosts) > 0 {
			hostIPs = p.resolveHostIPs(remaining, ps.resolver)
		}
		if ips := p.candidatesWithHostIPs(workerMaxCandidates, hostIPs); len(ips) > 0 {
			return ips
		}
		logInfo("连接", "-ip 未产生可用候选 IP,回退解析服务端域名: %s", host)
	}
	if ps.resolver != nil {
		if r, err := ps.resolver.ResolveFor(host, groupDirect); err == nil && len(r) > 0 {
			return r
		} else if err != nil {
			logWarn("DNS", "服务端域名经加密 DoH 解析失败: %v", err)
		}
	}
	if r, err := net.LookupIP(host); err == nil && len(r) > 0 {
		logWarn("DNS", "服务端域名回退系统 DNS 解析(一次性;建议配置字面 IP 的 DoH)")
		return r
	}
	return nil
}

// dialWebSocketWithECH 建立到 Worker 的 WebSocket 连接:
// 多候选 IP 并行竞速(首个成功立即中断其余),失败换轮重试;ECH 相关失败顺带触发配置刷新。
// 候选数与重试次数按部署类型收敛:Worker=4 候选/2 轮,DO=1 候选/1 轮,未知=1 候选/2 轮。
func (ps *ProxyServer) dialWebSocketWithECH(maxRetries int) (*websocket.Conn, error) {
	if ps.quotaBlocked() {
		return nil, ps.quotaError()
	}

	host, port, path, err := parseServerAddr(ps.config.ServerAddr)
	if err != nil {
		return nil, err
	}

	wsURL := fmt.Sprintf("wss://%s:%s%s", host, port, path)

	maxCand := workerMaxCandidates
	switch ps.getServerMode() {
	case modeWorker:
	case modeDO:
		maxCand = 1
		if maxRetries > 1 {
			maxRetries = 1
		}
	default:
		maxCand = 1
		if maxRetries > 2 {
			maxRetries = 2
		}
	}

	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if attempt > 1 {
			time.Sleep(time.Duration(attempt-1) * time.Second)
		}

		candidates := ps.workerCandidateIPs(host)
		if len(candidates) > maxCand {
			candidates = candidates[:maxCand]
		}

		var (
			wsConn  *websocket.Conn
			dialErr error
		)
		if len(candidates) == 0 {
			// 完全无候选:交由 gorilla 自行解析拨号(旧行为兜底)
			wsConn, dialErr = ps.dialWSToIP(context.Background(), wsURL, host, "", port)
		} else {
			wsConn, dialErr = ps.dialWSRacing(wsURL, host, port, candidates)
		}
		if dialErr == nil {
			return wsConn, nil
		}
		lastErr = dialErr

		// 额度耗尽:立即熔断,不再重拨
		if isQuotaError(dialErr) {
			ps.setServerMode(modeDO)
			ps.blockQuota()
			return nil, ps.quotaError()
		}

		if strings.Contains(dialErr.Error(), "ECH") {
			logWarn("ECH", "连接失败,刷新配置后重试 (%d/%d): %v", attempt, maxRetries, dialErr)
			ps.ech.refreshBlocking()
		} else {
			logRateLimited(levelWarn, dialFailLimiter, "dial", 30*time.Second,
				"连接", "连接失败(%d/%d): %v", attempt, maxRetries, dialErr)
		}
	}
	return nil, fmt.Errorf("连接失败,已达最大重试次数: %w", lastErr)
}

// takeWSForTunnel 优先从预建池取已握手连接(零握手延迟);池空/未启用则现拨
func (ps *ProxyServer) takeWSForTunnel() (*websocket.Conn, bool, error) {
	if ps.wsPool != nil {
		if c := ps.wsPool.take(); c != nil {
			return c, true, nil
		}
	}
	retries := 2
	if ps.getServerMode() != modeWorker {
		retries = 1
	}
	ws, err := ps.dialWebSocketWithECH(retries)
	return ws, false, err
}

// dialWSRacing 并行向多个候选 IP 发起 WebSocket+TLS 握手,首个成功立即返回并中断其余候选。
func (ps *ProxyServer) dialWSRacing(wsURL, host, port string, ips []net.IP) (*websocket.Conn, error) {
	type result struct {
		idx  int
		conn *websocket.Conn
		err  error
	}
	ch := make(chan result, len(ips))
	cancels := make([]context.CancelFunc, len(ips))
	for i, ip := range ips {
		ctx, cancel := context.WithTimeout(context.Background(), wsDialTimeout)
		cancels[i] = cancel
		go func(idx int, ip net.IP, ctx context.Context) {
			conn, err := ps.dialWSToIP(ctx, wsURL, host, ip.String(), port)
			ch <- result{idx: idx, conn: conn, err: err}
		}(i, ip, ctx)
	}

	var firstErr, handshakeErr error
	for i := 0; i < len(ips); i++ {
		r := <-ch
		if r.err != nil {
			cancels[r.idx]()
			if firstErr == nil {
				firstErr = r.err
			}
			// 优先返回带 HTTP 状态码的握手错误(比连接超时更有诊断价值)
			if handshakeErr == nil && strings.Contains(r.err.Error(), "WS 握手失败") {
				handshakeErr = r.err
			}
			continue
		}
		// 首个成功:中断其余候选,并后台收尾(关闭迟到的成功连接)
		for j, cancel := range cancels {
			if j != r.idx {
				cancel()
			}
		}
		cancels[r.idx]()
		go func(remaining int) {
			for k := 0; k < remaining; k++ {
				if rr := <-ch; rr.conn != nil {
					rr.conn.Close()
				}
			}
		}(len(ips) - i - 1)
		return r.conn, nil
	}
	if handshakeErr != nil {
		return nil, handshakeErr
	}
	return nil, firstErr
}

// dialWSToIP 向单个 IP(或交由系统解析)发起 WebSocket 拨号。
// ctx 取消时会关闭底层连接,确保竞速落选者不会拖到握手超时。
func (ps *ProxyServer) dialWSToIP(ctx context.Context, wsURL, host, dialIP, port string) (*websocket.Conn, error) {
	dialer := websocket.Dialer{
		TLSClientConfig: ps.ech.tlsConfigFor(host),
		// 32KB 读写缓冲:减少大流量时的读写次数(默认 4KB)
		ReadBufferSize:  32768,
		WriteBufferSize: 32768,
		Subprotocols: func() []string {
			if ps.config.Token == "" {
				return nil
			}
			return []string{ps.config.Token}
		}(),
		HandshakeTimeout: wsDialTimeout,
	}

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	dialer.NetDialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		target := address
		if dialIP != "" {
			_, p, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			target = net.JoinHostPort(dialIP, p)
		}
		d := &net.Dialer{Timeout: wsDialTimeout}
		conn, err := d.DialContext(dialCtx, network, target)
		if err != nil {
			return nil, err
		}
		// ctx 取消(落选)时关闭底层连接,连 HTTP 101 读取阶段也能立即中断
		go func() {
			select {
			case <-ctx.Done():
				conn.Close()
			case <-stopWatch:
			}
		}()
		return conn, nil
	}

	wsConn, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		// gorilla 在非 101 响应时返回 ErrBadHandshake,并带回 HTTP 响应;
		// 保留状态码与错误 body,避免只剩一句 "websocket: bad handshake"。
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, fmt.Errorf("WS 握手失败: HTTP %d %s: %s", resp.StatusCode, resp.Status, strings.TrimSpace(string(body)))
		}
		return nil, err
	}
	if resp != nil {
		ps.noteServerModeHeaders(resp.Header)
	}
	return wsConn, nil
}

// ======================== 统一代理服务器 ========================

func (ps *ProxyServer) acceptLoop() {
	for {
		conn, err := ps.listener.Accept()
		if err != nil {
			select {
			case <-ps.stopChan:
				return
			default:
			}
			logRateLimited(levelWarn, dialFailLimiter, "accept", 30*time.Second, "代理", "接受连接失败: %v", err)
			continue
		}

		go ps.handleConnection(conn)
	}
}

func (ps *ProxyServer) handleConnection(conn net.Conn) {
	defer conn.Close()
	defer ps.removeConnection(conn)

	ps.addConnection(conn)

	clientAddr := conn.RemoteAddr().String()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// 读取第一个字节判断协议
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}

	firstByte := buf[0]

	// 使用 switch 判断协议类型
	switch firstByte {
	case 0x05:
		// SOCKS5 协议
		ps.handleSOCKS5(conn, clientAddr, firstByte)
	case 'C', 'G', 'P', 'H', 'D', 'O', 'T':
		// HTTP 协议 (CONNECT, GET, POST, HEAD, DELETE, OPTIONS, TRACE, PUT, PATCH)
		ps.handleHTTP(conn, clientAddr, firstByte)
	default:
		logDebug("代理", "%s 未知协议: 0x%02x", clientAddr, firstByte)
	}
}

// ======================== SOCKS5 处理 ========================

func (ps *ProxyServer) handleSOCKS5(conn net.Conn, clientAddr string, firstByte byte) {
	// 验证版本
	if firstByte != 0x05 {
		logDebug("SOCKS5", "%s 版本错误: 0x%02x", clientAddr, firstByte)
		return
	}

	// 读取认证方法数量
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}

	nmethods := buf[0]
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	// 响应无需认证
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 读取请求
	buf = make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}

	if buf[0] != 5 {
		return
	}

	command := buf[1]
	atyp := buf[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		buf = make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = net.IP(buf).String()

	case 0x03: // 域名
		buf = make([]byte, 1)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		domainBuf := make([]byte, buf[0])
		if _, err := io.ReadFull(conn, domainBuf); err != nil {
			return
		}
		host = string(domainBuf)

	case 0x04: // IPv6
		buf = make([]byte, 16)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		host = net.IP(buf).String()

	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	// 读取端口
	buf = make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])

	switch command {
	case 0x01: // CONNECT
		var target string
		if atyp == 0x04 {
			target = fmt.Sprintf("[%s]:%d", host, port)
		} else {
			target = fmt.Sprintf("%s:%d", host, port)
		}

		logDebug("SOCKS5", "%s -> %s", clientAddr, target)

		if err := ps.handleTunnel(conn, target, clientAddr, modeSOCKS5, ""); err != nil {
			if !isNormalCloseError(err) {
				logDebug("SOCKS5", "%s 代理失败: %v", clientAddr, err)
			}
		}

	case 0x03: // UDP ASSOCIATE
		ps.handleUDPAssociate(conn, clientAddr)

	default:
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}
}

func (ps *ProxyServer) handleUDPAssociate(tcpConn net.Conn, clientAddr string) {
	// 创建 UDP 监听器
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		logDebug("UDP", "%s 解析地址失败: %v", clientAddr, err)
		tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		logDebug("UDP", "%s 监听失败: %v", clientAddr, err)
		tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}

	// 获取实际监听的端口
	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	port := localAddr.Port

	logDebug("UDP", "%s UDP ASSOCIATE 监听端口: %d", clientAddr, port)

	// 发送成功响应
	response := []byte{0x05, 0x00, 0x00, 0x01}
	response = append(response, 127, 0, 0, 1) // 127.0.0.1
	response = append(response, byte(port>>8), byte(port&0xff))

	if _, err := tcpConn.Write(response); err != nil {
		udpConn.Close()
		return
	}

	// 启动 UDP 处理
	stopChan := make(chan struct{})
	go ps.handleUDPRelay(udpConn, clientAddr, stopChan)

	// 保持 TCP 连接,直到客户端关闭(Stop 关闭该连接时会连带退出;
	// 清除协议探测阶段的 30s deadline,避免 UDP 中继被定时强杀)
	tcpConn.SetDeadline(time.Time{})
	buf := make([]byte, 1)
	tcpConn.Read(buf)

	close(stopChan)
	udpConn.Close()
	logDebug("UDP", "%s UDP ASSOCIATE 连接关闭", clientAddr)
}

func (ps *ProxyServer) handleUDPRelay(udpConn *net.UDPConn, clientAddr string, stopChan chan struct{}) {
	buf := make([]byte, 65535)
	for {
		select {
		case <-stopChan:
			return
		default:
		}

		udpConn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return
		}

		// 解析 SOCKS5 UDP 请求头
		if n < 10 {
			continue
		}

		// SOCKS5 UDP 请求格式:
		// +----+------+------+----------+----------+----------+
		// |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
		// +----+------+------+----------+----------+----------+
		// | 2  |  1   |  1   | Variable |    2     | Variable |
		// +----+------+------+----------+----------+----------+

		data := buf[:n]

		if data[2] != 0x00 { // FRAG 必须为 0
			continue
		}

		atyp := data[3]
		var headerLen int
		var dstHost string
		var dstPort int

		switch atyp {
		case 0x01: // IPv4
			if n < 10 {
				continue
			}
			dstHost = net.IP(data[4:8]).String()
			dstPort = int(data[8])<<8 | int(data[9])
			headerLen = 10

		case 0x03: // 域名
			if n < 5 {
				continue
			}
			domainLen := int(data[4])
			if n < 7+domainLen {
				continue
			}
			dstHost = string(data[5 : 5+domainLen])
			dstPort = int(data[5+domainLen])<<8 | int(data[6+domainLen])
			headerLen = 7 + domainLen

		case 0x04: // IPv6
			if n < 22 {
				continue
			}
			dstHost = net.IP(data[4:20]).String()
			dstPort = int(data[20])<<8 | int(data[21])
			headerLen = 22

		default:
			continue
		}

		udpData := data[headerLen:]
		target := fmt.Sprintf("%s:%d", dstHost, dstPort)

		// 检查是否是 DNS 查询(端口 53)
		if dstPort == 53 {
			logInfo("UDP-DNS", "%s -> %s (DoH 查询)", clientAddr, target)
			go ps.handleDNSQuery(udpConn, addr, udpData, data[:headerLen])
		} else {
			logDebug("UDP", "%s -> %s (暂不支持非 DNS UDP)", clientAddr, target)
			// 这里可以扩展支持其他 UDP 流量
		}
	}
}

// handleDNSQuery UDP DNS 中继:经 Worker 隧道 DoH 在出口侧解析(防泄漏)
func (ps *ProxyServer) handleDNSQuery(udpConn *net.UDPConn, clientAddr *net.UDPAddr, dnsQuery []byte, socks5Header []byte) {
	if ps.tunnelDns == nil {
		logInfo("UDP-DNS", "隧道 DoH 客户端未初始化")
		return
	}
	dnsResponse, err := ps.tunnelDns.exchange(dnsQuery)
	if err != nil {
		logWarn("UDP-DNS", "DoH 查询失败: %v", err)
		return
	}

	// 构建 SOCKS5 UDP 响应
	response := make([]byte, 0, len(socks5Header)+len(dnsResponse))
	response = append(response, socks5Header...)
	response = append(response, dnsResponse...)

	// 发送响应
	_, err = udpConn.WriteToUDP(response, clientAddr)
	if err != nil {
		logWarn("UDP-DNS", "发送响应失败: %v", err)
		return
	}

	logInfo("UDP-DNS", "DoH 查询成功,响应 %d 字节", len(dnsResponse))
}

// ======================== HTTP 处理 ========================

func (ps *ProxyServer) handleHTTP(conn net.Conn, clientAddr string, firstByte byte) {
	// 将第一个字节放回缓冲区
	reader := bufio.NewReader(io.MultiReader(
		strings.NewReader(string(firstByte)),
		conn,
	))

	// 读取 HTTP 请求行
	requestLine, err := reader.ReadString('\n')
	if err != nil {
		return
	}

	parts := strings.Fields(requestLine)
	if len(parts) < 3 {
		return
	}

	method := parts[0]
	requestURL := parts[1]
	httpVersion := parts[2]

	// 读取所有 headers
	headers := make(map[string]string)
	var headerLines []string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		headerLines = append(headerLines, line)
		if idx := strings.Index(line, ":"); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			value := strings.TrimSpace(line[idx+1:])
			headers[strings.ToLower(key)] = value
		}
	}

	switch method {
	case "CONNECT":
		// HTTPS 隧道代理 - 需要发送 200 响应
		logInfo("HTTP-CONNECT", "%s -> %s", clientAddr, requestURL)
		if err := ps.handleTunnel(conn, requestURL, clientAddr, modeHTTPConnect, ""); err != nil {
			if !isNormalCloseError(err) {
				logWarn("HTTP-CONNECT", "%s 代理失败: %v", clientAddr, err)
			}
		}

	case "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE":
		// HTTP 代理 - 直接转发,不发送 200 响应
		logDebug("HTTP", "%s %s -> %s", method, clientAddr, requestURL)

		var target string
		var path string

		if strings.HasPrefix(requestURL, "http://") {
			// 解析完整 URL
			urlWithoutScheme := strings.TrimPrefix(requestURL, "http://")
			idx := strings.Index(urlWithoutScheme, "/")
			if idx > 0 {
				target = urlWithoutScheme[:idx]
				path = urlWithoutScheme[idx:]
			} else {
				target = urlWithoutScheme
				path = "/"
			}
		} else {
			// 相对路径,从 Host header 获取
			target = headers["host"]
			path = requestURL
		}

		if target == "" {
			conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}

		// 添加默认端口
		if !strings.Contains(target, ":") {
			target += ":80"
		}

		// 重构 HTTP 请求(去掉完整 URL,使用相对路径)
		var requestBuilder strings.Builder
		requestBuilder.WriteString(fmt.Sprintf("%s %s %s\r\n", method, path, httpVersion))

		// 写入 headers(过滤掉 Proxy-Connection)
		for _, line := range headerLines {
			key := strings.Split(line, ":")[0]
			keyLower := strings.ToLower(strings.TrimSpace(key))
			if keyLower != "proxy-connection" && keyLower != "proxy-authorization" {
				requestBuilder.WriteString(line)
				requestBuilder.WriteString("\r\n")
			}
		}
		requestBuilder.WriteString("\r\n")

		// 如果有请求体,需要读取并附加
		if contentLength := headers["content-length"]; contentLength != "" {
			var length int
			fmt.Sscanf(contentLength, "%d", &length)
			if length > 0 && length < 10*1024*1024 { // 限制 10MB
				body := make([]byte, length)
				if _, err := io.ReadFull(reader, body); err == nil {
					requestBuilder.Write(body)
				}
			}
		}

		firstFrame := requestBuilder.String()

		// 使用 modeHTTPProxy 模式(不发送 200 响应)
		if err := ps.handleTunnel(conn, target, clientAddr, modeHTTPProxy, firstFrame); err != nil {
			if !isNormalCloseError(err) {
				logDebug("HTTP", "%s %s 代理失败: %v", method, clientAddr, err)
			}
		}

	default:
		logDebug("HTTP", "%s 不支持的方法: %s", clientAddr, method)
		conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
	}
}

// ======================== 通用隧道处理 ========================

// 代理模式常量
const (
	modeSOCKS5      = 1 // SOCKS5 代理
	modeHTTPConnect = 2 // HTTP CONNECT 隧道
	modeHTTPProxy   = 3 // HTTP 普通代理(GET/POST等)
)

// tunnelPendingCap CONNECT 确立前应用数据缓冲上限(TLS ClientHello 等首包远小于此)
const tunnelPendingCap = 64 << 10

// tunnelPipe 流水线隧道状态:CONNECT 提前应答阶段缓冲应用数据,
// CONNECTED 后转直通;未确立时可透明重拨+重放缓冲数据。
type tunnelPipe struct {
	conn    net.Conn
	mu      sync.Mutex
	ws      *websocket.Conn
	est     bool   // 已收到 CONNECTED,进入直通
	pending []byte // 确立前收到的应用数据
	closed  bool   // 隧道已判定结束(各协程快速失败)
}

func (st *tunnelPipe) isEst() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.est
}

// sendClientData 应用数据入口:确立前入缓冲,确立后直写 ws
func (st *tunnelPipe) sendClientData(data []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return errors.New("隧道已关闭")
	}
	if !st.est {
		if len(st.pending)+len(data) > tunnelPendingCap {
			return fmt.Errorf("CONNECT 确立前应用数据超过缓冲上限 %d 字节", tunnelPendingCap)
		}
		st.pending = append(st.pending, data...)
		return nil
	}
	return st.ws.WriteMessage(websocket.BinaryMessage, data)
}

// markEstLocked 置为确立并冲刷缓冲数据到 ws(调用方需持锁)
func (st *tunnelPipe) markEstLocked() error {
	st.est = true
	pending := st.pending
	st.pending = nil
	if len(pending) == 0 {
		return nil
	}
	return st.ws.WriteMessage(websocket.BinaryMessage, pending)
}

func (ps *ProxyServer) handleTunnel(conn net.Conn, target, clientAddr string, mode int, firstFrame string) error {
	// 解析目标地址
	targetHost, _, err := net.SplitHostPort(target)
	if err != nil {
		targetHost = target
	}

	// 分流判定:REJECT / DIRECT / PROXY
	action, isAd := ps.routeDecisionEx(targetHost)
	switch action {
	case actionReject:
		if isAd {
			logAdBlocked(targetHost)
		} else {
			logInfo("拦截", "%s -> %s", clientAddr, target)
		}
		sendErrorResponse(conn, mode)
		return fmt.Errorf("目标被规则拒绝: %s", targetHost)

	case actionDirect:
		logDebug("分流", "%s -> %s (直连)", clientAddr, target)
		return ps.handleDirectConnection(conn, target, clientAddr, mode, firstFrame)
	}

	logDebug("分流", "%s -> %s (代理)", clientAddr, target)
	wsConn, fromPool, err := ps.takeWSForTunnel()
	if err != nil {
		sendErrorResponse(conn, mode)
		return err
	}

	st := &tunnelPipe{conn: conn, ws: wsConn}

	// 保活(写操作持锁,与重拨换连接互斥)
	stopPing := make(chan bool)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-ticker.C:
				st.mu.Lock()
				st.ws.WriteMessage(websocket.PingMessage, nil)
				st.mu.Unlock()
			}
		}
	}()
	defer close(stopPing)

	// 清除协议探测阶段(30s)的 deadline,长连接不再被强杀
	conn.SetDeadline(time.Time{})

	connectMsg := fmt.Sprintf("CONNECT:%s|%s", target, firstFrame)

	// 发送 CONNECT;失败且来自预建池时透明重拨一次(此时尚未应答应用,换连接无感)
	st.mu.Lock()
	werr := st.ws.WriteMessage(websocket.TextMessage, []byte(connectMsg))
	st.mu.Unlock()
	if werr != nil && fromPool {
		logRateLimited(levelInfo, redialLimiter, "pool-stale", 30*time.Second, "重拨", "预建连接已失效,重新拨号: %v", werr)
		if nw, derr := ps.dialWebSocketWithECH(2); derr == nil {
			st.mu.Lock()
			old := st.ws
			st.ws = nw
			st.mu.Unlock()
			old.Close()
			st.mu.Lock()
			werr = st.ws.WriteMessage(websocket.TextMessage, []byte(connectMsg))
			st.mu.Unlock()
		}
	}
	if werr != nil {
		sendErrorResponse(conn, mode)
		return werr
	}
	st.mu.Lock()
	cur := st.ws
	st.mu.Unlock()
	_ = cur.SetReadDeadline(time.Now().Add(10 * time.Second)) // CONNECTED 等待窗口

	// CONNECT 提前应答(流水线):CONNECT 已入队即回 200,省去等待确立的 1 个 RTT。
	// 应用数据(TLS ClientHello 等)在确立前缓冲,CONNECTED 后立即发往 worker;
	// Worker 端 WS 消息按序串行处理,数据帧在 CONNECT 完成后投递,协议语义不变。
	// 确立失败时应用看到连接关闭自动重试;未确立可透明重拨一次并重放缓冲数据。
	if err := sendSuccessResponse(conn, mode); err != nil {
		return err
	}

	done := make(chan bool, 2)
	estCh := make(chan error, 4)

	// 隧道 -> 应用:控制帧(CONNECTED/ERROR/CLOSE)与数据帧;确立前失败触发重拨
	serverReader := func(ws *websocket.Conn) {
		for {
			mt, msg, err := ws.ReadMessage()
			if err != nil {
				if st.isEst() {
					done <- true
				} else {
					select {
					case estCh <- err:
					default:
					}
				}
				return
			}
			if mt == websocket.TextMessage {
				s := string(msg)
				switch {
				case s == "CONNECTED":
					st.mu.Lock()
					ferr := st.markEstLocked()
					st.mu.Unlock()
					if ferr != nil {
						st.mu.Lock()
						st.closed = true
						st.mu.Unlock()
						done <- true
						return
					}
					_ = ws.SetReadDeadline(time.Time{}) // 确立后不限时
					select {
					case estCh <- nil:
					default:
					}
				case strings.HasPrefix(s, "ERROR:"):
					if isQuotaError(errors.New(s)) {
						ps.setServerMode(modeDO)
						ps.blockQuota()
					}
					st.mu.Lock()
					st.closed = true
					st.mu.Unlock()
					done <- true
					return
				case s == "CLOSE":
					st.mu.Lock()
					st.closed = true
					st.mu.Unlock()
					done <- true
					return
				default:
					logDebug("代理", "%s 隧道未知文本帧: %q", clientAddr, s)
				}
				continue
			}
			// 数据帧(按 WS 顺序只在 CONNECTED 之后到达)
			if _, err := conn.Write(msg); err != nil {
				st.mu.Lock()
				st.closed = true
				st.mu.Unlock()
				done <- true
				return
			}
		}
	}
	go serverReader(cur)

	// 应用 -> 隧道:确立前缓冲,确立后直写
	go func() {
		buf := make([]byte, 32768)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				st.mu.Lock()
				st.closed = true
				ws := st.ws
				st.mu.Unlock()
				ws.WriteMessage(websocket.TextMessage, []byte("CLOSE"))
				done <- true
				return
			}
			if err := st.sendClientData(buf[:n]); err != nil {
				done <- true
				return
			}
		}
	}()

	// 等待确立(最多一次透明重拨+重放)或隧道结束
	established := false
	recovered := false
	for !established {
		select {
		case <-done:
			return nil
		case e := <-estCh:
			if e == nil {
				established = true
				break
			}
			giveUp := func(cause error) error {
				st.mu.Lock()
				st.closed = true
				ws := st.ws
				st.mu.Unlock()
				ws.Close()
				return cause
			}
			if recovered {
				return giveUp(fmt.Errorf("CONNECT 未确立(重拨后仍失败): %v", e))
			}
			recovered = true
			logRateLimited(levelWarn, redialLimiter, "tunnel-redial", 30*time.Second,
				"重拨", "CONNECT 未确立,重拨重试: %v", e)
			nw, derr := ps.dialWebSocketWithECH(2)
			if derr != nil {
				return giveUp(derr)
			}
			st.mu.Lock()
			old := st.ws
			st.ws = nw
			st.mu.Unlock()
			old.Close()
			_ = nw.SetReadDeadline(time.Now().Add(10 * time.Second))
			st.mu.Lock()
			werr := st.ws.WriteMessage(websocket.TextMessage, []byte(connectMsg))
			st.mu.Unlock()
			if werr != nil {
				st.mu.Lock()
				st.closed = true
				st.mu.Unlock()
				nw.Close()
				return werr
			}
			go serverReader(nw)
		}
	}

	logDebug("代理", "%s 已连接: %s", clientAddr, target)

	<-done
	logDebug("代理", "%s 已断开: %s", clientAddr, target)
	return nil
}

// ======================== 直连处理 ========================

// handleDirectConnection 处理直连(规则判定 DIRECT)。
// 防泄漏:目标只经加密 DoH 解析(fail-closed,绝不回退系统 DNS),多 IP 并行竞速拨号。
func (ps *ProxyServer) handleDirectConnection(conn net.Conn, target, clientAddr string, mode int, firstFrame string) error {
	// 解析目标地址
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		// 如果没有端口,根据模式添加默认端口
		host = target
		if mode == modeHTTPConnect || mode == modeHTTPProxy {
			port = "443"
		} else {
			port = "80"
		}
		target = net.JoinHostPort(host, port)
	}

	ips, err := ps.resolveHostIPs(host)
	if err != nil || len(ips) == 0 {
		sendErrorResponse(conn, mode)
		if err == nil {
			err = errors.New("解析结果为空")
		}
		logRateLimited(levelWarn, dnsFailLimiter, "direct-dns", 30*time.Second, "直连", "%s 直连解析失败(fail-closed,拒绝连接): %s: %v", clientAddr, host, err)
		return err
	}

	targetConn, err := dialIPRacing(ips, port)
	if err != nil {
		sendErrorResponse(conn, mode)
		return fmt.Errorf("直连失败: %w", err)
	}
	defer targetConn.Close()

	// 发送成功响应
	if err := sendSuccessResponse(conn, mode); err != nil {
		return err
	}

	// 清除协议探测阶段(30s)的 deadline:旧版直连路径漏了这一步,
	// 导致所有直连流量最多 5 分钟被强杀(移植修复)
	conn.SetDeadline(time.Time{})

	// 如果有预设的第一帧数据,先发送
	if firstFrame != "" {
		if _, err := targetConn.Write([]byte(firstFrame)); err != nil {
			return err
		}
	}

	// 双向转发
	done := make(chan bool, 2)

	// Client -> Target
	go func() {
		io.Copy(targetConn, conn)
		done <- true
	}()

	// Target -> Client
	go func() {
		io.Copy(conn, targetConn)
		done <- true
	}()

	<-done
	logDebug("分流", "%s 直连已断开: %s", clientAddr, target)
	return nil
}

// ======================== 响应辅助函数 ========================

func sendErrorResponse(conn net.Conn, mode int) {
	switch mode {
	case modeSOCKS5:
		conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	case modeHTTPConnect, modeHTTPProxy:
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
	}
}

func sendSuccessResponse(conn net.Conn, mode int) error {
	switch mode {
	case modeSOCKS5:
		// SOCKS5 成功响应
		_, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return err
	case modeHTTPConnect:
		// HTTP CONNECT 需要发送 200 响应
		_, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		return err
	case modeHTTPProxy:
		// HTTP GET/POST 等不需要发送响应,直接转发目标服务器的响应
		return nil
	}
	return nil
}
