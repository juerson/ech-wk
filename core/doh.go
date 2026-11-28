package core

// ======================== DoH 客户端与 DNS 解析器 ========================
// 由 ech-wk/doh.go 移植(去全局化)。
//
// 防泄漏设计:
//   - 所有解析走加密 DoH,绝不静默回退系统 DNS(fail-closed;
//     除非显式 FallbackSystem=true,由用户自担)
//   - 解析位置跟随出口:直连目标用 DirectDNS(国内 DoH,CDN 就近);
//     分类判定/UDP 中继走 Worker 隧道在出口侧解析
//   - 代理目标永不本地解析(域名原样进 CONNECT 帧,由 Worker 出口解析)
//   - 缓存(真实 TTL 钳制 ≤300s) + singleflight 合并并发同域查询
//   - 禁区守卫:答案落入 198.18.0.0/15 视为污染并丢弃
//   - 端点钉住:DoH 端点域名经引导解析一次后钉住 IP,系统 DNS 不再被触碰

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// defaultLogFn 子模块未显式传入日志函数时的兜底
func defaultLogFn(format string, args ...interface{}) {
	log.Printf(format, args...)
}

// ---- DNS 常量 ----

const (
	typeA     = 1
	typeAAAA  = 28
	typeHTTPS = 65
)

const (
	dnsCacheTTLCap   = 300 * time.Second // 缓存 TTL 上限
	dnsCacheTTLMin   = 1 * time.Second   // 缓存 TTL 下限
	dnsCacheZeroTTL  = 60 * time.Second  // 上游 TTL=0 时的取值
	dnsCacheMaxEntry = 4096              // 缓存容量上限(满则先清过期,仍满放弃写入)
	dnsNegativeTTL   = 30 * time.Second  // 失败负缓存(防重复查询风暴与日志刷屏)
	bootstrapTTL     = 10 * time.Minute  // DoH 端点钉住 IP 的有效时长
	dohBodyLimit     = 64 << 10          // DoH 响应体积上限
)

// ---- 共享系统证书池(只加载一次,Windows 上开销显著) ----

var (
	rootPoolOnce sync.Once
	rootPoolVal  *x509.CertPool
)

func systemRootPool() *x509.CertPool {
	rootPoolOnce.Do(func() {
		if p, err := x509.SystemCertPool(); err == nil && p != nil {
			rootPoolVal = p
		} else {
			logWarn("DNS", "系统证书池加载失败,使用默认验证: %v", err)
		}
	})
	return rootPoolVal
}

// normalizeHost 统一小写、去尾部点、去 IPv6 zone、去方括号
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if i := strings.IndexByte(host, '%'); i > 0 {
		host = host[:i]
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host
}

func normalizeDoHURL(s string) string {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return s
}

// ---- DNS wire 报文 ----

// buildDNSQuery 构造最简 DNS 查询(RD=1,单 Question)
func buildDNSQuery(domain string, qtype uint16) []byte {
	query := make([]byte, 0, 512)
	query = append(query, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(domain, ".") {
		query = append(query, byte(len(label)))
		query = append(query, []byte(label)...)
	}
	query = append(query, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return query
}

// skipDNSName 跳过一个(可含压缩指针的)域名,返回下一偏移
func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("DNS 名字越界")
		}
		b := msg[off]
		if b == 0 {
			return off + 1, nil
		}
		if b&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("DNS 压缩指针越界")
			}
			return off + 2, nil
		}
		off += 1 + int(b)
	}
}

// parseDNSMessage 解析 DNS 响应:提取 A/AAAA 地址与 HTTPS RR 的 ECH 参数。
// minTTL 为所提取记录的最小 TTL(无提取记录时为 0)。
func parseDNSMessage(msg []byte) (ips []net.IP, ech []byte, minTTL uint32, err error) {
	if len(msg) < 12 {
		return nil, nil, 0, errors.New("DNS 响应过短")
	}
	rcode := int(msg[3] & 0x0F)
	if rcode != 0 {
		return nil, nil, 0, fmt.Errorf("DNS rcode=%d", rcode)
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qdcount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, nil, 0, err
		}
		off += 4
		if off > len(msg) {
			return nil, nil, 0, errors.New("DNS Question 越界")
		}
	}

	haveTTL := false
	noteTTL := func(t uint32) {
		if !haveTTL || t < minTTL {
			minTTL = t
			haveTTL = true
		}
	}
	for i := 0; i < ancount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, nil, 0, err
		}
		if off+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			break
		}
		rdata := msg[off : off+rdLen]
		rdataOff := off
		off += rdLen

		switch rrType {
		case typeA:
			if rdLen == 4 {
				ips = append(ips, net.IP(append([]byte(nil), rdata...)))
				noteTTL(ttl)
			}
		case typeAAAA:
			if rdLen == 16 {
				ips = append(ips, net.IP(append([]byte(nil), rdata...)))
				noteTTL(ttl)
			}
		case typeHTTPS:
			// SVCB/HTTPS: 目标名(可压缩) + priority(2B) + SvcParams
			if e, ok := parseHTTPSRecordAt(msg, rdataOff, rdLen); ok {
				ech = e
				noteTTL(ttl)
			}
		}
	}
	return ips, ech, minTTL, nil
}

// parseHTTPSRecordAt 解析 HTTPS RR 的 RDATA(key=5 为 ech 参数)。
// 目标名可能带压缩指针,必须基于完整报文寻址(修复旧实现按 RDATA 局部解析的隐患)。
func parseHTTPSRecordAt(msg []byte, rdataOff, rdLen int) ([]byte, bool) {
	end := rdataOff + rdLen
	if end > len(msg) {
		return nil, false
	}
	nameEnd, err := skipDNSName(msg, rdataOff)
	if err != nil || nameEnd+2 > end {
		return nil, false
	}
	p := nameEnd + 2 // 跳过 priority
	for p+4 <= end {
		key := binary.BigEndian.Uint16(msg[p : p+2])
		l := int(binary.BigEndian.Uint16(msg[p+2 : p+4]))
		p += 4
		if p+l > end {
			break
		}
		if key == 5 {
			return append([]byte(nil), msg[p:p+l]...), true
		}
		p += l
	}
	return nil, false
}

// ---- DoH 客户端 ----

// dohClient 一个 DoH 端点客户端:共享 Transport(连接复用),端点 IP 钉住。
// viaManager=true 时 TLS 配置来自 echManager(ECH 或其降级路径)。
type dohClient struct {
	name       string
	url        string
	host       string // 端点 host(TLS SNI/证书校验用)
	port       string
	viaManager bool
	dialIP     string // 显式拨号覆盖(如优选 IP 指定的边缘 IP)

	http *http.Client
	ps   *ProxyServer
	lg   logFn
}

// dohExchanger DoH 上游统一接口(直连客户端 / 隧道客户端)
type dohExchanger interface {
	exchange(wireQuery []byte) ([]byte, error)
}

// ---- 引导解析(端点/服务端域名钉住,避免系统 DNS) ----

type pinEntry struct {
	ip  string
	exp time.Time
}

var (
	pinMu           sync.Mutex
	pinCache        = map[string]pinEntry{}
	bootstrapWarned bool
)

// resolvePinnedIP 引导解析并钉住:字面 IP 直用;域名经 direct-doh 解析(短缓存);
// direct-doh 不可用/自举时兜底系统解析(一次性残余泄漏,日志明示)。
// self 为发起调用的客户端自身(direct-doh 自举域名端点时跳过自身,防递归)。
func (ps *ProxyServer) resolvePinnedIP(host string, self *dohClient) (string, error) {
	pinMu.Lock()
	defer pinMu.Unlock()
	if e, ok := pinCache[host]; ok && time.Now().Before(e.exp) {
		return e.ip, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	var ips []net.IP
	if ps != nil && ps.directDoh != nil && ps.directDoh != self {
		if r, err := ps.directDoh.resolveHostA(host); err == nil && len(r) > 0 {
			ips = r
		}
	}
	if len(ips) == 0 {
		var err error
		ips, err = net.LookupIP(host)
		if err != nil {
			return "", fmt.Errorf("引导解析 %s 失败: %w", host, err)
		}
		if !bootstrapWarned {
			logWarn("DNS", "%s 引导解析回退系统 DNS(一次性残余泄漏,建议使用字面 IP 的 DoH 服务器)", host)
			bootstrapWarned = true
		}
	}
	ipStr := ""
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			ipStr = v4.String()
			break
		}
	}
	if ipStr == "" {
		ipStr = ips[0].String()
	}
	pinCache[host] = pinEntry{ip: ipStr, exp: time.Now().Add(bootstrapTTL)}
	return ipStr, nil
}

func newDohClient(name, rawURL string, viaManager bool, dialIP string, ps *ProxyServer, lg logFn) *dohClient {
	if lg == nil {
		lg = defaultLogFn
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		logWarn("DNS", "DoH URL 解析失败(%s): %v", rawURL, err)
		u = &url.URL{Scheme: "https", Host: "223.5.5.5", Path: "/dns-query"}
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	c := &dohClient{name: name, url: rawURL, host: host, port: port, viaManager: viaManager, dialIP: dialIP, ps: ps, lg: lg}

	tr := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if viaManager {
		tr.DialTLSContext = c.dialECHTLS
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: systemRootPool()}
		tr.DialContext = c.dialPinned
	}
	c.http = &http.Client{Transport: tr, Timeout: 10 * time.Second}
	return c
}

// close 关闭空闲连接(GUI Stop 联动)
func (c *dohClient) close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *dohClient) dialTarget(port string) (string, error) {
	if c.dialIP != "" {
		return net.JoinHostPort(c.dialIP, port), nil
	}
	if c.ps == nil {
		// 测试/独立使用:不钉住,直接按地址拨号
		return net.JoinHostPort(c.host, port), nil
	}
	ip, err := c.ps.resolvePinnedIP(c.host, c)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip, port), nil
}

func (c *dohClient) dialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		p = c.port
	}
	target, err := c.dialTarget(p)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, target)
}

// dialECHTLS 自管 TLS 握手:每次建连取用 echManager 当前配置(ECH 开启/降级均由其决定)
func (c *dohClient) dialECHTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		p = c.port
	}
	target, err := c.dialTarget(p)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := d.DialContext(ctx, network, target)
	if err != nil {
		return nil, err
	}
	if c.ps == nil || c.ps.ech == nil {
		raw.Close()
		return nil, errors.New("ECH 管理器未初始化")
	}
	cfg := c.ps.ech.tlsConfigFor(c.host)
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}

// resolveHostA 用本端点查询 A 记录(引导解析用)
func (c *dohClient) resolveHostA(host string) ([]net.IP, error) {
	msg, err := c.exchange(buildDNSQuery(host, typeA))
	if err != nil {
		return nil, err
	}
	ips, _, _, err := parseDNSMessage(msg)
	return ips, err
}

// exchange 发送 wire 查询(RFC 8484 GET ?dns=),返回原始响应报文
func (c *dohClient) exchange(wireQuery []byte) ([]byte, error) {
	b64 := base64.RawURLEncoding.EncodeToString(wireQuery)
	sep := "?"
	if strings.Contains(c.url, "?") {
		sep = "&"
	}
	req, err := http.NewRequest("GET", c.url+sep+"dns="+b64, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DoH 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH 服务器返回 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohBodyLimit))
	if err != nil {
		return nil, fmt.Errorf("读取 DoH 响应失败: %w", err)
	}
	return body, nil
}

// queryECHConfig 查询域名的 HTTPS RR 并提取 ECH 参数(echManager 用)
func queryECHConfig(c *dohClient, domain string) ([]byte, uint32, error) {
	msg, err := c.exchange(buildDNSQuery(domain, typeHTTPS))
	if err != nil {
		return nil, 0, err
	}
	_, ech, ttl, err := parseDNSMessage(msg)
	if err != nil {
		return nil, 0, err
	}
	return ech, ttl, nil
}

// ---- 隧道 DoH(出口侧解析,分类判定 / UDP 中继用) ----

// tunneledDoh 经 Worker 隧道的 DoH 客户端:
//
//	WS 连 Worker → CONNECT:<dnsHost>:<port> → Worker 在代理出口拨号 → 隧道内做 TLS → DoH。
//	DNS 查询的解析位置=代理出口,与代理流量一致,绝不落到本地/国内 DNS。
//	注意:端点不能是 Cloudflare 自家 IP(Workers connect() 禁止回连 CF),默认 dns.google。
//
// 隧道 DoH 连接保温/关断策略(按部署类型分治,与预建池同理):
//   - Worker: 空闲会话无成本,WS ping 心跳保温(CF 边缘 ~100s 空闲会断),
//     消除分类判定/UDP DNS 每次冷启动(完整 WS 握手+隧道内 TLS);
//     ping 帧由 CF 边缘处理,不进 Worker 代码、不耗额度。
//   - DO: 空闲会话按 wall-clock 消耗 DO 免费时长,保温得不偿失,短空闲即关。
const (
	dohTunnelPingInterval = 20 * time.Second // 心跳间隔(与预建池一致)
	dohTunnelIdleKeep     = 10 * time.Minute // Worker 部署:空闲保温时长
	dohTunnelIdleCloseDO  = 45 * time.Second // DO 部署:空闲关断阈值(早于 CF 边缘 ~100s)
)

type tunneledDoh struct {
	name   string
	url    string
	host   string
	port   string
	client *http.Client
	ps     *ProxyServer
	lg     logFn
}

func newTunneledDoh(name, rawURL string, ps *ProxyServer, lg logFn) *tunneledDoh {
	if lg == nil {
		lg = defaultLogFn
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		logWarn("DNS", "隧道 DoH URL 解析失败(%s): %v", rawURL, err)
		u = &url.URL{Scheme: "https", Host: "dns.google", Path: "/dns-query"}
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	t := &tunneledDoh{name: name, url: rawURL, host: host, port: port, ps: ps, lg: lg}
	t.client = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			IdleConnTimeout: dohTunnelIdleKeep,
			DialTLSContext:  t.dialTunnelTLS,
		},
	}
	return t
}

// close 关闭空闲连接(GUI Stop 联动)
func (t *tunneledDoh) close() {
	if t != nil && t.client != nil {
		t.client.CloseIdleConnections()
	}
}

// dialTunnelTLS 建立"WS 隧道 → 出口侧 CONNECT → 隧道内 TLS"连接;
// Transport 连接池复用该连接:Worker 部署心跳保温,DO 部署空闲即关。
func (t *tunneledDoh) dialTunnelTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	if t.ps == nil {
		return nil, errors.New("隧道 DoH 未挂接到代理服务器")
	}
	ws, err := t.ps.dialWebSocketWithECH(2)
	if err != nil {
		return nil, fmt.Errorf("隧道拨号失败: %w", err)
	}
	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	if err := ws.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("CONNECT:%s:%s|", t.host, t.port))); err != nil {
		ws.Close()
		return nil, err
	}
	_, msg, err := ws.ReadMessage()
	if err != nil {
		ws.Close()
		return nil, err
	}
	if string(msg) != "CONNECTED" {
		ws.Close()
		return nil, fmt.Errorf("隧道 CONNECT 被拒绝: %s", string(msg))
	}
	_ = ws.SetReadDeadline(time.Time{})
	_ = ws.SetWriteDeadline(time.Time{})

	netConn := &wsNetConn{ws: ws, stop: make(chan struct{})}
	tc := tls.Client(netConn, &tls.Config{
		ServerName: t.host,
		MinVersion: tls.VersionTLS13,
		RootCAs:    systemRootPool(),
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		ws.Close()
		return nil, fmt.Errorf("隧道内 TLS 握手失败: %w", err)
	}
	if t.ps.getServerMode() == modeDO {
		go netConn.idleReaper()
	} else {
		go netConn.pingLoop()
	}
	return tc, nil
}

// wsNetConn 把 gorilla WebSocket 连接适配为 net.Conn(二进制消息流)
type wsNetConn struct {
	ws       *websocket.Conn
	r        io.Reader
	mu       sync.Mutex
	lastUsed atomic.Int64  // 最近一次传输时间(unix 秒);DO 模式空闲关断依据
	stop     chan struct{} // 通知心跳/看护 goroutine 退出
	stopOnce sync.Once
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	c.lastUsed.Store(time.Now().Unix())
	for {
		if c.r == nil {
			mt, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if mt == websocket.TextMessage {
				// Worker 仅在失败时发文本帧(ERROR:/CLOSE)
				payload, _ := io.ReadAll(r)
				return 0, fmt.Errorf("隧道对端消息: %s", string(payload))
			}
			c.r = r
		}
		n, err := c.r.Read(p)
		if err == io.EOF {
			c.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastUsed.Store(time.Now().Unix())
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsNetConn) Close() error {
	c.stopOnce.Do(func() { close(c.stop) })
	return c.ws.Close()
}

// pingLoop Worker 部署的空闲心跳:保持隧道连接不被 CF 边缘空闲断开,
// 分类判定/UDP DNS 全程免冷启动;pong 帧在下次读取时被协议层静默处理。
func (c *wsNetConn) pingLoop() {
	ticker := time.NewTicker(dohTunnelPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			if err := c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return // 写失败:连接已死
			}
		}
	}
}

// idleReaper DO 部署的空闲关断:空闲会话按 wall-clock 消耗 DO 免费时长,
// 保温得不偿失;短空闲即关,下次查询由 Transport 自动重拨。
func (c *wsNetConn) idleReaper() {
	ticker := time.NewTicker(dohTunnelIdleCloseDO / 3)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			if time.Now().Unix()-c.lastUsed.Load() >= int64(dohTunnelIdleCloseDO/time.Second) {
				c.Close()
				return
			}
		}
	}
}

func (c *wsNetConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsNetConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsNetConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsNetConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
func (c *wsNetConn) SetDeadline(t time.Time) error {
	e1 := c.ws.SetReadDeadline(t)
	e2 := c.ws.SetWriteDeadline(t)
	if e1 != nil {
		return e1
	}
	return e2
}

func (t *tunneledDoh) exchange(wireQuery []byte) ([]byte, error) {
	b64 := base64.RawURLEncoding.EncodeToString(wireQuery)
	sep := "?"
	if strings.Contains(t.url, "?") {
		sep = "&"
	}
	req, err := http.NewRequest("GET", t.url+sep+"dns="+b64, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("隧道 DoH 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("隧道 DoH 服务器返回 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohBodyLimit))
	if err != nil {
		return nil, err
	}
	return body, nil
}

// ---- DNS 解析器(缓存 + singleflight + 守卫) ----

const (
	groupDirect   = 0 // 直连目标:direct-dns(国内 DoH,CDN 就近)
	groupClassify = 1 // 分类判定/未知域名:Worker 隧道出口侧解析
)

type cacheEntry struct {
	ips    []net.IP
	expire time.Time
}

type sfCall struct {
	wg  sync.WaitGroup
	ips []net.IP
	err error
}

type dnsResolver struct {
	direct   *dohClient   // 直连目标:direct-dns(国内 DoH,CDN 就近)
	classify dohExchanger // 分类判定/UDP 中继:隧道 DoH(出口侧解析)
	fallback bool         // DoH 全败时回退系统 DNS(有泄漏,默认关闭)

	mu    sync.Mutex
	cache map[string]cacheEntry

	sfMu sync.Mutex
	sf   map[string]*sfCall

	lg logFn
}

func newDNSResolver(direct *dohClient, classify dohExchanger, fallback bool, lg logFn) *dnsResolver {
	if lg == nil {
		lg = defaultLogFn
	}
	return &dnsResolver{
		direct:   direct,
		classify: classify,
		fallback: fallback,
		cache:    map[string]cacheEntry{},
		sf:       map[string]*sfCall{},
		lg:       lg,
	}
}

// ResolveFor 解析域名;字面 IP 直接返回(零查询)。fail-closed:上游失败返回错误。
func (r *dnsResolver) ResolveFor(host string, group int) ([]net.IP, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("空域名")
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if host == "localhost" {
		return []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}, nil
	}

	key := fmt.Sprintf("%d|%s", group, host)
	now := time.Now()
	r.mu.Lock()
	e, ok := r.cache[key]
	r.mu.Unlock()
	if ok && now.Before(e.expire) {
		return e.ips, nil
	}

	ips, err := r.sfDo(key, host, group)
	if err != nil {
		if r.fallback {
			logRateLimited(levelWarn, dnsFailLimiter, "doh", 30*time.Second, "DNS", "%s DoH 解析失败,按 FallbackSystem 回退系统 DNS(有泄漏): %v", host, err)
			return net.LookupIP(host)
		}
		return nil, err
	}
	return ips, nil
}

// sfDo 手写 singleflight:并发同域查询合并为一次上游查询
func (r *dnsResolver) sfDo(key, host string, group int) ([]net.IP, error) {
	r.sfMu.Lock()
	if c, ok := r.sf[key]; ok {
		r.sfMu.Unlock()
		c.wg.Wait()
		return c.ips, c.err
	}
	c := &sfCall{}
	c.wg.Add(1)
	r.sf[key] = c
	r.sfMu.Unlock()

	c.ips, c.err = r.resolveUncached(key, host, group)
	c.wg.Done()

	r.sfMu.Lock()
	delete(r.sf, key)
	r.sfMu.Unlock()
	return c.ips, c.err
}

func (r *dnsResolver) clientFor(group int) dohExchanger {
	if group == groupDirect && r.direct != nil {
		return r.direct
	}
	if r.classify != nil {
		return r.classify
	}
	if r.direct != nil {
		return r.direct
	}
	return nil
}

func (r *dnsResolver) resolveUncached(key, host string, group int) ([]net.IP, error) {
	c := r.clientFor(group)
	if c == nil {
		return nil, errors.New("无可用 DoH 上游")
	}

	type qres struct {
		ips []net.IP
		ttl uint32
		err error
	}
	run := func(cl dohExchanger, qtype uint16, ch chan qres) {
		msg, err := cl.exchange(buildDNSQuery(host, qtype))
		if err != nil {
			ch <- qres{err: err}
			return
		}
		ips, _, ttl, err := parseDNSMessage(msg)
		ch <- qres{ips: ips, ttl: ttl, err: err}
	}
	chA, ch6 := make(chan qres, 1), make(chan qres, 1)
	go run(c, typeA, chA)
	go run(c, typeAAAA, ch6)

	resA, res6 := <-chA, <-ch6

	var all []net.IP
	minTTL := uint32(0)
	haveTTL := false
	for _, res := range []qres{resA, res6} {
		if res.err != nil {
			continue
		}
		all = append(all, res.ips...)
		if len(res.ips) > 0 && (!haveTTL || res.ttl < minTTL) {
			minTTL = res.ttl
			haveTTL = true
		}
	}
	if resA.err != nil && res6.err != nil {
		r.storeNegative(key)
		return nil, resA.err
	}

	// 禁区守卫:198.18.0.0/15 为 fake-ip 预留段,出现即视为污染回灌
	clean := all[:0]
	for _, ip := range all {
		if !isForbiddenIP(ip) {
			clean = append(clean, ip)
		}
	}
	if len(all) > 0 && len(clean) == 0 {
		r.storeNegative(key)
		return nil, errors.New("解析结果全部落入禁区段(疑似污染)")
	}

	// NXDOMAIN/NODATA 与失败同样负缓存(短 TTL),避免同一域名反复打到上游
	if len(clean) == 0 {
		r.storeNegative(key)
		return nil, nil
	}

	ttl := time.Duration(minTTL) * time.Second
	if ttl <= 0 {
		ttl = dnsCacheZeroTTL
	}
	r.store(key, clean, ttl)
	return clean, nil
}

func (r *dnsResolver) store(key string, ips []net.IP, ttl time.Duration) {
	if ttl > dnsCacheTTLCap {
		ttl = dnsCacheTTLCap
	}
	if ttl < dnsCacheTTLMin {
		ttl = dnsCacheTTLMin
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= dnsCacheMaxEntry {
		now := time.Now()
		for k, v := range r.cache {
			if now.After(v.expire) {
				delete(r.cache, k)
			}
		}
	}
	if len(r.cache) < dnsCacheMaxEntry {
		r.cache[key] = cacheEntry{ips: ips, expire: time.Now().Add(ttl)}
	}
}

// storeNegative 失败/空结果负缓存(短 TTL):同域名短时间内不再打上游,也不再刷日志
func (r *dnsResolver) storeNegative(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= dnsCacheMaxEntry {
		now := time.Now()
		for k, v := range r.cache {
			if now.After(v.expire) {
				delete(r.cache, k)
			}
		}
	}
	if len(r.cache) < dnsCacheMaxEntry {
		r.cache[key] = cacheEntry{expire: time.Now().Add(dnsNegativeTTL)}
	}
}

// ---- 禁区守卫 ----

var forbiddenRanges = []ipRange{
	{start: ipToUint32(net.ParseIP("198.18.0.0")), end: ipToUint32(net.ParseIP("198.19.255.255"))},
}

func isForbiddenIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		u := ipToUint32(v4)
		for _, r := range forbiddenRanges {
			if u >= r.start && u <= r.end {
				return true
			}
		}
	}
	return false
}
