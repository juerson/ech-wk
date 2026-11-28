package core

// ======================== WebSocket 连接预建池 ========================
// 由 ech-wk/ws_pool.go 移植(lg 注入 + close 幂等)。
//
// 目标:消除每条隧道的 TCP+TLS+ECH+WS 握手延迟(通常 200~600ms)。
// Worker 协议不变:池中连接只是"已完成 WSS 握手、尚未发 CONNECT"的空闲连接,
// 取用后照常发 CONNECT 帧;死连接在使用点快速失败并回退新建拨号。
// 说明:池不减少 Client Hello 数量(每隧道仍一条 WS),只把握手挪出关键路径;
//       要一条 TLS 承载多隧道需 Worker 端流复用协议(双端改动)。
//
// 并发归属:空闲期不做任何应用层读取。gorilla 的读错误一旦发生即永久粘滞
// (NextReader 出错后所有后续读返回同一错误),旧版"watcher 抢读 + 认领打断"
// 会给每条取出的连接留下永久读失败,导致池连接从未真正可用。
// 现行为:空闲期仅 pinger 单向探活(WS ping + 内核 keepalive),
// 取出后连接完全归隧道独占(读写均由隧道负责);死连接由探活写失败出池,
// 或被隧道取走后在首读快速失败并透明重拨。

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	poolPingInterval  = 20 * time.Second // 空闲心跳(CF 边缘 ~100s 空闲会断,ping 保活)
	poolRefillBase    = 3 * time.Second  // 补充失败退避起点
	poolRefillMax     = 30 * time.Second
	poolRefillFailLog = 30 * time.Second // 补充失败日志限频
)

type pooledConn struct {
	p        *wsPool
	ws       *websocket.Conn
	stop     chan struct{} // 通知 pinger 退出(取出即停,连接归隧道独占)
	stopOnce sync.Once
}

type wsPool struct {
	dial    func() (*websocket.Conn, error)
	maxIdle int
	lg      logFn

	mu   sync.Mutex
	idle []*pooledConn

	wake        chan struct{}
	closed      atomic.Bool
	lastFailLog atomic.Int64
}

// newWSPool 创建并启动预建池;maxIdle<=0 返回 nil(禁用)
func newWSPool(maxIdle int, dial func() (*websocket.Conn, error), lg logFn) *wsPool {
	if maxIdle <= 0 {
		return nil
	}
	if lg == nil {
		lg = defaultLogFn
	}
	p := &wsPool{dial: dial, maxIdle: maxIdle, wake: make(chan struct{}, 1), lg: lg}
	go p.refillLoop()
	return p
}

func (p *wsPool) kick() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *wsPool) close() {
	if p == nil {
		return
	}
	p.closed.Store(true)
	p.kick()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.idle {
		c.stopPinger()
		c.ws.Close()
	}
	p.idle = nil
}

func (p *wsPool) refillLoop() {
	backoff := poolRefillBase
	for {
		if p.closed.Load() {
			return
		}
		p.mu.Lock()
		need := p.maxIdle - len(p.idle)
		p.mu.Unlock()
		if need > 0 {
			ws, err := p.dial()
			if err != nil {
				if now := time.Now().Unix(); now-p.lastFailLog.Load() >= int64(poolRefillFailLog/time.Second) {
					p.lastFailLog.Store(now)
					logRateLimited(levelWarn, redialLimiter, "pool-refill", 30*time.Second, "重拨", "预建池补充失败(后台重试): %v", err)
				}
				select {
				case <-time.After(backoff):
				case <-p.wake:
				}
				if backoff < poolRefillMax {
					backoff *= 2
				}
				continue
			}
			backoff = poolRefillBase
			p.add(newPooledConn(p, ws))
			continue
		}
		select {
		case <-p.wake:
		case <-time.After(30 * time.Second):
		}
	}
}

func (p *wsPool) add(c *pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() || len(p.idle) >= p.maxIdle {
		c.stopPinger()
		c.ws.Close()
		return
	}
	p.idle = append(p.idle, c)
}

func (p *wsPool) remove(c *pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, e := range p.idle {
		if e == c {
			p.idle = append(p.idle[:i], p.idle[i+1:]...)
			break
		}
	}
}

// take 取一条已握手连接;池空返回 nil(调用方走现拨路径)。取用即触发后台补充。
// 取出的连接完全归隧道独占(探活协程已停止,不存在读取方冲突)。
func (p *wsPool) take() *websocket.Conn {
	p.mu.Lock()
	var c *pooledConn
	if len(p.idle) > 0 {
		c = p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
	}
	p.mu.Unlock()
	if c == nil {
		return nil
	}
	c.stopPinger()
	p.kick()
	return c.ws
}

func newPooledConn(p *wsPool, ws *websocket.Conn) *pooledConn {
	c := &pooledConn{p: p, ws: ws, stop: make(chan struct{})}
	// 内核级 keepalive:对端死亡后探活写失败能更快被发现(空闲期无应用层读取)
	if tc, ok := ws.UnderlyingConn().(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(10 * time.Second)
	}
	go c.pinger()
	return c
}

func (c *pooledConn) stopPinger() {
	c.stopOnce.Do(func() { close(c.stop) })
}

// pinger 空闲探活:WS ping 保活 CF 边缘;写失败即判死出池。
// 只写不读——读错误在 gorilla 中永久粘滞,且会与隧道的独占读冲突。
func (c *pooledConn) pinger() {
	ticker := time.NewTicker(poolPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			if err := c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				c.stopPinger()
				c.p.remove(c)
				_ = c.ws.Close()
				return
			}
		}
	}
}
