package main

// 隧道流水线(CONNECT 提前应答)测试:
// 用假 worker 模拟 _worker.js 的消息语义,验证 200 先于 CONNECTED(省 1 RTT)、
// 确立前应用数据缓冲、确立后正常转发与收尾。

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const testConnectTimeout = 5 * time.Second

// waitForAccepted 等待假 worker 接受首条连接(refill 拨号完成),再留出入池时间
func waitForAccepted(t *testing.T, fw *fakeWorker) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&fw.accepted) >= 1 {
			time.Sleep(100 * time.Millisecond) // dial 返回后 add() 在微秒级完成,留足余量
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("假 worker 未按时接受连接")
}

// fakeWorker 模拟 _worker.js:CONNECT→CONNECTED;二进制→回显;CLOSE→关闭。
type fakeWorker struct {
	mu            sync.Mutex
	connectedSent time.Time // 发出 CONNECTED 的时刻
	dataArrived   time.Time // 首个二进制数据帧到达的时刻
	accepted      int32     // 已接受的 WS 连接数(等待池就绪用)
}

func startFakeWorker(t *testing.T, connectedDelay time.Duration) (*fakeWorker, string) {
	t.Helper()
	fw := &fakeWorker{}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		atomic.AddInt32(&fw.accepted, 1)
		defer ws.Close()
		established := false
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.TextMessage {
				s := string(data)
				switch {
				case strings.HasPrefix(s, "CONNECT:"):
					if connectedDelay > 0 {
						time.Sleep(connectedDelay)
					}
					fw.mu.Lock()
					fw.connectedSent = time.Now()
					fw.mu.Unlock()
					established = true
					if err := ws.WriteMessage(websocket.TextMessage, []byte("CONNECTED")); err != nil {
						return
					}
				case s == "CLOSE":
					return
				}
				continue
			}
			fw.mu.Lock()
			if fw.dataArrived.IsZero() {
				fw.dataArrived = time.Now()
			}
			fw.mu.Unlock()
			if established {
				if err := ws.WriteMessage(websocket.BinaryMessage, data); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return fw, "ws" + strings.TrimPrefix(srv.URL, "http")
}

func TestHandleTunnelPipelining(t *testing.T) {
	fw, wsURL := startFakeWorker(t, 300*time.Millisecond)
	// 预置预建池:拨号直连假 worker(绕过真实 wss/ECH 拨号)
	p := newWSPool(1, func() (*websocket.Conn, error) {
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		return c, err
	})
	globalWSPool.Store(p)
	t.Cleanup(func() { p.close(); globalWSPool.Store(nil) })

	// 等 refillLoop 的首条连接进入池(dial 完成后 add 在微秒级完成)
	waitForAccepted(t, fw)

	oldMode := routingMode
	routingMode = "global" // 全局代理,不触发规则引擎与解析器
	t.Cleanup(func() { routingMode = oldMode })

	appConn, tunnelConn := net.Pipe()
	defer tunnelConn.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- handleTunnel(tunnelConn, "example.com:443", "test:1234", modeHTTPConnect, "")
	}()

	// 1. 应用应立刻收到 200(不必等 worker 确立)
	buf := make([]byte, 256)
	_ = appConn.SetReadDeadline(time.Now().Add(testConnectTimeout))
	t200 := time.Now()
	n, err := appConn.Read(buf)
	if err != nil {
		t.Fatalf("读取 200 失败: %v", err)
	}
	if !strings.Contains(string(buf[:n]), "200 Connection Established") {
		t.Fatalf("意外响应: %q", string(buf[:n]))
	}

	// 2. 确立前发送应用数据(应被缓冲,CONNECTED 后才发往 worker)
	_ = appConn.SetWriteDeadline(time.Now().Add(testConnectTimeout))
	if _, err := appConn.Write([]byte("ClientHello")); err != nil {
		t.Fatalf("写入应用数据失败: %v", err)
	}

	// 3. 读回显(回显只在 CONNECTED 之后才有,读到即证明确立+冲刷成功)
	_ = appConn.SetReadDeadline(time.Now().Add(testConnectTimeout))
	n, err = appConn.Read(buf)
	if err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if string(buf[:n]) != "ClientHello" {
		t.Fatalf("回显不匹配: %q", string(buf[:n]))
	}

	// 4. 200 早于 worker 发出 CONNECTED(流水线的核心收益:省 1 RTT)
	fw.mu.Lock()
	sentAt := fw.connectedSent
	arrivedAt := fw.dataArrived
	fw.mu.Unlock()
	if sentAt.IsZero() || !t200.Before(sentAt) {
		t.Fatalf("200 应在 CONNECTED 之前到达: t200=%v, connectedSent=%v", t200, sentAt)
	}
	// 5. 应用数据只在 CONNECTED 之后才到达 worker(重放安全性)
	if arrivedAt.Before(sentAt) {
		t.Fatalf("应用数据不应在 CONNECTED 之前到达 worker: data=%v, connected=%v", arrivedAt, sentAt)
	}

	// 6. 应用关闭 → 隧道正常结束
	appConn.Close()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("隧道异常结束: %v", err)
		}
	case <-time.After(testConnectTimeout):
		t.Fatal("隧道未按时结束")
	}
}

// TestTunnelPipePendingCap 确立前缓冲超限必须快速失败,不无限占用内存
func TestTunnelPipePendingCap(t *testing.T) {
	st := &tunnelPipe{}
	big := make([]byte, 32<<10) // 32KB × 2 = 恰好到上限
	for i := 0; i < 2; i++ {
		if err := st.sendClientData(big); err != nil {
			t.Fatalf("上限内写入失败: %v", err)
		}
	}
	if err := st.sendClientData([]byte{1}); err == nil {
		t.Fatal("超过缓冲上限未报错")
	}
	st.mu.Lock()
	st.closed = true
	st.mu.Unlock()
	if err := st.sendClientData([]byte{1}); err == nil {
		t.Fatal("关闭后写入未报错")
	}
}
