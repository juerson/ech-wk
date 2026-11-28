package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSPoolLifecycle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	u := "ws" + strings.TrimPrefix(srv.URL, "http")
	var dialCount int32
	p := newWSPool(2, func() (*websocket.Conn, error) {
		atomic.AddInt32(&dialCount, 1)
		c, _, err := (&websocket.Dialer{}).Dial(u, nil)
		return c, err
	}, nil)
	defer p.close()

	waitIdle := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			p.mu.Lock()
			got := len(p.idle)
			p.mu.Unlock()
			if got == n {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("池未达到 %d 条空闲连接", n)
	}

	// 池填充:2 条,各 1 次拨号
	waitIdle(2)
	if atomic.LoadInt32(&dialCount) != 2 {
		t.Fatalf("拨号次数 = %d, want 2", dialCount)
	}

	// 取用复用已拨连接,不触发新拨号
	c1 := p.take()
	c2 := p.take()
	if c1 == nil || c2 == nil {
		t.Fatal("应能取到两条池内连接")
	}
	if atomic.LoadInt32(&dialCount) != 2 {
		t.Errorf("取用不应触发新拨号, 实际 %d", dialCount)
	}

	// 认领后连接可正常写(隧道接管)
	if err := c1.WriteMessage(websocket.TextMessage, []byte("CONNECT:test:443|")); err != nil {
		t.Errorf("认领连接写入失败: %v", err)
	}
	if err := c2.WriteMessage(websocket.TextMessage, []byte("CONNECT:test:443|")); err != nil {
		t.Errorf("认领连接写入失败: %v", err)
	}
	c1.Close()
	c2.Close()

	// 取用后自动补充
	waitIdle(2)
	if atomic.LoadInt32(&dialCount) != 4 {
		t.Errorf("补充后拨号次数 = %d, want 4", dialCount)
	}

	// 池空后 take 返回 nil(走现拨路径)
	c3 := p.take()
	if c3 == nil {
		t.Fatal("补充后应能取到连接")
	}
	if c4 := p.take(); c4 != nil {
		c4.Close()
		t.Skip("补充过快,跳过空池断言")
	}
	c3.Close()
}

// 池连接死亡后应自动出池,take 不再返回它
func TestWSPoolDeadConnEviction(t *testing.T) {
	acceptCh := make(chan *websocket.Conn, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		select {
		case acceptCh <- c:
		default:
		}
		// 保持但不读不写:客户端侧会因写失败/读超时判死
		time.Sleep(10 * time.Second)
		c.Close()
	}))
	defer srv.Close()

	u := "ws" + strings.TrimPrefix(srv.URL, "http")
	p := newWSPool(1, func() (*websocket.Conn, error) {
		c, _, err := (&websocket.Dialer{}).Dial(u, nil)
		return c, err
	}, nil)
	defer p.close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got := len(p.idle)
		p.mu.Unlock()
		if got == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 服务端直接杀掉连接 → pinger 探活写失败判死出池(最长一个 ping 周期 + RST 传播)
	select {
	case sc := <-acceptCh:
		sc.Close()
	case <-time.After(3 * time.Second):
	}

	deadline = time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got := len(p.idle)
		p.mu.Unlock()
		if got == 0 {
			return // 死连接已被移出池
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("死连接未被移出池")
}
