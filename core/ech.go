package core

// ======================== ECH 管理器 ========================
// 由 ech-wk/ech.go 移植(去全局化):
//   UseECH=false:普通 TLS,不查询任何 ECH 配置
//   UseECH=true: 启动查询一次 + 到期前后台刷新 + 失败触发刷新 + 拒绝熔断降级
//
// 零中断保障:
//   - 刷新永远在后台进行,新连接用当前快照,绝不因刷新阻塞或失败
//   - ECH 被拒时回调返回 nil 降级为普通 TLS 完成握手(不再像旧实现那样硬断)
//   - 短窗口内多次被拒 → 熔断:新连接暂时直接普通 TLS,窗口后自动恢复尝试
//   - 刷新失败保留旧配置继续使用(CF 密钥轮换有重叠期),下个周期再试

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	echRejectWindow    = 5 * time.Minute  // 拒绝统计窗口 = 熔断时长
	echRejectThreshold = 3                // 窗口内被拒次数阈值
	echRefreshMin      = 60 * time.Second // 刷新间隔下限
	echRefreshMax      = 6 * time.Hour    // 刷新间隔上限(封顶)
	echDefaultTTL      = time.Hour        // DNS 响应无 TTL 时的缺省
	echEmptyRetry      = 30 * time.Second // 尚未拿到配置时的重试间隔
	echRefreshMinGap   = 10 * time.Second // 两次刷新尝试的最小间隔(防拒绝风暴打爆 DoH)
)

type echManager struct {
	enabled bool
	domain  string     // ECH 查询域名(如 cloudflare-ech.com)
	doh     *dohClient // 查询用 DoH 客户端(建议字面 IP,免引导)

	mu        sync.RWMutex
	config    []byte                 // 当前 ECH config(原始字节)
	cfgs      map[string]*tls.Config // serverName → 复用 TLS 配置(随配置代次失效)
	ttl       time.Duration
	fetchedAt time.Time

	certPool *x509.CertPool

	kick          chan struct{} // 异步刷新信号(去重)
	stop          chan struct{} // 停止信号(GUI Stop 联动)
	stopOnce      sync.Once
	refreshing    atomic.Bool
	lastAttempt   atomic.Int64 // unix 秒
	rejectN       atomic.Int32
	lastReject    atomic.Int64 // unix 秒
	degradedUntil atomic.Int64 // unix 秒;0 = 未熔断
	warnEmpty     sync.Once

	lg logFn
	ps *ProxyServer
}

func newECHManager(enabled bool, domain, dohURL string, ps *ProxyServer, lg logFn) *echManager {
	if lg == nil {
		lg = defaultLogFn
	}
	return &echManager{
		enabled:  enabled,
		domain:   domain,
		doh:      newDohClient("ech-query", normalizeDoHURL(dohURL), false, "", ps, lg),
		cfgs:     map[string]*tls.Config{},
		certPool: systemRootPool(),
		kick:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		lg:       lg,
		ps:       ps,
	}
}

// init 启动期初始化:enabled 时同步查询一次;失败仅降级告警,不阻塞启动
func (m *echManager) init() error {
	if !m.enabled {
		logInfo("ECH", "已禁用,使用普通 TLS")
		return nil
	}
	err := m.refreshNow(0)
	go m.loop()
	return err
}

// Stop 停止后台维护循环(GUI Stop 联动;幂等)
func (m *echManager) Stop() {
	m.stopOnce.Do(func() { close(m.stop) })
}

// tlsConfigFor 返回指定 serverName 的 TLS 配置(ECH 或降级普通 TLS)。
// 配置复用:证书池全局一次,ECH Config 按代次缓存;echList 更新时整表重建。
func (m *echManager) tlsConfigFor(name string) *tls.Config {
	pool := m.certPool
	if !m.enabled {
		return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, RootCAs: pool}
	}
	if time.Now().Unix() < m.degradedUntil.Load() {
		return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, RootCAs: pool}
	}

	m.mu.RLock()
	cfg := m.cfgs[name]
	hasCfg := len(m.config) > 0
	m.mu.RUnlock()
	if cfg != nil {
		return cfg
	}
	if !hasCfg {
		m.warnEmpty.Do(func() {
			logInfo("ECH", "已启用但配置为空,当前连接降级普通 TLS(后台将持续重试获取)")
		})
		return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, RootCAs: pool}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg = m.cfgs[name]; cfg != nil {
		return cfg
	}
	if len(m.config) == 0 {
		return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, RootCAs: pool}
	}
	cfg = &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     name,
		RootCAs:                        pool,
		EncryptedClientHelloConfigList: append([]byte(nil), m.config...),
		EncryptedClientHelloRejectionVerify: func(tls.ConnectionState) error {
			m.noteECHRejected()
			return nil // 降级为普通 TLS 继续握手,不中断连接
		},
	}
	m.cfgs[name] = cfg
	return cfg
}

// noteECHRejected 握手期回调(必须快):计数 + 判熔断 + 异步触发刷新
func (m *echManager) noteECHRejected() {
	now := time.Now()
	last := m.lastReject.Swap(now.Unix())
	n := m.rejectN.Add(1)
	if now.Unix()-last > int64(echRejectWindow/time.Second) {
		m.rejectN.Store(1)
		n = 1
	}
	if n == 1 {
		logInfo("ECH", "被服务端拒绝,本连接降级普通 TLS")
	}
	if n >= echRejectThreshold {
		until := now.Add(echRejectWindow).Unix()
		if old := m.degradedUntil.Swap(until); old < until {
			logInfo("ECH", "%v 内被拒 %d 次,熔断降级普通 TLS 至 %s 后自动恢复尝试",
				echRejectWindow, n, time.Unix(until, 0).Format("15:04:05"))
		}
		m.kickRefresh()
	}
}

func (m *echManager) kickRefresh() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// refreshBlocking 同步刷新(拨号失败重试路径用,限频防风暴)
func (m *echManager) refreshBlocking() {
	_ = m.refreshNow(2 * time.Second)
}

// refreshNow 执行一次查询并原子替换配置;minGap 限频,进行中直接跳过
func (m *echManager) refreshNow(minGap time.Duration) error {
	if !m.refreshing.CompareAndSwap(false, true) {
		return nil
	}
	defer m.refreshing.Store(false)
	if la := m.lastAttempt.Load(); la != 0 && time.Since(time.Unix(la, 0)) < minGap {
		return nil
	}
	m.lastAttempt.Store(time.Now().Unix())

	raw, ttlSec, err := queryECHConfig(m.doh, m.domain)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("HTTPS 记录中未找到 ECH 参数")
	}
	ttl := time.Duration(ttlSec) * time.Second
	if ttl <= 0 {
		ttl = echDefaultTTL
	}
	if ttl > echRefreshMax {
		ttl = echRefreshMax
	}

	m.mu.Lock()
	m.config = append([]byte(nil), raw...)
	m.cfgs = make(map[string]*tls.Config) // 作废旧代次,下次拨号重建
	m.ttl = ttl
	m.fetchedAt = time.Now()
	m.mu.Unlock()
	m.rejectN.Store(0)
	m.degradedUntil.Store(0)

	logInfo("ECH", "配置已更新(%d 字节, TTL %v, 下次刷新约 %v 后)", len(raw), ttl, m.nextDelay())
	return nil
}

// nextDelay 计算下次刷新间隔:未拿到配置 → 快速重试;已有 → min(TTL×0.8, 上限)
func (m *echManager) nextDelay() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.config) == 0 {
		return echEmptyRetry
	}
	d := time.Duration(float64(m.ttl) * 0.8)
	if d < echRefreshMin {
		d = echRefreshMin
	}
	if d > echRefreshMax {
		d = echRefreshMax
	}
	return d
}

// loop 后台维护循环:定时刷新 + 响应失败触发的立即刷新
func (m *echManager) loop() {
	timer := time.NewTimer(m.nextDelay())
	defer timer.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-timer.C:
		case <-m.kick:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if err := m.refreshNow(echRefreshMinGap); err != nil {
			logRateLimited(levelWarn, echFailLimiter, "refresh", 60*time.Second, "ECH", "后台刷新失败(保留现有配置,不影响现有连接): %v", err)
		}
		timer.Reset(m.nextDelay())
	}
}
