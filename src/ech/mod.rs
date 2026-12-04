//! ECH 管理器（移植 client-core `ech.go`，ECH 落地方式参考 zks-client-cli）。
//!
//! 语义对齐 Go 版：
//! - `-use-ech=false`：普通 TLS，不查询任何 ECH 配置；
//! - `-use-ech=true`：启动查询一次 + 到期前后台刷新 + 失败触发刷新 + 熔断降级；
//! - 刷新永远在后台进行，新连接用当前快照，绝不因刷新阻塞或失败；
//! - 超时类握手失败 → 单次即降级普通 TLS（同配置重试必然复现，不空耗第二连击）；
//!   非超时类（配置无效/被拒）→ 刷新配置后重试一次；
//! - 连续失败达阈值 → 熔断：新连接暂时直接普通 TLS，窗口指数退避
//!   （300s→600→…→9600s 封顶；连续熔断翻倍，握手成功即恢复 300s）；
//! - 刷新成功【不清】熔断窗口——配置查询(DoH 路径)成功 ≠ 握手(443 路径)成功，
//!   清窗口会让熔断被刷新循环立即抹掉（Go 版同款坑）；
//! - 刷新失败保留旧配置继续使用（CF 密钥轮换有重叠期），下个周期再试。
//!
//! 与 Go 的差异：rustls 没有 Go 的 `EncryptedClientHelloRejectionVerify`
//! 回调 —— 服务端拒绝 ECH 时握手直接失败。因此「拒绝」的探测路径是
//! 握手失败：transport 层失败后调用 [`EchProvider::note_handshake_failure`]
//! 计数并触发刷新，达到阈值后进入熔断窗口（等价 Go 熔断语义）。

pub mod tls;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::sync::{Mutex, Notify};

use crate::config::consts;
use crate::dns::doh::{query_ech_config, DohClient};
use crate::log::ECH_FAIL_LIMITER;
use crate::{log_info, log_rate_limited, log_warn};

/// ECH 拨号配置（后端随 `ech-boring` feature 切换）
#[derive(Clone)]
pub enum EchTlsConfig {
    /// 普通 TLS 回退（ECH 未启用/熔断中；transport 忽略此形态直接走 rustls）
    PlainFallback,
    /// rustls 实验版 ECH（默认后端）
    #[cfg(not(feature = "ech-boring"))]
    Rustls(Arc<rustls::ClientConfig>),
    /// BoringSSL ECH：原始 ECHConfigList 字节
    #[cfg(feature = "ech-boring")]
    Boring(Vec<u8>),
}

pub struct EchProvider {
    enabled: bool,
    domain: String,
    doh: Arc<DohClient>,
    kick: Arc<Notify>,
    state: Mutex<State>,
}

struct State {
    /// 当前 ECH 配置原始字节（ECHConfigList；Boring 后端直接使用）
    config: Option<Vec<u8>>,
    /// rustls ECH 配置缓存（默认后端：load 时由原始字节构建）
    #[cfg(not(feature = "ech-boring"))]
    rustls_cfg: Option<Arc<rustls::ClientConfig>>,
    /// 配置到期时间（来自 DNS TTL）
    expires_at: Instant,
    /// 取配置失败后的负缓存：这段时间内直接回退，不反复打 DoH
    negative_until: Option<Instant>,
    /// 熔断窗口：期间直接普通 TLS
    degraded_until: Option<Instant>,
    /// 连续熔断次数：窗口指数退避用（握手成功清零）
    degrade_count: u32,
    /// 连续「整次连接都失败」的次数（一次连接内部重试只算一次）
    consecutive_failures: u32,
    /// 上次刷新尝试时间（限频）
    last_attempt: Option<Instant>,
    /// 当前 TTL（计算下次刷新间隔用）
    ttl: Duration,
    /// 是否已有有效配置（区分「空配置快速重试」）
    has_config: bool,
    /// 上次配置原始字节：内容不变时不重复打「配置已更新」日志
    last_raw: Option<Vec<u8>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config: None,
            #[cfg(not(feature = "ech-boring"))]
            rustls_cfg: None,
            expires_at: Instant::now(),
            negative_until: None,
            degraded_until: None,
            degrade_count: 0,
            consecutive_failures: 0,
            last_attempt: None,
            ttl: Duration::ZERO,
            has_config: false,
            last_raw: None,
        }
    }
}

impl EchProvider {
    pub fn new(enabled: bool, domain: String, doh: Arc<DohClient>) -> Self {
        Self {
            enabled,
            domain,
            doh,
            kick: Arc::new(Notify::new()),
            state: Mutex::new(State::default()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// 启动期预取：enabled 时查询一次；失败仅降级告警，不阻塞启动（Go echManager.init）。
    pub async fn warmup(&self) {
        if !self.enabled {
            log_info!("ECH", "已禁用(-use-ech=false),使用普通 TLS");
            return;
        }
        if let Err(e) = self.refresh_now(Duration::ZERO).await {
            log_warn!(
                "启动",
                "ECH 初始化失败,已降级普通 TLS(后台将持续重试): {}",
                e
            );
        }
    }

    /// 取当前可用的 ECH 拨号配置：ECH 优先；未拿到/熔断中回退普通 TLS。
    /// 返回 (配置, 是否 ECH)。并发调用单飞（持锁期间只有一个查询）。
    pub async fn client_config(&self) -> Result<(EchTlsConfig, bool)> {
        if !self.enabled {
            return Ok((EchTlsConfig::PlainFallback, false));
        }

        let mut st = self.state.lock().await;
        let now = Instant::now();

        // 熔断窗口：直接普通 TLS
        if let Some(until) = st.degraded_until {
            if now < until {
                return Ok((EchTlsConfig::PlainFallback, false));
            }
            st.degraded_until = None;
        }

        // 已有有效配置
        if st.has_config && now < st.expires_at {
            #[cfg(not(feature = "ech-boring"))]
            if let Some(cfg) = st.rustls_cfg.clone() {
                return Ok((EchTlsConfig::Rustls(cfg), true));
            }
            #[cfg(feature = "ech-boring")]
            if let Some(list) = st.config.clone() {
                return Ok((EchTlsConfig::Boring(list), true));
            }
        }

        // 负缓存窗口：不重复打 DoH
        if let Some(until) = st.negative_until {
            if now < until {
                return Err(anyhow!("ECH 配置不可用(负缓存 {}s 内)", NEGATIVE_TTL.as_secs()));
            }
            st.negative_until = None;
        }

        match self.load(&mut st).await {
            Ok(()) => {
                st.has_config = true;
                st.expires_at = now + st.ttl;
                st.negative_until = None;
                #[cfg(not(feature = "ech-boring"))]
                if let Some(cfg) = st.rustls_cfg.clone() {
                    return Ok((EchTlsConfig::Rustls(cfg), true));
                }
                #[cfg(feature = "ech-boring")]
                if let Some(list) = st.config.clone() {
                    return Ok((EchTlsConfig::Boring(list), true));
                }
                Err(anyhow!("ECH 配置缓存缺失"))
            }
            Err(e) => {
                st.negative_until = Some(now + NEGATIVE_TTL);
                Err(e)
            }
        }
    }

    async fn load(&self, st: &mut State) -> Result<()> {
        let (raw, ttl) = query_ech_config(&self.doh, &self.domain)
            .await
            .map_err(|e| anyhow!("ECH 查询失败: {}", e))?;
        if raw.is_empty() {
            return Err(anyhow!("HTTPS 记录中未找到 ECH 参数"));
        }

        // TTL 钳制（上限封顶，与 Go 一致）
        st.ttl = if ttl > consts::ECH_REFRESH_MAX {
            consts::ECH_REFRESH_MAX
        } else {
            ttl
        };
        st.config = Some(raw.clone());
        #[cfg(not(feature = "ech-boring"))]
        {
            st.rustls_cfg = Some(tls::ech_client_config(raw.clone())?);
        }
        #[cfg(feature = "ech-boring")]
        {
            let _ = &raw; // Boring 后端直接用原始字节
        }
        // 注意:这里不清 degraded_until——配置查询成功(DoH 路径)不代表 ECH 握手能成功,
        // 清窗口会让熔断被刷新循环立即抹掉,退化为"失败→熔断→失败"死循环
        // TTL 较短时(如 60s)刷新频繁,内容不变则不打日志
        if st.last_raw.as_deref() != Some(raw.as_slice()) {
            st.last_raw = Some(raw.clone());
            log_info!(
                "ECH",
                "配置已更新({} 字节, TTL {}s, 下次刷新约 {}s 后)",
                raw.len(),
                st.ttl.as_secs(),
                next_delay(st).as_secs()
            );
        }
        Ok(())
    }

    /// 同步刷新（拨号失败重试路径用，限频防风暴）——Go refreshBlocking。
    pub async fn refresh_blocking(&self) {
        let _ = self.refresh_now(Duration::from_secs(2)).await;
    }

    /// 执行一次查询并原子替换配置；minGap 限频，进行中直接跳过 —— Go refreshNow。
    async fn refresh_now(&self, min_gap: Duration) -> Result<()> {
        let mut st = self.state.lock().await;
        let now = Instant::now();
        if let Some(la) = st.last_attempt {
            if now.duration_since(la) < min_gap {
                return Ok(());
            }
        }
        st.last_attempt = Some(now);

        match self.load(&mut st).await {
            Ok(_) => {
                st.has_config = true;
                st.expires_at = now + st.ttl;
                st.negative_until = None;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 计算下次刷新间隔：未拿到配置 → 快速重试；已有 → min(TTL×0.8, 上限) —— Go nextDelay。
    async fn next_delay(&self) -> Duration {
        let st = self.state.lock().await;
        next_delay(&st)
    }

    /// 服务端拒绝/握手失败时调用：丢弃当前配置，下一次重新拉取，并计入熔断 —— Go noteECHRejected。
    pub async fn note_handshake_failure(&self) {
        let mut st = self.state.lock().await;
        st.config = None;
        #[cfg(not(feature = "ech-boring"))]
        {
            st.rustls_cfg = None;
        }
        st.has_config = false;
        st.consecutive_failures += 1;

        if st.consecutive_failures < consts::ECH_REJECT_THRESHOLD {
            return;
        }
        st.consecutive_failures = 0;
        // 窗口指数退避:300s→600→1200→2400→4800→9600s 封顶。
        // 长期失败(如运营商干扰 ECH)时探测成本趋近零;握手一旦成功即清零恢复
        let win = consts::ECH_REJECT_WINDOW.saturating_mul(1u32 << st.degrade_count.min(5));
        st.degrade_count = (st.degrade_count + 1).min(5);
        st.degraded_until = Some(Instant::now() + win);
        log_warn!(
            "ECH",
            "{}s 内连续失败 {} 次,熔断降级普通 TLS {}s 后自动恢复尝试(连续熔断将指数延长窗口)",
            consts::ECH_REJECT_WINDOW.as_secs(),
            consts::ECH_REJECT_THRESHOLD,
            win.as_secs()
        );
        self.kick.notify_one();
    }

    /// ECH 握手成功后调用，清零失败计数、退避计数与熔断窗口。
    pub async fn note_handshake_success(&self) {
        let mut st = self.state.lock().await;
        st.consecutive_failures = 0;
        st.degrade_count = 0;
        st.degraded_until = None;
    }

    /// 配置可能过期（例如换部署）时强制失效。
    pub async fn invalidate(&self) {
        let mut st = self.state.lock().await;
        st.config = None;
        #[cfg(not(feature = "ech-boring"))]
        {
            st.rustls_cfg = None;
        }
        st.has_config = false;
    }

    /// 后台维护循环：定时刷新 + 响应失败触发的立即刷新 —— Go echManager.loop。
    pub fn spawn_refresh_loop(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let delay = this.next_delay().await;
                let kicked = this.kick.notified();
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = kicked => {}
                }
                if let Err(e) = this.refresh_now(consts::ECH_REFRESH_MIN_GAP).await {
                    log_rate_limited!(
                        crate::log::Level::Warn,
                        ECH_FAIL_LIMITER,
                        "refresh",
                        Duration::from_secs(60),
                        "ECH",
                        "后台刷新失败(保留现有配置,不影响现有连接): {}",
                        e
                    );
                }
            }
        })
    }
}

const NEGATIVE_TTL: Duration = Duration::from_secs(30);

fn next_delay(st: &State) -> Duration {
    if !st.has_config {
        return consts::ECH_EMPTY_RETRY;
    }
    let d = st.ttl.mul_f64(0.8);
    d.clamp(consts::ECH_REFRESH_MIN, consts::ECH_REFRESH_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_delay_semantics() {
        let mut st = State::default();
        assert_eq!(next_delay(&st), consts::ECH_EMPTY_RETRY);

        st.has_config = true;
        st.ttl = Duration::from_secs(3600);
        assert_eq!(next_delay(&st), Duration::from_secs(2880)); // 3600 × 0.8

        st.ttl = Duration::from_secs(10);
        assert_eq!(next_delay(&st), consts::ECH_REFRESH_MIN); // 下限
        st.ttl = Duration::from_secs(24 * 3600);
        assert_eq!(next_delay(&st), consts::ECH_REFRESH_MAX); // 上限
    }
}
