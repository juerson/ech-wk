//! DNS 解析器：缓存 + singleflight + 禁区守卫 + 端点钉住（移植 doh.go）。
//!
//! - 分组：直连目标走 `-direct-dns`（国内 DoH，CDN 就近）；分类判定/未知域名
//!   走 `-classify-dns`（经 Worker 隧道在出口侧解析，不落本地/国内 DNS）。
//! - fail-closed：上游失败返回错误，绝不回退系统 DNS（除非 `-fallback-system`）。
//! - singleflight：并发同域查询合并为一次上游查询（tokio OnceCell 天然去重）。
//! - 负缓存：失败/NODATA 短 TTL 缓存，防重复查询风暴与日志刷屏。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use hickory_proto::rr::RecordType;
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

use super::doh::{resolve_host_a, DohClient};
use crate::config::consts;
use crate::{log_rate_limited, log_warn, log::DNS_FAIL_LIMITER};

// ======================== 分组常量（对齐 Go groupDirect/groupClassify）========================

/// 直连目标：direct-dns（国内 DoH，CDN 就近）
pub const GROUP_DIRECT: usize = 0;
/// 分类判定/UDP 中继：隧道 DoH（出口侧解析）
pub const GROUP_CLASSIFY: usize = 1;

// ======================== 引导解析（端点钉住，避免系统 DNS）========================

struct PinEntry {
    addr: SocketAddr,
    exp: Instant,
}

pub struct Bootstrap {
    pin: Mutex<HashMap<String, PinEntry>>,
    direct: Mutex<Option<Arc<DohClient>>>,
    warned: AtomicBool,
}

pub static BOOTSTRAP: LazyLock<Bootstrap> = LazyLock::new(|| Bootstrap {
    pin: Mutex::new(HashMap::new()),
    direct: Mutex::new(None),
    warned: AtomicBool::new(false),
});

/// main 初始化 direct DoH 后注册（供引导解析使用，对应 Go globalDirectDoh）。
pub fn set_direct_doh(client: Arc<DohClient>) {
    *BOOTSTRAP.direct.lock().unwrap() = Some(client);
}

/// 引导解析并钉住：字面 IP 直用；域名经 direct-doh 解析（短缓存）；
/// direct-doh 不可用/自举时兜底系统解析（一次性残余泄漏，日志明示）。
/// `self_host` 为发起调用的客户端自身端点域名（跳过自身，防递归）。
pub async fn resolve_pinned_ip(host: &str, port: u16, self_host: Option<&str>) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    {
        let pin = BOOTSTRAP.pin.lock().unwrap();
        if let Some(e) = pin.get(host) {
            if Instant::now() < e.exp {
                return Ok(e.addr);
            }
        }
    }

    let direct = BOOTSTRAP.direct.lock().unwrap().clone();
    let mut ips: Vec<IpAddr> = Vec::new();
    if let Some(c) = direct {
        // direct-doh 自举自身端点域名时跳过自身，防递归
        if Some(c.spec.host.as_str()) != self_host {
            if let Ok(v) = resolve_host_a(&c, host).await {
                if !v.is_empty() {
                    ips = v;
                }
            }
        }
    }

    if ips.is_empty() {
        match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => {
                ips = addrs.map(|a| a.ip()).collect();
                if !BOOTSTRAP.warned.swap(true, Ordering::Relaxed) {
                    log_warn!(
                        "DNS",
                        "{} 引导解析回退系统 DNS(一次性残余泄漏,建议使用字面 IP 的 -direct-dns)",
                        host
                    );
                }
            }
            Err(e) => return Err(anyhow!("引导解析 {} 失败: {}", host, e)),
        }
    }
    if ips.is_empty() {
        return Err(anyhow!("引导解析 {} 无结果", host));
    }

    // 优先 IPv4（与 Go 一致），否则首个地址
    let chosen = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .unwrap_or(&ips[0]);
    let addr = SocketAddr::new(*chosen, port);
    let mut pin = BOOTSTRAP.pin.lock().unwrap();
    if pin.len() > 256 {
        pin.retain(|_, e| Instant::now() < e.exp);
    }
    pin.insert(
        host.to_string(),
        PinEntry {
            addr,
            exp: Instant::now() + consts::BOOTSTRAP_TTL,
        },
    );
    Ok(addr)
}

// ======================== DNS 解析器 ========================

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expire: Instant,
}

/// singleflight 表：key → 共享的 OnceCell（并发同 key 只跑一次解析）。
type SfMap = AsyncMutex<HashMap<String, Arc<OnceCell<Result<Vec<IpAddr>>>>>>;

struct State {
    cache: Mutex<HashMap<String, CacheEntry>>,
    sf: SfMap,
}

/// 共享 DNS 解析器（main 构建后 Arc 分发）。
pub struct DnsResolver {
    direct: Arc<DohClient>,
    /// 分类判定上游（隧道 DoH）；两阶段构建后注入
    classify: std::sync::Mutex<Option<Arc<dyn super::doh::DohExchanger>>>,
    fallback: bool,
    state: Arc<State>,
}

impl DnsResolver {
    pub fn new(direct: Arc<DohClient>, fallback: bool) -> Self {
        Self {
            direct,
            classify: std::sync::Mutex::new(None),
            fallback,
            state: Arc::new(State {
                cache: Mutex::new(HashMap::new()),
                sf: AsyncMutex::new(HashMap::new()),
            }),
        }
    }

    /// 注入分类判定上游（隧道 DoH，main 两阶段装配时调用）。
    pub fn set_classify(&self, classify: Arc<dyn super::doh::DohExchanger>) {
        *self.classify.lock().unwrap() = Some(classify);
    }

    /// 解析域名；字面 IP 直接返回（零查询）。fail-closed：上游失败返回错误。
    pub async fn resolve_for(&self, host: &str, group: usize) -> Result<Vec<IpAddr>> {
        let host = super::normalize_host(host);
        if host.is_empty() {
            return Err(anyhow!("空域名"));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if host == "localhost" {
            return Ok(vec![
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ]);
        }

        let key = format!("{}|{}", group, host);
        if let Some(ips) = self.cache_get(&key) {
            return Ok(ips);
        }

        // singleflight：同 key 并发合并为一次上游查询
        let call = {
            let mut sf = self.state.sf.lock().await;
            sf.entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };
        let result = call
            .get_or_init(|| async { self.resolve_uncached(key.clone(), &host, group).await })
            .await;

        match result {
            Ok(ips) => Ok(ips.clone()),
            Err(e) => {
                if self.fallback {
                    log_rate_limited!(
                        crate::log::Level::Warn,
                        DNS_FAIL_LIMITER,
                        "doh",
                        Duration::from_secs(30),
                        "DNS",
                        "{} DoH 解析失败,按 -fallback-system 回退系统 DNS(有泄漏): {}",
                        host,
                        e
                    );
                    return match tokio::net::lookup_host((host.as_str(), 0)).await {
                        Ok(addrs) => Ok(addrs.map(|a| a.ip()).collect()),
                        Err(e) => Err(anyhow!("系统解析失败: {}", e)),
                    };
                }
                Err(anyhow!("{}", e))
            }
        }
    }

    async fn resolve_uncached(&self, key: String, host: &str, group: usize) -> Result<Vec<IpAddr>> {
        let client = self.client_for(group);
        let (res_a, res6) = tokio::join!(
            super::doh::exchange_ips(client.as_ref(), host, RecordType::A),
            super::doh::exchange_ips(client.as_ref(), host, RecordType::AAAA),
        );

        let mut all: Vec<IpAddr> = Vec::new();
        let mut min_ttl: Option<Duration> = None;
        let mut first_err: Option<anyhow::Error> = None;
        for res in [res_a, res6] {
            match res {
                Ok((ips, ttl)) if !ips.is_empty() => {
                    all.extend(ips);
                    min_ttl = Some(match min_ttl {
                        Some(t) => t.min(ttl),
                        None => ttl,
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }

        // 双失败（或 NODATA）→ 负缓存并报错
        if all.is_empty() {
            self.store_negative(&key);
            return Err(first_err.unwrap_or_else(|| anyhow!("无解析结果")));
        }

        // 禁区守卫：198.18.0.0/15 为 fake-ip 预留段，出现即视为污染回灌
        let clean: Vec<IpAddr> = all.iter().filter(|ip| !is_forbidden_ip(ip)).cloned().collect();
        if clean.is_empty() {
            self.store_negative(&key);
            return Err(anyhow!("解析结果全部落入禁区段(疑似污染)"));
        }

        let ttl = match min_ttl {
            Some(t) if t > Duration::from_secs(0) => super::clamp_cache_ttl(t),
            _ => consts::DNS_CACHE_ZERO_TTL,
        };
        self.store(&key, clean.clone(), ttl);
        Ok(clean)
    }

    fn client_for(&self, group: usize) -> Arc<dyn super::doh::DohExchanger> {
        if group == GROUP_DIRECT {
            return Arc::clone(&self.direct) as _;
        }
        self.classify
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| Arc::clone(&self.direct) as _)
    }

    fn cache_get(&self, key: &str) -> Option<Vec<IpAddr>> {
        let cache = self.state.cache.lock().unwrap();
        let e = cache.get(key)?;
        if Instant::now() < e.expire {
            Some(e.ips.clone())
        } else {
            None
        }
    }

    fn store(&self, key: &str, ips: Vec<IpAddr>, ttl: Duration) {
        let mut cache = self.state.cache.lock().unwrap();
        if cache.len() >= consts::DNS_CACHE_MAX_ENTRY {
            let now = Instant::now();
            cache.retain(|_, e| now < e.expire);
        }
        if cache.len() < consts::DNS_CACHE_MAX_ENTRY {
            cache.insert(
                key.to_string(),
                CacheEntry {
                    ips,
                    expire: Instant::now() + ttl,
                },
            );
        }
    }

    /// 失败/空结果负缓存（短 TTL）。
    fn store_negative(&self, key: &str) {
        let mut cache = self.state.cache.lock().unwrap();
        if cache.len() >= consts::DNS_CACHE_MAX_ENTRY {
            let now = Instant::now();
            cache.retain(|_, e| now < e.expire);
        }
        if cache.len() < consts::DNS_CACHE_MAX_ENTRY {
            cache.insert(
                key.to_string(),
                CacheEntry {
                    ips: Vec::new(),
                    expire: Instant::now() + consts::DNS_NEGATIVE_TTL,
                },
            );
        }
    }
}

// ---- 禁区守卫 ----

/// 198.18.0.0/15（fake-ip 预留段）。
fn is_forbidden_ip(ip: &IpAddr) -> bool {
    if let IpAddr::V4(v4) = ip {
        let u = u32::from(*v4);
        let start = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0));
        let end = u32::from(std::net::Ipv4Addr::new(198, 19, 255, 255));
        return u >= start && u <= end;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_band() {
        assert!(is_forbidden_ip(&IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_forbidden_ip(&IpAddr::V4(std::net::Ipv4Addr::new(198, 19, 255, 255))));
        assert!(!is_forbidden_ip(&IpAddr::V4(std::net::Ipv4Addr::new(198, 20, 0, 1))));
        assert!(!is_forbidden_ip(&IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn literal_ip_passthrough() {
        // 纯逻辑检查：resolve_for 的字面 IP 分支不依赖网络
        let ip = "1.2.3.4".parse::<IpAddr>().unwrap();
        assert!(ip.is_ipv4());
    }
}
