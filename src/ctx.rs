//! 共享上下文：跨模块句柄集中分发（对应 Go 版的全局变量组）。

use std::sync::Arc;

use tokio::sync::{Mutex, RwLock};

use crate::config::{Config, RoutingMode};
use crate::dns::ip_pool::IpPool;
use crate::dns::resolver::DnsResolver;
use crate::dns::tunnel_doh::TunneledDoh;
use crate::ech::EchProvider;
use crate::rules::engine::RuleAction;
use crate::rules::Router;
use crate::tunnel::pool::WsPool;

pub struct Ctx {
    pub cfg: Arc<Config>,
    /// `-ip` 解析结果（启动后不变）
    pub ip_pool: Arc<IpPool>,
    /// DNS 防泄漏解析器
    pub resolver: Arc<DnsResolver>,
    /// ECH 管理器（-use-ech=false 时为 None）
    pub ech: Option<Arc<EchProvider>>,
    /// 规则引擎（rule 模式；热更新整体换 Arc）
    pub router: RwLock<Option<Arc<Router>>>,
    /// WS 预建池（Worker 部署确认后启用）
    pub pool: Mutex<Option<Arc<WsPool>>>,
    /// 隧道 DoH（classify-dns 出口侧解析；两阶段构建后注入）
    pub tunnel_doh: Mutex<Option<Arc<TunneledDoh>>>,
    /// 最近竞速胜出的边缘 IP（sticky）：后续拨号直连它，失败才重新竞速。
    /// 避免"每隧道 4 倍 ClientHello"的握手风暴（CF 边缘会限速）。
    pub sticky_ip: std::sync::Mutex<Option<std::net::IpAddr>>,
    /// 全局拨号信号量：限制并发 WS 握手数。浏览器突发（DNS 泄漏测试站等
    /// 几十路并发连接）时排队平滑，避免握手风暴触发 CF 限速（表现为
    /// ECH 握手 deadline 超时、随后"网断"）。
    pub dial_permits: Arc<tokio::sync::Semaphore>,
    /// 上次握手启动时刻（配合 dial_permits 做最小间隔节流）。
    pub last_dial_start: std::sync::Mutex<Option<std::time::Instant>>,
}

impl Ctx {
    /// 统一分流入口：global/none 短路，rule 走规则引擎（Go routeDecisionEx）。
    /// 返回 (动作, 是否命中广告过滤来源)。
    pub async fn route(&self, host: &str) -> (RuleAction, bool) {
        match self.cfg.routing_mode {
            RoutingMode::Global => return (RuleAction::Proxy, false),
            RoutingMode::None => return (RuleAction::Direct, false),
            RoutingMode::Rule => {}
        }
        let rt = self.router.read().await.clone();
        match rt {
            Some(rt) => rt.route_domain_ex(host, &self.resolver).await,
            None => (RuleAction::Proxy, false),
        }
    }
}
