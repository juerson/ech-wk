//! 分流规则引擎核心（移植 client-core `router.go` 引擎段）。
//!
//! 规则类型：DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX /
//! IP-CIDR / IP-CIDR6 / RULE-SET / FINAL
//! 动作：PROXY / DIRECT / REJECT；IP 规则可带 no-resolve
//! 防泄漏：域名规则命中即定论（不解析）；仅当存在"无 no-resolve 的 IP 规则"
//! 时才为分流判定发起解析 —— 能不解析就不解析。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::dns::resolver::DnsResolver;
use crate::rules::provider::RuleProvider;
use crate::{log_rate_limited, log::DNS_FAIL_LIMITER};

// ---- 动作 ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Proxy,
    Direct,
    Reject,
}

impl RuleAction {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PROXY" => Some(RuleAction::Proxy),
            "DIRECT" => Some(RuleAction::Direct),
            "REJECT" | "BLOCK" | "DENY" => Some(RuleAction::Reject),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            RuleAction::Direct => "DIRECT",
            RuleAction::Reject => "REJECT",
            RuleAction::Proxy => "PROXY",
        }
    }
}

// ---- IP 区间索引 ----

/// IPv4 区间 [start, end]。
#[derive(Debug, Clone, Copy)]
pub struct IpRange {
    pub start: u32,
    pub end: u32,
}

/// IPv6 区间。
#[derive(Debug, Clone, Copy)]
pub struct IpRangeV6 {
    pub start: [u8; 16],
    pub end: [u8; 16],
}

fn compare_ipv6(a: &[u8; 16], b: &[u8; 16]) -> std::cmp::Ordering {
    a.cmp(b)
}

/// 一组同动作的 IP 段（来自一条 IP 规则或一个 RULE-SET）。
#[derive(Debug)]
pub struct IpSet {
    pub name: String,
    pub v4: Vec<IpRange>,
    pub v6: Vec<IpRangeV6>,
    pub action: RuleAction,
    pub no_resolve: bool,
}

impl IpSet {
    pub fn new(name: &str, action: RuleAction, no_resolve: bool) -> Self {
        Self {
            name: name.to_string(),
            v4: Vec::new(),
            v6: Vec::new(),
            action,
            no_resolve,
        }
    }

    pub fn add_cidr(&mut self, cidr: &str) -> anyhow::Result<()> {
        let (ip_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("无效的 CIDR: {}", cidr))?;
        let prefix: u32 = prefix_str.parse()?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| anyhow::anyhow!("无效的 CIDR: {}", cidr))?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let start = u32::from(v4) & mask;
                self.v4.push(IpRange {
                    start,
                    end: start | !mask,
                });
                Ok(())
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mut mask = [0u8; 16];
                for (i, b) in mask.iter_mut().enumerate() {
                    let take = prefix.saturating_sub(i as u32 * 8).min(8);
                    *b = match take {
                        0 => 0,
                        n => (0xFFu16 << (8 - n)) as u8,
                    };
                }
                let raw = u128::from(v6).to_be_bytes();
                let mut start = [0u8; 16];
                for i in 0..16 {
                    start[i] = raw[i] & mask[i];
                }
                let mut end = [0u8; 16];
                for i in 0..16 {
                    end[i] = start[i] | !mask[i];
                }
                self.v6.push(IpRangeV6 { start, end });
                Ok(())
            }
            _ => Err(anyhow::anyhow!("不支持的 CIDR: {}", cidr)),
        }
    }

    pub fn add_range(&mut self, start: IpAddr, end: IpAddr) -> anyhow::Result<()> {
        match (start, end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                let (start, end) = (u32::from(s), u32::from(e));
                let (start, end) = if start > end { (end, start) } else { (start, end) };
                self.v4.push(IpRange { start, end });
                Ok(())
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                let (s, e) = (u128::from(s).to_be_bytes(), u128::from(e).to_be_bytes());
                let (s, e) = if s > e { (e, s) } else { (s, e) };
                self.v6.push(IpRangeV6 { start: s, end: e });
                Ok(())
            }
            _ => Err(anyhow::anyhow!("IP 区间两端地址族不一致")),
        }
    }

    pub fn sort_ranges(&mut self) {
        self.v4.sort_by_key(|r| r.start);
        self.v6.sort_by(|a, b| compare_ipv6(&a.start, &b.start));
    }

    fn match_v4(&self, u: u32) -> bool {
        let mut lo = 0usize;
        let mut hi = self.v4.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let r = &self.v4[mid];
            if u < r.start {
                hi = mid;
            } else if u > r.end {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        false
    }

    fn match_v6(&self, arr: &[u8; 16]) -> bool {
        let mut lo = 0usize;
        let mut hi = self.v6.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let r = &self.v6[mid];
            if arr < &r.start {
                hi = mid;
                continue;
            }
            if arr > &r.end {
                lo = mid + 1;
                continue;
            }
            return true;
        }
        false
    }

    pub fn match_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.match_v4(u32::from(*v4)),
            IpAddr::V6(v6) => self.match_v6(&u128::from(*v6).to_be_bytes()),
        }
    }

    pub fn count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// 内置私有网段（优先于文件规则，始终 DIRECT）。
pub fn builtin_private_set() -> IpSet {
    let mut s = IpSet::new("builtin:private", RuleAction::Direct, true);
    for cidr in [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
        "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10",
    ] {
        let _ = s.add_cidr(cidr);
    }
    s.sort_ranges();
    s
}

/// 内置本地域名（始终 DIRECT）。
const LOCAL_EXACT: &[&str] = &["localhost"];
const LOCAL_SUFFIX: &[&str] = &["local", "lan", "internal", "localdomain", "home.arpa"];

pub fn is_local_domain(host: &str) -> bool {
    if LOCAL_EXACT.contains(&host) {
        return true;
    }
    for s in LOCAL_SUFFIX {
        if host == *s || host.ends_with(&format!(".{}", s)) {
            return true;
        }
    }
    false
}

// ---- 路由器 ----

struct KeywordRule {
    kw: String,
    action: RuleAction,
}

struct RegexRule {
    re: regex::Regex,
    action: RuleAction,
}

/// 一条 RULE-SET 规则对提供者的引用（携带该规则的动作）。
#[derive(Debug, Clone)]
pub struct ProviderRef {
    pub provider: String,
    pub action: RuleAction,
    pub no_resolve: bool,
}

/// 规则引擎（加载完成后不可变；热更新整体换 Arc）。
pub struct Router {
    pub exact: HashMap<String, RuleAction>,
    pub suffix: HashMap<String, RuleAction>,
    keywords: Vec<KeywordRule>,
    regexps: Vec<RegexRule>,
    ip_sets: Vec<IpSet>,
    pub default_act: RuleAction,
    /// 存在"无 no-resolve 的 IP 规则"，域名未命中时才需要解析
    pub needs_ip: bool,

    /// 广告过滤来源标记（仅用于日志区分 [广告过滤] / [拦截]）
    ad_exact: HashSet<String>,
    ad_suffix: HashSet<String>,

    pub provider_refs: Vec<ProviderRef>,
    /// 规则集提供者（热更新遍历用；build 完成后填充）
    pub providers: Vec<Arc<RuleProvider>>,
    pub source_path: String,
}

impl Router {
    pub fn new(source_path: &str) -> Self {
        Self {
            exact: HashMap::new(),
            suffix: HashMap::new(),
            keywords: Vec::new(),
            regexps: Vec::new(),
            ip_sets: Vec::new(),
            default_act: RuleAction::Proxy,
            needs_ip: false,
            ad_exact: HashSet::new(),
            ad_suffix: HashSet::new(),
            provider_refs: Vec::new(),
            providers: Vec::new(),
            source_path: source_path.to_string(),
        }
    }

    pub fn add_exact(&mut self, d: &str, a: RuleAction) {
        if !d.is_empty() {
            self.exact.entry(d.to_string()).or_insert(a);
        }
    }

    pub fn add_suffix(&mut self, d: &str, a: RuleAction) {
        if !d.is_empty() {
            self.suffix.entry(d.to_string()).or_insert(a);
        }
    }

    pub fn add_keyword(&mut self, kw: &str, a: RuleAction) {
        self.keywords.push(KeywordRule {
            kw: kw.to_string(),
            action: a,
        });
    }

    pub fn add_regex(&mut self, pattern: &str, a: RuleAction) -> anyhow::Result<()> {
        let re = regex::Regex::new(pattern)
            .map_err(|e| anyhow::anyhow!("正则无效: {}", e))?;
        self.regexps.push(RegexRule { re, action: a });
        Ok(())
    }

    pub fn add_ip_set(&mut self, set: IpSet) {
        self.ip_sets.push(set);
    }

    /// 加载完成后调用：内置私网置前、排序、计算 needsIP。
    pub fn finalize(&mut self) {
        let mut sets = vec![builtin_private_set()];
        sets.append(&mut self.ip_sets);
        for s in &mut sets {
            s.sort_ranges();
        }
        self.ip_sets = sets;
        self.needs_ip = self
            .ip_sets
            .iter()
            .any(|s| !s.no_resolve && s.count() > 0);
    }

    pub fn stats(&self) -> String {
        let n: usize = self.ip_sets.iter().map(|s| s.count()).sum();
        format!(
            "精确域名 {}, 后缀 {}, 关键字 {}, IP 段 {}, 默认动作 {}, 需解析判定 {}",
            self.exact.len(),
            self.suffix.len(),
            self.keywords.len(),
            n,
            self.default_act.as_str(),
            self.needs_ip
        )
    }

    /// 规则集提供者列表（热更新遍历用）。
    pub fn providers(&self) -> &[Arc<RuleProvider>] {
        &self.providers
    }

    /// finalize 前的原始 IP 规则集（测试用）。
    pub fn ip_sets_raw(&self) -> &[IpSet] {
        &self.ip_sets
    }

    // ---- 匹配 ----

    /// 分流判定主入口（Go routeDomainEx）。
    /// 返回 (动作, 是否命中广告过滤来源)。
    pub async fn route_domain_ex(&self, host: &str, res: &DnsResolver) -> (RuleAction, bool) {
        let host = crate::dns::normalize_host(host);
        if host.is_empty() {
            return (self.default_act, false);
        }

        let act = self.route_locked(&host, res).await;
        let ad = act == RuleAction::Reject && self.is_ad_blocked(&host);
        (act, ad)
    }

    async fn route_locked(&self, host: &str, res: &DnsResolver) -> RuleAction {
        // 1. IP 字面量：直接按 IP 规则判定，不解析
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self
                .match_ip(&ip)
                .map(|s| s.action)
                .unwrap_or(self.default_act);
        }

        // 2. 本地域名 → DIRECT
        if is_local_domain(host) {
            return RuleAction::Direct;
        }

        // 3. 域名预匹配：命中且与默认动作不同 → 定论（不解析）
        let hit = self.match_domain_rules(host);
        if let Some(hit) = hit {
            if hit != self.default_act {
                return hit;
            }
        }

        // 4. 无需 IP 判定的规则 → 默认动作（绝不为此发起解析）
        if !self.needs_ip {
            return self.default_act;
        }

        // 5. 确需 IP 判定 → 解析（按域名结论选上游组）后逐 IP 匹配
        let group = if hit == Some(RuleAction::Direct) {
            crate::dns::resolver::GROUP_DIRECT
        } else {
            crate::dns::resolver::GROUP_CLASSIFY
        };
        match res.resolve_for(host, group).await {
            Ok(ips) => {
                for ip in &ips {
                    if let Some(s) = self.match_ip(ip) {
                        return s.action;
                    }
                }
                self.default_act
            }
            Err(e) => {
                log_rate_limited!(
                    crate::log::Level::Warn,
                    DNS_FAIL_LIMITER,
                    "classify-dns",
                    Duration::from_secs(30),
                    "分流",
                    "{} 解析失败,按默认动作 {}(fail-closed,不回退系统 DNS): {}",
                    host,
                    self.default_act.as_str(),
                    e
                );
                self.default_act
            }
        }
    }

    /// 后缀匹配：按标签从右往左逐级尝试（等价逆序 trie）。
    fn match_domain_rules(&self, host: &str) -> Option<RuleAction> {
        if let Some(a) = self.exact.get(host) {
            return Some(*a);
        }
        let labels: Vec<&str> = host.split('.').collect();
        for i in 1..labels.len() {
            let joined = labels[i..].join(".");
            if let Some(a) = self.suffix.get(&joined) {
                return Some(*a);
            }
        }
        for k in &self.keywords {
            if host.contains(&k.kw) {
                return Some(k.action);
            }
        }
        for r in &self.regexps {
            if r.re.is_match(host) {
                return Some(r.action);
            }
        }
        None
    }

    fn match_ip(&self, ip: &IpAddr) -> Option<&IpSet> {
        self.ip_sets.iter().find(|s| s.match_ip(ip))
    }

    // ---- 广告过滤标记 ----

    /// 记录广告过滤域名（仅用于日志区分，不影响分流结果）。
    pub fn mark_ad_entries(&mut self, data: &str) {
        for line in data.lines() {
            let mut line = line.trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("payload:") {
                continue;
            }
            line = line.trim_start_matches('-').trim();
            let line = line.trim_matches(|c| c == '"' || c == '\'');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tok = line.split_whitespace().next().unwrap_or_default();
            if let Some(d) = tok.strip_prefix("+.") {
                let d = d.to_ascii_lowercase();
                if looks_like_domain(&d) {
                    self.ad_exact.insert(d.clone());
                    self.ad_suffix.insert(d);
                }
            } else if let Some(d) = tok.strip_prefix("*.") {
                let d = d.to_ascii_lowercase();
                if looks_like_domain(&d) {
                    self.ad_suffix.insert(d);
                }
            } else if looks_like_domain(tok) {
                let d = tok.trim_end_matches('.').to_ascii_lowercase();
                if d.parse::<IpAddr>().is_err() {
                    self.ad_exact.insert(d);
                }
            }
        }
    }

    pub fn is_ad_blocked(&self, host: &str) -> bool {
        if self.ad_exact.contains(host) {
            return true;
        }
        let labels: Vec<&str> = host.split('.').collect();
        for i in 1..labels.len() {
            if self.ad_suffix.contains(&labels[i..].join(".")) {
                return true;
            }
        }
        false
    }
}

pub(crate) fn looks_like_domain(s: &str) -> bool {
    if s.is_empty() || s.contains(['/', '\\', '@', ':', '$', '?']) {
        return false;
    }
    s.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'
    })
}
