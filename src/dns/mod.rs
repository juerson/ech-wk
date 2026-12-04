//! DoH 客户端与 DNS 防泄漏解析器（移植 client-core `doh.go`）。
//!
//! 防泄漏设计：
//! - 所有解析走加密 DoH，绝不静默回退系统 DNS（fail-closed；除非显式
//!   `-fallback-system=true`，由用户自担）。
//! - 解析位置跟随出口：直连目标用 `-direct-dns`（国内 DoH，CDN 就近）；
//!   分类判定/UDP 中继走 `-classify-dns`，经 Worker 隧道在出口侧解析。
//! - 代理目标永不本地解析（域名原样进 CONNECT 帧，由 Worker 出口解析）。
//! - 缓存（真实 TTL 钳制 ≤300s）+ singleflight 合并并发同域查询。
//! - 禁区守卫：答案落入 198.18.0.0/15 视为污染并丢弃。
//! - 端点钉住：DoH 端点域名经引导解析一次后钉住 IP，系统 DNS 不再被触碰。

pub mod doh;
pub mod ip_pool;
pub mod message;
pub mod resolver;
pub mod tunnel_doh;

use std::time::Duration;

/// DoH 端点描述：URL + host（TLS SNI/证书校验用）+ 端口。
#[derive(Debug, Clone)]
pub struct DohSpec {
    pub url: String,
    pub host: String,
    pub port: u16,
}

impl DohSpec {
    /// 解析 DoH URL（缺 scheme 自动补 https；缺端口默认 443）。
    pub fn parse(raw: &str) -> DohSpec {
        let normalized = normalize_doh_url(raw);
        // https://host[:port]/path
        let rest = normalized.strip_prefix("https://").unwrap_or(&normalized);
        let hostport = rest.split(['/', '?']).next().unwrap_or(rest);
        let (host, port) = match hostport.rfind(':') {
            Some(i) => (
                &hostport[..i],
                hostport[i + 1..].parse::<u16>().unwrap_or(443),
            ),
            None => (hostport, 443),
        };
        let host = host.to_string();
        DohSpec {
            url: normalized,
            host,
            port,
        }
    }
}

/// 归一化 DoH URL：无 scheme 时补 https://。
pub fn normalize_doh_url(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return "https://223.5.5.5/dns-query".to_string();
    }
    if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{}", s)
    }
}

/// 统一小写、去尾部点、去 IPv6 zone、去方括号（Go normalizeHost）。
pub fn normalize_host(host: &str) -> String {
    let mut h = host.trim().to_ascii_lowercase();
    if h.ends_with('.') {
        h.truncate(h.len() - 1);
    }
    if let Some(i) = h.find('%') {
        if i > 0 {
            h.truncate(i);
        }
    }
    if h.starts_with('[') && h.ends_with(']') {
        h = h[1..h.len() - 1].to_string();
    }
    h
}

pub(crate) fn clamp_cache_ttl(ttl: Duration) -> Duration {
    if ttl < crate::config::consts::DNS_CACHE_TTL_MIN {
        crate::config::consts::DNS_CACHE_TTL_MIN
    } else if ttl > crate::config::consts::DNS_CACHE_TTL_CAP {
        crate::config::consts::DNS_CACHE_TTL_CAP
    } else {
        ttl
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_spec_parse() {
        let s = DohSpec::parse("https://223.5.5.5/dns-query");
        assert_eq!(s.host, "223.5.5.5");
        assert_eq!(s.port, 443);
        let s = DohSpec::parse("223.5.5.5/dns-query");
        assert_eq!(s.url, "https://223.5.5.5/dns-query");
        let s = DohSpec::parse("https://dns.google:853/dns-query");
        assert_eq!(s.port, 853);
    }

    #[test]
    fn host_normalize() {
        assert_eq!(normalize_host("Example.COM."), "example.com");
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("fe80::1%eth0"), "fe80::1");
    }
}
