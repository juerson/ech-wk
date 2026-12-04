//! `-ip` 优选池解析（移植 ech-workers.go 的 ipPool 段）。
//!
//! 字面 IP / CIDR 段直接参与候选；域名条目在每次拨号时经加密 DoH 解析
//! （兼容旧版 `-ip` 传域名的用法）。候选按「字面 IP → 域名解析 → 各 CIDR
//! 轮询随机补齐」生成，上限 limit。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::resolver::DnsResolver;
use crate::log_warn;

pub struct IpPool {
    literals: Vec<IpAddr>,
    hosts: Vec<String>,
    cidrs: Vec<Cidr>,
}

struct Cidr {
    /// IPv4: (网络地址, 掩码)；IPv6: (网络地址 16 字节, 掩码 16 字节)
    v4: Option<(u32, u32)>,
    v6: Option<([u8; 16], [u8; 16])>,
}

impl IpPool {
    /// 解析 `-ip` 参数串（逗号分隔）。
    pub fn parse(spec: &str) -> Self {
        let mut p = IpPool {
            literals: Vec::new(),
            hosts: Vec::new(),
            cidrs: Vec::new(),
        };
        for s in spec.split(',') {
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            if s.contains('/') {
                match parse_cidr(s) {
                    Some(c) => p.cidrs.push(c),
                    None => log_warn!("连接", "无效的 CIDR 段: {}", s),
                }
                continue;
            }
            if let Ok(ip) = s.parse::<IpAddr>() {
                p.literals.push(ip);
                continue;
            }
            match valid_host_entry(s) {
                Some(h) => p.hosts.push(h),
                None => log_warn!("连接", "无效的 IP/域名: {}", s),
            }
        }
        p
    }

    pub fn is_empty(&self) -> bool {
        self.literals.is_empty() && self.hosts.is_empty() && self.cidrs.is_empty()
    }

    /// `-ip` 中的域名条目解析：优先加密 DoH（不经系统 DNS），失败回退系统 DNS 并提示。
    async fn resolve_host_ips(&self, resolver: Option<&DnsResolver>, limit: usize) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for h in &self.hosts {
            if out.len() >= limit {
                break;
            }
            let mut ips: Vec<IpAddr> = Vec::new();
            if let Some(r) = resolver {
                match r.resolve_for(h, super::resolver::GROUP_DIRECT).await {
                    Ok(v) => ips = v,
                    Err(e) => log_warn!(
                        "DNS",
                        "-ip 域名 {} 经加密 DoH 解析失败: {}",
                        h,
                        e
                    ),
                }
            }
            if ips.is_empty() {
                if let Ok(addrs) = tokio::net::lookup_host((h.as_str(), 0)).await {
                    let v: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                    if !v.is_empty() {
                        log_warn!(
                            "DNS",
                            "-ip 域名 {} 回退系统 DNS 解析(一次性;建议配置字面 IP 的 -direct-dns)",
                            h
                        );
                        ips = v;
                    }
                }
            }
            for ip in ips {
                append_unique(&mut out, ip);
            }
        }
        out
    }

    /// 生成候选列表：字面 IP → 域名解析结果 → 各 CIDR 轮询随机补齐（上限 limit）。
    pub async fn candidates(&self, limit: usize, resolver: Option<&DnsResolver>) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::with_capacity(limit);
        for ip in &self.literals {
            if out.len() >= limit {
                break;
            }
            append_unique(&mut out, *ip);
        }
        if out.len() < limit && !self.hosts.is_empty() {
            for ip in self.resolve_host_ips(resolver, limit - out.len()).await {
                if out.len() >= limit {
                    break;
                }
                append_unique(&mut out, ip);
            }
        }
        let mut rng = crate::net::Rng::new();
        while out.len() < limit {
            let before = out.len();
            for c in &self.cidrs {
                if out.len() >= limit {
                    break;
                }
                if let Some(ip) = random_ip_from_cidr(c, &mut rng) {
                    append_unique(&mut out, ip);
                }
            }
            if out.len() == before {
                break; // 所有 CIDR 都无法生成，防死循环
            }
        }
        out
    }
}

fn append_unique(dst: &mut Vec<IpAddr>, ip: IpAddr) {
    if !dst.contains(&ip) {
        dst.push(ip);
    }
}

/// 校验 `-ip` 中的域名条目（去空格/尾点；必须是含点的合法主机名，不带端口）。
fn valid_host_entry(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || s.contains([' ', '\t', '/', '\\', '?', '#', '@', '[', ']', ':'])
    {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return None;
        }
    }
    Some(s.to_string())
}

fn parse_cidr(s: &str) -> Option<Cidr> {
    let (ip_str, mask_str) = s.split_once('/')?;
    let prefix: u32 = mask_str.parse().ok()?;
    let ip: IpAddr = ip_str.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            let net = u32::from(v4) & mask;
            Some(Cidr {
                v4: Some((net, mask)),
                v6: None,
            })
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mut mask = [0u8; 16];
            for (i, b) in mask.iter_mut().enumerate() {
                let take = prefix.saturating_sub(i as u32 * 8).min(8);
                *b = match take {
                    0 => 0,
                    n => (0xFFu16 << (8 - n)) as u8,
                };
            }
            let mut net = [0u8; 16];
            let raw = u128::from(v6).to_be_bytes();
            for i in 0..16 {
                net[i] = raw[i] & mask[i];
            }
            Some(Cidr {
                v4: None,
                v6: Some((net, mask)),
            })
        }
    }
}

/// 在 CIDR 网段内随机取一个主机 IP（排除网络/广播地址，IPv4）。
fn random_ip_from_cidr(c: &Cidr, rng: &mut crate::net::Rng) -> Option<IpAddr> {
    if let Some((start, mask)) = c.v4 {
        let end = start | !mask;
        let (lo, hi) = if end - start > 2 {
            (start + 1, end - 1)
        } else {
            (start, end)
        };
        let u = lo + rng.below((hi - lo + 1) as u64) as u32;
        return Some(IpAddr::V4(Ipv4Addr::from(u)));
    }
    if let Some((net, mask)) = &c.v6 {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = (net[i] & mask[i]) | (rng.next_u64() as u8 & !mask[i]);
        }
        return Some(IpAddr::V6(Ipv6Addr::from(out)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mixed_pool() {
        let p = IpPool::parse("104.18.13.155, 104.18.12.0/24, www.visa.com, bad entry!, 2001:db8::/32");
        assert_eq!(p.literals.len(), 1);
        assert_eq!(p.hosts, vec!["www.visa.com"]);
        assert_eq!(p.cidrs.len(), 2);
    }

    #[test]
    fn cidr_random_stays_in_range() {
        let c = parse_cidr("104.18.12.0/24").unwrap();
        let mut rng = crate::net::Rng::new();
        for _ in 0..1000 {
            match random_ip_from_cidr(&c, &mut rng).unwrap() {
                IpAddr::V4(v4) => {
                    let u = u32::from(v4);
                    let start = u32::from(Ipv4Addr::new(104, 18, 12, 0));
                    let end = u32::from(Ipv4Addr::new(104, 18, 12, 255));
                    assert!(u >= start && u <= end);
                }
                _ => panic!("应为 IPv4"),
            }
        }
    }

    #[test]
    fn cidr_v6_prefix() {
        let c = parse_cidr("2001:db8::/32").unwrap();
        let mut rng = crate::net::Rng::new();
        for _ in 0..100 {
            match random_ip_from_cidr(&c, &mut rng).unwrap() {
                IpAddr::V6(v6) => {
                    let u = u128::from(v6);
                    let net = u128::from(Ipv6Addr::from([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
                    let mask = (u128::MAX) << (128 - 32);
                    assert_eq!(u & mask, net & mask);
                }
                _ => panic!("应为 IPv6"),
            }
        }
    }

    #[test]
    fn host_entry_validation() {
        assert!(valid_host_entry("www.visa.com").is_some());
        assert!(valid_host_entry("example.com.").is_some());
        assert!(valid_host_entry("localhost").is_none());
        assert!(valid_host_entry("a:b").is_none());
        assert!(valid_host_entry("").is_none());
    }
}
