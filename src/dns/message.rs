//! DNS wire 报文构造与解析（hickory-proto 封装）。
//!
//! 提供：递归查询构造（A/AAAA/HTTPS）、A/AAAA 应答解析（min TTL）、
//! HTTPS RR 的 ech 参数提取（RFC 9460，ECH 配置获取用）、
//! DoH GET `?dns=` 的 base64url 编码。

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{anyhow, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, RecordType};

static TXID: AtomicU32 = AtomicU32::new(1);

/// 构造递归查询报文（wire bytes，RD=1 单 Question）。
pub fn build_query(name: &str, qtype: RecordType) -> Result<Vec<u8>> {
    // hickory 0.26:Message::new(id, type, op),头字段合并进 metadata
    let mut msg = Message::new(
        (TXID.fetch_add(1, Ordering::SeqCst) & 0xFFFF) as u16,
        MessageType::Query,
        OpCode::Query,
    );
    msg.metadata.recursion_desired = true;

    let mut query = Query::new();
    query.set_name(parse_name(name)?);
    query.set_query_type(qtype);
    msg.add_query(query);

    msg.to_vec().map_err(|e| anyhow!("构造 DNS 查询失败: {}", e))
}

fn parse_name(name: &str) -> Result<Name> {
    let cleaned = name.trim().trim_end_matches('.').to_lowercase();
    if cleaned.is_empty() {
        return Err(anyhow!("空域名"));
    }
    let n = Name::from_utf8(cleaned)
        .map_err(|e| anyhow!("非法域名 {:?}: {}", name, e))?;
    Ok(if n.is_fqdn() {
        n
    } else {
        n.append_domain(&Name::root()).expect("root append")
    })
}

/// A/AAAA 应答解析结果。
pub struct IpAnswer {
    pub ips: Vec<IpAddr>,
    /// 所提取记录的最小 TTL
    pub ttl: Duration,
}

/// 解析 A/AAAA 响应：rcode 非 0 报错；无地址记录返回空列表（NODATA）。
pub fn parse_ip_answer(wire: &[u8], qtype: RecordType) -> Result<IpAnswer> {
    let msg = Message::from_vec(wire).map_err(|e| anyhow!("解析 DNS 响应失败: {}", e))?;
    if msg.metadata.message_type != MessageType::Response {
        return Err(anyhow!("上游返回了非 Response 报文"));
    }
    let rcode = msg.metadata.response_code;
    if let hickory_proto::op::ResponseCode::NoError = rcode {
    } else {
        return Err(anyhow!("DNS rcode={}", rcode));
    }

    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for record in &msg.answers {
        if record.record_type() != qtype {
            continue;
        }
        let (ip, ttl) = match record.data {
            RData::A(A(ip)) => (IpAddr::V4(ip), record.ttl),
            RData::AAAA(AAAA(ip)) => (IpAddr::V6(ip), record.ttl),
            _ => continue,
        };
        ips.push(ip);
        min_ttl = min_ttl.min(ttl);
    }

    let ttl = if min_ttl == u32::MAX {
        Duration::from_secs(0)
    } else {
        Duration::from_secs(min_ttl as u64)
    };
    Ok(IpAnswer { ips, ttl })
}

/// HTTPS RR 的 ech 参数提取结果。
pub struct EchAnswer {
    /// ECHConfigList 原始字节（可直接交给 rustls）
    pub ech: Vec<u8>,
    pub ttl: Duration,
}

/// 解析 HTTPS RR 响应，提取 ech 参数（SvcParamKey=5）。
pub fn parse_ech_answer(wire: &[u8]) -> Result<EchAnswer> {
    let msg = Message::from_vec(wire).map_err(|e| anyhow!("解析 DNS 响应失败: {}", e))?;
    if !matches!(
        msg.metadata.response_code,
        hickory_proto::op::ResponseCode::NoError
    ) {
        return Err(anyhow!("DNS rcode={}", msg.metadata.response_code));
    }

    for record in &msg.answers {
        if let RData::HTTPS(https) = &record.data {
            for (key, value) in &https.svc_params {
                if *key != SvcParamKey::EchConfigList {
                    continue;
                }
                if let SvcParamValue::EchConfigList(list) = value {
                    if !list.0.is_empty() {
                        return Ok(EchAnswer {
                            ech: list.0.clone(),
                            ttl: Duration::from_secs(record.ttl as u64),
                        });
                    }
                }
            }
        }
    }
    Err(anyhow!("HTTPS 记录中未找到 ECH 参数"))
}

/// DoH GET 的 `?dns=` 参数（base64url 无填充 —— RFC 8484）。
pub fn query_to_base64(wire: &[u8]) -> String {
    crate::net::base64url_encode(wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn query_roundtrip() {
        let wire = build_query("Example.COM.", RecordType::A).unwrap();
        let msg = Message::from_vec(&wire).unwrap();
        assert_eq!(msg.queries.first().unwrap().query_type(), RecordType::A);
        assert!(msg.metadata.recursion_desired);
        assert_eq!(msg.metadata.message_type, MessageType::Query);
    }

    #[test]
    fn parse_a_response() {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        let mut q = Query::new();
        q.set_name(parse_name("a.com").unwrap());
        q.set_query_type(RecordType::A);
        msg.add_query(q.clone());
        msg.add_answer(hickory_proto::rr::Record::from_rdata(
            q.name().clone(),
            120,
            RData::A(A(Ipv4Addr::new(1, 1, 1, 1))),
        ));
        let wire = msg.to_vec().unwrap();

        let ans = parse_ip_answer(&wire, RecordType::A).unwrap();
        assert_eq!(ans.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        assert_eq!(ans.ttl, Duration::from_secs(120));
    }

    #[test]
    fn parse_nxdomain_is_error() {
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
        let wire = msg.to_vec().unwrap();
        assert!(parse_ip_answer(&wire, RecordType::A).is_err());
    }

    #[test]
    fn base64url_nopad() {
        let b = query_to_base64(&[0, 1, 254, 255]);
        assert!(!b.contains('+') && !b.contains('/') && !b.contains('='));
    }
}
