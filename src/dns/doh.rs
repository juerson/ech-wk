//! 直连 DoH 客户端（RFC 8484 GET，端点 IP 钉住）。
//!
//! 对应 Go 版 `dohClient`：共享 HTTP 客户端（keep-alive），端点 IP 经
//! 引导解析钉住（字面 IP 直用），避免每次查询触碰系统 DNS。


use anyhow::{anyhow, Result};

use super::message;
use super::DohSpec;
use crate::config::consts;
use crate::net::httpclient::{GetRequest, HttpClient};

pub struct DohClient {
    pub spec: DohSpec,
    http: HttpClient,
}

impl DohClient {
    pub fn new(spec: DohSpec) -> Self {
        Self {
            spec,
            http: HttpClient::new(),
        }
    }

    /// 发送 wire 查询（GET ?dns=），返回原始响应报文。
    /// 返回 boxed future：exchange → resolve_pinned_ip → resolve_host_a →
    /// exchange 存在类型级递归，必须在此断开（Go 运行时天然支持）。
    pub fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let addr = super::resolver::resolve_pinned_ip(
                &self.spec.host,
                self.spec.port,
                Some(&self.spec.host),
            )
            .await
            .map_err(|e| anyhow!("DoH 端点 {} 解析失败: {}", self.spec.host, e))?;

            let url = format!(
                "{}?dns={}",
                self.spec.url,
                message::query_to_base64(wire_query)
            );
            let resp = self
                .http
                .get(&GetRequest {
                    url,
                    accept: "application/dns-message".to_string(),
                    pinned: Some(addr),
                    timeout: consts::DOH_TIMEOUT,
                    max_body: consts::DOH_BODY_LIMIT,
                })
                .await?;
            Ok(resp.body)
        })
    }
}

impl std::fmt::Debug for DohClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DohClient({})", self.spec.url)
    }
}

/// DoH 上游统一接口（直连客户端 / 隧道客户端，对应 Go dohExchanger）。
pub trait DohExchanger: Send + Sync {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>>;
    fn describe(&self) -> String;
}

impl DohExchanger for DohClient {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        DohClient::exchange(self, wire_query)
    }
    fn describe(&self) -> String {
        self.spec.url.clone()
    }
}

/// 解析 host 的 A 记录（bootstrap 用）。
pub async fn resolve_host_a(client: &DohClient, host: &str) -> Result<Vec<std::net::IpAddr>> {
    let wire = message::build_query(host, hickory_proto::rr::RecordType::A)?;
    let resp = client.exchange(&wire).await?;
    Ok(message::parse_ip_answer(&resp, hickory_proto::rr::RecordType::A)?.ips)
}

/// 查询域名的 HTTPS RR 并提取 ECH 参数（ECH 管理器用）。
pub async fn query_ech_config(client: &DohClient, domain: &str) -> Result<(Vec<u8>, std::time::Duration)> {
    let wire = message::build_query(domain, hickory_proto::rr::RecordType::HTTPS)?;
    let resp = client.exchange(&wire).await?;
    let ans = message::parse_ech_answer(&resp)?;
    Ok((ans.ech, ans.ttl))
}

/// 用指定 DoH 上游解析 wire 查询并返回 IP 列表（resolver 内部用）。
pub async fn exchange_ips(
    client: &dyn DohExchanger,
    host: &str,
    qtype: hickory_proto::rr::RecordType,
) -> Result<(Vec<std::net::IpAddr>, std::time::Duration)> {
    let wire = message::build_query(host, qtype)?;
    let resp = client.exchange(&wire).await?;
    let ans = message::parse_ip_answer(&resp, qtype)?;
    Ok((ans.ips, ans.ttl))
}
