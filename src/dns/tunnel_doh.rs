//! 隧道 DoH：经 Worker 隧道的 DoH 客户端（对应 Go tunneledDoh）。
//!
//! ```text
//! WS 连 Worker → CONNECT:<dnsHost>:<port>| → Worker 在代理出口拨号
//!   → 隧道内 TLS → DoH GET
//! ```
//!
//! DNS 查询的解析位置 = 代理出口，与代理流量一致，绝不落到本地/国内 DNS。
//! 注意：端点不能是 Cloudflare 自家 IP（Workers connect() 禁止回连 CF），
//! 默认 dns.google。
//!
//! 连接保活策略（对应 Go）：Go 版可在隧道内注 WS ping 保温；
//! rs 版 TLS 包裹后无法注入 WS ping 控制帧，做不到真保温，改为空闲阈值
//! 主动丢弃：Worker 部署 90s、DO 部署 45s（空闲会话按 wall-clock 耗 DO 时长），
//! 下次查询透明重拨。

use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;

use crate::config::consts;
use crate::ctx::Ctx;
use crate::dns::doh::DohExchanger;
use crate::dns::DohSpec;
use crate::log_debug;
use crate::net::httpclient::get_over_stream;
use crate::tunnel::transport;


struct TunneledConn {
    stream: tokio_rustls::client::TlsStream<transport::WsNetConn>,
    last_used: Instant,
}

pub struct TunneledDoh {
    spec: DohSpec,
    ctx: Weak<Ctx>,
    conn: Mutex<Option<TunneledConn>>,
}

impl TunneledDoh {
    /// ctx 两阶段构建：TunneledDoh 持 Weak 引用回拨（避免 Arc 环）。
    pub fn new(spec: DohSpec, ctx: &Arc<Ctx>) -> Arc<Self> {
        Arc::new(Self {
            spec,
            ctx: Arc::downgrade(ctx),
            conn: Mutex::new(None),
        })
    }

    fn idle_threshold() -> Duration {
        if crate::tunnel::servermode::get_server_mode() == crate::tunnel::servermode::ServerMode::Do
        {
            consts::TUNNEL_DOH_IDLE_CLOSE_DO
        } else {
            consts::TUNNEL_DOH_IDLE_KEEP
        }
    }

    /// WS 隧道 → CONNECT → 隧道内 TLS。
    async fn dial(&self) -> Result<TunneledConn> {
        let ctx = self
            .ctx
            .upgrade()
            .ok_or_else(|| anyhow!("上下文已释放"))?;
        let ws = transport::dial_ws_with_retries(&ctx, 2).await?;
        let mut ws = ws;

        // CONNECT:<host>:<port>|（与 Go dialTunnelTLS 一致）
        ws.send(Message::Text(format!("CONNECT:{}:{}|", self.spec.host, self.spec.port).into()))
            .await
            .map_err(|e| anyhow!("隧道拨号失败: {}", e))?;

        match tokio::time::timeout(consts::TUNNEL_DOH_TIMEOUT, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) if t.as_str() == "CONNECTED" => {}
            Ok(Some(Ok(Message::Text(other)))) => {
                return Err(anyhow!("隧道 CONNECT 被拒绝: {}", other));
            }
            Ok(Some(Ok(other))) => {
                return Err(anyhow!("隧道 CONNECT 意外响应: {:?}", other));
            }
            Ok(Some(Err(e))) => return Err(anyhow!("隧道拨号失败: {}", e)),
            Ok(None) => return Err(anyhow!("隧道已关闭")),
            Err(_) => return Err(anyhow!("隧道 CONNECT 超时")),
        }

        // 隧道内 TLS（SNI = DoH 端点域名）；WS 流适配为 AsyncRead/AsyncWrite
        let conn = transport::WsNetConn::new(ws);
        let stream = crate::net::tls_upgrade(
            &self.spec.host,
            conn,
            consts::TUNNEL_DOH_TIMEOUT,
            None,
        )
        .await
        .map_err(|e| anyhow!("隧道内 TLS 握手失败: {}", e))?;
        Ok(TunneledConn {
            stream,
            last_used: Instant::now(),
        })
    }

    async fn path_query(&self) -> String {
        // spec.url 形如 https://host[:port]/dns-query → path(+query)
        let rest = self.spec.url.strip_prefix("https://").unwrap_or(&self.spec.url);
        match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/dns-query".to_string(),
        }
    }

    fn host_header(&self) -> String {
        if self.spec.port == 443 {
            self.spec.host.clone()
        } else {
            format!("{}:{}", self.spec.host, self.spec.port)
        }
    }

    async fn exchange_once(&self, wire_query: &[u8]) -> Result<Vec<u8>> {
        let mut guard = self.conn.lock().await;

        for attempt in 0..2 {
            // 取出缓存连接；空闲超阈值则丢弃重拨
            let mut conn = guard.take();
            if let Some(c) = &conn {
                if c.last_used.elapsed() > Self::idle_threshold() {
                    conn = None;
                }
            }
            let mut conn = match conn {
                Some(c) => c,
                None => self.dial().await?,
            };

            // RFC 8484 GET ?dns=<base64url>
            let path_query = format!(
                "{}?dns={}",
                self.path_query().await,
                crate::net::base64url_encode(wire_query)
            );
            match get_over_stream(
                &mut conn.stream,
                &self.host_header(),
                &path_query,
                "application/dns-message",
                consts::DOH_BODY_LIMIT,
                consts::TUNNEL_DOH_TIMEOUT,
            )
            .await
            {
                Ok(resp) => {
                    *guard = Some(TunneledConn {
                        stream: conn.stream,
                        last_used: Instant::now(),
                    });
                    return Ok(resp.body);
                }
                Err(e) => {
                    // 缓存连接可能已死：重拨一次
                    log_debug!("DNS", "隧道 DoH 请求失败({}/2): {}", attempt + 1, e);
                }
            }
        }
        Err(anyhow!("隧道 DoH 请求失败"))
    }
}

impl DohExchanger for TunneledDoh {
    fn exchange<'a>(
        &'a self,
        wire_query: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move { Self::exchange_once(self, wire_query).await })
    }

    fn describe(&self) -> String {
        format!("tunnel://{}", self.spec.url)
    }
}

/// main 装配时调用：把隧道 DoH 注册为解析器的 classify 上游。
pub async fn register(ctx: &Arc<Ctx>, tunnel_doh: Arc<TunneledDoh>) {
    *ctx.tunnel_doh.lock().await = Some(Arc::clone(&tunnel_doh));
    ctx.resolver.set_classify(tunnel_doh);
}
