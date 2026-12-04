//! 服务端类型探测（Worker / DO）（移植 ech-workers.go 探测段）。
//!
//! 仅根据地址做轻量 HTTP 探测（非 WS，不进 DO）：
//! - Worker：GET /ping → 200 application/json {"status":"ok"}；/ → "Hello World!"
//! - DO：    GET /ping → 200 text/plain "404 Not found!"；/ → "hello world!"
//!
//! 启发式判断：服务端改响应后可能失效，此时返回 unknown，调用方走保守模式。
//! 已知漂移实例：do-2/src/worker.js 部署 /ping → 426 "Expected WebSocket"、
//! / → "Hello world!"（与 Worker 部署文案仅大小写之差）→ 判 unknown（保守，无害）。

use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use anyhow::Result;

use crate::config::consts;
use crate::ech::EchProvider;
#[cfg(not(feature = "ech-boring"))]
use crate::ech::EchTlsConfig;
use crate::net::httpclient::{GetRequest, HttpClient};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    Unknown,
    Worker,
    Do,
}

static SERVER_MODE: AtomicU8 = AtomicU8::new(0);

impl ServerMode {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => ServerMode::Worker,
            2 => ServerMode::Do,
            _ => ServerMode::Unknown,
        }
    }
}

pub fn get_server_mode() -> ServerMode {
    ServerMode::from_u8(SERVER_MODE.load(Ordering::Relaxed))
}

pub fn set_server_mode(m: ServerMode) {
    SERVER_MODE.store(match m {
        ServerMode::Worker => 1,
        ServerMode::Do => 2,
        ServerMode::Unknown => 0,
    }, Ordering::Relaxed);
}

/// 解析 `-server-mode` / `ECH_SERVER_MODE`；auto 时交给调用方做探测。
pub fn resolve_flag(flag_val: &str) -> Option<ServerMode> {
    for v in [flag_val, &std::env::var("ECH_SERVER_MODE").unwrap_or_default()] {
        match v.trim().to_ascii_lowercase().as_str() {
            "worker" => return Some(ServerMode::Worker),
            "do" => return Some(ServerMode::Do),
            _ => {}
        }
    }
    None
}

/// 用轻量 HTTP GET 判断部署类型（探测不明确时 unknown）。
/// 候选 IP 最多取 2 个，每个先试 /ping 再试 /。
pub async fn probe(
    host: &str,
    port: u16,
    candidates: &[IpAddr],
    ech: Option<&Arc<EchProvider>>,
) -> ServerMode {
    for ip in candidates.iter().take(consts::PROBE_MAX_CANDIDATES) {
        let ip_str = ip.to_string();
        for path in ["/ping", "/"] {
            match probe_http_once(host, port, &ip_str, path, ech).await {
                Ok((status, ctype, body)) => {
                    let m = classify(status, &ctype, &body);
                    if m != ServerMode::Unknown {
                        return m;
                    }
                }
                Err(_) => break, // 该候选不可达，换下一个
            }
        }
    }
    ServerMode::Unknown
}

async fn probe_http_once(
    host: &str,
    port: u16,
    ip: &str,
    path: &str,
    ech: Option<&Arc<EchProvider>>,
) -> Result<(u16, String, String)> {
    // 探测连接优先走 ECH（与 Go 一致：echMgr.tlsConfigFor）
    let pinned = format!("{}:{}", ip, port)
        .parse()
        .map_err(|_| anyhow::anyhow!("无效探测地址"))?;
    let url = format!("https://{}:{}{}", host, port, path);

    // 探测 HTTP 走 rustls 栈：仅 rustls 后端的 ECH 配置可用于探测；
    // BoringSSL 后端（ech-boring）下探测直接普通 TLS（非 WS 轻量请求,不进 DO）
    let tls: Option<Arc<rustls::ClientConfig>> = match ech {
        Some(e) => match e.client_config().await {
            #[cfg(not(feature = "ech-boring"))]
            Ok((EchTlsConfig::Rustls(cfg), true)) => Some(cfg),
            _ => None,
        },
        None => None,
    };

    let client = match &tls {
        Some(cfg) => HttpClient::with_tls(cfg.clone()),
        None => HttpClient::new(),
    };
    let resp = client
        .get(&GetRequest {
            url,
            accept: "*/*".to_string(),
            pinned: Some(pinned),
            timeout: consts::PROBE_TIMEOUT,
            max_body: 512,
        })
        .await?;
    let ctype = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&resp.body).to_string();
    Ok((resp.status, ctype, body))
}

/// classifyProbe：按响应判定部署类型。
pub fn classify(status: u16, content_type: &str, body: &str) -> ServerMode {
    if body.contains("Durable Object") {
        return ServerMode::Do;
    }
    if status != 200 {
        return ServerMode::Unknown;
    }
    let b = body.trim();
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("application/json")
        && b.contains("\"status\"")
        && b.contains("\"ok\"")
    {
        return ServerMode::Worker;
    }
    if b.contains("Hello World!") {
        return ServerMode::Worker;
    }
    if b.contains("hello world!") {
        return ServerMode::Do;
    }
    // DO 的非 WS 路径统一返回 "404 Not found!"（HTTP 200）
    if b.contains("Not found") || b.contains("not found") {
        return ServerMode::Do;
    }
    ServerMode::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_worker_json() {
        assert_eq!(
            classify(200, "application/json", "{\"status\":\"ok\"}"),
            ServerMode::Worker
        );
    }

    #[test]
    fn classify_do_404_text() {
        assert_eq!(classify(200, "text/plain", "404 Not found!"), ServerMode::Do);
        assert_eq!(classify(200, "", "hello world!"), ServerMode::Do);
    }

    #[test]
    fn classify_worker_hello() {
        assert_eq!(classify(200, "text/html", "Hello World!"), ServerMode::Worker);
    }

    #[test]
    fn classify_durable_object_marker() {
        assert_eq!(classify(500, "", "Error: Durable Object xxx"), ServerMode::Do);
    }

    #[test]
    fn classify_unknown() {
        assert_eq!(classify(500, "", "internal error"), ServerMode::Unknown);
        assert_eq!(classify(403, "", ""), ServerMode::Unknown);
    }

    #[test]
    fn flag_resolution() {
        assert_eq!(resolve_flag("worker"), Some(ServerMode::Worker));
        assert_eq!(resolve_flag("DO"), Some(ServerMode::Do));
        assert_eq!(resolve_flag("auto"), None);
    }
}
