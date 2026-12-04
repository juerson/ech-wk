//! 统一代理服务器（移植 Go runProxyServer / handleConnection）：
//! 监听本地端口，按首字节自动识别 SOCKS5 / HTTP 并分发。

pub mod direct;
pub mod http;
pub mod relay;
pub mod socks5;

use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::config::consts;
use crate::ctx::Ctx;
use crate::log_debug;
use crate::log_info;

/// 拆分 `host:port`（无端口返回 None；兼容 IPv6 方括号）。
pub fn split_target(target: &str) -> Option<(String, u16)> {
    if target.starts_with('[') {
        let end = target.find(']')?;
        let host = &target[..=end]; // 含方括号，保持原样
        let port = target[end + 1..].strip_prefix(':')?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (h, p) = target.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

/// 启动代理服务器（支持 SOCKS5 和 HTTP）。
pub async fn run_proxy_server(ctx: Arc<Ctx>) {
    let listener = match TcpListener::bind(&ctx.cfg.listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            crate::log_error!("代理", "监听失败: {}", e);
            std::process::exit(1);
        }
    };

    log_info!("代理", "服务器启动: {} (支持 SOCKS5 和 HTTP)", ctx.cfg.listen_addr);
    log_info!("代理", "后端服务器: {}", ctx.cfg.server_addr);
    if !ctx.cfg.server_ip.is_empty() {
        log_info!("代理", "使用优选 IP/域名: {}", ctx.cfg.server_ip);
    }

    loop {
        match listener.accept().await {
            Ok((conn, _addr)) => {
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(conn, ctx).await {
                        // handle_connection 内部已按需记录日志
                        let _ = e;
                    }
                });
            }
            Err(e) => {
                log_debug!("代理", "接受连接失败: {}", e);
            }
        }
    }
}

async fn handle_connection(mut conn: TcpStream, ctx: Arc<Ctx>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client_addr = conn
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();

    // 读取第一个字节判断协议（30s 探测超时；读取即消费，与 Go 一致：
    // SOCKS5 处理器不再重复读版本字节，HTTP 处理器经 PrefixReader 放回）
    let mut buf = [0u8; 1];
    match tokio::time::timeout(consts::PROTO_DETECT_TIMEOUT, conn.read_exact(&mut buf)).await {
        Ok(Ok(_)) => {}
        _ => return Ok(()),
    }
    let first_byte = buf[0];

    match first_byte {
        0x05 => socks5::handle_socks5(conn, client_addr, ctx).await?,
        b'C' | b'G' | b'P' | b'H' | b'D' | b'O' | b'T' => {
            http::handle_http(conn, client_addr, first_byte, ctx).await?
        }
        _ => {
            log_debug!("代理", "{} 未知协议: 0x{:02x}", client_addr, first_byte);
        }
    }
    Ok(())
}
