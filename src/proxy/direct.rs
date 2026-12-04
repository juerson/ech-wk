//! 直连处理（移植 Go handleDirectConnection）：规则判定 DIRECT 的目标，
//! 只经加密 DoH 解析（fail-closed，绝不回退系统 DNS），多 IP 并行竞速拨号。

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::ctx::Ctx;
use crate::dns::resolver::GROUP_DIRECT;
use crate::{log_debug, log_rate_limited, log::DNS_FAIL_LIMITER, log::Level};

use super::relay::{relay_bidirectional, send_error_response, send_success_response, ProxyMode};

pub async fn handle_direct_connection<S>(
    mut conn: S,
    target: &str,
    client_addr: &str,
    mode: ProxyMode,
    first_frame: &str,
    ctx: &Ctx,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 解析目标地址（无端口时按模式补默认端口）
    let (host, port) = match super::split_target(target) {
        Some((h, p)) => (h, p),
        None => {
            let default_port = if matches!(mode, ProxyMode::HttpConnect | ProxyMode::HttpProxy) {
                443
            } else {
                80
            };
            (target.to_string(), default_port)
        }
    };
    let target = format!("{}:{}", host, port);

    // fail-closed：目标只经加密 DoH 解析
    let ips: Vec<IpAddr> = match ctx.resolver.resolve_for(&host, GROUP_DIRECT).await {
        Ok(v) if !v.is_empty() => v,
        Ok(_) => {
            send_error_response(&mut conn, mode).await;
            log_rate_limited!(
                Level::Warn,
                DNS_FAIL_LIMITER,
                "direct-dns",
                Duration::from_secs(30),
                "直连",
                "{} 解析失败(拒绝连接): {}: 解析结果为空",
                client_addr,
                host
            );
            return Err(anyhow!("直连 {} 解析失败: 解析结果为空", host));
        }
        Err(e) => {
            send_error_response(&mut conn, mode).await;
            log_rate_limited!(
                Level::Warn,
                DNS_FAIL_LIMITER,
                "direct-dns",
                Duration::from_secs(30),
                "直连",
                "{} 解析失败(拒绝连接): {}: {}",
                client_addr,
                host,
                e
            );
            return Err(e);
        }
    };

    // 多 IP 并行竞速拨号
    let target_conn = match dial_ip_racing(ips, port).await {
        Ok(c) => c,
        Err(e) => {
            send_error_response(&mut conn, mode).await;
            return Err(anyhow!("直连失败: {}", e));
        }
    };

    send_success_response(&mut conn, mode).await?;
    log_debug!("直连", "{} -> {}", client_addr, target);

    // 预设的第一帧（HTTP 普通代理的重建请求头）
    let mut target_conn = target_conn;
    if !first_frame.is_empty() && target_conn.write_all(first_frame.as_bytes()).await.is_err() {
        return Err(anyhow!("发送第一帧数据失败"));
    }

    relay_bidirectional(conn, target_conn).await;
    Ok(())
}

/// 并行竞速拨号：首个成功立即返回并中断其余候选（Go dialIPRacing）。
pub async fn dial_ip_racing(ips: Vec<IpAddr>, port: u16) -> Result<TcpStream> {
    if ips.is_empty() {
        return Err(anyhow!("无可拨号 IP"));
    }
    let mut set: JoinSet<Result<TcpStream, anyhow::Error>> = JoinSet::new();
    for ip in ips {
        set.spawn(async move {
            match tokio::time::timeout(
                Duration::from_secs(10),
                TcpStream::connect(std::net::SocketAddr::new(ip, port)),
            )
            .await
            {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) => Err(anyhow!("{}", e)),
                Err(_) => Err(anyhow!("连接超时")),
            }
        });
    }

    let mut first_err: Option<anyhow::Error> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(conn)) => {
                set.abort_all();
                let _ = conn.set_nodelay(true);
                return Ok(conn);
            }
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {}
        }
    }
    Err(first_err.unwrap_or_else(|| anyhow!("直连失败,已达最大重试次数")))
}
