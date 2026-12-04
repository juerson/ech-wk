//! SOCKS5 处理（移植 Go handleSOCKS5 / handleUDPAssociate / handleUDPRelay）。
//! 无需认证；CONNECT 走隧道/直连分流；UDP ASSOCIATE 中继 DNS 查询
//! （经 Worker 隧道 DoH 在出口侧解析，防泄漏）。

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::ctx::Ctx;
use crate::dns::doh::DohExchanger;
use crate::log_debug;
use crate::tunnel::pipeline::handle_tunnel;

use super::relay::{is_normal_close_error, ProxyMode};

pub async fn handle_socks5(mut conn: TcpStream, client_addr: String, ctx: Arc<Ctx>) -> Result<()> {
    // 读取认证方法数量
    let mut nmethods_buf = [0u8; 1];
    if conn.read_exact(&mut nmethods_buf).await.is_err() {
        return Ok(());
    }
    let nmethods = nmethods_buf[0] as usize;
    let mut methods = vec![0u8; nmethods];
    if conn.read_exact(&mut methods).await.is_err() {
        return Ok(());
    }

    // 响应无需认证
    if conn.write_all(super::relay::SOCKS5_AUTH_OK).await.is_err() {
        return Ok(());
    }

    // 读取请求
    let mut req = [0u8; 4];
    if conn.read_exact(&mut req).await.is_err() {
        return Ok(());
    }
    if req[0] != 5 {
        return Ok(());
    }
    let command = req[1];
    let atyp = req[3];

    let host: String = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            if conn.read_exact(&mut b).await.is_err() {
                return Ok(());
            }
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            if conn.read_exact(&mut len_buf).await.is_err() {
                return Ok(());
            }
            let mut d = vec![0u8; len_buf[0] as usize];
            if conn.read_exact(&mut d).await.is_err() {
                return Ok(());
            }
            String::from_utf8_lossy(&d).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            if conn.read_exact(&mut b).await.is_err() {
                return Ok(());
            }
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = conn
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    if conn.read_exact(&mut port_buf).await.is_err() {
        return Ok(());
    }
    let port = u16::from_be_bytes(port_buf);

    match command {
        0x01 => {
            // CONNECT
            let target = if atyp == 0x04 {
                format!("[{}]:{}", host, port)
            } else {
                format!("{}:{}", host, port)
            };
            log_debug!("SOCKS5", "{} -> {}", client_addr, target);
            if let Err(e) = handle_tunnel(conn, &target, &client_addr, ProxyMode::Socks5, "", &ctx).await {
                if !is_normal_close_error(&e.to_string()) {
                    log_debug!("SOCKS5", "{} 代理失败: {}", client_addr, e);
                }
            }
        }
        0x03 => {
            // UDP ASSOCIATE
            if let Err(e) = handle_udp_associate(conn, &client_addr, &ctx).await {
                log_debug!("UDP", "{} UDP ASSOCIATE 失败: {}", client_addr, e);
            }
        }
        _ => {
            let _ = conn
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await;
        }
    }
    Ok(())
}

/// UDP ASSOCIATE：SOCKS5 语义，UDP 关联随控制连接存活。
async fn handle_udp_associate(
    mut tcp_conn: TcpStream,
    client_addr: &str,
    ctx: &Arc<Ctx>,
) -> Result<()> {
    let udp_conn = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log_debug!("UDP", "{} 监听失败: {}", client_addr, e);
            let _ = tcp_conn
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await;
            return Ok(());
        }
    };
    let port = udp_conn.local_addr()?.port();
    log_debug!("UDP", "{} UDP ASSOCIATE 监听端口: {}", client_addr, port);

    // 发送成功响应
    let mut response = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
    response.extend_from_slice(&port.to_be_bytes());
    if tcp_conn.write_all(&response).await.is_err() {
        return Ok(());
    }

    // 启动 UDP 处理
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let relay_handle = tokio::spawn(handle_udp_relay(
        Arc::clone(&udp_conn),
        client_addr.to_string(),
        Arc::clone(ctx),
        stop_rx,
    ));

    // 保持 TCP 连接，直到客户端关闭（清除协议探测阶段的 30s deadline 语义：
    // 本实现没有整体 deadline，仅首字节读取超时，无此问题）
    let mut buf = [0u8; 1];
    let _ = tcp_conn.read(&mut buf).await;

    let _ = stop_tx.send(());
    let _ = relay_handle.await;
    log_debug!("UDP", "{} UDP ASSOCIATE 连接关闭", client_addr);
    Ok(())
}

async fn handle_udp_relay(
    udp_conn: Arc<UdpSocket>,
    client_addr: String,
    ctx: Arc<Ctx>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = &mut stop_rx => return,
            result = udp_conn.recv_from(&mut buf) => {
                match result {
                    Ok((n, addr)) => {
                        let data = &buf[..n];
                        if let Err(e) = handle_udp_packet(&udp_conn, data, addr, &client_addr, &ctx).await {
                            log_debug!("UDP", "{} 处理UDP包失败: {}", client_addr, e);
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

async fn handle_udp_packet(
    udp_conn: &UdpSocket,
    data: &[u8],
    client_addr: std::net::SocketAddr,
    client_addr_str: &str,
    ctx: &Arc<Ctx>,
) -> Result<()> {
    if data.len() < 10 {
        return Ok(());
    }
    // SOCKS5 UDP 请求: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA
    if data[2] != 0x00 {
        return Ok(()); // FRAG 必须为 0
    }
    let atyp = data[3];
    let (dst_host, dst_port, header_len) = match atyp {
        0x01 => {
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            (ip.to_string(), u16::from_be_bytes([data[8], data[9]]), 10)
        }
        0x03 => {
            let domain_len = data[4] as usize;
            if data.len() < 7 + domain_len {
                return Ok(());
            }
            let domain = String::from_utf8_lossy(&data[5..5 + domain_len]).to_string();
            (
                domain,
                u16::from_be_bytes([data[5 + domain_len], data[6 + domain_len]]),
                7 + domain_len,
            )
        }
        0x04 => {
            if data.len() < 22 {
                return Ok(());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[4..20]);
            (Ipv6Addr::from(b).to_string(), u16::from_be_bytes([data[20], data[21]]), 22)
        }
        _ => return Ok(()),
    };

    let udp_data = &data[header_len..];
    let target = format!("{}:{}", dst_host, dst_port);

    // 只中继 DNS 查询（端口 53），经 Worker 隧道 DoH 在出口侧解析（防泄漏）
    if dst_port == crate::config::consts::DEFAULT_DNS_PORT {
        log_debug!("UDP", "{} -> {} (DoH 查询)", client_addr_str, target);
        handle_dns_query(udp_conn, udp_data, &data[..header_len], client_addr, ctx).await;
    } else {
        log_debug!("UDP", "{} -> {} (暂不支持非 DNS UDP)", client_addr_str, target);
    }
    Ok(())
}

/// UDP DNS 中继：经 Worker 隧道 DoH 在出口侧解析（防泄漏）。
async fn handle_dns_query(
    udp_conn: &UdpSocket,
    dns_query: &[u8],
    socks5_header: &[u8],
    client_addr: std::net::SocketAddr,
    ctx: &Arc<Ctx>,
) {
    let Some(tunnel_doh) = ctx.tunnel_doh.lock().await.clone() else {
        log_debug!("UDP", "隧道 DoH 客户端未初始化");
        return;
    };
    match tunnel_doh.exchange(dns_query).await {
        Ok(dns_response) => {
            let mut response = Vec::with_capacity(socks5_header.len() + dns_response.len());
            response.extend_from_slice(socks5_header);
            response.extend_from_slice(&dns_response);
            if let Err(e) = udp_conn.send_to(&response, client_addr).await {
                log_debug!("UDP", "发送响应失败: {}", e);
            } else {
                log_debug!("UDP", "DoH 查询成功,响应 {} 字节", dns_response.len());
            }
        }
        Err(e) => {
            log_debug!("UDP", "DoH 查询失败: {}", e);
        }
    }
}
