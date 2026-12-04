//! 通用隧道处理（移植 Go `handleTunnel`）。
//!
//! 流水线语义：
//! - **CONNECT 提前应答**：CONNECT 入队即回 200（省 1 个 RTT）；确立前收到的
//!   应用数据（TLS ClientHello 等）缓冲（≤64KB），CONNECTED 后立即冲刷；
//! - **透明重拨**：来自预建池的连接发送失败 / 未确立失败时，重拨一次并重放
//!   缓冲数据，应用无感；
//! - 控制帧（文本）：`CONNECTED` / `ERROR:<reason>` / `CLOSE`；
//!   数据帧（二进制）按 WS 顺序只在 CONNECTED 之后到达。

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::{Bytes, Message};

use crate::config::consts;
use crate::ctx::Ctx;
use crate::proxy::relay::{send_error_response, send_success_response, ProxyMode};
use crate::rules::engine::RuleAction;
use crate::{log_debug, log_info, log_rate_limited, log::REDIAL_LIMITER};

use super::quota;
use super::servermode::{self, ServerMode};
use super::transport;

pub type WsSink = futures_util::stream::SplitSink<transport::WsStream, Message>;
pub type WsSource = futures_util::stream::SplitStream<transport::WsStream>;

/// 隧道状态：CONNECT 提前应答阶段缓冲应用数据，CONNECTED 后转直通。
struct Pipe {
    sink: WsSink,
    est: bool,
    pending: Vec<u8>,
    closed: bool,
}

impl Pipe {
    /// 确立前入缓冲（超上限报错）；确立后直写。
    async fn send_client_data(&mut self, data: &[u8]) -> Result<()> {
        if self.closed {
            return Err(anyhow!("隧道已关闭"));
        }
        if !self.est {
            if self.pending.len() + data.len() > consts::TUNNEL_PENDING_CAP {
                return Err(anyhow!(
                    "CONNECT 确立前应用数据超过缓冲上限 {} 字节",
                    consts::TUNNEL_PENDING_CAP
                ));
            }
            self.pending.extend_from_slice(data);
            return Ok(());
        }
        self.sink
            .send(Message::Binary(Bytes::from(data.to_vec())))
            .await
            .map_err(|e| anyhow!("发送数据失败: {}", e))
    }

    /// 置为确立并冲刷缓冲数据（调用方持锁）。
    async fn mark_est(&mut self) -> Result<()> {
        self.est = true;
        let pending = std::mem::take(&mut self.pending);
        if pending.is_empty() {
            return Ok(());
        }
        self.sink
            .send(Message::Binary(Bytes::from(pending)))
            .await
            .map_err(|e| anyhow!("冲刷缓冲数据失败: {}", e))
    }
}

enum Event {
    /// CONNECT 确立结果（Err = 确立前失败，可触发重拨）
    Est(Result<(), String>),
    /// 隧道结束
    Done,
}

/// 隧道主入口：先分流判定（REJECT / DIRECT / PROXY），再建隧道。
/// 本地侧流泛型化（HTTP 前缀读取器 / 裸 TcpStream 均可用）。
pub async fn handle_tunnel<S>(
    conn: S,
    target: &str,
    client_addr: &str,
    mode: ProxyMode,
    first_frame: &str,
    ctx: &Ctx,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 分流判定：REJECT / DIRECT / PROXY（Go handleTunnel 开头）
    let target_host = host_part(target);
    let (action, is_ad) = ctx.route(target_host).await;
    match action {
        RuleAction::Reject => {
            if is_ad {
                crate::log::log_ad_blocked(target_host);
            } else {
                log_info!("拦截", "{} -> {}", client_addr, target);
            }
            let mut conn = conn;
            send_error_response(&mut conn, mode).await;
            return Err(anyhow!("目标被规则拒绝: {}", target_host));
        }
        RuleAction::Direct => {
            log_debug!("分流", "{} -> {} (直连)", client_addr, target);
            return crate::proxy::direct::handle_direct_connection(
                conn, target, client_addr, mode, first_frame, ctx,
            )
            .await;
        }
        RuleAction::Proxy => {
            log_debug!("分流", "{} -> {} (代理)", client_addr, target);
        }
    }

    // 取 WS（预建池优先；池空/未启用则现拨）
    let (sink, source, from_pool) = take_ws_for_tunnel(ctx).await?;
    run_tunnel(conn, target, client_addr, mode, first_frame, ctx, sink, source, from_pool).await
}

/// 从 `host:port` 提取 host 部分。
fn host_part(target: &str) -> &str {
    match target.rfind(':') {
        Some(i) => &target[..i],
        None => target,
    }
}

/// 取已握手连接：池优先（零握手延迟）；池空/未启用则现拨（Go takeWSForTunnel）。
pub async fn take_ws_for_tunnel(ctx: &Ctx) -> Result<(WsSink, WsSource, bool)> {
    if let Some(pool) = ctx.pool.lock().await.clone() {
        if let Some(pair) = pool.take().await {
            return Ok((pair.0, pair.1, true));
        }
    }
    let retries = if servermode::get_server_mode() == ServerMode::Worker {
        2
    } else {
        1
    };
    let ws = transport::dial_ws_with_retries(ctx, retries).await?;
    let (sink, source) = ws.split();
    Ok((sink, source, false))
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel<S>(
    conn: S,
    target: &str,
    client_addr: &str,
    mode: ProxyMode,
    first_frame: &str,
    ctx: &Ctx,
    sink: WsSink,
    mut source: WsSource,
    from_pool: bool,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (conn_read, mut conn_write) = tokio::io::split(conn);

    let pipe = Arc::new(Mutex::new(Pipe {
        sink,
        est: false,
        pending: Vec::new(),
        closed: false,
    }));

    // 保活（写操作持锁，与重拨换连接互斥）
    let ping_handle = spawn_ping(pipe.clone());

    let connect_msg = format!("CONNECT:{}|{}", target, first_frame);
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Event>();

    // 发送 CONNECT；失败且来自预建池时透明重拨一次（此时尚未应答应用，换连接无感）
    {
        let werr = pipe
            .lock()
            .await
            .sink
            .send(Message::Text(connect_msg.clone().into()))
            .await;
        if let Err(e) = werr {
            if from_pool {
                log_rate_limited!(
                    crate::log::Level::Info,
                    REDIAL_LIMITER,
                    "pool-stale",
                    Duration::from_secs(30),
                    "重拨",
                    "预建连接已失效,重新拨号: {}",
                    e
                );
                match transport::dial_ws_with_retries(ctx, 2).await {
                    Ok(nw) => {
                        let (ns, nsrc) = nw.split();
                        pipe.lock().await.sink = ns;
                        source = nsrc; // 旧 source 丢弃，统一在下方 spawn 当前 reader
                        let werr2 = pipe
                            .lock()
                            .await
                            .sink
                            .send(Message::Text(connect_msg.clone().into()))
                            .await;
                        if let Err(e2) = werr2 {
                            send_error_response(&mut conn_write, mode).await;
                            ping_handle.abort();
                            return Err(e2.into());
                        }
                    }
                    Err(derr) => {
                        send_error_response(&mut conn_write, mode).await;
                        ping_handle.abort();
                        return Err(derr);
                    }
                }
            } else {
                send_error_response(&mut conn_write, mode).await;
                ping_handle.abort();
                return Err(e.into());
            }
        }
    }

    // CONNECT 提前应答（流水线）：应用数据在确立前缓冲，CONNECTED 后发往 worker。
    send_success_response(&mut conn_write, mode).await?;

    // 应用数据出口：writer 任务独占本地写半边，重拨换 WS 不影响本地回写
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        while let Some(d) = data_rx.recv().await {
            if conn_write.write_all(&d).await.is_err() {
                break;
            }
        }
    });

    // 隧道 -> 应用：控制帧与数据帧；确立前失败触发重拨
    spawn_ws_reader(source, pipe.clone(), data_tx.clone(), ev_tx.clone(), client_addr.to_string());
    // 应用 -> 隧道：确立前缓冲，确立后直写
    spawn_app_reader(conn_read, pipe.clone(), ev_tx.clone());

    // 等待确立（最多一次透明重拨+重放）或隧道结束
    let mut established = false;
    let mut recovered = false;
    while !established {
        match ev_rx.recv().await {
            None | Some(Event::Done) => {
                ping_handle.abort();
                finish(&pipe).await;
                return Ok(());
            }
            Some(Event::Est(Ok(()))) => {
                established = true;
            }
            Some(Event::Est(Err(e))) => {
                if recovered {
                    ping_handle.abort();
                    finish(&pipe).await;
                    return Err(anyhow!("CONNECT 未确立(重拨后仍失败): {}", e));
                }
                recovered = true;
                log_rate_limited!(
                    crate::log::Level::Warn,
                    REDIAL_LIMITER,
                    "tunnel-redial",
                    Duration::from_secs(30),
                    "重拨",
                    "CONNECT 未确立,重拨重试: {}",
                    e
                );
                match transport::dial_ws_with_retries(ctx, 2).await {
                    Err(derr) => {
                        ping_handle.abort();
                        finish(&pipe).await;
                        return Err(derr);
                    }
                    Ok(nw) => {
                        let (ns, nsrc) = nw.split();
                        pipe.lock().await.sink = ns;
                        spawn_ws_reader(
                            nsrc,
                            pipe.clone(),
                            data_tx.clone(),
                            ev_tx.clone(),
                            client_addr.to_string(),
                        );
                        if let Err(werr) = pipe
                            .lock()
                            .await
                            .sink
                            .send(Message::Text(connect_msg.clone().into()))
                            .await
                        {
                            ping_handle.abort();
                            finish(&pipe).await;
                            return Err(werr.into());
                        }
                    }
                }
            }
        }
    }

    log_debug!("连接", "{} 已连接: {}", client_addr, target);

    // 稳态：等待隧道结束
    loop {
        match ev_rx.recv().await {
            None | Some(Event::Done) => break,
            // 确立后的重复 Est 不会出现；防御性忽略
            Some(Event::Est(_)) => {}
        }
    }

    log_debug!("连接", "{} 已断开: {}", client_addr, target);
    ping_handle.abort();
    finish(&pipe).await;
    Ok(())
}

/// 保活任务（10s 间隔 WS ping；写持锁，与重拨换连接互斥）。
fn spawn_ping(pipe: Arc<Mutex<Pipe>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(consts::TUNNEL_PING_INTERVAL);
        ticker.tick().await; // 首个 tick 立即返回
        loop {
            ticker.tick().await;
            let mut p = pipe.lock().await;
            if p.closed {
                return;
            }
            if p.sink.send(Message::Ping(Bytes::new())).await.is_err() {
                return;
            }
        }
    })
}

/// 收尾：标记关闭并尽力发送 WS Close。
async fn finish(pipe: &Arc<Mutex<Pipe>>) {
    let mut p = pipe.lock().await;
    if !p.closed {
        p.closed = true;
        let _ = p.sink.close().await;
    }
}

/// 隧道 -> 应用 reader：控制帧（CONNECTED/ERROR/CLOSE）与数据帧。
fn spawn_ws_reader(
    mut source: WsSource,
    pipe: Arc<Mutex<Pipe>>,
    data_tx: mpsc::Sender<Vec<u8>>,
    ev_tx: mpsc::UnboundedSender<Event>,
    client_addr: String,
) {
    tokio::spawn(async move {
        loop {
            match source.next().await {
                Some(Ok(Message::Text(t))) => {
                    let s = t.as_str();
                    if s == "CONNECTED" {
                        let mut p = pipe.lock().await;
                        match p.mark_est().await {
                            Ok(()) => {
                                drop(p);
                                let _ = ev_tx.send(Event::Est(Ok(())));
                            }
                            Err(_ferr) => {
                                p.closed = true;
                                drop(p);
                                let _ = ev_tx.send(Event::Done);
                                return;
                            }
                        }
                    } else if let Some(reason) = s.strip_prefix("ERROR:") {
                        let full = format!("ERROR:{}", reason);
                        if quota::is_quota_error(&full) {
                            servermode::set_server_mode(ServerMode::Do);
                            quota::block_quota();
                        }
                        pipe.lock().await.closed = true;
                        let _ = ev_tx.send(Event::Done);
                        return;
                    } else if s == "CLOSE" {
                        pipe.lock().await.closed = true;
                        let _ = ev_tx.send(Event::Done);
                        return;
                    } else {
                        log_debug!("连接", "{} 隧道未知文本帧: {:?}", client_addr, s);
                    }
                }
                // 数据帧（按 WS 顺序只在 CONNECTED 之后到达）
                Some(Ok(Message::Binary(data))) => {
                    if data_tx.send(data.to_vec()).await.is_err() {
                        pipe.lock().await.closed = true;
                        let _ = ev_tx.send(Event::Done);
                        return;
                    }
                }
                Some(Ok(Message::Ping(_))) => continue, // tungstenite 读取时自动回 Pong
                Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) => {
                    pipe.lock().await.closed = true;
                    let _ = ev_tx.send(Event::Done);
                    return;
                }
                Some(Ok(Message::Frame(_))) => continue,
                Some(Err(e)) => {
                    let mut p = pipe.lock().await;
                    if p.est {
                        p.closed = true;
                        drop(p);
                        let _ = ev_tx.send(Event::Done);
                    } else {
                        drop(p);
                        let _ = ev_tx.send(Event::Est(Err(e.to_string())));
                    }
                    return;
                }
                None => {
                    let mut p = pipe.lock().await;
                    if p.est {
                        p.closed = true;
                        drop(p);
                        let _ = ev_tx.send(Event::Done);
                    } else {
                        drop(p);
                        let _ = ev_tx.send(Event::Est(Err("连接已关闭".to_string())));
                    }
                    return;
                }
            }
        }
    });
}

/// 应用 -> 隧道 reader：确立前缓冲，确立后直写；EOF 发 CLOSE。
fn spawn_app_reader<S>(
    mut conn_read: tokio::io::ReadHalf<S>,
    pipe: Arc<Mutex<Pipe>>,
    ev_tx: mpsc::UnboundedSender<Event>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; consts::LOCAL_READ_BUF];
        loop {
            match conn_read.read(&mut buf).await {
                Ok(0) => {
                    let mut p = pipe.lock().await;
                    p.closed = true;
                    let _ = p.sink.send(Message::Text("CLOSE".to_string().into())).await;
                    drop(p);
                    let _ = ev_tx.send(Event::Done);
                    return;
                }
                Ok(n) => {
                    if pipe.lock().await.send_client_data(&buf[..n]).await.is_err() {
                        pipe.lock().await.closed = true;
                        let _ = ev_tx.send(Event::Done);
                        return;
                    }
                }
                Err(_e) => {
                    let mut p = pipe.lock().await;
                    p.closed = true;
                    let _ = p.sink.send(Message::Text("CLOSE".to_string().into())).await;
                    drop(p);
                    let _ = ev_tx.send(Event::Done);
                    return;
                }
            }
        }
    });
}
