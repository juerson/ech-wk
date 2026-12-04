//! TCP + TLS(ECH) + WebSocket 建连（连接层，移植 ech-workers.go 拨号段 +
//! zks-client-cli transport.rs 的 ECH 回退模式）。
//!
//! - 候选优先级：`-ip` 优选池（字面/CIDR 随机/域名经 DoH）→ 服务端域名加密
//!   DoH 解析 → 兜底系统解析（一次性残余泄漏，日志明示）。
//! - 多候选并行竞速（首个成功立即中断其余）；候选数/重试次数按部署类型收敛。
//! - ECH 优先：最多 2 轮（失败刷新配置重试一次），仍失败回退普通 TLS 并计数熔断。
//! - 代理目标永不本地解析（域名原样进 CONNECT 帧，由 Worker 出口解析）。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::tungstenite::{Bytes, Message};
use tokio_tungstenite::Connector;
use tokio_tungstenite::{client_async_tls_with_config, MaybeTlsStream, WebSocketStream};

use crate::config::consts;
use crate::ctx::Ctx;
use crate::dns::resolver::GROUP_DIRECT;
use crate::ech::EchTlsConfig;
use crate::{log_debug, log_info, log_rate_limited, log_warn, log::DIAL_FAIL_LIMITER};

use super::quota;
use super::servermode::{self, ServerMode};

/// 拨号内层流统一装箱：ECH 路径(BoringSSL)与普通路径(rustls)归一为同一 WsStream
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}
type StreamBox = Box<dyn AsyncReadWrite>;

/// 一条已握手（未发 CONNECT）的 WebSocket 连接。
pub type WsStream = WebSocketStream<MaybeTlsStream<StreamBox>>;

/// 拨号 TLS 形态：普通(rustls，现状不变) / ECH（后端随 `ech-boring` feature 切换）
#[derive(Clone)]
pub(crate) enum TlsMode {
    Plain(Arc<rustls::ClientConfig>),
    Ech(EchTlsConfig),
}

// ======================== 服务端地址解析 ========================

pub struct ServerEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// 解析 `host:port[/path]`（对应 Go parseServerAddr）。
pub fn parse_server_addr(addr: &str) -> Result<ServerEndpoint> {
    let (addr_part, path) = match addr.find('/') {
        Some(i) => (&addr[..i], addr[i..].to_string()),
        None => (addr, "/".to_string()),
    };
    let (host, port) = split_host_port(addr_part)?;
    Ok(ServerEndpoint {
        host,
        port,
        path,
    })
}

/// 拆分 host:port（兼容 IPv6 方括号）。
pub fn split_host_port(s: &str) -> Result<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("无效的 IPv6 地址: {}", s))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("缺少端口: {}", s))?;
        return Ok((host.to_string(), port.parse()?));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("无效的服务器地址格式: {}", s))?;
    Ok((host.to_string(), port.parse()?))
}

// ======================== 候选 IP ========================

/// 服务端连接候选 IP（对应 Go workerCandidateIPs）。
pub async fn worker_candidate_ips(ctx: &Ctx, host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![ip];
    }
    if !ctx.cfg.server_ip.trim().is_empty() {
        let ips = ctx
            .ip_pool
            .candidates(consts::WORKER_MAX_CANDIDATES, Some(&ctx.resolver))
            .await;
        if !ips.is_empty() {
            return ips;
        }
        log_warn!(
            "连接",
            "-ip 未产生可用候选 IP,回退解析服务端域名: {}",
            host
        );
    }
    match ctx.resolver.resolve_for(host, GROUP_DIRECT).await {
        Ok(v) if !v.is_empty() => return v,
        Ok(_) => {}
        Err(e) => log_warn!("DNS", "服务端域名经加密 DoH 解析失败: {}", e),
    }
    if let Ok(v) = tokio::net::lookup_host((host, 443)).await {
        let ips: Vec<IpAddr> = v.into_iter().map(|a| a.ip()).collect();
        if !ips.is_empty() {
            log_warn!(
                "DNS",
                "服务端域名回退系统 DNS 解析(一次性;建议配置字面 IP 的 -direct-dns)"
            );
            return ips;
        }
    }
    Vec::new()
}

// ======================== 拨号 ========================

/// 单个候选的 TCP+TLS+WS 握手（SNI/Host 始终是服务端域名）。
async fn dial_ws_to_ip(
    host: &str,
    port: u16,
    path: &str,
    dial_ip: Option<IpAddr>,
    mode: &TlsMode,
    token: &str,
) -> Result<(WsStream, Response)> {
    let fut = async {
        let tcp = match dial_ip {
            Some(ip) => TcpStream::connect(SocketAddr::new(ip, port)).await?,
            None => TcpStream::connect((host, port)).await?,
        };
        let _ = tcp.set_nodelay(true);
        let (ws, resp) = match mode {
            TlsMode::Plain(cfg) => {
                let req = ws_request(host, port, path, token, "wss")?;
                let stream = Box::new(tcp) as StreamBox;
                client_async_tls_with_config(
                    req,
                    stream,
                    None,
                    Some(Connector::Rustls(cfg.clone())),
                )
                .await
                .map_err(|e| anyhow!("WS 握手失败: {}", e))?
            }
            #[cfg(not(feature = "ech-boring"))]
            TlsMode::Ech(EchTlsConfig::Rustls(cfg)) => {
                let req = ws_request(host, port, path, token, "wss")?;
                let stream = Box::new(tcp) as StreamBox;
                let (ws, resp) = client_async_tls_with_config(
                    req,
                    stream,
                    None,
                    Some(Connector::Rustls(cfg.clone())),
                )
                .await
                .map_err(|e| anyhow!("WS 握手失败: {}", e))?;
                // rustls 告诉我们 ECH 的真实结果（Accepted = 外层 SNI 已隐藏）
                if let MaybeTlsStream::Rustls(tls) = ws.get_ref() {
                    use rustls::client::EchStatus;
                    match tls.get_ref().1.ech_status() {
                        EchStatus::Accepted => log_ech_accepted_once(host),
                        other => {
                            log_debug!("ECH", "ECH status for {}: {:?}", host, other);
                        }
                    }
                }
                (ws, resp)
            }
            #[cfg(feature = "ech-boring")]
            TlsMode::Ech(EchTlsConfig::Boring(config_list)) => {
                // scheme 用 ws://：TLS 已由 BoringSSL(ECH) 完成,这里只需在
                // 已加密流上跑 WS 握手（Connector::Plain 不再叠加 TLS）
                let req = ws_request(host, port, path, token, "ws")?;
                let connector = crate::ech::tls::boring_ech::connector()?;
                let config = connector
                    .configure()
                    .map_err(|e| anyhow!("TLS configure: {}", e))?;
                let mut ssl = config
                    .into_ssl(host)
                    .map_err(|e| anyhow!("TLS into_ssl: {}", e))?;
                crate::ech::tls::boring_ech::install_client_ech_config_list(&mut ssl, config_list)?;
                let tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
                    .connect()
                    .await
                    .map_err(|e| anyhow!("TLS/ECH 握手失败: {}", e))?;
                if crate::ech::tls::boring_ech::ech_accepted(tls.ssl()) {
                    log_ech_accepted_once(host);
                } else {
                    log_debug!("ECH", "ECH 未被服务器接受(外层 SNI 可见): {}", host);
                }
                let (ws, resp) = client_async_tls_with_config(
                    req,
                    Box::new(tls) as StreamBox,
                    None,
                    Some(Connector::Plain),
                )
                .await
                .map_err(|e| anyhow!("WS 握手失败: {}", e))?;
                (ws, resp)
            }
            // ECH 回退形态不会进入拨号（transport 只在 client_config 返回 ECH=true 时构造）
            TlsMode::Ech(EchTlsConfig::PlainFallback) => {
                unreachable!("ECH 回退形态不会进入拨号")
            }
        };
        Ok::<_, anyhow::Error>((ws, resp))
    };

    let (ws, resp) = tokio::time::timeout(consts::WS_DIAL_TIMEOUT, fut).await??;
    Ok((ws, resp))
}

/// 构造 WS 升级请求（token 走 Sec-WebSocket-Protocol，与 gorilla 一致）。
fn ws_request(
    host: &str,
    port: u16,
    path: &str,
    token: &str,
    scheme: &str,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let host_part = if host.contains(':') {
        format!("[{}]", host) // IPv6 字面量
    } else {
        host.to_string()
    };
    // scheme 说明：wss://=tungstenite 负责 TLS；ws://=TLS 已由外部后端(BoringSSL/ECH)完成,
    // 仅在已加密流上跑 WS 握手（协议语义完全一致,scheme 不会上线传输）
    let mut req = format!("{}://{}:{}{}", scheme, host_part, port, path).into_client_request()?;
    if !token.is_empty() {
        let v = token.parse()?;
        req.headers_mut().insert("Sec-WebSocket-Protocol", v);
    }
    // 不发送 User-Agent:升级请求无 UA 是正常非浏览器流量形态,避免自报家门指纹
    Ok(req)
}

/// ECH 握手成功日志：每次进程只提示一次（避免浏览器场景刷屏），此后降为 debug。
static ECH_ACCEPTED_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn log_ech_accepted_once(host: &str) {
    use std::sync::atomic::Ordering;
    if !ECH_ACCEPTED_LOGGED.swap(true, Ordering::Relaxed) {
        log_info!("ECH", "ECH accepted for {} (outer SNI hidden)", host);
    } else {
        log_debug!("ECH", "ECH accepted for {} (outer SNI hidden)", host);
    }
}

/// 多候选并行竞速（首个成功立即中断其余）——Go dialWSRacing。
/// 返回胜出候选 IP（sticky 记忆用）。握手错误（带 HTTP 状态码）比连接超时更有
/// 诊断价值，优先返回。
async fn race_dial(
    candidates: &[IpAddr],
    host: &str,
    port: u16,
    path: &str,
    mode: &TlsMode,
    token: &str,
) -> Result<(WsStream, IpAddr)> {
    let mut set: JoinSet<Result<(WsStream, IpAddr)>> = JoinSet::new();
    for ip in candidates {
        let ip = *ip;
        let host = host.to_string();
        let path = path.to_string();
        let token = token.to_string();
        let mode = mode.clone();
        set.spawn(async move {
            dial_ws_to_ip(&host, port, &path, Some(ip), &mode, &token)
                .await
                .map(|(ws, _)| (ws, ip))
        });
    }

    let mut first_err: Option<anyhow::Error> = None;
    let mut handshake_err: Option<anyhow::Error> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok((ws, ip))) => {
                set.abort_all();
                return Ok((ws, ip));
            }
            Ok(Err(e)) => {
                if handshake_err.is_none() && e.to_string().contains("WS 握手失败") {
                    handshake_err = Some(e);
                } else if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {} // 任务 panic
        }
    }
    Err(handshake_err
        .or(first_err)
        .unwrap_or_else(|| anyhow!("无候选可拨号")))
}

/// 握手启动节流：拿到并发许可后，保证与上次握手启动至少间隔
/// `DIAL_MIN_INTERVAL`（把握手速率压在 CF 限速阈值之下）。
async fn throttle_dial_start(ctx: &Ctx) {
    const MIN: std::time::Duration = crate::config::consts::DIAL_MIN_INTERVAL;
    let wait = {
        let mut last = ctx.last_dial_start.lock().unwrap();
        let now = std::time::Instant::now();
        let w = match *last {
            Some(t) => MIN
                .checked_sub(now.duration_since(t))
                .unwrap_or(std::time::Duration::ZERO),
            None => std::time::Duration::ZERO,
        };
        *last = Some(now + w);
        w
    };
    if wait > std::time::Duration::ZERO {
        tokio::time::sleep(wait).await;
    }
}

/// 是否为超时类拨号错误（网络/限速问题，而非 ECH 配置失效）。
fn is_timeout_err(e: &anyhow::Error) -> bool {
    let s = e.to_string();
    s.contains("deadline has elapsed") || s.contains("超时")
}

/// ECH/普通 TLS 两段拨号未来的统一类型（ECH 路径重试时按值复用同一签名）
type DialFut = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(WsStream, Option<IpAddr>)>> + Send>,
>;

/// ECH 优先 → 普通 TLS 的完整拨号计划（zks dial_with_ech 语义）。
/// 返回 (WS 流, 胜出候选 IP)；系统解析兜底路径无候选 IP（None）。
/// 全局拨号信号量限并发握手；超时类失败不作废 ECH 配置（配置本身没问题，
/// 作废只会引发 DoH 重查风暴）。
async fn dial_plans(
    ctx: &Ctx,
    candidates: &[IpAddr],
    host: &str,
    port: u16,
    path: &str,
) -> Result<(WsStream, Option<IpAddr>)> {
    let token = ctx.cfg.token.clone();

    if let Some(ech) = ctx.ech.as_ref().filter(|e| e.enabled()) {
        for attempt in 0..2 {
            match ech.client_config().await {
                Ok((ech_cfg, true)) => {
                    let mode = TlsMode::Ech(ech_cfg);
                    let fut: DialFut = if candidates.is_empty() {
                        // 完全无候选：交由系统解析拨号（旧行为兜底）
                        let host = host.to_string();
                        let path = path.to_string();
                        let token = token.clone();
                        let mode = mode.clone();
                        Box::pin(async move {
                            dial_ws_to_ip(&host, port, &path, None, &mode, &token)
                                .await
                                .map(|(ws, _)| (ws, None))
                        })
                    } else {
                        let cands = candidates.to_vec();
                        let host = host.to_string();
                        let path = path.to_string();
                        let token = token.clone();
                        let mode = mode.clone();
                        Box::pin(async move {
                            race_dial(&cands, &host, port, &path, &mode, &token)
                                .await
                                .map(|(ws, ip)| (ws, Some(ip)))
                        })
                    };
                    // 并发握手限流 + 启动节流：突发排队平滑，防止打满 CF 边缘限速
                    let permit = ctx.dial_permits.clone().acquire_owned().await;
                    throttle_dial_start(ctx).await;
                    let res = fut.await;
                    drop(permit);
                    match res {
                        Ok((ws, ip)) => {
                            ech.note_handshake_success().await;
                            return Ok((ws, ip));
                        }
                        Err(e) if attempt == 0 => {
                            if is_timeout_err(&e) {
                                // 超时=网络/限速问题,同一份配置重试必然复现:
                                // 直接计失败并落普通 TLS,不再空耗第二个握手超时
                                ech.note_handshake_failure().await;
                                log_rate_limited!(
                                    crate::log::Level::Warn,
                                    crate::log::ECH_FAIL_LIMITER,
                                    "ech-handshake",
                                    Duration::from_secs(5),
                                    "ECH",
                                    "ECH 握手超时,本连接降级普通 TLS: {}",
                                    e
                                );
                                break;
                            }
                            // 非超时(配置无效/服务端拒绝):配置可能过期,刷新后重试一次
                            log_rate_limited!(
                                crate::log::Level::Warn,
                                crate::log::ECH_FAIL_LIMITER,
                                "ech-handshake",
                                Duration::from_secs(5),
                                "ECH",
                                "ECH 握手失败,刷新配置后重试: {}",
                                e
                            );
                            ech.invalidate().await;
                        }
                        Err(e) => {
                            ech.note_handshake_failure().await;
                            log_debug!("ECH", "重试后仍失败: {}", e);
                            break;
                        }
                    }
                }
                _ => break, // 配置不可用/已禁用/熔断中 → 普通 TLS
            }
        }
    }

    let mode = TlsMode::Plain(crate::net::PLAIN_TLS.clone());
    let fut: DialFut = if candidates.is_empty() {
        let host = host.to_string();
        let path = path.to_string();
        let token = token.clone();
        let mode = mode.clone();
        Box::pin(async move {
            dial_ws_to_ip(&host, port, &path, None, &mode, &token)
                .await
                .map(|(ws, _)| (ws, None))
        })
    } else {
        let cands = candidates.to_vec();
        let host = host.to_string();
        let path = path.to_string();
        let token = token.clone();
        let mode = mode.clone();
        Box::pin(async move {
            race_dial(&cands, &host, port, &path, &mode, &token)
                .await
                .map(|(ws, ip)| (ws, Some(ip)))
        })
    };
    let permit = ctx.dial_permits.clone().acquire_owned().await;
    throttle_dial_start(ctx).await;
    let res = fut.await;
    drop(permit);
    res
}

/// 拨号入口（sticky 优化）：上次竞速胜出的边缘 IP 直连优先，失败才重新竞速。
/// 每条隧道一个 WS（worker 协议约束：CLOSE 后服务端关闭整条 WS，无法跨隧道复用），
/// sticky 把每次拨号的 ClientHello 从 4 倍（竞速放大）降到 1 倍。
async fn dial_with_ech(
    ctx: &Ctx,
    candidates: &[IpAddr],
    host: &str,
    port: u16,
    path: &str,
) -> Result<WsStream> {
    let sticky = *ctx.sticky_ip.lock().unwrap();
    if let Some(ip) = sticky {
        let one = [ip];
        match dial_plans(ctx, &one, host, port, path).await {
            Ok((ws, _)) => return Ok(ws),
            Err(e) => {
                *ctx.sticky_ip.lock().unwrap() = None;
                log_debug!("连接", "sticky IP {} 失效,重新竞速: {}", ip, e);
            }
        }
    }

    let (ws, winner) = dial_plans(ctx, candidates, host, port, path).await?;
    if let Some(ip) = winner {
        *ctx.sticky_ip.lock().unwrap() = Some(ip);
    }
    Ok(ws)
}

/// 隧道拨号入口（对应 Go dialWebSocketWithECH）：多候选竞速 + 失败换轮重试；
/// ECH 相关失败顺带触发配置刷新；额度耗尽立即熔断。
pub async fn dial_ws_with_retries(ctx: &Ctx, max_retries: u32) -> Result<WsStream> {
    if quota::quota_blocked() {
        return Err(anyhow!("{}", quota::quota_error()));
    }

    let ep = parse_server_addr(&ctx.cfg.server_addr)?;
    let mut retries = max_retries;
    let mut max_cand = consts::WORKER_MAX_CANDIDATES;
    match servermode::get_server_mode() {
        ServerMode::Worker => {}
        ServerMode::Do => {
            max_cand = 1;
            retries = 1;
        }
        ServerMode::Unknown => {
            max_cand = 1;
            retries = retries.min(2);
        }
    }

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=retries.max(1) {
        if attempt > 1 {
            tokio::time::sleep(Duration::from_secs(attempt as u64 - 1)).await;
        }

        let mut candidates = worker_candidate_ips(ctx, &ep.host).await;
        if candidates.len() > max_cand {
            candidates.truncate(max_cand);
        }

        match dial_with_ech(ctx, &candidates, &ep.host, ep.port, &ep.path).await {
            Ok(ws) => return Ok(ws),
            Err(dial_err) => {
                let msg = dial_err.to_string();
                // 额度耗尽：立即熔断，不再重拨
                if quota::is_quota_error(&msg) {
                    servermode::set_server_mode(ServerMode::Do);
                    quota::block_quota();
                    return Err(anyhow!("{}", quota::quota_error()));
                }
                if msg.contains("ECH") {
                    log_warn!(
                        "ECH",
                        "连接失败,刷新配置后重试 ({}/{}): {}",
                        attempt,
                        retries,
                        dial_err
                    );
                } else {
                    log_rate_limited!(
                        crate::log::Level::Warn,
                        DIAL_FAIL_LIMITER,
                        "dial",
                        Duration::from_secs(30),
                        "连接",
                        "连接失败({}/{}): {}",
                        attempt,
                        retries,
                        dial_err
                    );
                }
                last_err = Some(dial_err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("连接失败,已达最大重试次数")))
}

/// WS 连接适配器（对应 Go `wsNetConn`）：把 WebSocket 流适配为
/// AsyncRead + AsyncWrite 的二进制消息流，供隧道内 TLS（DoH 出口解析）使用。
///
/// - 读：取下一条二进制消息填入缓冲；文本帧视为对端错误（Worker 仅在失败时发文本帧）。
/// - 写：整段应用数据作为一条二进制消息发出；**poll_write 内立即 poll_flush**
///   （tungstenite 的 start_send 只入队，不 flush 就不会真正出网 —— 否则
///   tokio-rustls 的 write_all 路径发出的数据会滞留队列）。
/// - tokio-rustls 通过单一 `&mut` 访问，读写不会并发，无需内部加锁。
pub struct WsNetConn {
    inner: WsStream,
    pending: Vec<u8>,
    pos: usize,
    /// poll_flush 尚未完成（上一帧已入队；再次 poll_write 时先收尾）
    flushing: bool,
}

impl WsNetConn {
    pub fn new(inner: WsStream) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pos: 0,
            flushing: false,
        }
    }
}

impl tokio::io::AsyncRead for WsNetConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use futures_util::Stream;
        use std::task::Poll;

        loop {
            if self.pos < self.pending.len() {
                let n = buf.remaining().min(self.pending.len() - self.pos);
                buf.put_slice(&self.pending[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos >= self.pending.len() {
                    self.pending.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Stream::poll_next(std::pin::Pin::new(&mut self.inner), cx) {
                Poll::Ready(Some(Ok(Message::Binary(d)))) => {
                    self.pending = d.to_vec();
                    self.pos = 0;
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Text(t)))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        format!("隧道对端消息: {}", t),
                    )));
                }
                Poll::Ready(Some(Ok(_))) => continue, // Ping/Pong/Frame 忽略
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "隧道已关闭",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for WsNetConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use futures_util::Sink;
        use std::task::Poll;

        // 先收尾上一次未完成的 flush（上一帧仍在队列中，不能重复入队）
        if self.flushing {
            match Sink::poll_flush(std::pin::Pin::new(&mut self.inner), cx) {
                Poll::Ready(Ok(())) => self.flushing = false,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        match Sink::poll_ready(std::pin::Pin::new(&mut self.inner), cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(std::io::Error::other(e.to_string())));
            }
            Poll::Pending => return Poll::Pending,
        }
        if let Err(e) = Sink::start_send(
            std::pin::Pin::new(&mut self.inner),
            Message::Binary(Bytes::from(data.to_vec())),
        ) {
            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
        }
        // 立即冲刷：start_send 只入队，必须 flush 才真正发出去
        match Sink::poll_flush(std::pin::Pin::new(&mut self.inner), cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(data.len())),
            Poll::Pending => {
                self.flushing = true;
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use futures_util::Sink;
        match Sink::poll_flush(std::pin::Pin::new(&mut self.inner), cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use futures_util::Sink;
        match Sink::poll_close(std::pin::Pin::new(&mut self.inner), cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addr_parse() {
        let ep = parse_server_addr("x.workers.dev:443").unwrap();
        assert_eq!(ep.host, "x.workers.dev");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/");
        let ep = parse_server_addr("x.workers.dev:8443/ws").unwrap();
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.path, "/ws");
        let (h, p) = split_host_port("[2001:db8::1]:443").unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 443);
        assert!(parse_server_addr("nodomain").is_err());
    }
}
