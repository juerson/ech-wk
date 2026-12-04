//! WebSocket 连接预建池（移植 client-core `ws_pool.go`）。
//!
//! 目标：消除每条隧道的 TCP+TLS+ECH+WS 握手延迟。池中连接只是"已完成
//! WSS 握手、尚未发 CONNECT"的空闲连接，取用后照常发 CONNECT 帧；死连接
//! 在使用点快速失败并回退新建拨号。
//!
//! 并发归属：空闲期不做任何应用层读取（tungstenite 的读错误一旦发生即永久
//! 粘滞）。空闲期仅 pinger 单向探活（WS ping）；取出后连接完全归隧道独占。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Mutex, Notify};

use crate::config::consts;
use crate::ctx::Ctx;
use crate::log_rate_limited;
use crate::log::REDIAL_LIMITER;

use super::transport;

type Sink = super::pipeline::WsSink;
type Source = super::pipeline::WsSource;

struct Pooled {
    /// pinger 探活用（pinger 只持这个句柄）；take 时移出
    sink: Arc<Mutex<Option<Sink>>>,
    source: Source,
    /// pinger 写失败时置位；take/refill 时惰性清除
    evicted: Arc<AtomicBool>,
}

struct PoolState {
    idle: Vec<Pooled>,
    backoff: Duration,
}

/// WS 预建池。
pub struct WsPool {
    max_idle: usize,
    ctx: Arc<Ctx>,
    state: Mutex<PoolState>,
    wake: Notify,
    closed: AtomicBool,
}

impl WsPool {
    /// 创建并启动补充循环；maxIdle<=0 返回 None（禁用，对应 Go newWSPool）。
    pub fn spawn(max_idle: usize, ctx: Arc<Ctx>) -> Option<Arc<WsPool>> {
        if max_idle == 0 {
            return None;
        }
        let pool = Arc::new(WsPool {
            max_idle,
            ctx,
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                backoff: consts::POOL_REFILL_BASE,
            }),
            wake: Notify::new(),
            closed: AtomicBool::new(false),
        });
        tokio::spawn(refill_loop(Arc::clone(&pool)));
        Some(pool)
    }

    fn kick(&self) {
        self.wake.notify_one();
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.kick();
        let mut st = self.state.lock().await;
        for c in st.idle.drain(..) {
            c.evicted.store(true, Ordering::Relaxed);
            if let Some(mut sink) = c.sink.lock().await.take() {
                let _ = sink.close().await;
            }
        }
    }

    /// 取一条已握手连接；池空返回 None（调用方走现拨路径）。取用即触发后台补充。
    pub async fn take(&self) -> Option<(Sink, Source)> {
        loop {
            let entry = {
                let mut st = self.state.lock().await;
                // 惰性清除探活失败 / 已被取出的条目
                st.idle.retain(|c| !c.evicted.load(Ordering::Relaxed));
                if st.idle.is_empty() {
                    None
                } else {
                    Some(st.idle.pop().expect("non-empty"))
                }
            };
            let Some(entry) = entry else { break };
            let sink = entry.sink.lock().await.take();
            if let Some(sink) = sink {
                self.kick();
                return Some((sink, entry.source));
            }
            // sink 已被移出（竞态）：继续清下一个
        }
        self.kick();
        None
    }
}

async fn refill_loop(pool: Arc<WsPool>) {
    loop {
        if pool.closed.load(Ordering::Relaxed) {
            return;
        }
        let (need, backoff) = {
            let mut st = pool.state.lock().await;
            st.idle.retain(|c| !c.evicted.load(Ordering::Relaxed));
            (pool.max_idle - st.idle.len(), st.backoff)
        };

        if need > 0 {
            match transport::dial_ws_with_retries(&pool.ctx, 1).await {
                Ok(ws) => {
                    let (sink, source) = ws.split();
                    let entry = Pooled {
                        sink: Arc::new(Mutex::new(Some(sink))),
                        source,
                        evicted: Arc::new(AtomicBool::new(false)),
                    };
                    tokio::spawn(pinger(Arc::clone(&entry.sink), Arc::clone(&entry.evicted)));
                    let mut st = pool.state.lock().await;
                    if !pool.closed.load(Ordering::Relaxed) && st.idle.len() < pool.max_idle {
                        st.idle.push(entry);
                        st.backoff = consts::POOL_REFILL_BASE;
                    }
                    continue;
                }
                Err(e) => {
                    log_rate_limited!(
                        crate::log::Level::Warn,
                        REDIAL_LIMITER,
                        "pool-refill",
                        Duration::from_secs(30),
                        "重拨",
                        "预建池补充失败(后台重试): {}",
                        e
                    );
                    {
                        let mut st = pool.state.lock().await;
                        st.backoff = (st.backoff * 2).min(consts::POOL_REFILL_MAX);
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = pool.wake.notified() => {}
                    }
                    continue;
                }
            }
        }

        tokio::select! {
            _ = pool.wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
    }
}

/// 空闲探活：WS ping 保活 CF 边缘；写失败即判死出池。只写不读。
async fn pinger(sink: Arc<Mutex<Option<Sink>>>, evicted: Arc<AtomicBool>) {
    let mut ticker = tokio::time::interval(consts::POOL_PING_INTERVAL);
    ticker.tick().await; // 首个 tick 立即返回
    loop {
        ticker.tick().await;
        let mut guard = sink.lock().await;
        match guard.as_mut() {
            Some(sink) => {
                if sink
                    .send(tokio_tungstenite::tungstenite::Message::Ping(
                        tokio_tungstenite::tungstenite::Bytes::new(),
                    ))
                    .await
                    .is_err()
                {
                    drop(guard);
                    evicted.store(true, Ordering::Relaxed);
                    return;
                }
            }
            None => return, // 已被取用
        }
    }
}
