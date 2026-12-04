//! 代理公共件：模式常量、响应帧、双向转发、正常关闭判定。

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 代理模式（对应 Go modeSOCKS5/modeHTTPConnect/modeHTTPProxy）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMode {
    Socks5,
    HttpConnect,
    HttpProxy,
}

pub async fn send_error_response<W: AsyncWrite + Unpin>(conn: &mut W, mode: ProxyMode) {
    let r: &[u8] = match mode {
        ProxyMode::Socks5 => &[0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ProxyMode::HttpConnect | ProxyMode::HttpProxy => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
    };
    let _ = conn.write_all(r).await;
}

pub async fn send_success_response<W: AsyncWrite + Unpin>(
    conn: &mut W,
    mode: ProxyMode,
) -> Result<()> {
    match mode {
        ProxyMode::Socks5 => {
            conn.write_all(&[0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await?;
        }
        ProxyMode::HttpConnect => {
            conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        // HTTP GET/POST 等不需要发送响应，直接转发目标服务器的响应
        ProxyMode::HttpProxy => {}
    }
    Ok(())
}

/// SOCKS5 认证响应（无需认证）。
pub const SOCKS5_AUTH_OK: &[u8] = &[0x05, 0x00];

/// 正常关闭错误识别（对齐 Go isNormalCloseError + Rust 版补充）。
pub fn is_normal_close_error(err: &str) -> bool {
    let l = err.to_lowercase();
    l.contains("use of closed network connection")
        || l.contains("broken pipe")
        || l.contains("connection reset")
        || l.contains("normal closure")
        || l.contains("connection aborted")
        || l.contains("forcibly closed")
        || l.contains("os error 10054")
        || l.contains("10054")
}

/// 双向转发：任一方向结束即中止另一方向（Go io.Copy ×2 + done）。
pub async fn relay_bidirectional<A, B>(a: A, b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let up = async {
        copy_all(&mut a_read, &mut b_write).await;
    };
    let down = async {
        copy_all(&mut b_read, &mut a_write).await;
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
}

async fn copy_all<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W) {
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) => {
                // EOF：尽力 flush 后结束
                let _ = w.flush().await;
                return;
            }
            Ok(n) => {
                if w.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}
