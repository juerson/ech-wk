//! HTTP 代理处理（移植 Go handleHTTP）：CONNECT 隧道 + 普通代理
//! （GET/POST 等直接转发，不发送 200 响应；重写请求行、过滤逐跳头）。

use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::ctx::Ctx;
use crate::log_debug;
use crate::tunnel::pipeline::handle_tunnel;

use super::relay::{is_normal_close_error, ProxyMode};

/// 首字节已消费的连接读取器：把探测读走的字节放回头部；写操作透传底层连接。
struct PrefixReader {
    prefix: Option<u8>,
    conn: TcpStream,
}

impl AsyncRead for PrefixReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(b) = self.prefix.take() {
            buf.put_slice(&[b]);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.conn).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixReader {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.conn).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.conn).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.conn).poll_shutdown(cx)
    }
}

pub async fn handle_http(
    conn: TcpStream,
    client_addr: String,
    first_byte: u8,
    ctx: Arc<Ctx>,
) -> Result<()> {
    let reader = BufReader::new(PrefixReader {
        prefix: Some(first_byte),
        conn,
    });
    let mut reader = reader;

    // 读取请求行
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await.is_err() || request_line.is_empty() {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let request_url = parts[1].to_string();
    let http_version = parts[2].to_string();

    // 读取所有 headers（保留原始行，便于重建请求）
    let mut header_lines: Vec<String> = Vec::new();
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.is_err() {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if k == "content-length" {
                content_length = v.parse().ok();
            }
        }
        header_lines.push(trimmed);
    }

    match method.as_str() {
        "CONNECT" => {
            // HTTPS 隧道代理
            log_debug!("HTTP", "{} -> {}", client_addr, request_url);
            if let Err(e) = handle_tunnel(
                reader.into_inner(),
                &request_url,
                &client_addr,
                ProxyMode::HttpConnect,
                "",
                &ctx,
            )
            .await
            {
                if !is_normal_close_error(&e.to_string()) {
                    log_debug!("HTTP", "{} 代理失败: {}", client_addr, e);
                }
            }
        }
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "TRACE" => {
            log_debug!("HTTP", "{} {} -> {}", method, client_addr, request_url);

            let (mut target, path) = if let Some(rest) = request_url.strip_prefix("http://") {
                // 绝对 URL
                match rest.find('/') {
                    Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
                    None => (rest.to_string(), "/".to_string()),
                }
            } else {
                // 相对路径，从 Host header 获取
                let host = header_lines
                    .iter()
                    .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                (host, request_url.clone())
            };

            if target.is_empty() {
                let _ = reader
                    .into_inner()
                    .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    .await;
                return Ok(());
            }
            if !target.contains(':') {
                target.push_str(":80");
            }

            // 重构 HTTP 请求（去掉完整 URL，使用相对路径；过滤逐跳头）
            let mut first_frame = format!("{} {} {}\r\n", method, path, http_version);
            for line in &header_lines {
                let key = line.split(':').next().unwrap_or_default();
                let key_lower = key.trim().to_ascii_lowercase();
                if key_lower == "proxy-connection" || key_lower == "proxy-authorization" {
                    continue;
                }
                first_frame.push_str(line);
                first_frame.push_str("\r\n");
            }
            first_frame.push_str("\r\n");

            // 请求体（≤10MB）
            if let Some(len) = content_length {
                if len > 0 && len < crate::config::consts::HTTP_BODY_LIMIT {
                    let mut body = vec![0u8; len];
                    if reader.read_exact(&mut body).await.is_ok() {
                        first_frame.push_str(&String::from_utf8_lossy(&body));
                    }
                }
            }

            // modeHTTPProxy：不发送 200 响应，直接转发目标服务器的响应
            if let Err(e) = handle_tunnel(
                reader.into_inner(),
                &target,
                &client_addr,
                ProxyMode::HttpProxy,
                &first_frame,
                &ctx,
            )
            .await
            {
                if !is_normal_close_error(&e.to_string()) {
                    log_debug!("HTTP", "{} {} 代理失败: {}", method, client_addr, e);
                }
            }
        }
        _ => {
            log_debug!("HTTP", "{} 不支持的方法: {}", client_addr, method);
            let _ = reader
                .into_inner()
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                .await;
        }
    }
    Ok(())
}
