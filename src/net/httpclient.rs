//! 最小 HTTP/1.1 GET 客户端 —— 全项目唯一的 HTTP 出栈实现。
//!
//! 使用方：直连 DoH、隧道 DoH（经 TLS-in-WS 的流）、规则集下载、部署探测。
//! 只支持 GET；body 支持 Content-Length / chunked / 连接关闭三种定界；
//! 支持 1~3 跳重定向；每端点缓存一条 keep-alive 连接（TLS 握手成本高）。
//!
//! 调用方始终显式提供拨号地址（钉 IP），不触发系统 DNS —— 防泄漏第一性原则；
//! 无钉住地址时才回退系统解析并告警（与 Go 版 bootstrap 语义一致）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;

use super::PLAIN_TLS;

/// 一次 GET 的参数。
pub struct GetRequest {
    /// 完整 URL（https://host[:port]/path?query）
    pub url: String,
    /// Accept 头
    pub accept: String,
    /// 钉住的拨号地址（None → 回退系统解析并告警）
    pub pinned: Option<SocketAddr>,
    /// 总超时（含连接/握手/读响应）
    pub timeout: Duration,
    /// body 体积上限
    pub max_body: usize,
}

pub struct HttpResult {
    pub status: u16,
    pub body: Vec<u8>,
    /// 响应头（小写化不做，查找用辅助函数）
    pub headers: Vec<(String, String)>,
}

/// 端点级 HTTP 客户端：缓存一条 keep-alive TLS 连接。
pub struct HttpClient {
    conn: Mutex<Option<Conn>>,
    tls: Option<Arc<rustls::ClientConfig>>,
}

struct Conn {
    stream: TlsStream<TcpStream>,
    /// 连接对端（用于复用校验：重定向换端点时不复用）
    key: String,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    pub fn new() -> Self {
        Self {
            conn: Mutex::new(None),
            tls: None,
        }
    }

    pub fn with_tls(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            conn: Mutex::new(None),
            tls: Some(tls),
        }
    }

    pub async fn get(&self, req: &GetRequest) -> Result<HttpResult> {
        let deadline = tokio::time::Instant::now() + req.timeout;
        let mut url = req.url.clone();
        let mut redirects = 0usize;

        loop {
            let parsed = parse_url(&url)?;
            let (status, headers, body, reusable) = self
                .exchange(&parsed, req, deadline)
                .await
                .map_err(|e| e.context(format!("GET {} 失败", url)))?;

            // 重定向（Location 相对/绝对都处理）
            if [301, 302, 303, 307, 308].contains(&status) {
                if let Some(loc) = header(&headers, "location") {
                    if redirects >= 3 {
                        return Err(anyhow!("重定向次数过多: {}", url));
                    }
                    redirects += 1;
                    url = join_url(&parsed, &loc)?;
                    continue;
                }
            }

            let _ = reusable;
            if !(200..300).contains(&status) {
                return Err(anyhow!("HTTP {}", status));
            }
            return Ok(HttpResult { status, body, headers });
        }
    }

    /// 单次请求-响应（复用缓存连接；失败重拨一次）。
    async fn exchange(
        &self,
        p: &ParsedUrl,
        req: &GetRequest,
        deadline: tokio::time::Instant,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, bool)> {
        match self.try_exchange(p, req, deadline).await {
            Ok(v) => Ok(v),
            Err(_) => {
                // 缓存连接可能已死：重拨一次
                *self.conn.lock().await = None;
                self.try_exchange(p, req, deadline).await
            }
        }
    }

    async fn try_exchange(
        &self,
        p: &ParsedUrl,
        req: &GetRequest,
        deadline: tokio::time::Instant,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, bool)> {
        let mut reuse = self.conn.lock().await;
        let mut stream = match reuse.take() {
            Some(c) if c.key == p.key() => c.stream,
            _ => self.dial(p, req, deadline).await?,
        };

        let req_head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: {}\r\nConnection: keep-alive\r\n\r\n",
            p.path_query,
            p.host_header(),
            req.accept,
        );
        tokio::time::timeout_at(deadline, stream.write_all(req_head.as_bytes()))
            .await??;

        let (status, headers, body, reusable) =
            read_response(&mut stream, req.max_body, deadline).await?;

        if reusable {
            *reuse = Some(Conn {
                stream,
                key: p.key(),
            });
        }
        Ok((status, headers, body, reusable))
    }

    async fn dial(
        &self,
        p: &ParsedUrl,
        req: &GetRequest,
        deadline: tokio::time::Instant,
    ) -> Result<TlsStream<TcpStream>> {
        let addr = match req.pinned {
            Some(a) => a,
            None => {
                crate::log_warn!(
                    "HTTP",
                    "{} 未钉住拨号地址,回退系统解析(一次性残余泄漏)",
                    p.host
                );
                tokio::net::lookup_host((p.host.as_str(), p.port))
                    .await?
                    .next()
                    .ok_or_else(|| anyhow!("无可用解析结果: {}", p.host))?
            }
        };
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let tls_cfg = self.tls.clone().unwrap_or_else(|| PLAIN_TLS.clone());
        super::tls_dial(&p.host, addr, left, Some(&tls_cfg)).await
    }
}

// ---- URL 解析（https GET 所需的最小子集）----

/// 在既有 TLS 流上执行一次 GET（隧道 DoH 用：流由调用方建立与保活）。
pub async fn get_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host_header: &str,
    path_query: &str,
    accept: &str,
    max_body: usize,
    timeout: Duration,
) -> Result<HttpResult> {
    let deadline = tokio::time::Instant::now() + timeout;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: {}\r\nConnection: keep-alive\r\n\r\n",
        path_query, host_header, accept,
    );
    stream.write_all(req.as_bytes()).await?;
    let (status, headers, body, _reusable) = read_response(stream, max_body, deadline).await?;
    if !(200..300).contains(&status) {
        return Err(anyhow!("HTTP {}", status));
    }
    Ok(HttpResult {
        status,
        body,
        headers,
    })
}

struct ParsedUrl {
    host: String,
    port: u16,
    path_query: String,
}

impl ParsedUrl {
    fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_url(url: &str) -> Result<ParsedUrl> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("仅支持 https URL: {}", url))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rfind(':') {
        Some(i) if !hostport[i + 1..].is_empty() => (
            &hostport[..i],
            hostport[i + 1..].parse::<u16>().map_err(|_| anyhow!("无效端口: {}", hostport))?,
        ),
        _ => (hostport, 443),
    };
    if host.is_empty() {
        return Err(anyhow!("URL 缺少主机: {}", url));
    }
    Ok(ParsedUrl {
        host: host.to_string(),
        port,
        path_query: path.to_string(),
    })
}

/// Location 相对路径拼接。
fn join_url(base: &ParsedUrl, loc: &str) -> Result<String> {
    if loc.starts_with("https://") || loc.starts_with("http://") {
        if loc.starts_with("http://") {
            crate::log_warn!("HTTP", "重定向降级到 http,拒绝跟随: {}", loc);
            return Err(anyhow!("重定向到明文 http: {}", loc));
        }
        return Ok(loc.to_string());
    }
    let path = if loc.starts_with('/') {
        loc.to_string()
    } else {
        format!("/{}", loc)
    };
    Ok(format!("https://{}{}{}", base.host_header(), path, ""))
}

// ---- 响应解析 ----

type Headers = Vec<(String, String)>;

fn header(headers: &Headers, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body: usize,
    deadline: tokio::time::Instant,
) -> Result<(u16, Headers, Vec<u8>, bool)> {
    // 读响应头（≤32KB）
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    loop {
        if find_head_end(&head).is_some() {
            break;
        }
        if head.len() > 32 * 1024 {
            return Err(anyhow!("响应头过大"));
        }
        let n = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await??;
        if n == 0 {
            return Err(anyhow!("连接在响应头读取阶段关闭"));
        }
        head.extend_from_slice(&buf[..n]);
    }
    let head_end = find_head_end(&head).unwrap();
    let head_str = String::from_utf8_lossy(&head[..head_end]).to_string();
    let mut rest = head[head_end..].to_vec();

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let _ver = parts.next().unwrap_or_default();
    let status: u16 = parts
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| anyhow!("无效状态行: {}", status_line))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some(i) = line.find(':') {
            headers.push((
                line[..i].trim().to_string(),
                line[i + 1..].trim().to_string(),
            ));
        }
    }

    let chunked = header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> = header(&headers, "content-length")
        .and_then(|v| v.trim().parse().ok());
    let close = header(&headers, "connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);

    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        read_chunked(stream, &mut rest, max_body, deadline).await?
    } else if let Some(len) = content_length {
        if len > max_body {
            return Err(anyhow!("响应体超过上限 {} 字节", max_body));
        }
        let mut body = std::mem::take(&mut rest);
        if body.len() > len {
            body.truncate(len);
            // 多读的部分丢弃（keep-alive 场景不该发生）
        } else if body.len() < len {
            let mut extra = vec![0u8; len - body.len()];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut extra)).await??;
            body.extend_from_slice(&extra);
        }
        body
    } else {
        // 无 CL 无 chunked：读到 EOF（此时连接不可复用）
        let mut body = std::mem::take(&mut rest);
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await??;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
            if body.len() > max_body {
                return Err(anyhow!("响应体超过上限 {} 字节", max_body));
            }
        }
        return Ok((status, headers, body, false));
    };

    Ok((status, headers, body, !close))
}

/// 返回 `\r\n\r\n` 的结束位置（含）。
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn read_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    rest: &mut Vec<u8>,
    max_body: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut pos = 0usize;
    loop {
        // 一行 chunk 大小
        let line = read_line(stream, rest, &mut pos, deadline).await?;
        let size_str = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow!("无效 chunk 大小: {}", size_str))?;
        if size == 0 {
            // trailer 直到空行
            loop {
                if read_line(stream, rest, &mut pos, deadline).await?.is_empty() {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len() + size > max_body {
            return Err(anyhow!("响应体超过上限 {} 字节", max_body));
        }
        ensure_len(stream, rest, pos + size + 2, deadline).await?;
        body.extend_from_slice(&rest[pos..pos + size]);
        pos += size + 2; // 数据 + CRLF
        // 压缩已消费前缀，防止大响应时 rest 无限增长
        if pos > 64 * 1024 {
            rest.drain(..pos);
            pos = 0;
        }
    }
}

/// 确保 rest 缓冲至少有 `need` 字节。
async fn ensure_len<S: AsyncRead + Unpin>(
    stream: &mut S,
    rest: &mut Vec<u8>,
    need: usize,
    deadline: tokio::time::Instant,
) -> Result<()> {
    while rest.len() < need {
        let mut buf = [0u8; 16 * 1024];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await??;
        if n == 0 {
            return Err(anyhow!("连接在读取响应体时关闭"));
        }
        rest.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    rest: &mut Vec<u8>,
    pos: &mut usize,
    deadline: tokio::time::Instant,
) -> Result<String> {
    loop {
        if let Some(i) = rest[*pos..].windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&rest[*pos..*pos + i]).to_string();
            *pos += i + 2;
            return Ok(line);
        }
        let mut buf = [0u8; 8 * 1024];
        let n = tokio::time::timeout_at(deadline, stream.read(&mut buf)).await??;
        if n == 0 {
            return Err(anyhow!("连接在读取行时关闭"));
        }
        rest.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_basics() {
        let p = parse_url("https://223.5.5.5/dns-query").unwrap();
        assert_eq!(p.host, "223.5.5.5");
        assert_eq!(p.port, 443);
        assert_eq!(p.path_query, "/dns-query");

        let p = parse_url("https://dns.google:853/dns-query?x=1").unwrap();
        assert_eq!(p.port, 853);
        assert_eq!(p.path_query, "/dns-query?x=1");
        assert_eq!(p.host_header(), "dns.google:853");
    }

    #[test]
    fn parse_url_rejects_plain_http() {
        assert!(parse_url("http://example.com/").is_err());
    }

    #[test]
    fn join_url_handles_relative() {
        let base = parse_url("https://cdn.jsdelivr.net/gh/a/b.txt").unwrap();
        assert_eq!(
            join_url(&base, "/gh/c/d.txt").unwrap(),
            "https://cdn.jsdelivr.net/gh/c/d.txt"
        );
    }

    #[test]
    fn find_head_end_works() {
        let buf = b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nbody";
        assert_eq!(find_head_end(buf), Some(25));
    }
}
