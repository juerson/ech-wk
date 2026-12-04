//! 网络底座：TLS 拨号助手、PRNG、base64url 编码（全项目共用）。

pub mod httpclient;

use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{anyhow, Result};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// 平台证书校验的普通 TLS 配置（进程内单例；DoH/规则下载/隧道内 TLS 共用）。
pub static PLAIN_TLS: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .expect("默认 TLS 协议版本")
            .with_platform_verifier()
            .expect("平台证书校验初始化失败")
            .with_no_client_auth(),
    )
});

/// TCP + TLS 拨号（SNI/证书校验用 host，连接地址由调用方钉住）。
pub async fn tls_dial(
    host: &str,
    addr: SocketAddr,
    timeout: Duration,
    config: Option<&Arc<rustls::ClientConfig>>,
) -> Result<TlsStream<TcpStream>> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr)).await??;
    let _ = tcp.set_nodelay(true);
    tls_upgrade(host, tcp, timeout, config).await
}

/// 在既有流（TCP / WS 隧道）上完成 TLS 握手（隧道内 TLS 复用）。
pub async fn tls_upgrade<S>(
    host: &str,
    stream: S,
    timeout: Duration,
    config: Option<&Arc<rustls::ClientConfig>>,
) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let cfg = config.cloned().unwrap_or_else(|| PLAIN_TLS.clone());
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("无效的 TLS 主机名: {}", host))?;
    let connector = TlsConnector::from(cfg);
    let upgraded = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("TLS 握手超时: {}", host))??;
    Ok(upgraded)
}

// ---- base64url（无填充；DoH GET `?dns=` 参数，RFC 8484）----

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL[(n >> 18) as usize & 63] as char);
        out.push(B64URL[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64URL[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[n as usize & 63] as char);
        }
    }
    out
}

// ---- PRNG（CIDR 随机取主机位；非密码学场景）----

/// xorshift64*；种子取自当前时间纳秒与地址熵。
pub struct Rng(u64);

impl Rng {
    pub fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos() as u64;
        let addr = &self_seed_entropy() as *const _ as u64;
        Rng(nanos ^ addr ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// [0, n) 的均匀随机数（n > 0）。
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

fn self_seed_entropy() -> u8 {
    0
}

impl Default for Rng {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        assert_eq!(base64url_encode(b""), "");
        assert_eq!(base64url_encode(b"f"), "Zg");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(b"foo"), "Zm9v");
        assert_eq!(base64url_encode(b"foob"), "Zm9vYg");
        assert_eq!(base64url_encode(&[0, 1, 254, 255]), "AAH-_w");
    }

    #[test]
    fn rng_stays_in_range() {
        let mut rng = Rng::new();
        for n in [1u64, 2, 3, 7, 65536] {
            for _ in 0..100 {
                assert!(rng.below(n) < n);
            }
        }
    }
}
