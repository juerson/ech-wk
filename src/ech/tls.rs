//! TLS ClientConfig 构建（ECH / 普通 TLS）。
//!
//! ECH 有两个后端（feature `ech-boring` 切换）：
//! - 默认：rustls 0.23 原生 ECH（实验性）——`EchConfig::new(list, ALL_SUPPORTED_SUITES)`
//!   → `with_ech(EchMode::Enable)`，平台证书校验；
//! - `ech-boring`：BoringSSL（Chrome/Cloudflare 同款 ECH 实现，boring crate v4 绑定）。
//!   配置以原始 ECHConfigList 字节装进 per-connection `Ssl`
//!   （`SSL_set1_ech_config_list`），内层 CH 加密/外层构造/padding/retry
//!   重试全部由 BoringSSL 内部完成——绕开 rustls 实验版 ECH 与 CF 边缘的兼容性问题。
//!
//! 普通 TLS（无 ECH）两种后端都不参与：走 `crate::net::PLAIN_TLS`（rustls）。

#[cfg(not(feature = "ech-boring"))]
use anyhow::{anyhow, Result};
#[cfg(not(feature = "ech-boring"))]
use std::sync::Arc;

/// rustls 后端：用 ECHConfigList 原始字节构建带 ECH 的 ClientConfig（平台证书校验）。
#[cfg(not(feature = "ech-boring"))]
pub(crate) fn ech_client_config(ech_bytes: Vec<u8>) -> Result<Arc<rustls::ClientConfig>> {
    use rustls::client::{EchConfig, EchMode};
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::EchConfigListBytes;
    use rustls_platform_verifier::BuilderVerifierExt;

    let ech = EchConfig::new(
        EchConfigListBytes::from(ech_bytes),
        aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|e| anyhow!("解析 ECHConfigList 失败: {}", e))?;

    let provider = aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_ech(EchMode::Enable(ech))
        .map_err(|e| anyhow!("启用 ECH 失败: {}", e))?
        .with_platform_verifier()
        .map_err(|e| anyhow!("初始化平台证书校验失败: {}", e))?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// BoringSSL 后端（ech-boring feature）。
#[cfg(feature = "ech-boring")]
pub(crate) mod boring_ech {
    use anyhow::{anyhow, Result};
    use boring::ssl::{SslConnector, SslMethod, SslRef, SslVerifyMode};
    use foreign_types::ForeignTypeRef;

    /// SslConnector：证书校验用平台信任源
    /// （rustls-native-certs 读 Windows 系统证书库/Linux 证书目录，
    /// 装进 BoringSSL 证书库——BoringSSL 自身不接系统证书库）。
    /// WS 升级无需 ALPN（HTTP/1.1 upgrade）。
    pub(crate) fn connector() -> Result<SslConnector> {
        let mut b = SslConnector::builder(SslMethod::tls())
            .map_err(|e| anyhow!("SslConnector builder: {}", e))?;
        b.set_verify(SslVerifyMode::PEER);
        // rustls-native-certs 0.8：返回 CertificateResult（.certs 成功项 / .errors 平台错误）
        let loaded = rustls_native_certs::load_native_certs();
        if !loaded.errors.is_empty() {
            return Err(anyhow!(
                "读取平台信任证书失败: {:?}",
                loaded.errors
            ));
        }
        let store = b.cert_store_mut();
        let mut added = 0usize;
        for c in &loaded.certs {
            if let Ok(x) = boring::x509::X509::from_der(c.as_ref()) {
                let _ = store.add_cert(&x);
                added += 1;
            }
        }
        if added == 0 {
            return Err(anyhow!("平台信任证书库为空,无法校验服务端证书"));
        }
        Ok(b.build())
    }

    /// 握手前把原始 ECHConfigList 装进 per-connection Ssl。
    /// 内层 CH 加密/外层构造/padding/retry 重试全部由 BoringSSL 内部完成。
    pub(crate) fn install_client_ech_config_list(
        ssl: &mut boring::ssl::Ssl,
        list: &[u8],
    ) -> Result<()> {
        unsafe {
            let rc = boring_sys::SSL_set1_ech_config_list(ssl.as_ptr(), list.as_ptr(), list.len());
            if rc != 1 {
                return Err(anyhow!("SSL_set1_ech_config_list failed"));
            }
        }
        Ok(())
    }

    /// ECH 是否被服务器接受（best-effort 日志；BoringSSL 内部已自动处理
    /// retry_configs 重试,这里只报告最终协商结果）。
    pub(crate) fn ech_accepted(ssl: &SslRef) -> bool {
        unsafe { boring_sys::SSL_ech_accepted(ssl.as_ptr()) == 1 }
    }
}
