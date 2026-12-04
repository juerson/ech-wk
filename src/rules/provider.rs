//! RULE-SET 提供者：URL/本地文件获取、缓存、格式嗅探（移植 Go ruleProvider 段）。
//!
//! - type: http → 下载缓存到 exe 相对 `ruleset/` 目录（interval 秒内直接用缓存，
//!   下载失败回退旧缓存）；type: file → 直接读本地文件。
//! - format: text / mrs（mrs 按 zstd 魔数嗅探，或显式声明）；mihomo 二进制规则集
//!   解码见 [`super::mrs`]。
//! - 下载走最小 HTTP 客户端 + 钉 IP（域名经 direct DoH 解析，不经系统 DNS）。

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Result};

use crate::config::consts;
use crate::net::httpclient::{GetRequest, HttpClient};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderFormat {
    Text,
    Mrs,
}

#[derive(Debug, Clone)]
pub struct RuleProvider {
    pub name: String,
    /// http(s) URL；本地文件时为空（inline 时为原始路径写法）
    pub url: String,
    /// 本地缓存/文件路径
    pub cache_path: PathBuf,
    pub format: ProviderFormat,
    /// 刷新间隔
    pub interval: Duration,
}

impl RuleProvider {
    pub fn is_local(&self) -> bool {
        !self.url.starts_with("http://") && !self.url.starts_with("https://")
    }

    pub fn cache_key(&self) -> String {
        if self.is_local() {
            format!("file:{}", self.cache_path.display())
        } else {
            self.url.clone()
        }
    }

    pub fn describe(&self) -> String {
        if !self.name.is_empty() {
            self.name.clone()
        } else {
            self.url.clone()
        }
    }
}

/// 解析 rule-providers 中的格式声明；`mrs` 显式支持，其余按 text。
pub fn parse_format(format: &str) -> Result<ProviderFormat> {
    match format.trim().to_ascii_lowercase().as_str() {
        "" | "text" | "yaml" => Ok(ProviderFormat::Text),
        "mrs" => Ok(ProviderFormat::Mrs),
        other => Err(anyhow!("不支持的 format: {}", other)),
    }
}

/// 无显式 path 时的缓存路径：exe 目录 `ruleset/` 下，键 = fnv1a64(url) 前 16 hex + 名。
pub fn default_cache_path(url: &str, name: &str) -> PathBuf {
    crate::config::exe_dir().join("ruleset").join(format!(
        "{:016x}-{}.txt",
        fnv1a64(url.as_bytes()),
        sanitize_file_name(name)
    ))
}

pub fn sanitize_file_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_lowercase()
                || c.is_ascii_uppercase()
                || c.is_ascii_digit()
                || c == '.'
                || c == '-'
                || c == '_'
            {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// fnv1a64（确定性哈希，缓存文件名用）。
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn cache_fresh(path: &Path, interval: Duration) -> bool {
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(mtime) => {
            let age = mtime.elapsed().unwrap_or(Duration::from_secs(0));
            age < interval
        }
        Err(_) => false,
    }
}

/// 获取规则集内容（对应 Go fetchRuleSet）：
/// 本地文件直读；缓存未过期直用缓存；否则下载写缓存；失败回退缓存。
pub async fn fetch(p: &RuleProvider) -> Result<Vec<u8>> {
    if p.is_local() {
        return std::fs::read(&p.cache_path).map_err(|e| anyhow!("规则集读取失败: {}", e));
    }
    if cache_fresh(&p.cache_path, p.interval) {
        if let Ok(data) = std::fs::read(&p.cache_path) {
            return Ok(data);
        }
    }
    match download(&p.url).await {
        Ok(data) => {
            if let Some(dir) = p.cache_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = std::fs::write(&p.cache_path, &data) {
                crate::log_warn!("规则", "缓存写入失败: {}", e);
            }
            Ok(data)
        }
        Err(e) => {
            if let Ok(data) = std::fs::read(&p.cache_path) {
                crate::log_warn!("规则", "下载失败,回退本地缓存: {} ({})", p.url, e);
                return Ok(data);
            }
            Err(e)
        }
    }
}

/// 下载规则集（钉 IP：域名经 direct DoH 解析）。
pub async fn download(url: &str) -> Result<Vec<u8>> {
    let (host, port) = parse_http_url(url)?;
    let pinned = crate::dns::resolver::resolve_pinned_ip(&host, port, None).await?;
    let client = HttpClient::new();
    let resp = client
        .get(&GetRequest {
            url: url.to_string(),
            accept: "*/*".to_string(),
            pinned: Some(pinned),
            timeout: consts::RULESET_TIMEOUT,
            max_body: consts::RULESET_BODY_LIMIT,
        })
        .await?;
    Ok(resp.body)
}

fn parse_http_url(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| anyhow!("规则集仅支持 https URL: {}", url))?;
    let hostport = rest.split(['/', '?']).next().unwrap_or(rest);
    let (host, port) = match hostport.rfind(':') {
        Some(i) => (
            &hostport[..i],
            hostport[i + 1..].parse::<u16>().unwrap_or(443),
        ),
        None => (hostport, 443),
    };
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_parse() {
        assert_eq!(parse_format("text").unwrap(), ProviderFormat::Text);
        assert_eq!(parse_format("").unwrap(), ProviderFormat::Text);
        assert_eq!(parse_format("mrs").unwrap(), ProviderFormat::Mrs);
        assert!(parse_format("xml").is_err());
    }

    #[test]
    fn fnv_deterministic() {
        assert_eq!(fnv1a64(b"abc"), fnv1a64(b"abc"));
        assert_ne!(fnv1a64(b"abc"), fnv1a64(b"abd"));
    }

    #[test]
    fn sanitize() {
        assert_eq!(sanitize_file_name("reject"), "reject");
        assert_eq!(sanitize_file_name("a/b:c"), "a_b_c");
    }
}
