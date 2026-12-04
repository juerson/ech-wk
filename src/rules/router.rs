//! 规则文件加载与热更新（移植 client-core `router.go` 的 loadRouter/build 段）。
//!
//! 支持 clash 风格 rules.yaml（rule-providers + rules）与旧版逐行文本格式；
//! 首次运行自动生成默认规则；URL 规则集按 interval 缓存 + 每小时热更新。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde::Deserialize;

use crate::config::consts;
use crate::ctx::Ctx;
use crate::log_info;
use crate::log_warn;

use super::engine::{IpSet, ProviderRef, Router, RuleAction};
use super::mrs::{self, MrsBody};
use super::provider::{fetch, default_cache_path, parse_format, ProviderFormat, RuleProvider};

// ---- rules.yaml 结构（clash 风格，兼容 ssp-client-go / client-core） ----

#[derive(Debug, Deserialize)]
struct RuleProviderConfig {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    behavior: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    path: String,
    /// 秒
    #[serde(default)]
    interval: u64,
}

#[derive(Debug, Deserialize)]
struct RulesFile {
    #[serde(default, rename = "rule-providers")]
    rule_providers: HashMap<String, RuleProviderConfig>,
    #[serde(default)]
    rules: Vec<String>,
}

/// 首次运行生成的默认规则（rules.yaml，clash 风格；语义等价旧 bypass_cn + 广告过滤）。
const DEFAULT_RULES_YAML: &str = r#"# ech-wk 分流规则(首次运行自动生成,可自行修改)
# clash 风格,与 client-core(Go 版) 的 rules.yaml 兼容
# 动作: PROXY / DIRECT / REJECT(REJECT 即拦截,可用于广告过滤)
# no-resolve: IP 规则只匹配"目标本身就是 IP"的连接,不为判定发起 DNS 解析
# 内置: 私有网段与本地域名始终 DIRECT,无需在此声明

rule-providers:
  reject:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt"
    path: ./ruleset/reject.txt
    interval: 86400
  private:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/private.txt"
    path: ./ruleset/private.txt
    interval: 86400
  direct:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt"
    path: ./ruleset/direct.txt
    interval: 86400
  cncidr:
    type: http
    behavior: ipcidr
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/cncidr.txt"
    path: ./ruleset/cncidr.txt
    interval: 86400
  gfw:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt"
    path: ./ruleset/gfw.txt
    interval: 86400

rules:
  - RULE-SET,reject,REJECT
  - RULE-SET,private,DIRECT,no-resolve
  - RULE-SET,direct,DIRECT
  - RULE-SET,cncidr,DIRECT,no-resolve
  - RULE-SET,gfw,PROXY
  - FINAL,PROXY
"#;

/// 旧版文本格式默认规则（-rule-config 指向 .txt 时生成）。
const DEFAULT_RULES_TEXT: &str = r#"# ech-wk 分流规则(首次运行自动生成,可自行修改)
# 语法: 类型,值,动作[,no-resolve]   动作: PROXY / DIRECT / REJECT
# 类型: DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX /
#       IP-CIDR / IP-CIDR6 / RULE-SET / FINAL
# 内置: 私有网段与本地域名始终 DIRECT,无需在此声明
# no-resolve: 该 IP 规则只匹配"目标本身就是 IP"的连接,不为判定发起 DNS 解析
# 规则自上而下生效,首条命中即定论;FINAL 为兜底动作

RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/private.txt,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt,DIRECT
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/cncidr.txt,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt,PROXY
FINAL,PROXY
"#;

/// 下载失败且无缓存的兜底规则（极简 CN 域名表）。
const FALLBACK_CN_SUFFIXES: &[&str] = &[
    "baidu.com", "qq.com", "taobao.com", "tmall.com", "alipay.com", "jd.com",
    "163.com", "126.com", "weibo.com", "bilibili.com", "zhihu.com", "douban.com",
    "sohu.com", "douyin.com", "kuaishou.com", "mi.com", "iqiyi.com", "youku.com",
    "ximalaya.com", "aliyun.com", "tencent.com", "meituan.com", "dianping.com",
];

fn is_yaml_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()),
        Some(ref e) if e == "yaml" || e == "yml"
    )
}

/// 加载（必要时生成）规则文件并构建路由器。
/// .yaml/.yml → clash 风格 YAML；其他扩展名 → 旧版逐行文本格式。
pub async fn load_router(path: &Path) -> Result<Arc<Router>> {
    if !path.exists() {
        let content = if is_yaml_path(path) {
            DEFAULT_RULES_YAML
        } else {
            DEFAULT_RULES_TEXT
        };
        match std::fs::write(path, content) {
            Ok(()) => log_info!("规则", "已生成默认规则文件: {}", path.display()),
            Err(e) => log_warn!("规则", "默认规则文件生成失败: {}", e),
        }
    }
    build_router(path).await
}

/// 构建路由器：解析规则文件 + 并行预取规则集 + 绑定 + finalize。
pub async fn build_router(path: &Path) -> Result<Arc<Router>> {
    let mut rt = Router::new(&path.to_string_lossy());
    let mut providers: HashMap<String, Arc<RuleProvider>> = HashMap::new();
    let mut refs: Vec<ProviderRef> = Vec::new();

    if is_yaml_path(path) {
        load_yaml_file(path, &mut rt, &mut providers, &mut refs)?;
    } else {
        load_text_file(path, &mut rt, &mut providers, &mut refs)?;
    }

    // 并行预取规则集（首次无缓存时避免串行超时阻塞启动；同一数据源只取一次）
    let mut fetched: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    let mut set = tokio::task::JoinSet::new();
    for p in providers.values() {
        let key = p.cache_key();
        if fetched.contains_key(&key) {
            continue;
        }
        fetched.insert(key.clone(), None); // 占位防重复
        let p = Arc::clone(p);
        set.spawn(async move { (p.cache_key(), fetch(&p).await.ok()) });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((key, data)) = joined {
            fetched.insert(key, data);
        }
    }

    // 按规则顺序绑定（动作随引用各自绑定）
    let mut attempted = 0usize;
    let mut ok_count = 0usize;
    for r in &refs {
        let Some(p) = providers.get(&r.provider) else { continue };
        attempted += 1;
        let Some(Some(data)) = fetched.get(&p.cache_key()) else { continue };
        match add_provider_entries(&mut rt, data, &p.describe(), r.action, r.no_resolve) {
            Ok((domains, ips)) => {
                if is_ad_provider(r, p) {
                    if let Ok(text) = std::str::from_utf8(data) {
                        rt.mark_ad_entries(text);
                    }
                }
                p_ok_log(p, r, domains, ips);
                ok_count += 1;
            }
            Err(e) => log_warn!("规则", "规则集解析失败: {}: {}", p.describe(), e),
        }
    }

    // 兜底：配置了 URL 规则集但全部失败且没有加载到任何域名 → 注入极简内置表
    if attempted > 0 && ok_count == 0 && rt.exact.len() + rt.suffix.len() == 0 {
        log_warn!("规则", "所有 URL 规则集加载失败,注入内置极简 CN 规则(可稍后重启重试)");
        for d in FALLBACK_CN_SUFFIXES {
            rt.add_exact(d, RuleAction::Direct);
            rt.add_suffix(d, RuleAction::Direct);
        }
    }

    rt.providers = providers.values().cloned().collect();
    rt.finalize();
    Ok(Arc::new(rt))
}

fn p_ok_log(p: &RuleProvider, r: &ProviderRef, domains: usize, ips: usize) {
    log_info!(
        "规则",
        "{} → {}: {} 域名, {} IP 段",
        p.describe(),
        r.action.as_str(),
        domains,
        ips
    );
}

/// 规则集是否属于广告过滤来源（默认规则的 reject 提供者）。
fn is_ad_provider(r: &ProviderRef, p: &RuleProvider) -> bool {
    if r.action != RuleAction::Reject {
        return false;
    }
    let name = p.name.to_ascii_lowercase();
    name == "reject" || name.contains("adblock") || name.contains("ad-filter")
        || name.contains("anti-ad")
}

// ---- 规则文件解析 ----

fn load_yaml_file(
    path: &Path,
    rt: &mut Router,
    providers: &mut HashMap<String, Arc<RuleProvider>>,
    refs: &mut Vec<ProviderRef>,
) -> Result<()> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("读取规则文件失败: {}", e))?;
    let cfg: RulesFile = serde_yaml::from_str(&data)
        .map_err(|e| anyhow!("解析 rules.yaml 失败: {}", e))?;

    // 先注册提供者（名字排序保证日志稳定）
    let mut names: Vec<&String> = cfg.rule_providers.keys().collect();
    names.sort();
    for name in names {
        match register_yaml_provider(name, &cfg.rule_providers[name]) {
            Ok(p) => {
                providers.insert(name.clone(), Arc::new(p));
            }
            Err(e) => log_warn!("规则", "规则提供者 {} 被跳过: {}", name, e),
        }
    }

    // 再逐条解析规则（RULE-SET 按名引用）
    for (i, line) in cfg.rules.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Err(e) = add_rule_line(line, rt, providers, refs, true) {
            crate::log_debug!("规则", "第 {} 条规则被跳过: {}", i + 1, e);
        }
    }
    Ok(())
}

fn register_yaml_provider(name: &str, cfg: &RuleProviderConfig) -> Result<RuleProvider> {
    let format = parse_format(&cfg.format)?;

    let url = match cfg.r#type.trim().to_ascii_lowercase().as_str() {
        "http" | "" => {
            if cfg.url.is_empty() {
                return Err(anyhow!("type: http 需要 url"));
            }
            cfg.url.clone()
        }
        "file" => String::new(),
        other => return Err(anyhow!("不支持的 type: {}", other)),
    };

    match cfg.behavior.trim().to_ascii_lowercase().as_str() {
        "" | "domain" | "ipcidr" | "classical" => {}
        other => crate::log_debug!("规则", "提供者 {} 的 behavior={:?} 未识别(不影响加载)", name, other),
    }

    let cache_path = if !cfg.path.is_empty() {
        crate::config::resolve_exe_relative(&cfg.path)
    } else if url.is_empty() {
        return Err(anyhow!("type: file 需要 path"));
    } else {
        default_cache_path(&url, name)
    };
    let interval = if cfg.interval > 0 {
        Duration::from_secs(cfg.interval)
    } else {
        consts::RULESET_REFRESH
    };

    Ok(RuleProvider {
        name: name.to_string(),
        url,
        cache_path,
        format,
        interval,
    })
}

fn load_text_file(
    path: &Path,
    rt: &mut Router,
    providers: &mut HashMap<String, Arc<RuleProvider>>,
    refs: &mut Vec<ProviderRef>,
) -> Result<()> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| anyhow!("打开规则文件失败: {}", e))?;
    for (i, line) in data.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Err(e) = add_rule_line(line, rt, providers, refs, false) {
            crate::log_debug!("规则", "第 {} 行被跳过: {}", i + 1, e);
        }
    }
    Ok(())
}

/// 行内 RULE-SET（旧文本格式：直接写 URL/路径）。
fn register_inline_provider(source: &str, providers: &mut HashMap<String, Arc<RuleProvider>>) -> Arc<RuleProvider> {
    let p = if source.starts_with("http://") || source.starts_with("https://") {
        RuleProvider {
            name: source
                .rsplit('/')
                .next()
                .unwrap_or(source)
                .split('?')
                .next()
                .unwrap_or(source)
                .to_string(),
            url: source.to_string(),
            cache_path: default_cache_path(source, source),
            format: ProviderFormat::Text,
            interval: consts::RULESET_REFRESH,
        }
    } else {
        RuleProvider {
            name: Path::new(source)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| source.to_string()),
            url: String::new(),
            cache_path: crate::config::resolve_exe_relative(source),
            format: ProviderFormat::Text,
            interval: consts::RULESET_REFRESH,
        }
    };
    let key = p.cache_key();
    if let Some(existing) = providers.values().find(|old| old.cache_key() == key) {
        return Arc::clone(existing);
    }
    let arc = Arc::new(p);
    providers.insert(arc.name.clone(), Arc::clone(&arc));
    arc
}

/// 解析单条规则（对应 Go addRuleLine）。
fn add_rule_line(
    line: &str,
    rt: &mut Router,
    providers: &mut HashMap<String, Arc<RuleProvider>>,
    refs: &mut Vec<ProviderRef>,
    is_yaml: bool,
) -> Result<()> {
    let parts: Vec<String> = line.split(',').map(|s| s.trim().to_string()).collect();
    let typ = parts[0].to_ascii_uppercase();

    let need = |n: usize| -> Result<()> {
        if parts.len() < n {
            Err(anyhow!("参数不足: {}", line))
        } else {
            Ok(())
        }
    };
    let action = |idx: usize| -> Result<RuleAction> {
        RuleAction::parse(&parts[idx]).ok_or_else(|| anyhow!("未知动作: {}", parts[idx]))
    };

    match typ.as_str() {
        "FINAL" | "MATCH" => {
            need(2)?;
            rt.default_act = action(1)?;
            Ok(())
        }
        "DOMAIN" => {
            need(3)?;
            let a = action(2)?;
            rt.add_exact(&parts[1].to_ascii_lowercase(), a);
            Ok(())
        }
        "DOMAIN-SUFFIX" => {
            need(3)?;
            let a = action(2)?;
            let d = parts[1].to_ascii_lowercase();
            rt.add_suffix(&d, a);
            rt.add_exact(&d, a); // DOMAIN-SUFFIX 包含域名自身（clash 语义）
            Ok(())
        }
        "DOMAIN-KEYWORD" => {
            need(3)?;
            let a = action(2)?;
            rt.add_keyword(&parts[1].to_ascii_lowercase(), a);
            Ok(())
        }
        "DOMAIN-REGEX" => {
            need(3)?;
            let a = action(2)?;
            rt.add_regex(&parts[1], a)
        }
        "IP-CIDR" | "IP-CIDR6" => {
            need(3)?;
            let a = action(2)?;
            let no_resolve = has_no_resolve(&parts[3..]);
            let mut set = IpSet::new(&format!("{}:{}", typ, parts[1]), a, no_resolve);
            set.add_cidr(&parts[1])?;
            rt.add_ip_set(set);
            Ok(())
        }
        "RULE-SET" => {
            need(3)?;
            let a = action(2)?;
            let no_resolve = has_no_resolve(&parts[3..]);
            if providers.contains_key(&parts[1]) {
                refs.push(ProviderRef {
                    provider: parts[1].clone(),
                    action: a,
                    no_resolve,
                });
                Ok(())
            } else {
                if is_yaml {
                    return Err(anyhow!("未定义的规则提供者: {}(需在 rule-providers 中声明)", parts[1]));
                }
                let p = register_inline_provider(&parts[1], providers);
                refs.push(ProviderRef {
                    provider: p.name.clone(),
                    action: a,
                    no_resolve,
                });
                Ok(())
            }
        }
        _ => Err(anyhow!("不支持的规则类型: {}", typ)),
    }
}

fn has_no_resolve(parts: &[String]) -> bool {
    parts.iter().any(|p| p.eq_ignore_ascii_case("no-resolve"))
}

// ---- 规则集内容解析 ----

/// 解析文本规则集内容：clash payload / 纯文本 / chn_ip.txt 风格起止段。
/// 返回 (域名条数, IP 段条数)。mrs 二进制走 [`super::mrs`]。
pub fn add_provider_entries(
    rt: &mut Router,
    data: &[u8],
    name: &str,
    action: RuleAction,
    no_resolve: bool,
) -> Result<(usize, usize)> {
    match mrs::detect(data) {
        mrs::Detected::Mrs => return add_mrs_entries(rt, data, name, action, no_resolve),
        mrs::Detected::Srs => {
            return Err(anyhow!("sing-box .srs 规则集暂不支持: {}", name));
        }
        mrs::Detected::Text => {}
    }

    let text = String::from_utf8_lossy(data);
    let mut set = IpSet::new(&format!("ruleset:{}", name), action, no_resolve);
    let mut domains = 0usize;
    let mut ips = 0usize;

    for raw in text.lines() {
        let mut line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("payload:") {
            continue;
        }
        line = line.trim_start_matches('-').trim();
        let line = line.trim_matches(|c| c == '"' || c == '\'');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        // chn_ip.txt 风格：起止 IP 两列
        if fields.len() == 2 {
            if let (Ok(s), Ok(e)) = (fields[0].parse::<std::net::IpAddr>(), fields[1].parse::<std::net::IpAddr>()) {
                if set.add_range(s, e).is_ok() {
                    ips += 1;
                    continue;
                }
            }
        }
        let tok = fields[0];
        if tok.contains('/') && set.add_cidr(tok).is_ok() {
            ips += 1;
            continue;
        }
        if let Some(d) = tok.strip_prefix("+.") {
            let d = d.to_ascii_lowercase();
            if super::engine::looks_like_domain(&d) {
                rt.add_exact(&d, action);
                rt.add_suffix(&d, action);
                domains += 1;
            }
        } else if let Some(d) = tok.strip_prefix("*.") {
            let d = d.to_ascii_lowercase();
            if super::engine::looks_like_domain(&d) {
                rt.add_suffix(&d, action);
                domains += 1;
            }
        } else if super::engine::looks_like_domain(tok) {
            let d = tok.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = d.parse::<std::net::IpAddr>() {
                if set.add_range(ip, ip).is_ok() {
                    ips += 1;
                }
                continue;
            }
            rt.add_exact(&d, action);
            domains += 1;
        }
    }
    if set.count() > 0 {
        rt.add_ip_set(set);
    }
    Ok((domains, ips))
}

/// mrs 规则集：domain trie / ipcidr 区间。
fn add_mrs_entries(
    rt: &mut Router,
    data: &[u8],
    name: &str,
    action: RuleAction,
    no_resolve: bool,
) -> Result<(usize, usize)> {
    let decoded = mrs::parse(data).map_err(|e| anyhow!("mrs 解码失败({}): {}", name, e))?;
    let mut domains = 0usize;
    let mut ips = 0usize;
    match decoded.body {
        MrsBody::Domain(entries) => {
            for e in entries {
                let d = e.name.to_ascii_lowercase();
                if e.sub_only {
                    rt.add_suffix(&d, action);
                } else {
                    rt.add_exact(&d, action);
                }
                domains += 1;
            }
        }
        MrsBody::IpRange(ranges) => {
            let mut set = IpSet::new(&format!("ruleset:{}", name), action, no_resolve);
            for (from, to) in ranges {
                if set.add_range(from, to).is_ok() {
                    ips += 1;
                }
            }
            if set.count() > 0 {
                rt.add_ip_set(set);
            }
        }
    }
    Ok((domains, ips))
}

// ---- 热更新 ----

/// 后台热更新：每小时检查一次 URL 规则集缓存是否超过 interval（对应 Go startAutoUpdate）。
/// 有更新时重建路由器并整体换 Arc；旧循环退出，由新路由器接管。
pub fn spawn_hot_update(router: Arc<Router>, ctx: Arc<Ctx>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut current = router;
        loop {
            tokio::time::sleep(consts::RULE_HOT_UPDATE_TICK).await;
            let mut refreshed = false;
            let providers = current.providers();
            for p in providers {
                if p.is_local() {
                    continue;
                }
                if !cache_stale(&p.cache_path, p.interval) {
                    continue;
                }
                match super::provider::download(&p.url).await {
                    Ok(data) => {
                        if let Some(dir) = p.cache_path.parent() {
                            let _ = std::fs::create_dir_all(dir);
                        }
                        if std::fs::write(&p.cache_path, &data).is_ok() {
                            refreshed = true;
                        } else {
                            log_warn!("规则", "热更新缓存写入失败: {}", p.url);
                        }
                    }
                    Err(e) => {
                        log_warn!("规则", "热更新下载失败,保留旧规则: {}: {}", p.url, e);
                    }
                }
            }
            if !refreshed {
                continue;
            }
            log_info!("规则", "规则集已更新,重新加载...");
            match build_router(Path::new(&current.source_path)).await {
                Ok(nrt) => {
                    log_info!("规则", "热更新完成: {}", nrt.stats());
                    *ctx.router.write().await = Some(Arc::clone(&nrt));
                    current = nrt;
                }
                Err(e) => {
                    log_warn!("规则", "热更新重载失败,沿用旧规则: {}", e);
                }
            }
        }
    })
}

fn cache_stale(path: &Path, interval: Duration) -> bool {
    match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(mtime) => mtime.elapsed().unwrap_or(Duration::from_secs(0)) >= interval,
        Err(_) => true, // 无缓存 → 视为过期
    }
}

// ---- 测试 ----

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_line_domain() {
        let mut rt = Router::new("test");
        let mut providers = HashMap::new();
        let mut refs = Vec::new();
        add_rule_line("DOMAIN-SUFFIX,bing.com,PROXY", &mut rt, &mut providers, &mut refs, true).unwrap();
        assert!(rt.suffix.contains_key("bing.com"));
        assert!(rt.exact.contains_key("bing.com"));
    }

    #[test]
    fn rule_line_final_and_action() {
        let mut rt = Router::new("test");
        let mut providers = HashMap::new();
        let mut refs = Vec::new();
        add_rule_line("FINAL,DIRECT", &mut rt, &mut providers, &mut refs, true).unwrap();
        assert_eq!(rt.default_act, RuleAction::Direct);
    }

    #[test]
    fn rule_line_reject_aliases() {
        let mut rt = Router::new("test");
        let mut providers = HashMap::new();
        let mut refs = Vec::new();
        add_rule_line("DOMAIN,x.com,BLOCK", &mut rt, &mut providers, &mut refs, true).unwrap();
        assert_eq!(rt.exact.get("x.com"), Some(&RuleAction::Reject));
    }

    #[test]
    fn rule_line_cidr_no_resolve() {
        let mut rt = Router::new("test");
        let mut providers = HashMap::new();
        let mut refs = Vec::new();
        add_rule_line("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", &mut rt, &mut providers, &mut refs, true).unwrap();
        assert_eq!(rt.ip_sets_raw().len(), 1);
        assert!(rt.ip_sets_raw()[0].no_resolve);
        rt.finalize();
        assert!(!rt.needs_ip, "全部 no-resolve 时不需要解析判定");
    }

    #[test]
    fn provider_entries_text_payload() {
        let mut rt = Router::new("test");
        let data = b"payload:\n  - '+.google.com'\n  - example.org\n  - 1.2.3.4/32\n  - 5.6.7.0 5.6.7.255\n";
        let (domains, ips) = add_provider_entries(&mut rt, data, "t", RuleAction::Direct, false).unwrap();
        assert_eq!(domains, 2);
        assert_eq!(ips, 2);
        assert!(rt.suffix.contains_key("google.com"));
        assert!(rt.exact.contains_key("example.org"));
    }

    #[test]
    fn provider_entries_marks_ad() {
        let mut rt = Router::new("test");
        let data = b"+.ad.example.com\n";
        rt.mark_ad_entries(std::str::from_utf8(data).unwrap());
        assert!(rt.is_ad_blocked("www.ad.example.com"));
    }

    #[test]
    fn yaml_rule_file() {
        let mut rt = Router::new("test");
        let mut providers = HashMap::new();
        let mut refs = Vec::new();
        load_yaml_str(
            "rule-providers:\n  r:\n    type: http\n    url: \"https://x/y.txt\"\n    path: ./ruleset/r.txt\nrules:\n  - RULE-SET,r,PROXY\n  - FINAL,DIRECT\n",
            &mut rt,
            &mut providers,
            &mut refs,
        )
        .unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].provider, "r");
        assert_eq!(rt.default_act, RuleAction::Direct);
    }

    fn load_yaml_str(
        yaml: &str,
        rt: &mut Router,
        providers: &mut HashMap<String, Arc<RuleProvider>>,
        refs: &mut Vec<ProviderRef>,
    ) -> Result<()> {
        let cfg: RulesFile = serde_yaml::from_str(yaml)?;
        let mut names: Vec<&String> = cfg.rule_providers.keys().collect();
        names.sort();
        for name in names {
            let p = register_yaml_provider(name, &cfg.rule_providers[name])?;
            providers.insert(name.clone(), Arc::new(p));
        }
        for line in &cfg.rules {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            add_rule_line(line, rt, providers, refs, true)?;
        }
        Ok(())
    }
}
