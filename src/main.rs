//! ech-wk 客户端（Rust 版）入口。
//!
//! 启动顺序（对齐 Go main）：
//!   直连 DoH → ECH 管理器 → 解析器 → 部署探测(后台)+预建池 → 规则引擎 → 代理服务器

use std::sync::Arc;

use ech_workers_rs::app_config;
use ech_workers_rs::config::{self, Config, RoutingMode};
use ech_workers_rs::ctx::Ctx;
use ech_workers_rs::dns::doh::DohClient;
use ech_workers_rs::dns::ip_pool::IpPool;
use ech_workers_rs::dns::resolver::{self, DnsResolver};
use ech_workers_rs::dns::DohSpec;
use ech_workers_rs::ech::EchProvider;
use ech_workers_rs::tunnel::servermode::{self, ServerMode};
use ech_workers_rs::tunnel::transport::{parse_server_addr, worker_candidate_ips};
use ech_workers_rs::{args, log_error, log_info, log_warn, log, proxy, rules};

/// 默认值 ← config.json ← CLI 参数
fn build_config(a: &args::Args) -> Config {
    let mut cfg = Config::default();
    app_config::apply_to(&mut cfg);

    if let Some(v) = &a.listen {
        cfg.listen_addr = v.clone();
    }
    if let Some(v) = &a.server {
        cfg.server_addr = v.clone();
    }
    if let Some(v) = &a.ip {
        cfg.server_ip = v.clone();
    }
    if let Some(v) = &a.token {
        cfg.token = v.clone();
    }
    if let Some(v) = &a.dns {
        cfg.dns_server = v.clone();
    }
    if let Some(v) = &a.ech {
        cfg.ech_domain = v.clone();
    }
    if let Some(v) = a.use_ech {
        cfg.use_ech = v;
    }
    if let Some(v) = &a.routing {
        let (mode, is_alias) = RoutingMode::parse(v);
        match mode {
            Some(m) => {
                cfg.routing_mode = m;
                if is_alias {
                    log_info!("分流", "bypass_cn 已并入 rule 模式(默认规则即中国大陆分流)");
                }
            }
            None => {
                log_warn!("分流", "未知的分流模式: {},使用 rule", v);
                cfg.routing_mode = RoutingMode::Rule;
            }
        }
    }
    if let Some(v) = &a.rule_config {
        cfg.rule_config_path = v.clone();
    }
    if let Some(v) = &a.direct_dns {
        cfg.direct_dns = v.clone();
    }
    if let Some(v) = &a.classify_dns {
        cfg.classify_dns = v.clone();
    }
    if let Some(v) = a.fallback_system {
        cfg.fallback_system = v;
    }
    if let Some(v) = a.ws_pool {
        cfg.ws_pool_size = v;
    }
    if let Some(v) = &a.server_mode {
        cfg.server_mode_flag = v.clone();
    }
    cfg
}

#[tokio::main]
async fn main() {
    let a = args::parse();

    // gen-token 子命令:生成 token 候选后直接退出,不进代理主流程
    if let Some(args::Commands::GenToken) = a.command {
        args::run_gen_token();
        return;
    }

    log::init_from_env();

    if let Some(v) = &a.log_level {
        if !v.trim().is_empty() && !log::set_level(v) {
            log_warn!("启动", "未知日志级别: {},使用默认 info", v);
        }
    }

    let cfg = Arc::new(build_config(&a));

    if cfg.server_addr.is_empty() {
        log_error!(
            "启动",
            "必须指定服务端地址 -f\n\n示例:\n  ./ech-workers -l 127.0.0.1:30000 -f your-worker.workers.dev:443 -token your-token"
        );
        std::process::exit(1);
    }

    // 1. 直连 DoH（先建；ECH 查询端点引导也用它；缺省字面 IP，零引导）
    let direct_doh = Arc::new(DohClient::new(DohSpec::parse(&cfg.direct_dns)));
    resolver::set_direct_doh(Arc::clone(&direct_doh));

    // 2. ECH（默认关闭；开启后查询/刷新失败自动降级，不阻塞启动）
    let ech = if cfg.use_ech {
        let ech_doh = Arc::new(DohClient::new(DohSpec::parse(&cfg.dns_server)));
        Some(Arc::new(EchProvider::new(
            true,
            cfg.ech_domain.clone(),
            ech_doh,
        )))
    } else {
        None
    };
    if let Some(e) = &ech {
        e.warmup().await;
        e.spawn_refresh_loop();
    }

    // 3. DoH 客户端与防泄漏解析器（classify 上游两阶段注入）
    let resolver = Arc::new(DnsResolver::new(Arc::clone(&direct_doh), cfg.fallback_system));
    let ctx = Arc::new(Ctx {
        cfg: Arc::clone(&cfg),
        ip_pool: Arc::new(IpPool::parse(&cfg.server_ip)),
        resolver: Arc::clone(&resolver),
        ech: ech.clone(),
        router: tokio::sync::RwLock::new(None),
        pool: tokio::sync::Mutex::new(None),
        tunnel_doh: tokio::sync::Mutex::new(None),
        sticky_ip: std::sync::Mutex::new(None),
        // 并发握手上限 + 启动节流：突发（如 DNS 泄漏测试站的几十路并发连接）
        // 排队平滑，防止握手风暴触发 CF 边缘限速（ECH 握手 deadline 超时的主因）
        dial_permits: Arc::new(tokio::sync::Semaphore::new(
            config::consts::DIAL_MAX_CONCURRENT,
        )),
        last_dial_start: std::sync::Mutex::new(None),
    });

    // 分类判定/UDP 中继的 DNS 经 Worker 隧道在出口侧解析（不落本地/国内 DNS）
    let tunnel_doh =
        ech_workers_rs::dns::tunnel_doh::TunneledDoh::new(DohSpec::parse(&cfg.classify_dns), &ctx);
    ech_workers_rs::dns::tunnel_doh::register(&ctx, tunnel_doh).await;

    // 4. 服务端类型探测：仅根据地址做轻量 HTTP 探测（非 WS，不进 DO）；
    //    探测在后台进行，不阻塞启动；确认 Worker 后再启用预建池。
    tokio::spawn(ensure_server_mode_and_pool(Arc::clone(&ctx)));

    // 5. 规则引擎（rule 模式）
    match cfg.routing_mode {
        RoutingMode::Rule => {
            let path = config::resolve_exe_relative(&cfg.rule_config_path);
            match rules::load_router(&path).await {
                Ok(rt) => {
                    log_info!("启动", "分流模式: 规则分流({})", rt.stats());
                    *ctx.router.write().await = Some(Arc::clone(&rt));
                    rules::spawn_hot_update(rt, Arc::clone(&ctx));
                }
                Err(e) => {
                    log_warn!("规则", "规则加载失败,所有目标走代理: {}", e);
                }
            }
        }
        RoutingMode::Global => {
            log_info!("启动", "分流模式: 全局代理");
        }
        RoutingMode::None => {
            log_info!("启动", "分流模式: 全部直连");
        }
    }

    proxy::run_proxy_server(ctx).await;
}

/// 后台探测部署类型并按需启用预建池（Go resolveServerMode + ensureWSPool）。
async fn ensure_server_mode_and_pool(ctx: Arc<Ctx>) {
    let mode = match servermode::resolve_flag(&ctx.cfg.server_mode_flag) {
        Some(m) => m,
        None => {
            let (host, port) = match parse_server_addr(&ctx.cfg.server_addr) {
                Ok(ep) => (ep.host, ep.port),
                Err(_) => {
                    servermode::set_server_mode(ServerMode::Unknown);
                    return;
                }
            };
            let candidates = worker_candidate_ips(&ctx, &host).await;
            servermode::probe(&host, port, &candidates, ctx.ech.as_ref()).await
        }
    };
    servermode::set_server_mode(mode);
    log_info!("连接", "部署类型: {}", mode_name(mode));

    if ctx.cfg.routing_mode == RoutingMode::None || ctx.cfg.ws_pool_size <= 0 {
        return;
    }
    match mode {
        ServerMode::Worker => {
            if let Some(pool) =
                ech_workers_rs::tunnel::pool::WsPool::spawn(ctx.cfg.ws_pool_size as usize, Arc::clone(&ctx))
            {
                *ctx.pool.lock().await = Some(pool);
                log_info!(
                    "连接",
                    "WebSocket 预建池已启用(空闲目标 {} 条,-ws-pool 调整/0 关闭)",
                    ctx.cfg.ws_pool_size
                );
            }
        }
        ServerMode::Do => {
            log_info!("连接", "检测到 DO 部署: 已关闭预建池，候选竞速降为 1");
        }
        ServerMode::Unknown => {
            log_info!("连接", "部署类型未识别: 使用保守模式(无预建池, 单候选)");
        }
    }
}

fn mode_name(m: ServerMode) -> &'static str {
    match m {
        ServerMode::Worker => "Worker",
        ServerMode::Do => "DO",
        ServerMode::Unknown => "未知",
    }
}
