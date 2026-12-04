//! ech-wk 客户端核心库（Rust 版，与 client-core Go 版行为对齐）。
//!
//! 模块划分：
//!   args.rs        Go 兼容 CLI 解析
//!   config.rs      运行时配置 + 常量
//!   app_config.rs  GUI 共享 config.json 读取
//!   log.rs         分级 + 限频日志
//!   net/           TLS 拨号 + 最小 HTTP 客户端（全项目共用）
//!   dns/           DoH 客户端 + 防泄漏解析器（direct/classify 双上游）
//!   ech/           ECH 管理器（获取/刷新/熔断降级）
//!   tunnel/        WS 连接层（竞速拨号/预建池/部署探测/额度熔断/隧道管线）
//!   rules/         分流规则引擎（clash 风格 rules.yaml + .mrs）
//!   proxy/         本地代理服务器（SOCKS5/HTTP/UDP）

pub mod app_config;
pub mod args;
pub mod config;
pub mod ctx;
pub mod dns;
pub mod ech;
pub mod log;
pub mod net;
pub mod proxy;
pub mod rules;
pub mod tunnel;
