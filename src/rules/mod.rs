//! 分流规则引擎（clash 风格 rules.yaml + .mrs 规则集）。
//!
//! - [`router::load_router`]：加载（必要时首跑生成默认 rules.yaml）；
//! - [`router::spawn_hot_update`]：URL 规则集按 interval 缓存 + 每小时热更新；
//! - [`engine`]：匹配语义与 Go 版 client-core 完全一致（防泄漏 first）。

pub mod engine;
pub mod mrs;
pub mod provider;
pub mod router;

pub use engine::{RuleAction, Router};
pub use router::{load_router, spawn_hot_update};
