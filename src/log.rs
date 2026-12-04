//! 统一日志：分级 + 标签 + 限频（移植 client-core `log.go`）。
//!
//! - 默认 info：只输出启动/规则/重拨/警告/额度等用户真正需要的内容；
//!   debug 才输出每条连接的高频日志（`-log-level debug` 或 `ECH_LOG_LEVEL=debug`）。
//! - 输出走 stdout（GUI 重定向读取），行格式与 Go 版一致：
//!   `2006-01-02 15:04:05 [级别] [标签] 消息`。
//! - RateLimiter 按 key 限频，避免重拨失败/广告过滤等场景刷屏。

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl Level {
    fn prefix(self) -> &'static str {
        match self {
            Level::Error => "[错误]",
            Level::Warn => "[警告]",
            Level::Debug => "[调试]",
            Level::Info => "",
        }
    }
}

static CURRENT_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

pub fn parse_level(s: &str) -> Option<Level> {
    match s.trim().to_ascii_lowercase().as_str() {
        "error" | "err" => Some(Level::Error),
        "warn" | "warning" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" | "trace" => Some(Level::Debug),
        _ => None,
    }
}

/// 设置日志级别；返回是否识别（Go setLogLevel）。
pub fn set_level(s: &str) -> bool {
    match parse_level(s) {
        Some(l) => {
            CURRENT_LEVEL.store(l as u8, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// 从环境变量 `ECH_LOG_LEVEL` 初始化（Go init()）。
pub fn init_from_env() {
    if let Ok(v) = std::env::var("ECH_LOG_LEVEL") {
        if !v.trim().is_empty() {
            set_level(&v);
        }
    }
}

fn enabled(lv: Level) -> bool {
    (lv as u8) <= CURRENT_LEVEL.load(Ordering::Relaxed)
}

/// 输出一行日志；级别过滤在格式化之前完成。
pub fn log_at(lv: Level, tag: &str, msg: fmt::Arguments<'_>) {
    if !enabled(lv) {
        return;
    }
    println!("{} {} [{}] {}", timestamp(), lv.prefix(), tag, msg);
}

#[macro_export]
macro_rules! log_info {
    ($tag:expr, $($arg:tt)+) => {
        $crate::log::log_at($crate::log::Level::Info, $tag, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_warn {
    ($tag:expr, $($arg:tt)+) => {
        $crate::log::log_at($crate::log::Level::Warn, $tag, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_error {
    ($tag:expr, $($arg:tt)+) => {
        $crate::log::log_at($crate::log::Level::Error, $tag, format_args!($($arg)+))
    };
}
#[macro_export]
macro_rules! log_debug {
    ($tag:expr, $($arg:tt)+) => {
        $crate::log::log_at($crate::log::Level::Debug, $tag, format_args!($($arg)+))
    };
}

// ---- 限频 ----

/// 按 key 限频（Go rateLimiter）。
pub struct RateLimiter {
    last: Mutex<HashMap<String, Instant>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            last: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str, interval: Duration) -> bool {
        let now = Instant::now();
        let mut map = self.last.lock().unwrap();
        if let Some(t) = map.get(key) {
            if now.duration_since(*t) < interval {
                return false;
            }
        }
        // 简单清理，避免长期运行后无限增长
        if map.len() > 1024 {
            map.retain(|_, t| now.duration_since(*t) < interval * 2);
        }
        map.insert(key.to_string(), now);
        true
    }
}

pub static DIAL_FAIL_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
pub static REDIAL_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
pub static AD_BLOCK_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
pub static DNS_FAIL_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);
pub static ECH_FAIL_LIMITER: LazyLock<RateLimiter> = LazyLock::new(RateLimiter::new);

/// 限频日志：同一 key 在 interval 内只输出一次（Go logRateLimited）。
#[macro_export]
macro_rules! log_rate_limited {
    ($lv:expr, $limiter:expr, $key:expr, $interval:expr, $tag:expr, $($arg:tt)+) => {{
        if $crate::log::enabled_for($lv) && $limiter.allow($key, $interval) {
            $crate::log::log_at($lv, $tag, format_args!($($arg)+));
        }
    }};
}

/// 供 log_rate_limited! 宏使用的级别检查。
pub fn enabled_for(lv: Level) -> bool {
    enabled(lv)
}

/// 广告过滤提示：同一域名 60 秒内只提示一次（Go logAdBlocked）。
pub fn log_ad_blocked(host: &str) {
    if !AD_BLOCK_LIMITER.allow(host, Duration::from_secs(60)) {
        return;
    }
    log_info!("广告过滤", "{}", host);
}

// ---- 时间戳（本地时间，零依赖）----

#[cfg(windows)]
fn timestamp() -> String {
    // kernel32 GetLocalTime：无需时区库即可拿到本地墙钟
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    unsafe extern "system" {
        fn GetLocalTime(lpSystemTime: *mut SystemTime);
    }
    let mut st = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.year, st.month, st.day, st.hour, st.minute, st.second
    )
}

#[cfg(not(windows))]
fn timestamp() -> String {
    // 非 Windows：UTC 兜底（本核心主要面向 Windows GUI）
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (y, mo, d, h, mi, s) = civil_from_unix(secs as i64);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, mi, s)
}

#[cfg(not(windows))]
fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

#[cfg(not(windows))]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};
