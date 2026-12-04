//! DO 额度熔断（移植 client-core `ech-workers.go` 额度段）。
//!
//! Worker 返回 "exceeded allowed duration" / "durable objects free tier"
//! 说明 Durable Object 免费时长已用尽：熔断至 UTC 次日 0 点，期间不再自动
//! 重拨（避免越试越少，也避免无限 500）。

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static QUOTA_BLOCKED_UNTIL: AtomicI64 = AtomicI64::new(0);

fn next_utc_midnight() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let day = now.div_euclid(86400);
    (day + 1) * 86400
}

/// 额度是否处于熔断窗口。
pub fn quota_blocked() -> bool {
    let until = QUOTA_BLOCKED_UNTIL.load(Ordering::Relaxed);
    if until == 0 {
        return false;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if now >= until {
        QUOTA_BLOCKED_UNTIL.store(0, Ordering::Relaxed);
        return false;
    }
    true
}

/// 熔断错误信息（含北京时间解禁时刻，与 Go 版一致）。
pub fn quota_error() -> String {
    let until = QUOTA_BLOCKED_UNTIL.load(Ordering::Relaxed);
    format!(
        "DO 免费额度已用尽，暂停自动重拨至 {}（北京时间）",
        format_cst(until)
    )
}

fn format_cst(unix: i64) -> String {
    let cst = unix + 8 * 3600;
    let (y, mo, d, h, mi, _) = unix_to_civil(cst);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, mo, d, h, mi)
}

/// 识别额度耗尽错误（拨号错误 / Worker 文本帧）。
pub fn is_quota_error(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("exceeded allowed duration") || l.contains("durable objects free tier")
}

/// 触发熔断（首次生效）。
pub fn block_quota() {
    let until = next_utc_midnight();
    if QUOTA_BLOCKED_UNTIL
        .compare_exchange(0, until, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        crate::log_error!(
            "额度",
            "DO 免费时长已用尽，已暂停自动重拨至 {}（北京时间）；建议改用普通 Worker",
            format_cst(until)
        );
    }
}

/// unix 秒 → (年, 月, 日, 时, 分, 秒)（UTC civil）。
fn unix_to_civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// 熔断剩余时长（日志/测试用）。
pub fn blocked_remaining() -> Duration {
    let until = QUOTA_BLOCKED_UNTIL.load(Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    Duration::from_secs((until - now).max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_error_detection() {
        assert!(is_quota_error("worker exceeded allowed duration of 30 seconds"));
        assert!(is_quota_error("Durable Objects free tier detected"));
        assert!(!is_quota_error("connection refused"));
    }

    #[test]
    fn civil_conversion() {
        // 2026-01-01 00:00:00 UTC = 1767225600
        assert_eq!(unix_to_civil(1_767_225_600), (2026, 1, 1, 0, 0, 0));
    }

    #[test]
    fn block_sets_flag_once() {
        // 不影响其它测试：只验证 CAS 语义
        let before = QUOTA_BLOCKED_UNTIL.load(Ordering::Relaxed);
        if before == 0 {
            block_quota();
            assert!(quota_blocked());
            assert!(quota_error().contains("北京时间"));
            QUOTA_BLOCKED_UNTIL.store(0, Ordering::Relaxed);
        }
    }
}
