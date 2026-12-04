//! .mrs 解码 fixture 测试（样本与 zks-client-cli 相同，验证解码正确性）。

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use ech_workers_rs::rules::engine::{IpSet, RuleAction};
use ech_workers_rs::rules::mrs::{self, MrsBody};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("mrs")
        .join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap_or_else(|e| panic!("读取 fixture {} 失败: {}", name, e))
}

/// `.list` 源文件 → (精确域名集合, 后缀域名集合)。
fn parse_list(text: &str) -> (Vec<String>, Vec<String>) {
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("+.") {
            suffix.push(rest.to_lowercase());
        } else if let Some(rest) = line.strip_prefix('.') {
            suffix.push(rest.to_lowercase());
        } else {
            exact.push(line.to_lowercase());
        }
    }
    exact.sort();
    suffix.sort();
    (exact, suffix)
}

/// 解码结果 → (精确域名集合, 后缀域名集合)。
fn split_decoded(entries: &[mrs::DomainEntry]) -> (Vec<String>, Vec<String>) {
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    for e in entries {
        if e.sub_only {
            suffix.push(e.name.to_lowercase());
        } else {
            exact.push(e.name.to_lowercase());
        }
    }
    exact.sort();
    suffix.sort();
    (exact, suffix)
}

#[test]
fn detect_recognises_all_three_formats() {
    assert_eq!(mrs::detect(&read_fixture("115.mrs")), mrs::Detected::Mrs);
    assert_eq!(mrs::detect(b"SRS\x05rest"), mrs::Detected::Srs);
    assert_eq!(mrs::detect(b"payload:\n  - example.com\n"), mrs::Detected::Text);
}

#[test]
fn decode_tiny_domain_set_matches_source_list() {
    let decoded = mrs::parse(&read_fixture("115.mrs")).expect("解析 115.mrs");
    let MrsBody::Domain(entries) = decoded.body else {
        panic!("115.mrs 应该是 domain");
    };

    let (list_exact, list_suffix) =
        parse_list(&std::fs::read_to_string(fixture("115.list")).unwrap());
    let (got_exact, got_suffix) = split_decoded(&entries);

    // `+.d` 会同时写入精确 d 与后缀 d，所以精确集合 = 源文件的精确 + 后缀。
    let mut expected_exact = list_exact.clone();
    expected_exact.extend(list_suffix.iter().cloned());
    expected_exact.sort();

    assert_eq!(got_suffix, list_suffix, "后缀集合不一致");
    assert_eq!(got_exact, expected_exact, "精确集合不一致");
    assert!(
        got_suffix.contains(&"115.com".to_string()),
        "应包含 115.com 后缀规则"
    );
    assert_eq!(decoded.declared_count, 14, "声明条数");
}

#[test]
fn decode_medium_domain_set_matches_source_list() {
    let decoded = mrs::parse(&read_fixture("category-ads-all.mrs")).expect("解析 category-ads-all.mrs");
    let MrsBody::Domain(entries) = decoded.body else {
        panic!("category-ads-all.mrs 应该是 domain");
    };

    let (list_exact, list_suffix) =
        parse_list(&std::fs::read_to_string(fixture("category-ads-all.list")).unwrap());
    let (got_exact, got_suffix) = split_decoded(&entries);

    let mut expected_exact = list_exact.clone();
    expected_exact.extend(list_suffix.iter().cloned());
    expected_exact.sort();

    assert_eq!(got_suffix, list_suffix, "后缀集合不一致");
    assert_eq!(got_exact, expected_exact, "精确集合不一致");
}

#[test]
fn decode_ip_set_ranges_cover_source_list() {
    let decoded = mrs::parse(&read_fixture("cn.mrs")).expect("解析 cn.mrs");
    let MrsBody::IpRange(ranges) = decoded.body else {
        panic!("cn.mrs 应该是 ipcidr");
    };
    assert!(ranges.len() > 1000, "cn.mrs 应有上千条，实际 {}", ranges.len());

    // 解码出的区间直接喂 IpSet 后，源文件每条 CIDR 的首尾地址都必须命中。
    let mut set = IpSet::new("cn", RuleAction::Direct, true);
    for (from, to) in &ranges {
        set.add_range(*from, *to).expect("区间合法");
    }
    set.sort_ranges();

    for line in std::fs::read_to_string(fixture("cn.list")).unwrap().lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((ip_str, prefix_str)) = line.split_once('/') else { continue };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };
        let Ok(prefix) = prefix_str.parse::<u32>() else { continue };
        // 网络地址与末地址
        let (first, last) = match ip {
            IpAddr::V4(v4) => {
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                let net = u32::from(v4) & mask;
                let first = Ipv4Addr::from(net);
                let last = Ipv4Addr::from(net | !mask);
                (IpAddr::V4(first), IpAddr::V4(last))
            }
            IpAddr::V6(_) => continue, // cn.list 以 IPv4 为主
        };
        assert!(set.match_ip(&first), "解码结果未覆盖 {} 的首地址 {}", line, first);
        assert!(set.match_ip(&last), "解码结果未覆盖 {} 的末地址 {}", line, last);
    }
}

#[test]
fn decode_private_ip_set_matches_source_list() {
    let decoded = mrs::parse(&read_fixture("private.mrs")).expect("解析 private.mrs");
    let MrsBody::IpRange(ranges) = decoded.body else {
        panic!("private.mrs 应该是 ipcidr");
    };
    let list: Vec<(IpAddr, IpAddr)> = std::fs::read_to_string(fixture("private.list"))
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (ip, prefix) = l.split_once('/')?;
            let ip: IpAddr = ip.parse().ok()?;
            let prefix: u32 = prefix.parse().ok()?;
            match ip {
                IpAddr::V4(v4) => {
                    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                    let net = u32::from(v4) & mask;
                    Some((
                        IpAddr::V4(Ipv4Addr::from(net)),
                        IpAddr::V4(Ipv4Addr::from(net | !mask)),
                    ))
                }
                IpAddr::V6(_) => None,
            }
        })
        .collect();

    // 区间数与源 CIDR 数一致（private.list 全是对齐段）
    let v4_ranges = ranges.iter().filter(|(a, _)| a.is_ipv4()).count();
    assert_eq!(v4_ranges, list.len());
}
