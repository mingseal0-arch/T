pub fn format_delay(ms: Option<u32>, error: Option<t_core::config::DelayError>) -> String {
    match (ms, error) {
        (Some(ms), _) => format!("{ms}ms"),
        (None, Some(reason)) => reason.label_zh().into(),
        (None, None) => "—".into(),
    }
}

pub fn infer_name_from_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    "远程订阅".to_string()
}

pub fn format_speed(bps: u64) -> String {
    let (num, unit) = format_speed_parts(bps);
    format!("{num} {unit}")
}

/// Splits throughput into a compact figure (`<= 4` chars, e.g. `"0"`, `"17"`, `"12.4"`, `"512"`)
/// and unit (`"B/s"`, `"KB/s"`, `"MB/s"`, `"GB/s"`) for two-tone typography in the compact mini bar.
pub fn format_speed_parts(bps: u64) -> (String, &'static str) {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bps < KB {
        (bps.to_string(), "B/s")
    } else if bps < 100 * KB {
        let kb = bps as f64 / KB as f64;
        if kb < 10.0 {
            (format!("{kb:.1}"), "KB/s")
        } else {
            (format!("{}", kb.round() as u64), "KB/s")
        }
    } else if bps < MB {
        (format!("{}", bps / KB), "KB/s")
    } else if bps < 100 * MB {
        (format!("{:.1}", bps as f64 / MB as f64), "MB/s")
    } else if bps < GB {
        (format!("{}", bps / MB), "MB/s")
    } else {
        (format!("{:.1}", bps as f64 / GB as f64), "GB/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Compact units for the optional second line of a saved subscription.
fn quota_bytes(bytes: u64) -> String {
    let mut scaled = bytes as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB", "PB", "EB"] {
        if scaled < 1024.0 { break; }
        scaled /= 1024.0;
        unit = next;
    }
    let amount = format!("{scaled:.1}");
    format!("{} {unit}", amount.trim_end_matches(".0"))
}

pub fn subscription_quota(info: &t_core::config::SubscriptionInfo) -> Option<String> {
    let used = info.upload.zip(info.download).map(|(up, down)| up.saturating_add(down));
    match (info.total.filter(|n| *n > 0), used) {
        (Some(total), Some(used)) => Some(format!("剩余 {} / {}",
            quota_bytes(total.saturating_sub(used)), quota_bytes(total))),
        (Some(total), None) => Some(format!("总流量 {}", quota_bytes(total))),
        (None, Some(used)) if used > 0 => Some(format!("已用 {}", quota_bytes(used))),
        _ => None,
    }
}

pub fn subscription_expiry(expires: Option<u64>, now: u64) -> Option<(String, bool)> {
    let seconds = expires.filter(|n| (1..=253_402_300_799).contains(n))?;
    let date = chrono::DateTime::from_timestamp(seconds as i64, 0)?.with_timezone(&chrono::Local);
    let expired = seconds <= now;
    let label = if expired { "已到期" } else { "到期" };
    Some((format!("{} {label}", date.format("%Y-%m-%d")), expired))
}

/// Visual-width truncation calibrated for proportional `Microsoft YaHei UI` (in tenths of a
/// lowercase ASCII width so wide uppercase letters like `W`/`M`/`S` never overflow narrow slots).
/// `max_units` keeps the familiar half-CJK scale (e.g. `20` ≈ 10 CJK, ~15 uppercase, ~20 lowercase).
pub fn truncate_visual(s: &str, max_units: usize) -> String {
    let limit = max_units * 10;
    let total: usize = s.chars().map(char_visual_tenths).sum();
    if total <= limit {
        return s.to_string();
    }
    let budget = limit.saturating_sub(14);
    let mut used = 0usize;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let w = char_visual_tenths(ch);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn char_visual_tenths(ch: char) -> usize {
    let cp = ch as u32;
    if ch.is_ascii_uppercase() {
        13
    } else if matches!(ch, ' ' | '.' | ',' | ':' | ';' | '\'' | '!' | '|' | 'i' | 'l' | 'I' | '·' | '•')
    {
        6
    } else if ch.is_ascii() || matches!(ch, '—' | '–' | '…') {
        10
    } else if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0x1F300..=0x1FAFF).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
    {
        20
    } else {
        10
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_usage_and_expiry_do_not_fabricate_missing_data() {
        let mut info = t_core::config::SubscriptionInfo::default();
        assert_eq!(subscription_quota(&info), None);
        info.download = Some(512);
        assert_eq!(subscription_quota(&info), None);
        info.total = Some(2048);
        assert_eq!(subscription_quota(&info).as_deref(), Some("总流量 2 KB"));
        info.upload = Some(0);
        assert_eq!(subscription_quota(&info).as_deref(), Some("剩余 1.5 KB / 2 KB"));
        info.upload = Some(u64::MAX);
        assert_eq!(subscription_quota(&info).as_deref(), Some("剩余 0 B / 2 KB"));
        info.upload = Some(512);
        info.total = None;
        assert_eq!(subscription_quota(&info).as_deref(), Some("已用 1 KB"));
        for expiry in [None, Some(0), Some(u64::MAX)] {
            assert_eq!(subscription_expiry(expiry, 1), None);
        }
        let when = 1_800_000_000;
        assert!(!subscription_expiry(Some(when), when - 1).unwrap().1);
        let (label, expired) = subscription_expiry(Some(when), when).unwrap();
        assert!(expired && label.ends_with(" 已到期"));
    }

    #[test]
    fn delay_labels_keep_untested_failed_and_timed_out_distinct() {
        use t_core::config::DelayError;
        assert_eq!(format_delay(None, None), "—");
        assert_eq!(format_delay(None, Some(DelayError::Failed)), "失败");
        assert_eq!(format_delay(None, Some(DelayError::TimedOut)), "超时");
        assert_eq!(format_delay(Some(42), None), "42ms");
    }

    #[test]
    fn truncate_visual_respects_cjk_and_ascii_widths() {
        assert_eq!(truncate_visual("Singapore 01", 22), "Singapore 01");
        assert_eq!(truncate_visual("US · Silicon Valley 01", 22), "US · Silicon Valley 01");
        assert_eq!(truncate_visual("日本 · 东京高速节点 01", 22), "日本 · 东京高速节点 01");
        let upper = truncate_visual("US-SILICON-VALLEY-PREMIUM-GIA-02", 20);
        assert!(upper.ends_with('…'));
        assert!(upper.chars().map(char_visual_tenths).sum::<usize>() <= 200);
        let clipped = truncate_visual("超长中文节点名称测试一下会不会越界", 16);
        assert!(clipped.ends_with('…'));
        assert!(clipped.chars().map(char_visual_tenths).sum::<usize>() <= 160);
    }
}
