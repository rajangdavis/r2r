macro_rules! http_date_format_body {
    () => {
        "    const DAYS: [&str; 7] = [\"Thu\", \"Fri\", \"Sat\", \"Sun\", \"Mon\", \"Tue\", \"Wed\"];\n\
    const MONTHS: [&str; 12] = [\"Jan\", \"Feb\", \"Mar\", \"Apr\", \"May\", \"Jun\", \"Jul\", \"Aug\", \"Sep\", \"Oct\", \"Nov\", \"Dec\"];\n\
    let secs = epoch_secs.max(0);\n\
    let (days, sod) = (secs / 86_400, secs % 86_400);\n\
    let (hour, min, sec) = (sod / 3_600, (sod % 3_600) / 60, sod % 60);\n\
    let dow = DAYS[(days % 7) as usize];\n\
    let z = days + 719_468;\n\
    let era = z / 146_097;\n\
    let doe = z - era * 146_097;\n\
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;\n\
    let (y, doy) = (yoe + era * 400, doe - (365 * yoe + yoe / 4 - yoe / 100));\n\
    let mp = (5 * doy + 2) / 153;\n\
    let d = doy - (153 * mp + 2) / 5 + 1;\n\
    let m = mp + if mp < 10 { 3 } else { -9 };\n\
    let year = y + i64::from(m <= 2);\n\
    format!(\"{dow}, {d:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT\", MONTHS[(m - 1) as usize])\n"
    };
}

/// Pure-`std` HTTP-date formatter and parser emitted into generated web/tower crates.
pub const HTTP_DATE_RUNTIME_FN: &str = concat!(
    "#[allow(dead_code)]\npub(crate) fn r2r_format_http_date(epoch_secs: i64) -> String {\n",
    http_date_format_body!(),
    "}\n\n",
    r##"#[allow(dead_code)]
fn r2r_days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 { return None; }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month { 2 => if leap { 29 } else { 28 }, 4 | 6 | 9 | 11 => 30, _ => 31 };
    if day > max_day { return None; }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
}
#[allow(dead_code)]
fn r2r_parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let mut it = s.split(':');
    let (h, m, sec) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.split('.').next()?.parse().ok()?);
    if it.next().is_some() || !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..60).contains(&sec) { return None; }
    Some((h, m, sec))
}
#[allow(dead_code)]
pub(crate) fn r2r_parse_http_date(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.is_empty() { return None; }
    if let Ok(ts) = t.parse::<i64>() { return Some(ts); }
    if let Some((_, rest)) = t.split_once(',') {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
            let day = parts[0].parse::<i64>().ok()?;
            let month = match parts[1] { "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12, _ => return None };
            let (year, (h, m, sec)) = (parts[2].parse::<i64>().ok()?, r2r_parse_hms(parts[3])?);
            return Some(r2r_days_from_civil(year, month, day)? * 86_400 + h * 3600 + m * 60 + sec);
        }
    }
    if t.len() >= 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-' {
        let days = r2r_days_from_civil(t[0..4].parse().ok()?, t[5..7].parse().ok()?, t[8..10].parse().ok()?)?;
        if t.len() == 10 { return Some(days * 86_400); }
        if !matches!(t.as_bytes()[10], b'T' | b't' | b' ') { return None; }
        let mut rest = t[11..].trim_end_matches(" UTC").trim_end_matches(" GMT");
        let mut off = 0_i64;
        if let Some(s) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) { rest = s; }
        else if let Some(pos) = rest.rfind(['+', '-']).filter(|&p| p >= 8) {
            let sign = if rest.as_bytes()[pos] == b'+' { 1 } else { -1 };
            let (oh, om) = rest[pos + 1..].split_once(':')?;
            let (oh, om) = (oh.parse::<i64>().ok()?, om.parse::<i64>().ok()?);
            if !(0..24).contains(&oh) || !(0..60).contains(&om) { return None; }
            off = sign * (oh * 3600 + om * 60);
            rest = &rest[..pos];
        }
        let (h, m, sec) = r2r_parse_hms(rest)?;
        return Some(days * 86_400 + h * 3600 + m * 60 + sec - off);
    }
    None
}
"##
);

/// Body of `fn(t: std::time::SystemTime) -> String` using the shared HTTP-date math.
pub const HTTP_DATE_SYSTEM_TIME_BODY: &str = concat!(
    "    let epoch_secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;\n",
    http_date_format_body!(),
);

/// Pure-`std` `/proc/stat` `btime` + `/proc/uptime` real-epoch reader with `SystemTime` fallback.
pub const PROC_EPOCH_RUNTIME_FN: &str = r##"#[allow(dead_code)]
pub(crate) fn r2r_proc_real_epoch() -> i64 {
    static START: std::sync::OnceLock<(i64, std::time::Instant)> = std::sync::OnceLock::new();
    let (epoch, started) = START.get_or_init(|| {
        let btime = std::fs::read_to_string("/proc/stat").ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ")).and_then(|v| v.trim().parse::<i64>().ok()));
        let uptime = std::fs::read_to_string("/proc/uptime").ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()));
        let epoch = match (btime.filter(|&b| b > 0), uptime.filter(|u| u.is_finite() && *u >= 0.0)) {
            (Some(b), Some(u)) => b.saturating_add(u as i64),
            _ => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64),
        };
        (epoch, std::time::Instant::now())
    });
    epoch.saturating_add(started.elapsed().as_secs() as i64)
}
"##;

/// Format Unix epoch seconds (clamped at 0) as an RFC 7231 / RFC 9110 IMF-fixdate.
pub fn format_http_date(epoch_secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let secs = epoch_secs.max(0);
    let (days, sod) = (secs / 86_400, secs % 86_400);
    let (hour, min, sec) = (sod / 3_600, (sod % 3_600) / 60, sod % 60);
    let dow = DAYS[(days % 7) as usize];
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let (y, doy) = (yoe + era * 400, doe - (365 * yoe + yoe / 4 - yoe / 100));
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{dow}, {d:02} {} {year:04} {hour:02}:{min:02}:{sec:02} GMT", MONTHS[(m - 1) as usize])
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 { return None; }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month { 2 => if leap { 29 } else { 28 }, 4 | 6 | 9 | 11 => 30, _ => 31 };
    if day > max_day { return None; }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
}

fn parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let mut it = s.split(':');
    let (h, m, sec) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.split('.').next()?.parse().ok()?);
    if it.next().is_some() || !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..60).contains(&sec) { return None; }
    Some((h, m, sec))
}

/// Parse an IMF-fixdate, ISO-8601 timestamp, or integer epoch string into Unix epoch seconds.
pub fn parse_http_date(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.is_empty() { return None; }
    if let Ok(ts) = t.parse::<i64>() { return Some(ts); }
    if let Some((_, rest)) = t.split_once(',') {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
            let day = parts[0].parse::<i64>().ok()?;
            let month = match parts[1] { "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12, _ => return None };
            let (year, (h, m, sec)) = (parts[2].parse::<i64>().ok()?, parse_hms(parts[3])?);
            return Some(days_from_civil(year, month, day)? * 86_400 + h * 3600 + m * 60 + sec);
        }
    }
    if t.len() >= 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-' {
        let days = days_from_civil(t[0..4].parse().ok()?, t[5..7].parse().ok()?, t[8..10].parse().ok()?)?;
        if t.len() == 10 { return Some(days * 86_400); }
        if !matches!(t.as_bytes()[10], b'T' | b't' | b' ') { return None; }
        let mut rest = t[11..].trim_end_matches(" UTC").trim_end_matches(" GMT");
        let mut off = 0_i64;
        if let Some(s) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) { rest = s; }
        else if let Some(pos) = rest.rfind(['+', '-']).filter(|&p| p >= 8) {
            let sign = if rest.as_bytes()[pos] == b'+' { 1 } else { -1 };
            let (oh, om) = rest[pos + 1..].split_once(':')?;
            let (oh, om) = (oh.parse::<i64>().ok()?, om.parse::<i64>().ok()?);
            if !(0..24).contains(&oh) || !(0..60).contains(&om) { return None; }
            off = sign * (oh * 3600 + om * 60);
            rest = &rest[..pos];
        }
        let (h, m, sec) = parse_hms(rest)?;
        return Some(days * 86_400 + h * 3600 + m * 60 + sec - off);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn format_parse_roundtrip_leap_century_and_negative_clamp() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_http_date(-1), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_http_date(i64::MIN), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(format_http_date(1_709_210_096), "Thu, 29 Feb 2024 12:34:56 GMT");
        assert_eq!(format_http_date(4_107_542_399), "Sun, 28 Feb 2100 23:59:59 GMT");
        assert_eq!(format_http_date(4_107_542_400), "Mon, 01 Mar 2100 00:00:00 GMT");
        for t in [0, 86_400, 951_782_400, 1_709_210_096, 1_772_467_200, 4_107_542_399, 4_107_542_400] {
            assert_eq!(parse_http_date(&format_http_date(t)), Some(t));
        }
        for bad in ["", "   ", "not-a-date", "Thu, 01 Foo 1970 00:00:00 GMT", "Thu, 01 Jan 1970 25:00:00 GMT", "Thu, 01 Jan 1970 00:00:00 PST", "Thu, 30 Feb 2024 00:00:00 GMT", "Wed, 29 Feb 2023 00:00:00 GMT", "Tue, 31 Apr 2024 00:00:00 GMT", "2024-02-30T00:00:00Z", "2023-02-29", "2024-04-31T00:00:00Z", "2024-01-01T00:00:00+25:00", "2024-01-01T00:00:00+0500"] {
            assert_eq!(parse_http_date(bad), None, "expected None for {bad}");
        }
    }
    #[test]
    fn runtime_fn_rustc_executable_oracle() {
        let dir = std::env::temp_dir().join(format!("r2r_jiff_http_date_oracle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = format!(
            "#![forbid(unsafe_code)]\n{HTTP_DATE_RUNTIME_FN}\n{PROC_EPOCH_RUNTIME_FN}\nfn static_fmt(t: std::time::SystemTime) -> String {{\n{HTTP_DATE_SYSTEM_TIME_BODY}}}\nfn main() {{\n\
                for t in [-5_i64, 0, 951_782_400, 1_709_210_096, 4_107_542_399, 4_107_542_400] {{\n\
                    let s = r2r_format_http_date(t);\n\
                    assert_eq!(r2r_parse_http_date(&s), Some(t.max(0)));\n\
                }}\n\
                for bad in [\"Thu, 30 Feb 2024 00:00:00 GMT\", \"Wed, 29 Feb 2023 00:00:00 GMT\", \"Tue, 31 Apr 2024 00:00:00 GMT\", \"2024-01-01T00:00:00+25:00\", \"2024-01-01T00:00:00+0500\"] {{\n\
                    assert_eq!(r2r_parse_http_date(bad), None);\n\
                }}\n\
                assert_eq!(static_fmt(std::time::UNIX_EPOCH), \"Thu, 01 Jan 1970 00:00:00 GMT\");\n\
                assert!(r2r_proc_real_epoch() > 1_700_000_000);\n\
            }}\n"
        );
        let rs = dir.join("oracle.rs");
        let bin = dir.join("oracle");
        std::fs::write(&rs, src).unwrap();
        let rc = std::process::Command::new("rustc").args(["--edition", "2021", "-Dwarnings", "-o"]).arg(&bin).arg(&rs).output().unwrap();
        assert!(rc.status.success(), "rustc failed: {}", String::from_utf8_lossy(&rc.stderr));
        let run = std::process::Command::new(&bin).output().unwrap();
        assert!(run.status.success(), "oracle failed: {}", String::from_utf8_lossy(&run.stderr));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
