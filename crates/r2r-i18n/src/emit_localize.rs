//! Pure-Rust code generator for `I18n.l` date, time, number, and auto localization helpers.

use crate::catalog::LocaleCatalog;

const DEFAULT_MONTHS: [&str; 12] = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
];
const DEFAULT_ABBR_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DEFAULT_DAYS: [&str; 7] = [
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
];
const DEFAULT_ABBR_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

fn lookup_key<'a>(catalog: &'a LocaleCatalog, code: &str, key: &str, fallback: &'a str) -> &'a str {
    catalog
        .locales
        .get(code)
        .and_then(|m| m.get(key))
        .or_else(|| catalog.locales.get(&catalog.default_locale).and_then(|m| m.get(key)))
        .map(String::as_str)
        .unwrap_or(fallback)
}

fn resolve_indexed_names(
    catalog: &LocaleCatalog,
    code: &str,
    prefix: &str,
    csv_key: &str,
    one_based: bool,
    defaults: &[&str],
) -> Vec<String> {
    let csv_loc = catalog.locales.get(code).and_then(|m| m.get(csv_key));
    let csv_def = catalog
        .locales
        .get(&catalog.default_locale)
        .and_then(|m| m.get(csv_key));
    let loc_parts: Option<Vec<&str>> = csv_loc.map(|s| s.split(',').map(str::trim).collect());
    let def_parts: Option<Vec<&str>> = csv_def.map(|s| s.split(',').map(str::trim).collect());
    let mut out = Vec::with_capacity(defaults.len());
    for (idx, &fallback) in defaults.iter().enumerate() {
        let num = if one_based { idx + 1 } else { idx };
        let key = format!("{prefix}.{num}");
        let val = catalog
            .locales
            .get(code)
            .and_then(|m| m.get(&key))
            .map(String::as_str)
            .or_else(|| loc_parts.as_ref().and_then(|v| v.get(idx).copied()).filter(|s| !s.is_empty()))
            .or_else(|| catalog.locales.get(&catalog.default_locale).and_then(|m| m.get(&key)).map(String::as_str))
            .or_else(|| def_parts.as_ref().and_then(|v| v.get(idx).copied()).filter(|s| !s.is_empty()))
            .unwrap_or(fallback);
        out.push(val.to_string());
    }
    out
}

/// Emits `LocalizeFormat`, `l_date`, `l_time`, `l_number`, and `l_auto` pure-Rust helpers.
pub fn emit_localize_helpers(catalog: &LocaleCatalog, variants: &[(String, &str)]) -> String {
    let mut lines = Vec::new();
    lines.push("/// Standard format selector for `I18n.l` localization helpers.".to_string());
    lines.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".to_string());
    lines.push("#[allow(dead_code)]".to_string());
    lines.push("pub enum LocalizeFormat {".to_string());
    lines.push("    Default,".to_string());
    lines.push("    Short,".to_string());
    lines.push("    Long,".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    emit_format_tables(&mut lines, catalog, variants);
    emit_calendar_math(&mut lines);
    emit_strftime_and_parsers(&mut lines);
    emit_number_and_auto(&mut lines);
    lines.join("\n")
}

fn emit_format_tables(
    lines: &mut Vec<String>,
    catalog: &LocaleCatalog,
    variants: &[(String, &str)],
) {
    lines.push("fn i18n_date_format(locale: Locale, fmt: LocalizeFormat) -> &'static str {".to_string());
    lines.push("    match (locale, fmt) {".to_string());
    for (v, code) in variants {
        let d = lookup_key(catalog, code, "date.formats.default", "%Y-%m-%d");
        let s = lookup_key(catalog, code, "date.formats.short", "%b %d");
        let l = lookup_key(catalog, code, "date.formats.long", "%B %d, %Y");
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Default) => {d:?},"));
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Short) => {s:?},"));
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Long) => {l:?},"));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn i18n_time_format(locale: Locale, fmt: LocalizeFormat) -> &'static str {".to_string());
    lines.push("    match (locale, fmt) {".to_string());
    for (v, code) in variants {
        let d = lookup_key(catalog, code, "time.formats.default", "%Y-%m-%d %H:%M:%S");
        let s = lookup_key(catalog, code, "time.formats.short", "%b %d, %H:%M");
        let l = lookup_key(catalog, code, "time.formats.long", "%B %d, %Y %H:%M");
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Default) => {d:?},"));
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Short) => {s:?},"));
        lines.push(format!("        (Locale::{v}, LocalizeFormat::Long) => {l:?},"));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn i18n_month_name(locale: Locale, month: u32, abbr: bool) -> &'static str {".to_string());
    lines.push("    let idx = month.saturating_sub(1) as usize;".to_string());
    lines.push("    let table: &[&str; 12] = match (locale, abbr) {".to_string());
    for (v, code) in variants {
        let full = resolve_indexed_names(catalog, code, "date.months", "date.month_names_csv", true, &DEFAULT_MONTHS);
        let abbrs = resolve_indexed_names(catalog, code, "date.abbr_months", "date.abbr_month_names_csv", true, &DEFAULT_ABBR_MONTHS);
        let full_lit: Vec<String> = full.iter().map(|s| format!("{s:?}")).collect();
        let abbr_lit: Vec<String> = abbrs.iter().map(|s| format!("{s:?}")).collect();
        lines.push(format!("        (Locale::{v}, false) => &[{}],", full_lit.join(", ")));
        lines.push(format!("        (Locale::{v}, true) => &[{}],", abbr_lit.join(", ")));
    }
    lines.push("    };".to_string());
    lines.push(r#"    table.get(idx).copied().unwrap_or("")"#.to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn i18n_day_name(locale: Locale, wday: u32, abbr: bool) -> &'static str {".to_string());
    lines.push("    let idx = (wday as usize) % 7;".to_string());
    lines.push("    let table: &[&str; 7] = match (locale, abbr) {".to_string());
    for (v, code) in variants {
        let full = resolve_indexed_names(catalog, code, "date.days", "date.day_names_csv", false, &DEFAULT_DAYS);
        let abbrs = resolve_indexed_names(catalog, code, "date.abbr_days", "date.abbr_day_names_csv", false, &DEFAULT_ABBR_DAYS);
        let full_lit: Vec<String> = full.iter().map(|s| format!("{s:?}")).collect();
        let abbr_lit: Vec<String> = abbrs.iter().map(|s| format!("{s:?}")).collect();
        lines.push(format!("        (Locale::{v}, false) => &[{}],", full_lit.join(", ")));
        lines.push(format!("        (Locale::{v}, true) => &[{}],", abbr_lit.join(", ")));
    }
    lines.push("    };".to_string());
    lines.push("    table[idx]".to_string());
    lines.push("}".to_string());
    lines.push(String::new());

    lines.push("fn i18n_number_seps(locale: Locale) -> (&'static str, &'static str) {".to_string());
    lines.push("    match locale {".to_string());
    for (v, code) in variants {
        let delim = lookup_key(catalog, code, "number.format.delimiter", ",");
        let sep = lookup_key(catalog, code, "number.format.separator", ".");
        lines.push(format!("        Locale::{v} => ({delim:?}, {sep:?}),"));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.push(String::new());
}

fn emit_calendar_math(lines: &mut Vec<String>) {
    lines.push(r#"fn i18n_is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn i18n_days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if i18n_is_leap_year(y) { 29 } else { 28 },
        _ => 0,
    }
}

fn i18n_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) as u64 + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

fn i18n_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn i18n_weekday(y: i64, m: u32, d: u32) -> u32 {
    (i18n_days_from_civil(y, m, d) + 4).rem_euclid(7) as u32
}"#.to_string());
    lines.push(String::new());
}

fn emit_strftime_and_parsers(lines: &mut Vec<String>) {
    lines.push(r#"fn i18n_parse_u32_exact(s: &str, len: usize) -> Option<u32> {
    if s.len() != len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn i18n_parse_iso_date(s: &str) -> Option<(i64, u32, u32)> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y = i64::from(i18n_parse_u32_exact(&s[0..4], 4)?);
    let m = i18n_parse_u32_exact(&s[5..7], 2)?;
    let d = i18n_parse_u32_exact(&s[8..10], 2)?;
    if !(1..=12).contains(&m) || d < 1 || d > i18n_days_in_month(y, m) {
        return None;
    }
    Some((y, m, d))
}

fn i18n_parse_iso_datetime(s: &str) -> Option<(i64, u32, u32, u32, u32, u32)> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    if b.len() < 16 {
        return None;
    }
    let (y, m, d) = i18n_parse_iso_date(&s[0..10])?;
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' {
        return None;
    }
    let hh = i18n_parse_u32_exact(&s[11..13], 2)?;
    let mm = i18n_parse_u32_exact(&s[14..16], 2)?;
    let mut pos = 16usize;
    let ss = if pos + 3 <= b.len() && b[pos] == b':' {
        let v = i18n_parse_u32_exact(&s[pos + 1..pos + 3], 2)?;
        pos += 3;
        v
    } else {
        0
    };
    if hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    let rem = &s[pos..];
    if !rem.is_empty() && rem != "Z" && rem != "z" {
        let rb = rem.as_bytes();
        let valid_tz = matches!(rb.first(), Some(b'+' | b'-'))
            && ((rb.len() == 6 && rb[3] == b':' && i18n_parse_u32_exact(&rem[1..3], 2).is_some() && i18n_parse_u32_exact(&rem[4..6], 2).is_some())
                || (rb.len() == 5 && i18n_parse_u32_exact(&rem[1..3], 2).is_some() && i18n_parse_u32_exact(&rem[3..5], 2).is_some()));
        if !valid_tz {
            return None;
        }
    }
    Some((y, m, d, hh, mm, ss))
}

fn i18n_format_strftime(
    locale: Locale,
    pattern: &str,
    y: i64,
    m: u32,
    d: u32,
    hh: u32,
    mm: u32,
    ss: u32,
) -> String {
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut chars = pattern.chars().peekable();
    let wday = i18n_weekday(y, m, d);
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('Y') => out.push_str(&format!("{y:04}")),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('e') => out.push_str(&format!("{d:2}")),
            Some('-') => {
                if chars.peek() == Some(&'d') {
                    chars.next();
                    out.push_str(&d.to_string());
                } else {
                    out.push_str("%-");
                }
            }
            Some('b') => out.push_str(i18n_month_name(locale, m, true)),
            Some('B') => out.push_str(i18n_month_name(locale, m, false)),
            Some('a') => out.push_str(i18n_day_name(locale, wday, true)),
            Some('A') => out.push_str(i18n_day_name(locale, wday, false)),
            Some('H') => out.push_str(&format!("{hh:02}")),
            Some('I') => {
                let h12 = match hh % 12 { 0 => 12, v => v };
                out.push_str(&format!("{h12:02}"));
            }
            Some('M') => out.push_str(&format!("{mm:02}")),
            Some('S') => out.push_str(&format!("{ss:02}")),
            Some('p') => out.push_str(if hh < 12 { "AM" } else { "PM" }),
            Some('P') => out.push_str(if hh < 12 { "am" } else { "pm" }),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Formats an ISO `YYYY-MM-DD` date string for `locale` using `date.formats.*`.
#[allow(dead_code)]
pub fn l_date(locale: Locale, iso_date: &str, fmt: LocalizeFormat) -> String {
    let trimmed = iso_date.trim();
    let Some((y, m, d)) = i18n_parse_iso_date(trimmed) else {
        return iso_date.to_string();
    };
    let pat = i18n_date_format(locale, fmt);
    i18n_format_strftime(locale, pat, y, m, d, 0, 0, 0)
}

/// Formats an ISO datetime or Unix epoch seconds string for `locale` using `time.formats.*`.
#[allow(dead_code)]
pub fn l_time(locale: Locale, raw: &str, fmt: LocalizeFormat) -> String {
    let trimmed = raw.trim();
    let parsed = if let Ok(epoch) = trimmed.parse::<i64>() {
        let days = epoch.div_euclid(86_400);
        let rem = epoch.rem_euclid(86_400) as u32;
        let (y, m, d) = i18n_civil_from_days(days);
        Some((y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60))
    } else {
        i18n_parse_iso_datetime(trimmed)
    };
    let Some((y, m, d, hh, mm, ss)) = parsed else {
        return raw.to_string();
    };
    let pat = i18n_time_format(locale, fmt);
    i18n_format_strftime(locale, pat, y, m, d, hh, mm, ss)
}"#.to_string());
    lines.push(String::new());
}

fn emit_number_and_auto(lines: &mut Vec<String>) {
    lines.push(r#"fn i18n_split_number(s: &str) -> Option<(bool, &str, &str)> {
    let (neg, body) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, f),
        None => (body, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit()) || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((neg, if int_part.is_empty() { "0" } else { int_part }, frac_part))
}

/// Formats a numeric string with locale-specific grouping delimiter and decimal separator.
#[allow(dead_code)]
pub fn l_number(locale: Locale, raw: &str, precision: Option<usize>) -> String {
    let trimmed = raw.trim();
    let Some((neg, int_raw, frac_raw)) = i18n_split_number(trimmed) else {
        return raw.to_string();
    };
    let (delim, sep) = i18n_number_seps(locale);
    let (int_digits, frac_digits) = match precision {
        None => (int_raw.to_string(), frac_raw.to_string()),
        Some(p) if frac_raw.len() <= p => {
            let mut f = frac_raw.to_string();
            for _ in frac_raw.len()..p {
                f.push('0');
            }
            (int_raw.to_string(), f)
        }
        Some(p) => {
            let round_up = frac_raw.as_bytes()[p] >= b'5';
            let mut buf: Vec<u8> = Vec::with_capacity(int_raw.len() + p + 1);
            buf.extend_from_slice(int_raw.as_bytes());
            buf.extend_from_slice(&frac_raw.as_bytes()[..p]);
            let mut int_len = int_raw.len();
            if round_up {
                let mut carry = true;
                for slot in buf.iter_mut().rev() {
                    if !carry {
                        break;
                    }
                    if *slot == b'9' {
                        *slot = b'0';
                    } else {
                        *slot += 1;
                        carry = false;
                    }
                }
                if carry {
                    buf.insert(0, b'1');
                    int_len += 1;
                }
            }
            let int_s = String::from_utf8(buf[..int_len].to_vec()).unwrap_or_default();
            let frac_s = String::from_utf8(buf[int_len..].to_vec()).unwrap_or_default();
            (int_s, frac_s)
        }
    };
    let mut grouped = String::with_capacity(int_digits.len() + int_digits.len() / 3 + 2);
    if neg {
        grouped.push('-');
    }
    let len = int_digits.len();
    for (i, ch) in int_digits.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            grouped.push_str(delim);
        }
        grouped.push(ch);
    }
    if !frac_digits.is_empty() {
        grouped.push_str(sep);
        grouped.push_str(&frac_digits);
    }
    grouped
}

/// Automatically dispatches ISO dates, ISO datetimes, numbers, or passthrough strings.
#[allow(dead_code)]
pub fn l_auto(locale: Locale, raw: &str, fmt: LocalizeFormat) -> String {
    let trimmed = raw.trim();
    if i18n_parse_iso_date(trimmed).is_some() {
        return l_date(locale, trimmed, fmt);
    }
    if i18n_parse_iso_datetime(trimmed).is_some() {
        return l_time(locale, trimmed, fmt);
    }
    if i18n_split_number(trimmed).is_some() {
        return l_number(locale, trimmed, None);
    }
    raw.to_string()
}"#.to_string());
}
