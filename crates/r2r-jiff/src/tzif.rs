//! Pure-std Gregorian civil calendar math, TZif v2/v3 parser, and built-in DST rules.

use std::path::{Path, PathBuf};

/// Returns `true` if `year` is a Gregorian leap year.
pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Returns the number of calendar days in `month` (1..=12) of `year`.
pub fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap_year(year) { 29 } else { 28 },
        _ => 0,
    }
}

/// Converts a Gregorian civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Converts days since 1970-01-01 to Gregorian `(year, month, day)` (Howard Hinnant's algorithm).
pub fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y as i32, m as u8, d as u8)
}

/// ISO weekday for a Gregorian civil date: `1` = Monday .. `7` = Sunday.
pub fn weekday_mon1(year: i32, month: u8, day: u8) -> i8 {
    let days = days_from_civil(year, month, day);
    ((days + 3).rem_euclid(7) + 1) as i8
}

/// Computes the `nth` occurrence (1..=5, or negative from end such as -1) of `wd_mon1` in `(year, month)`.
pub fn nth_weekday_in_month(year: i32, month: u8, wd_mon1: i8, nth: i64) -> Option<(i32, u8, u8)> {
    let dim = i64::from(days_in_month(year, month));
    if dim == 0 || nth == 0 || !(1..=7).contains(&wd_mon1) {
        return None;
    }
    if nth > 0 {
        let first_wd = i64::from(weekday_mon1(year, month, 1));
        let offset = (i64::from(wd_mon1) - first_wd).rem_euclid(7);
        let day = 1 + offset + (nth - 1) * 7;
        (day <= dim).then_some((year, month, day as u8))
    } else {
        let last_wd = i64::from(weekday_mon1(year, month, dim as u8));
        let offset = (last_wd - i64::from(wd_mon1)).rem_euclid(7);
        let day = dim - offset - (-nth - 1) * 7;
        (day >= 1).then_some((year, month, day as u8))
    }
}

/// Timezone UTC-offset transition table for deterministic DST simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TzRules {
    pub iana: String,
    pub initial_offset: i32,
    pub transitions: Vec<(i64, i32)>,
}

impl TzRules {
    /// Zero-transition UTC timezone.
    pub fn utc() -> Self {
        Self { iana: "UTC".to_string(), initial_offset: 0, transitions: Vec::new() }
    }

    /// Loads IANA timezone rules from system TZif v2/v3 files, falling back to built-in rules.
    pub fn load(iana: &str) -> Self {
        if is_utc_alias(iana) {
            return Self { iana: iana.to_string(), initial_offset: 0, transitions: Vec::new() };
        }
        if let Some(path) = zoneinfo_path(iana) {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Some(rules) = parse_tzif(iana, &bytes) {
                    return rules;
                }
            }
        }
        Self::fallback(iana)
    }

    /// Deterministic built-in fallback rules covering common IANA zones across 1970..=2100.
    pub fn fallback(iana: &str) -> Self {
        let us = (MRule::new(3, 2, 7, 2 * 3600), MRule::new(11, 1, 7, 2 * 3600));
        let eu = (MRule::new(3, -1, 7, 3600), MRule::new(10, -1, 7, 3600));
        match iana {
            "America/New_York" => from_m_rules(iana, -5 * 3600, -4 * 3600, us.0, us.1, false),
            "America/Chicago" => from_m_rules(iana, -6 * 3600, -5 * 3600, us.0, us.1, false),
            "America/Denver" => from_m_rules(iana, -7 * 3600, -6 * 3600, us.0, us.1, false),
            "America/Los_Angeles" => from_m_rules(iana, -8 * 3600, -7 * 3600, us.0, us.1, false),
            "Europe/London" => from_m_rules(iana, 0, 3600, eu.0, eu.1, true),
            "Europe/Berlin" | "Europe/Paris" => from_m_rules(iana, 3600, 7200, eu.0, eu.1, true),
            "Asia/Tokyo" => Self::fixed(iana, 9 * 3600),
            _ => parse_etc_gmt(iana).map_or_else(|| Self::fixed(iana, 0), |o| Self::fixed(iana, o)),
        }
    }

    fn fixed(iana: &str, offset: i32) -> Self {
        Self { iana: iana.to_string(), initial_offset: offset, transitions: Vec::new() }
    }

    /// Returns the active UTC offset in seconds at `unix_secs`.
    pub fn offset_at(&self, unix_secs: i64) -> i32 {
        let idx = self.transitions.partition_point(|&(ts, _)| ts <= unix_secs);
        if idx == 0 { self.initial_offset } else { self.transitions[idx - 1].1 }
    }

    /// Returns all transition Unix timestamps within `[start_ts, end_ts]`.
    pub fn transitions_in_range(&self, start_ts: i64, end_ts: i64) -> Vec<i64> {
        let start_idx = self.transitions.partition_point(|&(ts, _)| ts < start_ts);
        self.transitions[start_idx..].iter().take_while(|&&(ts, _)| ts <= end_ts).map(|&(ts, _)| ts).collect()
    }

    /// Converts `unix_secs` to local civil `(year, month, day, hour, minute, second)`.
    pub fn local_civil(&self, unix_secs: i64) -> (i32, u8, u8, u8, u8, u8) {
        let local = unix_secs.saturating_add(i64::from(self.offset_at(unix_secs)));
        let days = local.div_euclid(86_400);
        let rem = local.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        (y, m, d, (rem / 3600) as u8, ((rem % 3600) / 60) as u8, (rem % 60) as u8)
    }

    /// Resolves a local civil wall time under `dst_policy` (`compatible`, `earlier`, `later`, `skip_gap`, `reject`).
    pub fn resolve_civil(&self, y: i32, m: u8, d: u8, hh: u8, mm: u8, ss: u8, dst_policy: &str) -> Option<i64> {
        let naive = days_from_civil(y, m, d) * 86_400
            + i64::from(hh) * 3600
            + i64::from(mm) * 60
            + i64::from(ss);
        let lo = naive - 86_400;
        let hi = naive + 86_400;
        let mut offsets = vec![self.offset_at(lo)];
        let start_idx = self.transitions.partition_point(|&(ts, _)| ts <= lo);
        for &(tr_ts, tr_off) in &self.transitions[start_idx..] {
            if tr_ts > hi { break; }
            if !offsets.contains(&tr_off) { offsets.push(tr_off); }
        }
        let mut valid: Vec<i64> = offsets
            .into_iter()
            .filter_map(|off| {
                let cand = naive - i64::from(off);
                (self.offset_at(cand) == off).then_some(cand)
            })
            .collect();
        valid.sort_unstable();
        valid.dedup();
        match valid.len() {
            1 => Some(valid[0]),
            2.. => match dst_policy {
                "later" => valid.last().copied(),
                "reject" => None,
                _ => Some(valid[0]),
            },
            _ => match dst_policy {
                "skip_gap" | "reject" => None,
                _ => {
                    let mut before_off = self.offset_at(lo);
                    for &(tr_ts, after_off) in &self.transitions[start_idx..] {
                        if tr_ts > hi { break; }
                        let prev = self.offset_at(tr_ts - 1);
                        if after_off > prev
                            && tr_ts + i64::from(prev) <= naive
                            && naive < tr_ts + i64::from(after_off)
                        {
                            before_off = prev;
                            break;
                        }
                    }
                    Some(naive - i64::from(before_off))
                }
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MRule { month: u8, nth: i64, wd_mon1: i8, secs: i64 }

impl MRule {
    const fn new(month: u8, nth: i64, wd_mon1: i8, secs: i64) -> Self {
        Self { month, nth, wd_mon1, secs }
    }
}

fn from_m_rules(iana: &str, std_off: i32, dst_off: i32, start: MRule, end: MRule, utc_time: bool) -> TzRules {
    let mut transitions = Vec::with_capacity(264);
    for year in 1970..=2100 {
        if let Some((y, m, d)) = nth_weekday_in_month(year, start.month, start.wd_mon1, start.nth) {
            let base = days_from_civil(y, m, d) * 86_400 + start.secs;
            let ts = if utc_time { base } else { base - i64::from(std_off) };
            transitions.push((ts, dst_off));
        }
        if let Some((y, m, d)) = nth_weekday_in_month(year, end.month, end.wd_mon1, end.nth) {
            let base = days_from_civil(y, m, d) * 86_400 + end.secs;
            let ts = if utc_time { base } else { base - i64::from(dst_off) };
            transitions.push((ts, std_off));
        }
    }
    transitions.sort_unstable_by_key(|&(ts, _)| ts);
    TzRules { iana: iana.to_string(), initial_offset: std_off, transitions }
}

fn is_utc_alias(iana: &str) -> bool {
    matches!(iana, "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" | "Etc/GMT+0" | "Etc/GMT-0" | "Z")
}

fn parse_etc_gmt(iana: &str) -> Option<i32> {
    let rest = iana.strip_prefix("Etc/GMT")?;
    let (neg, digits) = if let Some(d) = rest.strip_prefix('+') {
        (true, d)
    } else if let Some(d) = rest.strip_prefix('-') {
        (false, d)
    } else {
        return None;
    };
    let hours: i32 = digits.parse().ok()?;
    if !(0..=14).contains(&hours) { return None; }
    let secs = hours.checked_mul(3600)?;
    if neg { secs.checked_neg() } else { Some(secs) }
}

fn zoneinfo_path(iana: &str) -> Option<PathBuf> {
    if iana.is_empty() || iana.starts_with('/') || iana.split('/').any(|s| s == ".." || s.is_empty()) {
        return None;
    }
    let root = std::env::var_os("TZDIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/usr/share/zoneinfo"));
    Some(Path::new(&root).join(iana))
}

fn be_u32(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

fn be_i32(b: &[u8], off: usize) -> Option<i32> {
    let end = off.checked_add(4)?;
    Some(i32::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

fn be_i64(b: &[u8], off: usize) -> Option<i64> {
    let end = off.checked_add(8)?;
    Some(i64::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

/// Parses a TZif v1/v2/v3/v4 binary buffer into [`TzRules`].
pub fn parse_tzif(iana: &str, data: &[u8]) -> Option<TzRules> {
    if data.len() < 44 || &data[0..4] != b"TZif" { return None; }
    let ver = data[4];
    let (isut, isstd, leap, tcnt, tycnt, chcnt) = (
        be_u32(data, 20)? as usize, be_u32(data, 24)? as usize, be_u32(data, 28)? as usize,
        be_u32(data, 32)? as usize, be_u32(data, 36)? as usize, be_u32(data, 40)? as usize,
    );
    let (hdr_off, is_64) = if matches!(ver, b'2' | b'3' | b'4') {
        let v1_body = tcnt.checked_mul(5)?
            .checked_add(tycnt.checked_mul(6)?)?
            .checked_add(chcnt)?
            .checked_add(leap.checked_mul(8)?)?
            .checked_add(isstd)?
            .checked_add(isut)?;
        let next = 44usize.checked_add(v1_body)?;
        let next_magic_end = next.checked_add(4)?;
        let next_hdr_end = next.checked_add(44)?;
        if data.get(next..next_magic_end) != Some(b"TZif") || data.len() < next_hdr_end { return None; }
        (next, true)
    } else {
        (0, false)
    };
    let timecnt = be_u32(data, hdr_off + 32)? as usize;
    let typecnt = be_u32(data, hdr_off + 36)? as usize;
    if typecnt == 0 { return None; }
    let ts_size = if is_64 { 8 } else { 4 };
    let ts_start = hdr_off + 44;
    let idx_start = ts_start.checked_add(timecnt.checked_mul(ts_size)?)?;
    let tt_start = idx_start.checked_add(timecnt)?;
    if data.len() < tt_start.checked_add(typecnt.checked_mul(6)?)? { return None; }

    let mut ttinfos = Vec::with_capacity(typecnt);
    for i in 0..typecnt {
        let off = tt_start + i * 6;
        ttinfos.push((be_i32(data, off)?, data[off + 4] != 0));
    }
    let initial_offset = ttinfos.iter().find(|&&(_, dst)| !dst).map_or(ttinfos[0].0, |&(o, _)| o);
    let mut transitions = Vec::with_capacity(timecnt);
    for i in 0..timecnt {
        let ts = if is_64 { be_i64(data, ts_start + i * 8)? } else { i64::from(be_i32(data, ts_start + i * 4)?) };
        let ty = usize::from(*data.get(idx_start + i)?);
        let &(utoff, _) = ttinfos.get(ty)?;
        transitions.push((ts, utoff));
    }
    transitions.sort_unstable_by_key(|&(ts, _)| ts);
    Some(TzRules { iana: iana.to_string(), initial_offset, transitions })
}
