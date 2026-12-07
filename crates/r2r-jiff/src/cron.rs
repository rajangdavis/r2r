use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Parsed and normalized 5-field cron expression specification.
///
/// Format: `"minute hour day_of_month month day_of_week"`
/// - `minute`: 0..=59
/// - `hour`: 0..=23
/// - `day_of_month`: 1..=31
/// - `month`: 1..=12 or `JAN`..`DEC` (case-insensitive)
/// - `day_of_week`: 0..=7 (0 and 7 both mean Sunday) or `SUN`..`SAT` (case-insensitive)
///
/// `days_of_week` is normalized to sorted unique integers in `1..=7`
/// (1=Mon .. 7=Sun), matching `jiff::civil::Weekday::to_monday_one_offset()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronSpec {
    pub expr: String,
    pub minutes: Vec<i8>,
    pub hours: Vec<i8>,
    pub days_of_month: Vec<i8>,
    pub months: Vec<i8>,
    pub days_of_week: Vec<i8>,
    pub dom_wildcard: bool,
    pub dow_wildcard: bool,
}

fn month_name(token: &str) -> Option<i8> {
    match token.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn dow_name(token: &str) -> Option<i8> {
    match token.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

/// Returns `true` if `expr` is a valid 5-field cron expression.
pub fn is_valid(expr: &str) -> bool {
    parse(expr).is_ok()
}

/// Parses and validates a 5-field cron expression.
pub fn parse(expr: &str) -> Result<CronSpec, String> {
    let stripped = expr.trim();
    let fields: Vec<&str> = stripped.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "cron expression must have exactly 5 fields (minute hour dom month dow), got {}",
            fields.len()
        ));
    }

    let [min_str, hour_str, dom_str, mon_str, dow_str] =
        [fields[0], fields[1], fields[2], fields[3], fields[4]];

    let minutes = parse_field(min_str, "minute", 0, 59, FieldKind::Plain)?;
    let hours = parse_field(hour_str, "hour", 0, 23, FieldKind::Plain)?;
    let days_of_month = parse_field(dom_str, "day-of-month", 1, 31, FieldKind::Plain)?;
    let months = parse_field(mon_str, "month", 1, 12, FieldKind::Month)?;
    let raw_dows = parse_field(dow_str, "day-of-week", 0, 7, FieldKind::Dow)?;

    let days_of_week: Vec<i8> = raw_dows
        .into_iter()
        .map(|d| if d == 0 { 7 } else { d })
        .collect::<BTreeSet<i8>>()
        .into_iter()
        .collect();

    Ok(CronSpec {
        expr: stripped.to_string(),
        minutes,
        hours,
        days_of_month,
        months,
        days_of_week,
        dom_wildcard: dom_str == "*",
        dow_wildcard: dow_str == "*",
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldKind {
    Plain,
    Month,
    Dow,
}

fn parse_field(
    str_val: &str,
    label: &str,
    min: i8,
    max: i8,
    kind: FieldKind,
) -> Result<Vec<i8>, String> {
    let parts: Vec<&str> = str_val.split(',').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(format!("empty list entry in {label} field `{str_val}`"));
    }

    let mut values = BTreeSet::new();
    for part in parts {
        for v in parse_item(part, label, min, max, kind)? {
            values.insert(v);
        }
    }
    Ok(values.into_iter().collect())
}

fn parse_item(
    item: &str,
    label: &str,
    min: i8,
    max: i8,
    kind: FieldKind,
) -> Result<Vec<i8>, String> {
    let slash_parts: Vec<&str> = item.split('/').collect();
    if slash_parts.len() > 2 {
        return Err(format!("invalid step syntax in {label} field `{item}`"));
    }

    let base = slash_parts[0];
    let step: usize = if slash_parts.len() == 2 {
        let step_str = slash_parts[1];
        if step_str.is_empty() || !step_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid step `{step_str}` in {label} field `{item}`"
            ));
        }
        let parsed = step_str
            .parse::<usize>()
            .map_err(|_| format!("invalid step `{step_str}` in {label} field `{item}`"))?;
        if parsed == 0 {
            return Err(format!("step must be > 0 in {label} field `{item}`"));
        }
        parsed
    } else {
        1
    };

    let is_dow = kind == FieldKind::Dow;
    if base == "*" {
        // For day-of-week, wildcard spans 0..=6 (Sun..Sat) so */2 does not duplicate Sunday (0 and 7).
        let hi = if is_dow { 6 } else { max };
        return Ok(stepped_range(min, hi, step));
    }

    if base.contains('-') {
        let dash_parts: Vec<&str> = base.split('-').collect();
        if dash_parts.len() != 2 || dash_parts[0].is_empty() || dash_parts[1].is_empty() {
            return Err(format!("invalid range `{base}` in {label} field"));
        }
        let a = parse_atom(dash_parts[0], label, min, max, kind, false)?;
        let b = parse_atom(dash_parts[1], label, min, max, kind, a > 0)?;
        if a > b {
            return Err(format!(
                "range start exceeds end ({}-{}) in {label} field",
                dash_parts[0], dash_parts[1]
            ));
        }
        return Ok(stepped_range(a, b, step));
    }

    let v = parse_atom(base, label, min, max, kind, false)?;
    if slash_parts.len() == 2 {
        let hi = if is_dow {
            if v == 7 { 7 } else { 6 }
        } else {
            max
        };
        return Ok(stepped_range(v, hi, step));
    }

    Ok(vec![v])
}

fn stepped_range(lo: i8, hi: i8, step: usize) -> Vec<i8> {
    let mut out = Vec::new();
    let mut cur = i32::from(lo);
    let end = i32::from(hi);
    let step_i32 = i32::try_from(step).unwrap_or(i32::MAX);
    while cur <= end {
        out.push(cur as i8);
        match cur.checked_add(step_i32) {
            Some(next) => cur = next,
            None => break,
        }
    }
    out
}

fn parse_atom(
    token: &str,
    label: &str,
    min: i8,
    max: i8,
    kind: FieldKind,
    range_end: bool,
) -> Result<i8, String> {
    match kind {
        FieldKind::Month => {
            if let Some(m) = month_name(token) {
                return Ok(m);
            }
        }
        FieldKind::Dow => {
            if let Some(mut d) = dow_name(token) {
                if range_end && token.eq_ignore_ascii_case("SUN") {
                    d = 7;
                }
                return Ok(d);
            }
        }
        FieldKind::Plain => {}
    }

    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid value `{token}` in {label} field"));
    }

    let val = token
        .parse::<i32>()
        .map_err(|_| format!("value {token} out of bounds ({min}..{max}) in {label} field"))?;
    if val < i32::from(min) || val > i32::from(max) {
        return Err(format!(
            "value {val} out of bounds ({min}..{max}) in {label} field"
        ));
    }
    Ok(val as i8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_weekday_and_named_cron_expressions() {
        let spec = parse("30 1 * * 1-5").unwrap();
        assert_eq!(spec.minutes, vec![30]);
        assert_eq!(spec.hours, vec![1]);
        assert_eq!(spec.days_of_week, vec![1, 2, 3, 4, 5]);
        assert!(spec.dom_wildcard);
        assert!(!spec.dow_wildcard);

        let named = parse("0 9 1-15/5 JAN-MAR MON-SUN").unwrap();
        assert_eq!(named.days_of_month, vec![1, 6, 11]);
        assert_eq!(named.months, vec![1, 2, 3]);
        assert_eq!(named.days_of_week, vec![1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn rejects_invalid_cron_expressions() {
        assert!(parse("30 1 * *").is_err());
        assert!(parse("60 1 * * *").is_err());
        assert!(parse("0 24 * * *").is_err());
        assert!(parse("0 0 * * 5-1").is_err());
        assert!(parse("*/0 * * * *").is_err());
        assert!(parse("1,,2 * * * *").is_err());
    }
}
