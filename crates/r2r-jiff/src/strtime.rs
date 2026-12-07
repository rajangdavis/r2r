use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Jiff types that a validated strtime pattern carries enough fields to parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseTarget {
    Date,
    Time,
    DateTime,
    Timestamp,
    Zoned,
}

/// One parsed `jiff::fmt::strtime` conversion directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Directive {
    pub spec: char,
    pub flags: String,
    pub width: Option<usize>,
    pub precision: Option<u8>,
    pub colons: u8,
    pub offset: usize,
    pub raw: String,
}

/// Result of validating a `jiff::fmt::strtime` pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedStrtime {
    pub specifiers: Vec<Directive>,
    pub parse_targets: Vec<ParseTarget>,
}

/// Diagnostic detail when a `jiff::fmt::strtime` pattern is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrtimeError {
    pub message: String,
    pub offset: usize,
}

fn is_flag(b: u8) -> bool {
    matches!(b, b'_' | b'-' | b'0' | b'^' | b'#')
}

fn is_specifier(c: char) -> bool {
    matches!(
        c,
        'A' | 'a'
            | 'B'
            | 'b'
            | 'C'
            | 'c'
            | 'D'
            | 'd'
            | 'e'
            | 'F'
            | 'f'
            | 'G'
            | 'g'
            | 'H'
            | 'h'
            | 'I'
            | 'j'
            | 'k'
            | 'l'
            | 'M'
            | 'm'
            | 'n'
            | 'P'
            | 'p'
            | 'Q'
            | 'R'
            | 'r'
            | 'S'
            | 's'
            | 'T'
            | 't'
            | 'U'
            | 'u'
            | 'V'
            | 'W'
            | 'w'
            | 'X'
            | 'x'
            | 'Y'
            | 'y'
            | 'Z'
            | 'z'
    )
}

/// Returns `true` if `pattern` is a valid `jiff::fmt::strtime` format string.
pub fn is_valid(pattern: &str) -> bool {
    validate(pattern).is_ok()
}

/// Validates a `jiff::fmt::strtime` format string and classifies its parse targets.
pub fn validate(pattern: &str) -> Result<ValidatedStrtime, StrtimeError> {
    let bytes = pattern.as_bytes();
    let len = bytes.len();
    let mut specs = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }

        let start = i;
        i += 1;
        if i >= len {
            return Err(StrtimeError {
                message: "unterminated conversion specifier `%` at end of format string"
                    .to_string(),
                offset: start,
            });
        }

        if bytes[i] == b'%' {
            specs.push(Directive {
                spec: '%',
                flags: String::new(),
                width: None,
                precision: None,
                colons: 0,
                offset: start,
                raw: "%%".to_string(),
            });
            i += 1;
            continue;
        }

        let mut flags = String::new();
        while i < len && is_flag(bytes[i]) {
            flags.push(bytes[i] as char);
            i += 1;
        }

        let width_start = i;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let width = if i > width_start {
            let w_str = &pattern[width_start..i];
            let parsed = w_str.parse::<usize>().map_err(|_| StrtimeError {
                message: format!("invalid width `{w_str}` in format specifier"),
                offset: start,
            })?;
            Some(parsed)
        } else {
            None
        };

        let mut has_dot = false;
        let mut precision: Option<u8> = None;
        if i < len && bytes[i] == b'.' {
            has_dot = true;
            i += 1;
            let prec_start = i;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > prec_start {
                let prec_str = &pattern[prec_start..i];
                let parsed = prec_str.parse::<u32>().unwrap_or(0);
                if !(1..=9).contains(&parsed) {
                    return Err(StrtimeError {
                        message: format!(
                            "fractional second precision must be between 1 and 9 (got `.{prec_str}`)"
                        ),
                        offset: start,
                    });
                }
                precision = Some(parsed as u8);
            }
        }

        let mut colons: u8 = 0;
        while i < len && bytes[i] == b':' {
            colons = colons.saturating_add(1);
            i += 1;
        }

        if i >= len {
            return Err(StrtimeError {
                message: format!(
                    "unterminated conversion specifier `{}` at end of format string",
                    &pattern[start..]
                ),
                offset: start,
            });
        }

        let spec_char = pattern[i..].chars().next().ok_or_else(|| StrtimeError {
            message: format!(
                "unterminated conversion specifier `{}` at end of format string",
                &pattern[start..]
            ),
            offset: start,
        })?;
        i += spec_char.len_utf8();
        let raw = pattern[start..i].to_string();

        if spec_char == '%' {
            return Err(StrtimeError {
                message: format!("modifiers are not allowed on literal `%%` (got `{raw}`)"),
                offset: start,
            });
        }

        if matches!(spec_char, 'E' | 'O') {
            return Err(StrtimeError {
                message: format!(
                    "locale modifier `%{spec_char}` is not supported by jiff::fmt::strtime"
                ),
                offset: start,
            });
        }

        if !is_specifier(spec_char) {
            return Err(StrtimeError {
                message: format!("unknown conversion specifier `%{spec_char}` in `{raw}`"),
                offset: start,
            });
        }

        if has_dot && spec_char != 'f' {
            return Err(StrtimeError {
                message: format!("precision dot `.` is only valid with `%f` (got `{raw}`)"),
                offset: start,
            });
        }

        if has_dot && width.is_some() {
            return Err(StrtimeError {
                message: format!("cannot combine width and precision dot in `{raw}`"),
                offset: start,
            });
        }

        if colons > 0 {
            match spec_char {
                'z' => {
                    if colons > 3 {
                        return Err(StrtimeError {
                            message: format!(
                                "too many colons for `%z` (at most 3, got `{raw}`)"
                            ),
                            offset: start,
                        });
                    }
                }
                'Q' => {
                    if colons > 1 {
                        return Err(StrtimeError {
                            message: format!(
                                "`%Q` supports at most one colon (`%:Q`), got `{raw}`"
                            ),
                            offset: start,
                        });
                    }
                }
                _ => {
                    return Err(StrtimeError {
                        message: format!(
                            "colon modifier is only valid with `%z` or `%Q` (got `{raw}`)"
                        ),
                        offset: start,
                    });
                }
            }
        }

        if has_dot && colons > 0 {
            return Err(StrtimeError {
                message: format!(
                    "cannot combine precision dot and colon modifiers in `{raw}`"
                ),
                offset: start,
            });
        }

        if matches!(spec_char, 'n' | 't')
            && (!flags.is_empty() || width.is_some() || has_dot || colons > 0)
        {
            return Err(StrtimeError {
                message: format!(
                    "modifiers are not allowed on whitespace specifier `%{spec_char}` (got `{raw}`)"
                ),
                offset: start,
            });
        }

        specs.push(Directive {
            spec: spec_char,
            flags,
            width,
            precision,
            colons,
            offset: start,
            raw,
        });
    }

    let parse_targets = classify_parse_targets(&specs);
    Ok(ValidatedStrtime {
        specifiers: specs,
        parse_targets,
    })
}

/// Classifies which jiff types a validated format string carries enough fields to parse.
pub fn classify_parse_targets(specs: &[Directive]) -> Vec<ParseTarget> {
    let present: HashSet<char> = specs.iter().map(|d| d.spec).collect();

    let has_year = present.contains(&'Y') || present.contains(&'y');
    let has_month = present.contains(&'m')
        || present.contains(&'b')
        || present.contains(&'B')
        || present.contains(&'h');
    let has_day = present.contains(&'d') || present.contains(&'e');
    let has_iso_week_date = (present.contains(&'G') || present.contains(&'g'))
        && present.contains(&'V')
        && (present.contains(&'u')
            || present.contains(&'w')
            || present.contains(&'a')
            || present.contains(&'A'));
    let has_ordinal_date = has_year && present.contains(&'j');
    let has_epoch = present.contains(&'s');

    let has_date = present.contains(&'F')
        || present.contains(&'D')
        || present.contains(&'x')
        || present.contains(&'c')
        || (has_year && has_month && has_day)
        || has_ordinal_date
        || has_iso_week_date
        || has_epoch;

    let has_24h = present.contains(&'H') || present.contains(&'k');
    let has_12h = (present.contains(&'I') || present.contains(&'l'))
        && (present.contains(&'p') || present.contains(&'P'));
    let has_time = present.contains(&'T')
        || present.contains(&'R')
        || present.contains(&'r')
        || present.contains(&'X')
        || present.contains(&'c')
        || ((has_24h || has_12h) && present.contains(&'M'))
        || has_epoch;

    let has_offset = present.contains(&'z');
    let has_iana = present.contains(&'Q');

    let mut targets = Vec::new();
    if has_date {
        targets.push(ParseTarget::Date);
    }
    if has_time {
        targets.push(ParseTarget::Time);
    }
    if has_date && has_time {
        targets.push(ParseTarget::DateTime);
    }
    if has_epoch || (has_date && has_time && has_offset) {
        targets.push(ParseTarget::Timestamp);
    }
    if (has_date && has_time && has_iana) || (has_epoch && has_iana) {
        targets.push(ParseTarget::Zoned);
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_common_strtime_patterns() {
        let iso = validate("%Y-%m-%d").unwrap();
        assert_eq!(iso.parse_targets, vec![ParseTarget::Date]);

        let rfc = validate("%Y-%m-%dT%H:%M:%S%:z").unwrap();
        assert!(rfc.parse_targets.contains(&ParseTarget::Timestamp));
        assert!(rfc.parse_targets.contains(&ParseTarget::DateTime));

        let zoned = validate("%Y-%m-%dT%H:%M:%S%:z[%Q]").unwrap();
        assert!(zoned.parse_targets.contains(&ParseTarget::Zoned));
    }

    #[test]
    fn rejects_invalid_strtime_patterns() {
        assert!(validate("%Y-%m-%").is_err());
        assert!(validate("%q").is_err());
        assert!(validate("%EY").is_err());
        assert!(validate("%.0f").is_err());
        assert!(validate("%.3S").is_err());
        assert!(validate("%::::z").is_err());
        assert!(validate("%::Q").is_err());
        assert!(validate("%0%").is_err());
    }
}
