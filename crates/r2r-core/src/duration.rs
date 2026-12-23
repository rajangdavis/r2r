//! Duration literal parsing and zero-cost `std::time::Duration` helpers.

use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::prism_util;
use std::fmt;

/// Canonical Rust type name used inside `Type::Opaque` for durations.
pub const DURATION_TYPE: &str = "std::time::Duration";

/// Supported Ruby-style duration unit method names on integer receivers.
pub const DURATION_UNIT_METHODS: &[&str] = &[
    "millisecond",
    "milliseconds",
    "second",
    "seconds",
    "minute",
    "minutes",
    "hour",
    "hours",
    "day",
    "days",
    "week",
    "weeks",
];

/// Supported duration units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationUnit {
    Millisecond,
    Second,
    Minute,
    Hour,
    Day,
    Week,
}

impl DurationUnit {
    /// Map a Ruby duration method name to its unit.
    pub fn from_method_name(name: &str) -> Option<Self> {
        match name {
            "millisecond" | "milliseconds" => Some(Self::Millisecond),
            "second" | "seconds" => Some(Self::Second),
            "minute" | "minutes" => Some(Self::Minute),
            "hour" | "hours" => Some(Self::Hour),
            "day" | "days" => Some(Self::Day),
            "week" | "weeks" => Some(Self::Week),
            _ => None,
        }
    }

    /// Multiplier converting one unit into milliseconds.
    pub fn millis_multiplier(self) -> i64 {
        match self {
            Self::Millisecond => 1,
            Self::Second => 1_000,
            Self::Minute => 60_000,
            Self::Hour => 3_600_000,
            Self::Day => 86_400_000,
            Self::Week => 604_800_000,
        }
    }

    /// Multiplier converting one unit into whole seconds, or `None` for milliseconds.
    pub fn secs_multiplier(self) -> Option<i64> {
        match self {
            Self::Millisecond => None,
            Self::Second => Some(1),
            Self::Minute => Some(60),
            Self::Hour => Some(3_600),
            Self::Day => Some(86_400),
            Self::Week => Some(604_800),
        }
    }
}

/// Parsed non-negative duration literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurationLiteral {
    pub amount: i64,
    pub unit: DurationUnit,
    pub millis: i64,
}

impl DurationLiteral {
    /// Whole seconds if this duration is an exact multiple of 1,000 ms.
    pub fn secs_exact(self) -> Option<i64> {
        if self.millis % 1_000 == 0 {
            Some(self.millis / 1_000)
        } else {
            None
        }
    }

    /// Emit a zero-cost `std::time::Duration` constructor expression.
    pub fn rust_duration_expr(self) -> String {
        match self.unit {
            DurationUnit::Millisecond => {
                format!("std::time::Duration::from_millis({}_u64)", self.millis as u64)
            }
            _ => {
                let secs = (self.millis / 1_000) as u64;
                format!("std::time::Duration::from_secs({secs}_u64)")
            }
        }
    }
}

/// Errors produced when parsing a duration literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurationError {
    Negative,
    Zero,
    Overflow,
    SubSecondNotAllowed,
    UnsupportedUnit(String),
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Negative => f.write_str("duration must not be negative"),
            Self::Zero => f.write_str("duration must be greater than zero"),
            Self::Overflow => f.write_str("duration overflows supported range"),
            Self::SubSecondNotAllowed => {
                f.write_str("sub-second duration is not allowed; use whole seconds")
            }
            Self::UnsupportedUnit(u) => write!(f, "unsupported duration unit `{u}`"),
        }
    }
}

impl std::error::Error for DurationError {}

fn unwrap_single_parens<'a>(mut node: ruby_prism::Node<'a>) -> ruby_prism::Node<'a> {
    while let Some(parens) = node.as_parentheses_node() {
        let Some(body) = parens.body() else {
            break;
        };
        let Some(stmts) = body.as_statements_node() else {
            break;
        };
        let mut iter = stmts.body().iter();
        let Some(first) = iter.next() else {
            break;
        };
        if iter.next().is_some() {
            break;
        }
        node = first;
    }
    node
}

/// Parse a Prism AST node representing an integer duration literal such as `15.minutes`.
///
/// Returns `Ok(None)` when the node is not a duration unit call (for example `5.to_s`).
pub fn parse_duration_node(
    node: &ruby_prism::Node<'_>,
) -> Result<Option<DurationLiteral>, DurationError> {
    let Some(call) = node.as_call_node() else {
        if let Some(parens) = node.as_parentheses_node() {
            let inner = unwrap_single_parens(parens.as_node());
            if inner.as_parentheses_node().is_none() {
                return parse_duration_node(&inner);
            }
        }
        return Ok(None);
    };
    if call.arguments().is_some() || call.block().is_some() {
        return Ok(None);
    }
    let Some(recv) = call.receiver() else {
        return Ok(None);
    };
    let name = String::from_utf8_lossy(call.name().as_slice());
    if name == "-@" {
        return match parse_duration_node(&recv)? {
            Some(lit) if lit.amount == 0 => Ok(Some(lit)),
            Some(_) => Err(DurationError::Negative),
            None => Ok(None),
        };
    }
    if name == "+@" {
        return parse_duration_node(&recv);
    }
    let inner_recv = unwrap_single_parens(recv);
    let Some(amount) = prism_util::as_i64(&inner_recv) else {
        return Ok(None);
    };
    let Some(unit) = DurationUnit::from_method_name(name.as_ref()) else {
        return Ok(None);
    };
    if amount < 0 {
        return Err(DurationError::Negative);
    }
    let millis = amount
        .checked_mul(unit.millis_multiplier())
        .ok_or(DurationError::Overflow)?;
    Ok(Some(DurationLiteral {
        amount,
        unit,
        millis,
    }))
}

/// Parse a DSL keyword argument representing a duration in whole seconds.
///
/// Accepts `nil` (when `allow_nil`), integer seconds, or duration literals such as `15.minutes`.
#[allow(clippy::too_many_arguments)]
pub fn parse_duration_secs(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
    code: &str,
    label: &str,
    allow_zero: bool,
    allow_nil: bool,
) -> Result<Option<i64>, CompileError> {
    let err = |msg: String| -> CompileError {
        let span = prism_util::node_span(index, source, &node.location());
        CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
    };
    if node.as_nil_node().is_some() {
        if allow_nil {
            return Ok(None);
        }
        return Err(err(format!(
            "`{label}` cannot be `nil`; specify a duration such as `15.minutes` or integer seconds"
        )));
    }
    if let Some(secs) = prism_util::as_i64(node) {
        if secs < 0 {
            return Err(err(format!("`{label}` must not be negative")));
        }
        if secs == 0 && !allow_zero {
            return Err(err(format!(
                "`{label}` must be greater than 0 (for example `15.minutes` or `30.seconds`)"
            )));
        }
        return Ok(Some(secs));
    }
    match parse_duration_node(node) {
        Ok(Some(lit)) => {
            let Some(secs) = lit.secs_exact() else {
                return Err(err(format!(
                    "`{label}` does not allow sub-second durations; use whole seconds such as `5.seconds` or `15.minutes`"
                )));
            };
            if secs == 0 && !allow_zero {
                return Err(err(format!(
                    "`{label}` must be greater than 0 (for example `15.minutes` or `30.seconds`)"
                )));
            }
            Ok(Some(secs))
        }
        Ok(None) => Err(err(format!(
            "`{label}` expects a duration literal such as `15.minutes` or `30.seconds`, or an integer number of seconds"
        ))),
        Err(DurationError::Negative) => Err(err(format!("`{label}` must not be negative"))),
        Err(DurationError::Overflow) => {
            Err(err(format!("`{label}` duration overflows supported range")))
        }
        Err(other) => Err(err(format!("invalid `{label}`: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::{BodyCompiler, BodyConfig, LoweredBody};
    use crate::domain::NoopExtension;
    use crate::emit_util::strip_outer_parens;
    use crate::types::Type;
    use r2r_zero::EffectMask;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn compile(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> LoweredBody {
        let ext = NoopExtension;
        let mut cfg = BodyConfig::new("dur_unit.rbst", src, &ext)
            .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
        if let Some(ty) = expected {
            cfg = cfg.with_expected_return(ty);
        }
        BodyCompiler::compile_source(cfg)
            .unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
    }

    fn compile_err(src: &str) -> String {
        let ext = NoopExtension;
        let cfg = BodyConfig::new("dur_unit.rbst", src, &ext);
        BodyCompiler::compile_source(cfg).expect_err("expected error").to_string()
    }

    fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
        let code = strip_outer_parens(&body.code);
        format!("fn {sig} -> {ret} {{ {code} }}\n")
    }

    fn parse_secs(src: &str, allow_zero: bool, allow_nil: bool) -> Result<Option<i64>, String> {
        let parsed = ruby_prism::parse(src.as_bytes());
        let node = parsed.node().as_program_node().unwrap().statements().body().iter().next().unwrap();
        let index = LineIndex::new(src);
        parse_duration_secs("test.rbst", src, &node, &index, "E-DUR", "expires_in", allow_zero, allow_nil)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn duration_rustc_oracle_and_time_sleep() {
        static N: AtomicU64 = AtomicU64::new(0);
        let dur_ty = Type::Opaque(DURATION_TYPE.to_string());
        let b_ms = compile("250.milliseconds.in_milliseconds", vec![], Some(Type::i64()));
        let b_s = compile("5.seconds.in_seconds", vec![], Some(Type::i64()));
        let b_m = compile("15.minutes.to_i", vec![], Some(Type::i64()));
        let b_h = compile("2.hours.in_minutes", vec![], Some(Type::i64()));
        let b_d = compile("7.days.in_hours", vec![], Some(Type::i64()));
        let b_w = compile("2.weeks.in_days", vec![], Some(Type::i64()));
        let b_zt = compile("0.seconds.zero?", vec![], Some(Type::bool()));
        let b_zf = compile("1.millisecond.zero?", vec![], Some(Type::bool()));
        let b_ts = compile("90.seconds.to_s", vec![], Some(Type::string()));
        let b_ds = compile("n.seconds.in_seconds", vec![("n", Type::i64())], Some(Type::i64()));
        let b_dms = compile("n.milliseconds.in_milliseconds", vec![("n", Type::i32())], Some(Type::i64()));
        let b_dm = compile("n.minutes.in_seconds", vec![("n", Type::i64())], Some(Type::i64()));
        let b_ret = compile("5.seconds", vec![], Some(dur_ty));
        let b_sleep = compile("Time.sleep(1.millisecond)", vec![], Some(Type::Unit));
        assert!(b_sleep.inferred_effects.contains(EffectMask::CLOCK));

        let mut prog = String::new();
        prog.push_str(&wrap_fn("f_ms()", "i64", &b_ms));
        prog.push_str(&wrap_fn("f_s()", "i64", &b_s));
        prog.push_str(&wrap_fn("f_m()", "i64", &b_m));
        prog.push_str(&wrap_fn("f_h()", "i64", &b_h));
        prog.push_str(&wrap_fn("f_d()", "i64", &b_d));
        prog.push_str(&wrap_fn("f_w()", "i64", &b_w));
        prog.push_str(&wrap_fn("f_zt()", "bool", &b_zt));
        prog.push_str(&wrap_fn("f_zf()", "bool", &b_zf));
        prog.push_str(&wrap_fn("f_ts()", "String", &b_ts));
        prog.push_str(&wrap_fn("f_ds(n: i64)", "i64", &b_ds));
        prog.push_str(&wrap_fn("f_dms(n: i32)", "i64", &b_dms));
        prog.push_str(&wrap_fn("f_dm(n: i64)", "i64", &b_dm));
        prog.push_str(&wrap_fn("f_ret()", "std::time::Duration", &b_ret));
        prog.push_str(&wrap_fn("f_sleep()", "()", &b_sleep));
        prog.push_str(r#"fn main() { f_sleep(); println!("{},{},{},{},{},{},{},{},{},{},{},{},{}", f_ms(), f_s(), f_m(), f_h(), f_d(), f_w(), f_zt(), f_zf(), f_ts(), f_ds(4), f_ds(-3), f_dms(12), f_dm(3)); assert_eq!(f_ret(), std::time::Duration::from_secs(5)); }"#);

        let id = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("r2r-dur-unit-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("main.rs");
        let bin_path = dir.join("bin");
        fs::write(&src_path, &prog).unwrap();
        let out = Command::new("rustc").args(["--edition=2021", "-D", "warnings"]).arg(&src_path).arg("-o").arg(&bin_path).output().unwrap();
        assert!(out.status.success(), "rustc failed:\n{}\n{prog}", String::from_utf8_lossy(&out.stderr));
        let run = Command::new(&bin_path).output().unwrap();
        assert!(run.status.success());
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(stdout.trim(), "250,5,900,120,168,14,true,false,90s,4,0,12,180");
    }

    #[test]
    fn duration_errors_and_parse_secs() {
        assert!(compile_err("(-5).seconds").contains("negative"));
        assert!(compile_err("99999999999999.weeks").contains("overflow"));
        assert!(compile_err("1.5.seconds").contains("integer receiver"));
        assert!(compile_err("Time.sleep(5)").contains("Duration"));
        assert!(compile_err("5.seconds.in_secnds").contains("in_seconds"));
        assert_eq!(parse_secs("nil", false, true), Ok(None));
        assert!(parse_secs("nil", false, false).unwrap_err().contains("expires_in"));
        assert_eq!(parse_secs("0", true, false), Ok(Some(0)));
        assert!(parse_secs("0", false, false).unwrap_err().contains("greater than 0"));
        assert_eq!(parse_secs("2000.milliseconds", false, false), Ok(Some(2)));
        assert_eq!(parse_secs("2.hours", false, false), Ok(Some(7_200)));
        assert!(parse_secs("500.milliseconds", false, false).unwrap_err().contains("sub-second"));
        assert!(parse_secs("-10.seconds", true, false).unwrap_err().contains("negative"));
        assert!(parse_secs("\"15m\"", false, false).unwrap_err().contains("15.minutes"));
    }
}
