use r2r_core::body::{BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::diagnostic::LineIndex;
use r2r_core::domain::NoopExtension;
use r2r_core::duration::{
    parse_duration_node, parse_duration_secs, DurationError, DurationUnit, DURATION_TYPE,
};
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::fmt::{check_formatted, format_rbst};
use r2r_core::types::Type;
use r2r_zero::EffectMask;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r-dx-dur-fmt-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_and_run(label: &str, program: &str) -> String {
    let dir = fresh_dir(label);
    let path = dir.join("main.rs");
    let bin = dir.join("bin");
    fs::write(&path, program).expect("write oracle source");
    let out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&path)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("invoke rustc");
    assert!(
        out.status.success(),
        "rustc failed for {label}:\n{}\n--- program ---\n{program}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    assert!(
        run.status.success(),
        "oracle run failed for {label}: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let _ = fs::remove_dir_all(&dir);
    stdout
}

fn compile(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("dx_oracle.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg)
        .unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("dx_oracle.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    BodyCompiler::compile_source(cfg)
        .expect_err("expected compile error")
        .to_string()
}

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    let code = strip_outer_parens(&body.code);
    if body.fallible {
        format!("fn {sig} -> Result<{ret}, String> {{ Ok({code}) }}\n")
    } else {
        format!("fn {sig} -> {ret} {{ {code} }}\n")
    }
}

fn parse_single_expr_secs(
    src: &str,
    allow_zero: bool,
    allow_nil: bool,
) -> Result<Option<i64>, String> {
    let parsed = ruby_prism::parse(src.as_bytes());
    assert!(parsed.errors().next().is_none(), "invalid test expr: {src}");
    let prog = parsed.node().as_program_node().expect("program");
    let node = prog.statements().body().iter().next().expect("expr");
    let index = LineIndex::new(src);
    parse_duration_secs("test.rbst", src, &node, &index, "E-DUR", "expires_in", allow_zero, allow_nil)
        .map_err(|e| e.to_string())
}

#[test]
fn duration_literals_methods_dynamic_and_time_sleep_oracle() {
    let dur_ty = Type::Opaque(DURATION_TYPE.to_string());
    let b_ms = compile("250.milliseconds.in_milliseconds", vec![], Some(Type::i64()));
    let b_s = compile("5.seconds.in_seconds", vec![], Some(Type::i64()));
    let b_m = compile("15.minutes.to_i", vec![], Some(Type::i64()));
    let b_h = compile("2.hours.in_minutes", vec![], Some(Type::i64()));
    let b_d = compile("7.days.in_hours", vec![], Some(Type::i64()));
    let b_w = compile("2.weeks.in_days", vec![], Some(Type::i64()));
    let b_zero_t = compile("0.seconds.zero?", vec![], Some(Type::bool()));
    let b_zero_f = compile("1.millisecond.zero?", vec![], Some(Type::bool()));
    let b_to_s = compile("90.seconds.to_s", vec![], Some(Type::string()));
    let b_dyn_s = compile("n.seconds.in_seconds", vec![("n", Type::i64())], Some(Type::i64()));
    let b_dyn_ms = compile("n.milliseconds.in_milliseconds", vec![("n", Type::i32())], Some(Type::i64()));
    let b_dyn_m = compile("n.minutes.in_seconds", vec![("n", Type::i64())], Some(Type::i64()));
    let b_ret_dur = compile("5.seconds", vec![], Some(dur_ty));
    let b_sleep = compile("Time.sleep(1.millisecond)", vec![], Some(Type::Unit));
    assert!(b_sleep.inferred_effects.contains(EffectMask::CLOCK));

    let mut program = String::new();
    program.push_str(&wrap_fn("f_ms()", "i64", &b_ms));
    program.push_str(&wrap_fn("f_s()", "i64", &b_s));
    program.push_str(&wrap_fn("f_m()", "i64", &b_m));
    program.push_str(&wrap_fn("f_h()", "i64", &b_h));
    program.push_str(&wrap_fn("f_d()", "i64", &b_d));
    program.push_str(&wrap_fn("f_w()", "i64", &b_w));
    program.push_str(&wrap_fn("f_zero_t()", "bool", &b_zero_t));
    program.push_str(&wrap_fn("f_zero_f()", "bool", &b_zero_f));
    program.push_str(&wrap_fn("f_to_s()", "String", &b_to_s));
    program.push_str(&wrap_fn("f_dyn_s(n: i64)", "i64", &b_dyn_s));
    program.push_str(&wrap_fn("f_dyn_ms(n: i32)", "i64", &b_dyn_ms));
    program.push_str(&wrap_fn("f_dyn_m(n: i64)", "i64", &b_dyn_m));
    program.push_str(&wrap_fn("f_ret_dur()", "std::time::Duration", &b_ret_dur));
    program.push_str(&wrap_fn("f_sleep()", "()", &b_sleep));
    program.push_str(
        r#"fn main() {
    f_sleep();
    println!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{}",
        f_ms(), f_s(), f_m(), f_h(), f_d(), f_w(),
        f_zero_t(), f_zero_f(), f_to_s(),
        f_dyn_s(4), f_dyn_s(-3), f_dyn_ms(12), f_dyn_m(3),
    );
    assert_eq!(f_ret_dur(), std::time::Duration::from_secs(5));
}
"#,
    );
    let out = build_and_run("duration_oracle", &program);
    assert_eq!(out.trim(), "250,5,900,120,168,14,true,false,90s,4,0,12,180");
}

#[test]
fn duration_body_compiler_error_paths() {
    let err_neg = compile_err("(-5).seconds", vec![]);
    assert!(err_neg.contains("negative"), "got: {err_neg}");

    let err_overflow = compile_err("99999999999999.weeks", vec![]);
    assert!(err_overflow.contains("overflow"), "got: {err_overflow}");

    let err_float = compile_err("1.5.seconds", vec![]);
    assert!(err_float.contains("integer receiver"), "got: {err_float}");

    let err_sleep = compile_err("Time.sleep(5)", vec![]);
    assert!(err_sleep.contains("Duration") && err_sleep.contains("Time.sleep_ms"), "got: {err_sleep}");

    let err_method = compile_err("5.seconds.in_secnds", vec![]);
    assert!(err_method.contains("in_seconds"), "got: {err_method}");
}

#[test]
fn parse_duration_node_and_secs_api() {
    let parsed = ruby_prism::parse(b"5.to_s");
    let node = parsed.node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    assert_eq!(parse_duration_node(&node), Ok(None));

    let parsed = ruby_prism::parse(b"15.minutes");
    let node = parsed.node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    let lit = parse_duration_node(&node).unwrap().unwrap();
    assert_eq!(lit.amount, 15);
    assert_eq!(lit.unit, DurationUnit::Minute);
    assert_eq!(lit.millis, 900_000);
    assert_eq!(lit.secs_exact(), Some(900));
    assert_eq!(lit.rust_duration_expr(), "std::time::Duration::from_secs(900_u64)");

    let parsed = ruby_prism::parse(b"-5.seconds");
    let node = parsed.node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    assert_eq!(parse_duration_node(&node), Err(DurationError::Negative));

    let parsed = ruby_prism::parse(b"99999999999999.weeks");
    let node = parsed.node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    assert_eq!(parse_duration_node(&node), Err(DurationError::Overflow));

    assert_eq!(parse_single_expr_secs("nil", false, true), Ok(None));
    assert!(parse_single_expr_secs("nil", false, false).unwrap_err().contains("expires_in"));
    assert_eq!(parse_single_expr_secs("0", true, false), Ok(Some(0)));
    assert!(parse_single_expr_secs("0", false, false).unwrap_err().contains("greater than 0"));
    assert_eq!(parse_single_expr_secs("45", false, false), Ok(Some(45)));
    assert_eq!(parse_single_expr_secs("2000.milliseconds", false, false), Ok(Some(2)));
    assert_eq!(parse_single_expr_secs("2.hours", false, false), Ok(Some(7_200)));
    assert!(parse_single_expr_secs("500.milliseconds", false, false).unwrap_err().contains("sub-second"));
    assert!(parse_single_expr_secs("-10", true, false).unwrap_err().contains("negative"));
    assert!(parse_single_expr_secs("-10.seconds", true, false).unwrap_err().contains("negative"));
    assert!(parse_single_expr_secs("\"15m\"", false, false).unwrap_err().contains("15.minutes"));
}

#[test]
fn format_rbst_canonical_idempotent_and_preserves_constructs() {
    let messy = concat!(
        "\n\n",
        "   module Billing   \r\n",
        "\r\n\r\n\r\n",
        "      # top comment   \n",
        "  def calculate(x, y)  \n",
        "        return 0 if x < 0\n",
        "        return 1 unless y > 0\n",
        "    if x == 1\n",
        "          tags = %w[alpha beta]\n",
        "    elsif x == 2\n",
        "      case y\n",
        "        when 1\n",
        "            tags = [\n",
        "        \"one\",\n",
        "      \"two\"\n",
        "            ]\n",
        "        else\n",
        "          tags = {\n",
        "              a: 1,\n",
        "            b: 2\n",
        "          }\n",
        "      end\n",
        "    else\n",
        "      items.each do |item| item.to_s end\n",
        "      items.map { |i| i + 1 }\n",
        "    end\n",
        "  end\n",
        "    end\n\n\n",
    );
    let expected = concat!(
        "module Billing\n",
        "\n",
        "  # top comment\n",
        "  def calculate(x, y)\n",
        "    return 0 if x < 0\n",
        "    return 1 unless y > 0\n",
        "    if x == 1\n",
        "      tags = %w[alpha beta]\n",
        "    elsif x == 2\n",
        "      case y\n",
        "      when 1\n",
        "        tags = [\n",
        "          \"one\",\n",
        "          \"two\"\n",
        "        ]\n",
        "      else\n",
        "        tags = {\n",
        "          a: 1,\n",
        "          b: 2\n",
        "        }\n",
        "      end\n",
        "    else\n",
        "      items.each do |item| item.to_s end\n",
        "      items.map { |i| i + 1 }\n",
        "    end\n",
        "  end\n",
        "end\n",
    );
    let first = format_rbst("billing.rbst", messy).expect("format messy");
    assert_eq!(first, expected);
    assert!(!check_formatted("billing.rbst", messy).unwrap());
    assert!(check_formatted("billing.rbst", &first).unwrap());
    let second = format_rbst("billing.rbst", &first).expect("idempotent");
    assert_eq!(first, second);
}

#[test]
fn format_rbst_preserves_heredocs_and_multiline_strings() {
    let src = concat!(
        "  def templates\n",
        "      sql = <<~SQL\n",
        "        SELECT *\n",
        "\n",
        "\n",
        "        FROM users   \n",
        "      SQL\n",
        "      raw = \"line one\n",
        "   preserved indent\n",
        "end-like line\"\n",
        "      sql\n",
        "  end\n",
    );
    let expected = concat!(
        "def templates\n",
        "  sql = <<~SQL\n",
        "        SELECT *\n",
        "\n",
        "\n",
        "        FROM users   \n",
        "      SQL\n",
        "  raw = \"line one\n",
        "   preserved indent\n",
        "end-like line\"\n",
        "  sql\n",
        "end\n",
    );
    let out = format_rbst("templates.rbst", src).expect("format templates");
    assert_eq!(out, expected);
    assert_eq!(format_rbst("templates.rbst", &out).unwrap(), out);
}

#[test]
fn format_rbst_fail_closed_and_real_dsl_snippet() {
    let bad = "def broken(\n  x = 1\nend\n";
    let err = format_rbst("bad.rbst", bad).expect_err("must fail closed");
    assert!(err.to_string().contains("E-FMT"), "got: {err}");

    let dsl = concat!(
        "  struct :Session do\n",
        "      field :token, :string\n",
        "        field :ttl, :i64\n",
        "  end\n",
        "\n\n",
        "  law :positive_ttl do\n",
        "    forall :n, :i64 do |n|\n",
        "      if n > 0\n",
        "        n.seconds.in_seconds == n\n",
        "      else\n",
        "        true\n",
        "      end\n",
        "    end\n",
        "  end\n",
    );
    let formatted = format_rbst("session.rbst", dsl).expect("format dsl");
    let reparsed = ruby_prism::parse(formatted.as_bytes());
    assert!(reparsed.errors().next().is_none(), "prism errors on formatted output");
    assert!(check_formatted("session.rbst", &formatted).unwrap());
}
