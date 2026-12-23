use r2r_core::body::{BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::diagnostic::{CompileError, Fix};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::prism_util;
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn compile_body(
    path: &str,
    src: &str,
    params: Vec<(&str, Type)>,
    expected: Option<Type>,
    helpers: BTreeMap<String, HelperSig>,
) -> Result<LoweredBody, CompileError> {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new(path, src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_helpers(helpers);
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg)
}

fn apply_fix_to_source(src: &str, fix: &Fix) -> String {
    assert_eq!(fix.span.line, fix.span.end_line, "expected single-line fix");
    let mut lines: Vec<String> = src.split('\n').map(String::from).collect();
    let line = &mut lines[fix.span.line - 1];
    let mut chars: Vec<char> = line.chars().collect();
    let start = fix.span.col.saturating_sub(1);
    let end = fix.span.end_col.saturating_sub(1);
    chars.splice(start..end, fix.replacement.chars());
    *line = chars.into_iter().collect();
    lines.join("\n")
}

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-dx-nil-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn build_and_run(label: &str, program: &str) -> String {
    let dir = fresh_dir(label);
    let src_path = dir.join("main.rs");
    let bin = dir.join("bin");
    fs::write(&src_path, program).expect("write oracle source");
    let out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&src_path)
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

#[test]
fn nil_origin_nullable_param_coercion_and_fix() {
    let src = "name";
    let err = compile_body(
        "app.rbst",
        src,
        vec![("name", Type::opt(Type::string()))],
        Some(Type::string()),
        BTreeMap::new(),
    )
    .expect_err("expected type mismatch");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.code.as_deref(), Some("E-BODY"));
    assert_eq!(diag.related.len(), 1, "expected param nil origin: {diag:?}");
    assert_eq!(diag.related[0].path, "app.rbst");
    assert_eq!(diag.related[0].line, 1);
    assert!(diag.related[0].message.contains("parameter `name` is nullable"));
    assert_eq!(diag.fixes.len(), 1);
    assert_eq!(diag.fixes[0].replacement, "name || \"\"");
    let rendered = diag.to_text(Some(src));
    assert!(rendered.contains("= note: parameter `name` is nullable"), "{rendered}");
    assert!(rendered.contains(" at app.rbst:1"), "{rendered}");
    assert!(rendered.contains("= fix: name || \"\""), "{rendered}");

    let fixed = apply_fix_to_source(src, &diag.fixes[0]);
    compile_body(
        "app.rbst",
        &fixed,
        vec![("name", Type::opt(Type::string()))],
        Some(Type::string()),
        BTreeMap::new(),
    )
    .expect("fixed source should compile");
}

#[test]
fn nil_origin_block_param_points_to_param_span() {
    let src = "run do |name|\n  name\nend\n";
    let (parsed, _) = prism_util::parse_source("block.rbst", src).expect("parse");
    let prog = parsed.node().as_program_node().expect("program");
    let call = prog.statements().body().iter().next().unwrap().as_call_node().unwrap();
    let block = call.block().unwrap().as_block_node().unwrap();
    let ext = NoopExtension;
    let cfg = BodyConfig::new("block.rbst", src, &ext)
        .with_params(vec![("name".to_string(), Type::opt(Type::string()))])
        .with_expected_return(Type::string());
    let mut compiler = BodyCompiler::new(cfg);
    let err = compiler.compile_block(&block).expect_err("expected mismatch");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.span.unwrap().line, 2);
    assert_eq!(diag.related.len(), 1);
    assert_eq!(diag.related[0].line, 1);
    assert_eq!(diag.related[0].col, 9);
    assert!(diag.related[0].message.contains("parameter `name` is nullable"));
}

#[test]
fn nil_origin_local_nil_assignment() {
    let src = "y = 1\nx = nil\nx";
    let err = compile_body("nil_assign.rbst", src, vec![], Some(Type::string()), BTreeMap::new())
        .expect_err("expected mismatch");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.span.unwrap().line, 3);
    assert_eq!(diag.related.len(), 1, "{diag:?}");
    assert_eq!(diag.related[0].line, 2);
    assert!(diag.related[0].message.contains("`x` assigned `nil` here"));
    let rendered = diag.to_text(Some(src));
    assert!(rendered.contains("= note: `x` assigned `nil` here at nil_assign.rbst:2"), "{rendered}");
}

#[test]
fn nil_origin_branch_and_safe_nav_fix() {
    let src = "x = if cond\n  \"hi\"\nelse\n  nil\nend\nx.upcase";
    let err = compile_body(
        "branch.rbst",
        src,
        vec![("cond", Type::bool())],
        None,
        BTreeMap::new(),
    )
    .expect_err("expected opt method error");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.related.len(), 1, "{diag:?}");
    assert_eq!(diag.related[0].line, 1);
    assert!(diag.related[0].message.contains("branch can evaluate to `nil` here"));
    let safe_fix = diag.fixes.iter().find(|f| f.replacement == "&.").expect("expected &. fix");
    assert!(safe_fix.label.contains("&.upcase"));
    let rendered = diag.to_text(Some(src));
    assert!(rendered.contains("= fix: x&.upcase"), "{rendered}");
    assert!(rendered.contains("= note: branch can evaluate to `nil` here at branch.rbst:1"), "{rendered}");

    let fixed = apply_fix_to_source(src, safe_fix);
    let body = compile_body(
        "branch.rbst",
        &fixed,
        vec![("cond", Type::bool())],
        None,
        BTreeMap::new(),
    )
    .expect("fixed safe-nav code should compile");
    assert_eq!(body.ty, Type::opt(Type::string()));
}

#[test]
fn nil_origin_nullable_call_result() {
    let mut helpers = BTreeMap::new();
    helpers.insert("opt_helper".to_string(), HelperSig::new(vec![], Type::opt(Type::string())));
    let src = "a = 1\nx = opt_helper()\nx";
    let err = compile_body("call.rbst", src, vec![], Some(Type::string()), helpers)
        .expect_err("expected mismatch");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.span.unwrap().line, 3);
    assert_eq!(diag.related.len(), 1, "{diag:?}");
    assert_eq!(diag.related[0].line, 2);
    assert!(diag.related[0].message.contains("opt_helper"));
    assert_eq!(diag.fixes.len(), 1);
    assert_eq!(diag.fixes[0].replacement, "x || \"\"");
    let rendered = diag.to_text(Some(src));
    assert!(rendered.contains("at call.rbst:2"), "{rendered}");
}

#[test]
fn nil_origin_cleared_on_non_nil_reassignment() {
    let src = "x = \"ok\"\nx";
    let err = compile_body(
        "clear.rbst",
        src,
        vec![("x", Type::opt(Type::string()))],
        Some(Type::string()),
        BTreeMap::new(),
    )
    .expect_err("expected mismatch because slot stays Option<String>");
    let diag = &err.diagnostics[0];
    assert!(diag.related.is_empty(), "expected cleared nil origin, got: {:?}", diag.related);
    let rendered = diag.to_text(Some(src));
    assert!(!rendered.contains("= note:"), "{rendered}");
}

#[test]
fn duration_binary_ops_compile_and_run_with_rustc_oracle() {
    let dur = Type::Opaque("std::time::Duration".to_string());
    let b_add = compile_body("d.rbst", "a + b", vec![("a", dur.clone()), ("b", dur.clone())], Some(dur.clone()), BTreeMap::new()).expect("add");
    let b_sub = compile_body("d.rbst", "a - b", vec![("a", dur.clone()), ("b", dur.clone())], Some(dur.clone()), BTreeMap::new()).expect("sub");
    let b_mul_lit = compile_body("d.rbst", "a * 3", vec![("a", dur.clone())], Some(dur.clone()), BTreeMap::new()).expect("mul lit");
    let b_mul_var = compile_body("d.rbst", "a * n", vec![("a", dur.clone()), ("n", Type::i64())], Some(dur.clone()), BTreeMap::new()).expect("mul var");
    let b_mul_i32 = compile_body("d.rbst", "a * k", vec![("a", dur.clone()), ("k", Type::i32())], Some(dur.clone()), BTreeMap::new()).expect("mul i32");
    let b_lt = compile_body("d.rbst", "a < b", vec![("a", dur.clone()), ("b", dur.clone())], Some(Type::bool()), BTreeMap::new()).expect("lt");
    let b_eq = compile_body("d.rbst", "a == b", vec![("a", dur.clone()), ("b", dur.clone())], Some(Type::bool()), BTreeMap::new()).expect("eq");

    assert_eq!(b_add.ty, dur);
    assert_eq!(b_sub.ty, dur);
    assert_eq!(b_mul_lit.ty, dur);
    assert_eq!(b_lt.ty, Type::bool());
    assert_eq!(b_eq.ty, Type::bool());

    let bad_add = compile_body("d.rbst", "a + 5", vec![("a", dur.clone())], None, BTreeMap::new());
    assert!(bad_add.is_err(), "Duration + int must be rejected");
    let bad_mul = compile_body("d.rbst", "a * \"x\"", vec![("a", dur.clone())], None, BTreeMap::new());
    assert!(bad_mul.is_err(), "Duration * String must be rejected");

    let prog = format!(
        r#"use std::time::Duration;
fn f_add(a: Duration, b: Duration) -> Duration {{ {} }}
fn f_sub(a: Duration, b: Duration) -> Duration {{ {} }}
fn f_mul_lit(a: Duration) -> Duration {{ {} }}
fn f_mul_var(a: Duration, n: i64) -> Duration {{ {} }}
fn f_mul_i32(a: Duration, k: i32) -> Duration {{ {} }}
fn f_lt(a: Duration, b: Duration) -> bool {{ {} }}
fn f_eq(a: Duration, b: Duration) -> bool {{ {} }}
fn main() {{
    let d2 = Duration::from_secs(2);
    let d5 = Duration::from_secs(5);
    assert_eq!(f_add(d2, d5), Duration::from_secs(7));
    assert_eq!(f_sub(d2, d5), Duration::ZERO);
    assert_eq!(f_sub(d5, d2), Duration::from_secs(3));
    assert_eq!(f_mul_lit(d2), Duration::from_secs(6));
    assert_eq!(f_mul_var(d2, -4), Duration::ZERO);
    assert_eq!(f_mul_var(d2, 4), Duration::from_secs(8));
    assert_eq!(f_mul_var(d2, 1_i64 << 32), d2.saturating_mul(u32::MAX));
    assert_eq!(f_mul_i32(d5, 2), Duration::from_secs(10));
    assert!(f_lt(d2, d5));
    assert!(!f_lt(d5, d2));
    assert!(f_eq(d2, Duration::from_secs(2)));
    assert!(!f_eq(d2, d5));
    println!("ok");
}}"#,
        strip_outer_parens(&b_add.code),
        strip_outer_parens(&b_sub.code),
        strip_outer_parens(&b_mul_lit.code),
        strip_outer_parens(&b_mul_var.code),
        strip_outer_parens(&b_mul_i32.code),
        strip_outer_parens(&b_lt.code),
        strip_outer_parens(&b_eq.code),
    );
    let out = build_and_run("duration_ops", &prog);
    assert_eq!(out.trim(), "ok");
}
