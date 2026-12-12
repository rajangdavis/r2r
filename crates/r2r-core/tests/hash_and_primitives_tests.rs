use r2r_core::body::{BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const MATH_PRELUDE: &str = r#"
#[allow(dead_code)]
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| "overflow".to_string()) }
"#;

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-hash-prims-{label}-{}-{id}", std::process::id()));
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

fn compile(
    src: &str,
    params: Vec<(&str, Type)>,
    expected: Option<Type>,
    helpers: BTreeMap<String, HelperSig>,
) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("hash_oracle.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_helpers(helpers);
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> String {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("hash_err.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    let code = strip_outer_parens(&body.code);
    if body.fallible {
        format!("fn {sig} -> Result<{ret}, String> {{ Ok({code}) }}\n")
    } else {
        format!("fn {sig} -> {ret} {{ {code} }}\n")
    }
}

#[test]
fn array_e0382_and_string_bytesize_tr_oracle() {
    let b_arr = compile(
        "a = \"hi\"; b = \"there\"; xs = [a, b]; \"#{a}-#{b}-#{xs.join(\",\")}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_arr_opt = compile(
        "a = \"hi\"; xs = [a, nil]; \"#{a}:#{xs.length}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_bytes = compile(
        "s = \"caf\u{00e9}\"; e = \"\u{1f680}\"; cond_s = if flag then s else e end; s.bytesize + e.bytesize + \"\".bytesize + cond_s.bytesize + (if s == \"caf\u{00e9}\" then 1 else 0 end)",
        vec![("flag", Type::bool())],
        Some(Type::i64()),
        BTreeMap::new(),
    );
    let b_tr = compile(
        "s = \"0.1.0-rc.1\"; f = \"a-z\"; t = \"A-Z\"; r1 = s.tr(\"-\", \".\"); r2 = \"hello\".tr(f, t); r3 = \"a1b2\".tr(\"0-9\", \"\"); r4 = \"ab\".tr(\"ab\", \"-\"); r5 = \"abc\".tr(\"aba\", \"123\"); r6 = \"-a-\".tr(\"-a\", \"XY\"); r7 = \"\u{03b1}\u{03b2}\u{03b3}\".tr(\"\u{03b1}-\u{03b3}\", \"a-c\"); \"#{r1}|#{r2}|#{r3}|#{r4}|#{r5}|#{r6}|#{r7}|#{s}|#{f}|#{t}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_arr()", "String", &b_arr));
    prog.push_str(&wrap_fn("f_arr_opt()", "String", &b_arr_opt));
    prog.push_str(&wrap_fn("f_bytes(flag: bool)", "i64", &b_bytes));
    prog.push_str(&wrap_fn("f_tr()", "String", &b_tr));
    prog.push_str(r#"fn main() {
    assert_eq!(f_arr(), "hi-there-hi,there");
    assert_eq!(f_arr_opt(), "hi:2");
    assert_eq!(f_bytes(true).unwrap(), 5 + 4 + 0 + 5 + 1);
    assert_eq!(f_bytes(false).unwrap(), 5 + 4 + 0 + 4 + 1);
    assert_eq!(f_tr(), "0.1.0.rc.1|HELLO|ab|--|32c|XYX|abc|0.1.0-rc.1|a-z|A-Z");
    println!("OK");
}"#);
    assert_eq!(build_and_run("arr_bytesize_tr", &prog).trim(), "OK");
}

#[test]
fn hash_literal_empty_inference_methods_each_and_helpers_oracle() {
    let mut helpers = BTreeMap::new();
    helpers.insert(
        "sum_map".to_string(),
        HelperSig::new(vec![Type::from_dsl("map<i64>").unwrap()], Type::i64()),
    );
    helpers.insert(
        "make_map".to_string(),
        HelperSig::new(vec![Type::string()], Type::from_dsl("map<string>").unwrap()),
    );

    let b_lit = compile(
        "v = \"ok\"; m = { \"a\" => 1, \"b\" => 2 }; m2 = { \"k\" => v }; \"#{m[\"a\"].unwrap_or(0)}:#{m.fetch(\"z\", 9)}:#{m2[\"k\"].unwrap_or(\"\")}:#{v}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_infer = compile(
        "m = {}; fb = \"def\"; m[\"x\"] = \"y\"; m[\"w\"] = \"z\"; a = m.fetch(\"x\", fb); b = m.fetch(\"missing\", fb); has_x = m.key?(\"x\") && m.include?(\"x\") && m.has_key?(\"x\"); del = m.delete(\"w\").unwrap_or(\"none\"); \"#{a}|#{b}|#{has_x}|#{del}|#{m.keys.join(\",\")}|#{m.values.join(\",\")}|#{m.length}|#{m.size}|#{m.empty?}|#{fb}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_hash_new = compile(
        "m = Hash.new; m[\"one\"] = 10; m2 = Hash.new(:i64); \"#{m.fetch(\"one\", 0)}:#{m2.empty?}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_each = compile(
        "m = { \"a\" => 1, \"b\" => 2, \"c\" => 10, \"d\" => 99 }; acc = 0; keys_out = \"\"; m.each do |k, v|\n  next if k == \"b\"\n  break if k == \"d\"\n  acc += v\n  keys_out = \"#{keys_out}#{k}\"\nend\n\"#{keys_out}:#{acc}\"",
        vec![],
        Some(Type::string()),
        BTreeMap::new(),
    );
    let b_each_underscore = compile(
        "m = { \"x\" => 4, \"y\" => 5 }; s = 0; m.each { |_, v| s += v }; s",
        vec![],
        Some(Type::i64()),
        BTreeMap::new(),
    );
    let b_helper = compile(
        "scores = { \"a\" => 3, \"b\" => 4 }; total = sum_map(scores); made = make_map(\"hello\"); \"#{total}:#{made.fetch(\"hello\", \"no\")}:#{scores.length}\"",
        vec![],
        Some(Type::string()),
        helpers,
    );
    let b_param_in = compile(
        "m.fetch(\"k\", 0) + m.length",
        vec![("m", Type::from_dsl("map<i64>").unwrap())],
        Some(Type::i64()),
        BTreeMap::new(),
    );
    let b_ret_empty = compile(
        "m = {}\nm",
        vec![],
        Some(Type::from_dsl("map<string>").unwrap()),
        BTreeMap::new(),
    );

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str("fn helper_sum_map(m: &std::collections::BTreeMap<String, i64>) -> i64 { m.values().sum() }\n");
    prog.push_str("fn helper_make_map(s: &str) -> std::collections::BTreeMap<String, String> { let mut m = std::collections::BTreeMap::new(); m.insert(s.to_string(), s.to_uppercase()); m }\n");
    prog.push_str(&wrap_fn("f_lit()", "String", &b_lit));
    prog.push_str(&wrap_fn("f_infer()", "String", &b_infer));
    prog.push_str(&wrap_fn("f_hash_new()", "String", &b_hash_new));
    prog.push_str(&wrap_fn("f_each()", "String", &b_each));
    prog.push_str(&wrap_fn("f_each_u()", "i64", &b_each_underscore));
    prog.push_str(&wrap_fn("f_helper()", "String", &b_helper));
    prog.push_str(&wrap_fn("f_param_in(m: &std::collections::BTreeMap<String, i64>)", "i64", &b_param_in));
    prog.push_str(&wrap_fn("f_ret_empty()", "std::collections::BTreeMap<String, String>", &b_ret_empty));
    prog.push_str(r#"fn main() {
    assert_eq!(f_lit(), "1:9:ok:ok");
    assert_eq!(f_infer(), "y|def|true|z|x|y|1|1|false|def");
    assert_eq!(f_hash_new(), "10:true");
    assert_eq!(f_each().unwrap(), "ac:11");
    assert_eq!(f_each_u().unwrap(), 9);
    assert_eq!(f_helper(), "7:HELLO:2");
    let mut pm = std::collections::BTreeMap::new();
    pm.insert("k".to_string(), 5);
    assert_eq!(f_param_in(&pm).unwrap(), 6);
    assert!(f_ret_empty().is_empty());
    println!("OK");
}"#);
    assert_eq!(build_and_run("hash_all", &prog).trim(), "OK");
}

#[test]
fn hash_negative_compile_errors() {
    let e_mixed = compile_err("{ \"a\" => 1, \"b\" => \"two\" }", vec![], None);
    assert!(e_mixed.contains("incompatible types"), "unexpected: {e_mixed}");

    let e_num_mix = compile_err("{ \"a\" => 1, \"b\" => 2.5 }", vec![], None);
    assert!(e_num_mix.contains("mixed integer and float"), "unexpected: {e_num_mix}");

    let e_non_str_key = compile_err("{ 1 => \"a\" }", vec![], None);
    assert!(e_non_str_key.contains("hash keys must be `string`"), "unexpected: {e_non_str_key}");

    let e_sym_key = compile_err("{ a: 1 }", vec![], None);
    assert!(!e_sym_key.is_empty());

    let e_empty = compile_err("{}", vec![], None);
    assert!(e_empty.contains("empty hash literal"), "unexpected: {e_empty}");

    let e_hash_default = compile_err("Hash.new(0)", vec![], None);
    assert!(e_hash_default.contains("Hash.new"), "unexpected: {e_hash_default}");

    let e_bad_idx_key = compile_err("m = { \"a\" => 1 }; m[1]", vec![], None);
    assert!(e_bad_idx_key.contains("expects a string argument"), "unexpected: {e_bad_idx_key}");

    let e_bad_write_key = compile_err("m = { \"a\" => 1 }; m[1] = 2", vec![], None);
    assert!(e_bad_write_key.contains("hash keys must be `string`"), "unexpected: {e_bad_write_key}");

    let e_bad_write_val = compile_err("m = { \"a\" => 1 }; m[\"b\"] = \"oops\"", vec![], None);
    assert!(e_bad_write_val.contains("type mismatch"), "unexpected: {e_bad_write_val}");
}
