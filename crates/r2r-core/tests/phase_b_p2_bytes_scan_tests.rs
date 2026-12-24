use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::types::{HelperType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-p2-{label}-{}-{id}", std::process::id()));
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
    assert!(out.status.success(), "rustc failed for {label}:\n{}\n--- program ---\n{program}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin).output().expect("run oracle binary");
    assert!(run.status.success(), "oracle run failed for {label}: {}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let _ = fs::remove_dir_all(&dir);
    stdout
}

fn compile(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("p2.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for {src:?}: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("p2_err.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    let code = strip_outer_parens(&body.code);
    if body.fallible {
        format!("#[allow(unused_parens)]\nfn {sig} -> Result<{ret}, String> {{ Ok({code}) }}\n")
    } else {
        format!("#[allow(unused_parens)]\nfn {sig} -> {ret} {{ {code} }}\n")
    }
}

#[test]
fn bytes_and_string_matcher_types() {
    let bt = HelperType::from_dsl("Bytes").expect("Bytes");
    assert_eq!(bt.rust_type(), "Vec<u8>");
    assert_eq!(bt.rust_param_type(), "&[u8]");
    assert_eq!(HelperType::from_dsl("bytes?").unwrap().rust_param_type(), "Option<&[u8]>");
    let sm = HelperType::from_dsl("StringMatcher").expect("StringMatcher");
    assert_eq!(sm.rust_type(), "R2rStringMatcher");
    assert_eq!(sm.rust_param_type(), "&R2rStringMatcher");
}

#[test]
fn bytes_full_lifecycle_and_io_oracle() {
    let b_ops = compile(
        "b = Bytes.from_string(s)\nb.push(33)\nb.append(\"ok\")\nfb = b.find_byte(33) || -1\nfb2 = b.find_byte2(111, 107) || -1\nfb3 = b.find_byte3(120, 121, 107) || -1\ncnt = b.count_byte(108)\nmm = b.find(\"!ok\") || -1\ngb = b.getbyte(-1) || -1\nsl = b.slice(0, 5).to_utf8!\n\"#{b.length}|#{fb}|#{fb2}|#{fb3}|#{cnt}|#{mm}|#{gb}|#{sl}|#{b.include?(\"!ok\")}|#{b.contains_byte?(0)}\"",
        vec![("s", Type::string())],
        Some(Type::string()),
    );
    let b_io = compile(
        "raw = Base64.decode!(\"aGVsbG8A\")\nFs.write_bytes!(p, raw)\nread_back = File.read_bytes!(p)\nhas_nul = false\ntotal = 0\nFile.each_chunk!(p, 3) do |chunk|\n  total += chunk.length\n  if chunk.contains_byte?(0)\n    has_nul = true\n    break\n  end\nend\n\"#{read_back.length}|#{total}|#{has_nul}\"",
        vec![("p", Type::string())],
        Some(Type::string()),
    );
    assert!(b_io.code.contains("let chunk: &[u8] = __r2r_chunk;"), "chunk must be borrow-only: {}", b_io.code);
    assert!(b_io.inferred_effects.contains(EffectMask::IO));
    assert!(b_io.inferred_effects.contains(EffectMask::FALLIBLE));
    let b_bad_b64 = compile("Base64.decode!(s)", vec![("s", Type::string())], Some(Type::Opaque("Vec<u8>".to_string())));
    let b_borrow = compile("b.getbyte(0) || -1", vec![("b", Type::Opaque("Vec<u8>".to_string()))], Some(Type::i64()));
    assert!(b_borrow.borrow_only_params.contains("b"));

    let mut tags = BTreeSet::new();
    for b in [&b_ops, &b_io, &b_bad_b64, &b_borrow] { tags.extend(b.stdlib_runtime.iter().cloned()); }
    let mut prog = "fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n".to_string();
    prog.push_str(&emit_stdlib_runtime(&tags));
    prog.push_str(&wrap_fn("test_ops(s: &str)", "String", &b_ops));
    prog.push_str(&wrap_fn("test_io(p: &str)", "String", &b_io));
    prog.push_str(&wrap_fn("test_b64(s: &str)", "Vec<u8>", &b_bad_b64));
    prog.push_str(&wrap_fn("test_borrow(b: &[u8])", "i64", &b_borrow));
    let dir = fresh_dir("bytes_io");
    let fp = dir.join("sample.bin");
    prog.push_str(&format!(
        "fn main() {{\n  assert_eq!(test_ops(\"hello\").unwrap(), \"8|5|4|7|2|5|107|hello|true|false\");\n  assert_eq!(test_io({:?}).unwrap(), \"6|6|true\");\n  assert!(test_b64(\"!!!invalid\").is_err());\n  assert_eq!(test_borrow(b\"Z\"), 90);\n  println!(\"bytes_ok\");\n}}\n",
        fp.to_str().unwrap()
    ));
    assert_eq!(build_and_run("bytes_oracle", &prog).trim(), "bytes_ok");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn string_scan_nth_field_fusion_and_split_upto_oracle() {
    let b_getbyte = compile(
        "a = s.getbyte(0) || -1\nb = s.getbyte(-1) || -1\nc = s.getbyte(99) || -1\n\"#{a}|#{b}|#{c}\"",
        vec![("s", Type::string())],
        Some(Type::string()),
    );
    assert!(b_getbyte.borrow_only_params.contains("s"));
    let b_fused = compile(
        "ok = (line.nth_field(0, \",\") || \"\") == \"hit\"\nv = (line.nth_field(2, \",\") || \"\").to_f\nws = line2.nth_field(1) || \"\"\nparts = line.split_upto(2, \",\")\n\"#{ok}|#{v}|#{ws}|#{parts.join(\";\")}\"",
        vec![("line", Type::string()), ("line2", Type::string())],
        Some(Type::string()),
    );
    assert!(b_fused.borrow_only_params.contains("line"));
    assert!(b_fused.code.contains("r2r_str_nth_field(&*line, 0, Some(\",\")).unwrap_or(\"\") == \"hit\""), "fused == must not allocate: {}", b_fused.code);
    assert!(b_fused.code.contains("r2r_str_nth_field(&*line, 2, Some(\",\")).unwrap_or(\"\").trim().parse::<f64>()"), "fused to_f must not allocate: {}", b_fused.code);

    let mut tags = BTreeSet::new();
    tags.extend(b_getbyte.stdlib_runtime.iter().cloned());
    tags.extend(b_fused.stdlib_runtime.iter().cloned());
    let mut prog = emit_stdlib_runtime(&tags);
    prog.push_str(&wrap_fn("test_gb(s: &str)", "String", &b_getbyte));
    prog.push_str(&wrap_fn("test_fused(line: &str, line2: &str)", "String", &b_fused));
    prog.push_str(r##"
fn main() {
    assert_eq!(test_gb("Aλ"), "65|187|-1");
    assert_eq!(test_fused("hit,skip,3.5,rest", "  one\t  two   three"), "true|3.5|two|hit;skip");
    println!("scan_ok");
}
"##);
    assert_eq!(build_and_run("scan_oracle", &prog).trim(), "scan_ok");
}

#[test]
fn string_matcher_codegen_borrow_and_errors() {
    let b = compile(
        "m = StringMatcher.new!(pats, ignore_case: true)\nm.match?(s) && m.count(s) > 0",
        vec![("pats", Type::list(Type::string())), ("s", Type::string())],
        Some(Type::bool()),
    );
    assert!(b.stdlib_runtime.contains("aho_corasick"));
    assert!(b.borrow_only_params.contains("pats"));
    assert!(b.borrow_only_params.contains("s"));
    let mut helpers = BTreeMap::new();
    helpers.insert("check".to_string(), HelperSig::new(vec![Type::Opaque("R2rStringMatcher".to_string()), Type::string()], Type::bool()));
    let ext = NoopExtension;
    let cfg = BodyConfig::new("p2_sm.rbst", "m.match?(s)", &ext)
        .with_params(vec![("m".to_string(), Type::Opaque("R2rStringMatcher".to_string())), ("s".to_string(), Type::string())])
        .with_helpers(helpers);
    let b_param = BodyCompiler::compile_source(cfg).unwrap();
    assert!(b_param.borrow_only_params.contains("m"));
    let bad_kw = compile_err("StringMatcher.new!(pats, nope: true)", vec![("pats", Type::list(Type::string()))]);
    assert!(bad_kw.contains("unknown keyword"));
}

#[test]
fn review_regressions_array_slice_borrow_and_chunk_append_mut() {
    let b_bytes_slice = compile(
        "s.to_bytes.slice(0, 2).include?(needle)",
        vec![("s", Type::string()), ("needle", Type::string())],
        Some(Type::bool()),
    );
    assert!(b_bytes_slice.borrow_only_params.contains("needle"), "Bytes#slice.include? should keep needle borrow-only");
    let b_list_inc = compile(
        "xs.include?(needle)",
        vec![("xs", Type::list(Type::string())), ("needle", Type::string())],
        Some(Type::bool()),
    );
    assert!(!b_list_inc.borrow_only_params.contains("needle"), "Array#include? must not mark needle borrow-only");
    let b_chunk = compile(
        "total = 0\nFile.each_chunk!(p, 4) do |c|\n  c.append(\"!\")\n  total += c.length\nend\ntotal",
        vec![("p", Type::string())],
        Some(Type::i64()),
    );
    assert!(b_chunk.code.contains("let mut c = __r2r_chunk.to_vec();"), "top-level c.append must bind mut c: {}", b_chunk.code);
    let b_par_err = compile_err(
        "buf = Bytes.new\nPar.walk!(root, 2) do |e|\n  buf.append(e.name)\nend",
        vec![("root", Type::string())],
    );
    assert!(b_par_err.contains("cannot mutate outer variable"), "Par.walk! must reject outer Bytes#append: {b_par_err}");
}
