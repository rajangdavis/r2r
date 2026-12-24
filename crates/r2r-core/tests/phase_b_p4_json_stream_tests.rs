use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::types::Type;
use r2r_zero::EffectMask;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-p4-{label}-{}-{id}", std::process::id()));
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
    let mut cfg = BodyConfig::new("p4.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for {src:?}: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> String {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("p4_err.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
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
fn json_each_element_borrow_control_flow_and_validation() {
    let b_borrow = compile(
        "count = 0\nacc = \"\"\nJSON.each_element!(raw) do |elem|\n  count += 1\n  next if count == 2\n  n = JSON.extract_path!(elem, [\"name\"], true)\n  acc = acc.empty? ? n : \"#{acc},#{n}\"\n  break if count == 4\nend\n\"#{count}|#{acc}\"",
        vec![("raw", Type::string())],
        Some(Type::string()),
    );
    assert!(b_borrow.fallible);
    assert!(b_borrow.inferred_effects.contains(EffectMask::FALLIBLE));
    assert!(!b_borrow.inferred_effects.contains(EffectMask::IO));
    assert!(b_borrow.code.contains(": &str = __r2r_elem;"), "elem must be borrow-only: {}", b_borrow.code);
    assert!(!b_borrow.code.contains("__r2r_elem.to_string()"), "elem must not allocate: {}", b_borrow.code);

    let b_escape = compile(
        "out = []\nJSON.each_element!(raw) do |elem|\n  out.push(elem)\nend\nout",
        vec![("raw", Type::string())],
        Some(Type::list(Type::string())),
    );
    assert!(b_escape.code.contains("__r2r_elem.to_string()"), "escaping elem must allocate: {}", b_escape.code);

    let b_early_ret = compile(
        "JSON.each_element!(raw) do |elem|\n  v = JSON.extract_path!(elem, [\"id\"], true)\n  return v if v == \"target\"\nend\n\"missing\"",
        vec![("raw", Type::string())],
        Some(Type::string()),
    );

    let err_no_blk = compile_err("JSON.each_element!(raw)", vec![("raw", Type::string())], None);
    assert!(err_no_blk.contains("block"), "expected block error: {err_no_blk}");

    let mut tags = BTreeSet::new();
    tags.extend(b_borrow.stdlib_runtime.iter().cloned());
    tags.extend(b_escape.stdlib_runtime.iter().cloned());
    tags.extend(b_early_ret.stdlib_runtime.iter().cloned());
    let mut prog = "fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n".to_string();
    prog.push_str(&emit_stdlib_runtime(&tags));
    prog.push_str(&wrap_fn("test_borrow(raw: &str)", "String", &b_borrow));
    prog.push_str(&wrap_fn("test_escape(raw: &str)", "Vec<String>", &b_escape));
    prog.push_str(&wrap_fn("test_ret(raw: &str)", "String", &b_early_ret));
    prog.push_str(r##"
fn main() {
    let input = r#"  [ {"name":"a]b\"c","id":"1"}, {"name":"skip","id":"2"}, {"name":"d","id":"target"}, {"name":"e","id":"4"}, {"name":"never","id":"5"} ]  "#;
    assert_eq!(test_borrow(input).unwrap(), "4|a]b\"c,d,e");
    assert_eq!(test_escape("  [ ]  ").unwrap(), Vec::<String>::new());
    assert_eq!(test_escape("[1, [2, 3], {\"k\":\"v\"}]").unwrap(), vec!["1", "[2, 3]", "{\"k\":\"v\"}"]);
    assert_eq!(test_ret(input).unwrap(), "target");
    assert!(test_borrow("{\"not\":\"array\"}").is_err());
    assert!(test_borrow("[1, 2] trailing").is_err());
    assert!(test_borrow("[1, ]").is_err());
    assert!(test_borrow("[\"unclosed]").is_err());
    println!("each_ok");
}
"##);
    assert_eq!(build_and_run("each_elem", &prog).trim(), "each_ok");
}

#[test]
fn json_write_compact_and_pretty_parity_in_io_buffered() {
    let b_write = compile(
        "v = JSON.parse(raw)\nIo.buffered do\n  JSON.write_compact!(v)\n  JSON.write_compact!(v, sort_keys: true)\n  JSON.write_pretty!(v)\n  JSON.write_pretty!(v, sort_keys: true, newline: false)\nend",
        vec![("raw", Type::string())],
        Some(Type::Unit),
    );
    assert!(b_write.inferred_effects.contains(EffectMask::IO));
    assert!(!b_write.fallible);

    let mut prog = emit_stdlib_runtime(&b_write.stdlib_runtime);
    prog.push_str(&wrap_fn("emit_all(raw: &str)", "()", &b_write));
    prog.push_str(r##"
fn main() {
    let sample = r#"{"b": [1, true, null, "hi\n\"q\"\\b\t\u0001"], "a": {"y": 2.5, "x": []}}"#;
    let cap = R2rIoCaptureGuard::enter(1024);
    emit_all(sample);
    let got = String::from_utf8(cap.finish()).unwrap();
    let v = R2rJson::parse(sample);
    let mut expected = String::new();
    expected.push_str(&v.to_json_string());
    expected.push('\n');
    expected.push_str(&v.to_json_sorted());
    expected.push('\n');
    expected.push_str(&v.to_pretty_json(false));
    expected.push('\n');
    expected.push_str(&v.to_pretty_json(true));
    assert_eq!(got, expected);
    println!("write_ok");
}
"##);
    assert_eq!(build_and_run("write_parity", &prog).trim(), "write_ok");
}

#[test]
fn zero_dom_from_entries_pipeline_and_escape_edge_cases() {
    let b_pipe = compile(
        "Io.buffered do\n  Io.print(\"{\")\n  first = true\n  JSON.each_element!(raw) do |entry|\n    k = JSON.extract_path!(entry, [\"key\"], true)\n    v = JSON.extract_path!(entry, [\"value\"], false)\n    Io.print(\",\") unless first\n    first = false\n    JSON.write_escaped!(k)\n    Io.print(\":\")\n    JSON.write_compact_raw!(v)\n  end\n  Io.puts(\"}\")\nend",
        vec![("raw", Type::string())],
        Some(Type::Unit),
    );
    assert!(b_pipe.fallible);
    assert!(b_pipe.inferred_effects.contains(EffectMask::IO));
    assert!(b_pipe.inferred_effects.contains(EffectMask::FALLIBLE));

    let mut prog = emit_stdlib_runtime(&b_pipe.stdlib_runtime);
    prog.push_str(&wrap_fn("from_entries(raw: &str)", "()", &b_pipe));
    prog.push_str(r##"
fn main() {
    let entries = r#"[
      {"key": "plain_ascii_long_key_0123456789", "value": { "a" : 1 , "b" : [ 2 , 3 ] }},
      {"key": "q\"\\n\n\r\t\u0007utf8_λ", "value": "val\"\\\n"}
    ]"#;
    let cap = R2rIoCaptureGuard::enter(1024);
    from_entries(entries).unwrap();
    let out = String::from_utf8(cap.finish()).unwrap();
    assert_eq!(
        out,
        "{\"plain_ascii_long_key_0123456789\":{\"a\":1,\"b\":[2,3]},\"q\\\"\\\\n\\n\\r\\t\\u0007utf8_λ\":\"val\\\"\\\\\\n\"}\n"
    );
    let cap2 = R2rIoCaptureGuard::enter(64);
    assert!(from_entries("[{\"key\":\"k\",\"value\":invalid}]").is_err());
    let _ = cap2.finish();
    println!("pipe_ok");
}
"##);
    assert_eq!(build_and_run("pipeline", &prog).trim(), "pipe_ok");
}

#[test]
fn par_each_line_uses_rfind_byte_across_wave_boundary() {
    let b_par = compile(
        "Par.each_line!(p, 2) do |ln|\n  Io.puts(ln) if ln.start_with?(\"alpha\")\nend",
        vec![("p", Type::string())],
        Some(Type::Unit),
    );
    let rt = emit_stdlib_runtime(&b_par.stdlib_runtime);
    assert!(rt.contains("r2r_rfind_byte(&wave[..filled]"), "Par.each_line! must use r2r_rfind_byte");

    let dir = fresh_dir("par");
    let data = dir.join("big.txt");
    let mut payload = String::with_capacity(320 * 1024);
    for i in 0..8000 {
        if i % 100 == 0 {
            payload.push_str(&format!("alpha-{i:04}-payload-0123456789abcdef\n"));
        } else {
            payload.push_str(&format!("other-{i:04}-payload-0123456789abcdef\n"));
        }
    }
    fs::write(&data, &payload).expect("write data");
    let mut prog = rt;
    prog.push_str(&wrap_fn("run_par(p: &str)", "()", &b_par));
    prog.push_str(&format!(
        "fn main() {{ run_par({:?}).unwrap(); }}\n",
        data.to_str().unwrap()
    ));
    let out = build_and_run("par_rfind", &prog);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 80);
    assert_eq!(lines[0], "alpha-0000-payload-0123456789abcdef");
    assert_eq!(lines[79], "alpha-7900-payload-0123456789abcdef");
    let _ = fs::remove_dir_all(&dir);
}
