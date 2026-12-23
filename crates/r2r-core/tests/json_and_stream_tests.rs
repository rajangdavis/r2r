use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::regex_translate::{translate, RegexFlags};
use r2r_core::types::{HelperType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-json-stream-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile(src: &str, params: Vec<(&str, Type)>, helpers: BTreeMap<String, HelperSig>) -> LoweredBody {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        .with_helpers(helpers);
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn rustc_build(dir: &PathBuf, name: &str, program: &str) -> PathBuf {
    let rs = dir.join(format!("{name}.rs"));
    let bin = dir.join(name);
    fs::write(&rs, program).expect("write rs");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "-Dwarnings", "-o"])
        .arg(&bin)
        .arg(&rs)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "rustc -Dwarnings failed:\nstderr:\n{}\nsource:\n{program}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin
}

#[test]
fn regex_quantifier_after_char_class_and_json_helper_types() {
    assert_eq!(translate("^-?[0-9]+$", RegexFlags::default()).unwrap(), "(?m)^-?[0-9]+$");
    assert_eq!(translate("^[+-]?[0-9]+(\\.[0-9]+)?$", RegexFlags::default()).unwrap(), "(?m)^[+-]?[0-9]+(\\.[0-9]+)?$");
    assert!(translate("a++", RegexFlags::default()).is_err());

    let j = Type::Opaque("R2rJson".to_string());
    assert_eq!(HelperType::from_dsl("json"), Some(j.clone()));
    assert_eq!(HelperType::from_dsl("json_list"), Some(Type::list(j.clone())));
    assert_eq!(HelperType::from_dsl("json?"), Some(Type::opt(j.clone())));
    assert_eq!(j.rust_type(), "R2rJson");
    assert_eq!(j.rust_param_type(), "&R2rJson");
}

#[test]
fn effects_tags_and_compile_errors_for_fast_json_and_streaming() {
    let b_cmp = compile(r#"JSON.compact(s)"#, vec![("s", Type::string())], BTreeMap::new());
    assert_eq!(b_cmp.inferred_effects, EffectMask::EMPTY);
    assert!(b_cmp.stdlib_runtime.contains("json_read"));
    assert!(b_cmp.stdlib_runtime.contains("json_fast"));

    let b_ep = compile(r#"JSON.extract_path!(s, ["a"], true)"#, vec![("s", Type::string())], BTreeMap::new());
    assert_eq!(b_ep.inferred_effects, EffectMask::FALLIBLE);

    let b_fe = compile(r#"File.each_line!(p) { |l| Io.puts(l) }"#, vec![("p", Type::string())], BTreeMap::new());
    assert_eq!(b_fe.inferred_effects, EffectMask::IO.union(EffectMask::FALLIBLE));
    assert!(b_fe.fallible);

    let b_se = compile(r#"Stdin.each_line! { |l| Io.puts(l) }"#, vec![], BTreeMap::new());
    assert_eq!(b_se.inferred_effects, EffectMask::IO.union(EffectMask::FALLIBLE));

    let b_buf = compile(r#"Io.buffered { Io.puts("hi") }"#, vec![], BTreeMap::new());
    assert_eq!(b_buf.inferred_effects, EffectMask::IO);
    assert!(b_buf.stdlib_runtime.contains("io_buffered"));

    assert!(compile_err(r#"File.each_line!(p)"#, vec![("p", Type::string())]).contains("requires a block"));
    assert!(compile_err(r#"File.each_line(p)"#, vec![("p", Type::string())]).contains("each_line!"));
    assert!(compile_err(r#"Stdin.each_line!(p) { |l| Io.puts(l) }"#, vec![("p", Type::string())]).contains("expects 0"));
    assert!(compile_err(r#"Io.buffered { |x| Io.puts(x) }"#, vec![]).contains("does not take parameters"));
    assert!(compile_err(r#"Io.buffered"#, vec![]).contains("requires a block"));
    assert!(compile_err(r#"JSON.extract_path(s, ["a"], 1)"#, vec![("s", Type::string())]).contains("expects `bool`"));
    assert!(compile_err(r#"JSON.parse(s).to_pretty(1)"#, vec![("s", Type::string())]).contains("expects `bool`"));
}

#[test]
fn rustc_oracle_json_methods_fast_scanners_helpers_and_if_elsif_mut() {
    let json_ty = Type::Opaque("R2rJson".to_string());
    let mut helpers = BTreeMap::new();
    helpers.insert("extract_name".to_string(), HelperSig::new(vec![json_ty.clone()], Type::string()));
    helpers.insert("count_items".to_string(), HelperSig::new(vec![Type::list(json_ty.clone())], Type::i64()));
    helpers.insert("maybe_type".to_string(), HelperSig::new(vec![Type::opt(json_ty.clone())], Type::string()));

    let b_h1 = compile(r#"v.dig(["user", "name"]).as_str"#, vec![("v", json_ty.clone())], BTreeMap::new());
    let b_h2 = compile(r#"items.length"#, vec![("items", Type::list(json_ty.clone()))], BTreeMap::new());
    let b_h3 = compile(
        r#"if mv.present?
  mv.type_name
else
  "none"
end"#,
        vec![("mv", Type::opt(json_ty.clone()))],
        BTreeMap::new(),
    );
    let b_dom = compile(
        r##"doc = JSON.parse(raw)
u = doc.dig(["user"])
name = extract_name(doc)
arr = doc.get("items").array
cnt = count_items(arr)
mt = maybe_type(u)
ok_preds = doc.object? && u.object? && doc.get("s").string? && doc.get("i").int? && doc.get("f").float? && doc.get("b").bool? && doc.get("n").null? && doc.get("items").array? && doc.get("missing").null?
sum = doc.get("i").as_f64 + doc.get("f").as_f64
lens = "#{doc.get("s").length}:#{doc.get("items").length}:#{u.length}:#{doc.get("n").length}"
types = "#{doc.type_name}:#{doc.get("s").type_name}:#{doc.get("i").type_name}:#{doc.get("f").type_name}:#{doc.get("b").type_name}:#{doc.get("n").type_name}:#{doc.get("items").type_name}"
if ok_preds && sum > 43.4 && sum < 43.6
  "#{name}|#{cnt}|#{mt}|#{lens}|#{types}|#{doc.get("s").to_s}|#{doc.get("s").to_json}|#{u.to_json_sorted}|#{u.to_pretty(true)}"
else
  "FAIL"
end"##,
        vec![("raw", Type::string())],
        helpers.clone(),
    );
    let b_compact = compile(r#"JSON.compact(raw)"#, vec![("raw", Type::string())], BTreeMap::new());
    let b_ep = compile(r#"JSON.extract_path(raw, keys, raw_str)"#, vec![("raw", Type::string()), ("keys", Type::list(Type::string())), ("raw_str", Type::bool())], BTreeMap::new());
    let b_eps = compile(r#"JSON.extract_paths(raw, paths)"#, vec![("raw", Type::string()), ("paths", Type::list(Type::string()))], BTreeMap::new());
    let b_elsif = compile(
        r#"if mode == 1
  acc = 10
  acc += 5
  acc
elsif mode == 2
  acc = 20
  acc += 7
  acc
else
  acc = 30
  acc += 1
  acc
end"#,
        vec![("mode", Type::i64())],
        BTreeMap::new(),
    );

    let mut tags = BTreeSet::new();
    for b in [&b_h1, &b_h2, &b_h3, &b_dom, &b_compact, &b_ep, &b_eps] {
        tags.extend(b.stdlib_runtime.iter().cloned());
    }
    let runtime = emit_stdlib_runtime(&tags);
    let program = format!(
        r#"
{runtime}
#[allow(unused_parens)] fn helper_extract_name(v: &R2rJson) -> String {{ {h1} }}
#[allow(unused_parens)] fn helper_count_items(items: &[R2rJson]) -> i64 {{ {h2} }}
#[allow(unused_parens)] fn helper_maybe_type(mv: Option<&R2rJson>) -> String {{ let mv = mv.cloned(); {h3} }}
#[allow(unused_parens)] fn run_dom(raw: &str) -> String {{ {dom} }}
#[allow(unused_parens)] fn run_compact(raw: &str) -> Result<String, String> {{ {cmp} }}
#[allow(unused_parens)] fn run_ep(raw: &str, keys: &[String], raw_str: bool) -> Result<String, String> {{ {ep} }}
#[allow(unused_parens)] fn run_eps(raw: &str, paths: &[String]) -> Result<Vec<String>, String> {{ {eps} }}
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {{ a.checked_add(b).ok_or_else(|| "overflow".to_string()) }}
#[allow(unused_parens)] fn run_elsif(mode: i64) -> Result<i64, String> {{ Ok({els}) }}

fn main() {{
    let sample = "{{\"user\": {{\"z\": 1, \"name\": \"Ada\"}}, \"s\": \"hi\\u0021😀\", \"i\": 42, \"f\": 1.5, \"b\": true, \"n\": null, \"items\": [1, 2, 3]}}";
    let dom_out = run_dom(sample);
    assert_eq!(
        dom_out,
        "Ada|3|object|4:3:2:0|object:string:number:number:boolean:null:array|hi!😀|\"hi!😀\"|{{\"name\":\"Ada\",\"z\":1}}|{{\n  \"name\": \"Ada\",\n  \"z\": 1\n}}"
    );
    assert_eq!(R2rJson::parse("[]").to_pretty_json(false), "[]");
    assert_eq!(R2rJson::parse("{{}}").to_pretty_json(false), "{{}}");
    assert_eq!(R2rJson::parse("-9223372036854775808").as_i64_val(), i64::MIN);
    assert_eq!(R2rJson::parse("9223372036854775807").to_json_literal(), "9223372036854775807");

    // Zero-DOM compact + jq parity escapes + duplicate key fallback
    assert_eq!(run_compact(" {{ \"a\" : \"x\\/y\", \"b\" : -0 , \"c\": 12.34, \"u\": \"\\u0041\\ud83d\\ude00\" }} ").unwrap(),
        "{{\"a\":\"x/y\",\"b\":0,\"c\":12.34,\"u\":\"A😀\"}}");
    assert_eq!(run_compact("{{\"k\": 1, \"k\": 2}}").unwrap(), "{{\"k\":2}}");

    // Zero-DOM extract_path (fast + raw_str + duplicate key + missing + empty keys)
    let k_user_name = vec!["user".to_string(), "name".to_string()];
    assert_eq!(run_ep(sample, &k_user_name, true).unwrap(), "Ada");
    assert_eq!(run_ep(sample, &k_user_name, false).unwrap(), "\"Ada\"");
    assert_eq!(run_ep(sample, &[String::from("missing"), String::from("x")], true).unwrap(), "null");
    assert_eq!(run_ep("{{\"a\": {{\"b\": \"old\"}}, \"a\": {{\"b\": \"new\"}}}}", &[String::from("a"), String::from("b")], true).unwrap(), "new");
    assert_eq!(run_ep("{{\"a\\nb\": 99}}", &[String::from("a\nb")], false).unwrap(), "99");
    assert_eq!(run_ep("\"hello\"", &[], true).unwrap(), "hello");

    // Zero-DOM extract_paths (multi-path, nested, missing, overlapping, dup keys)
    let paths: Vec<String> = ["i", "user.name", "missing.deep", "items", "user.name"].iter().map(|s| s.to_string()).collect();
    assert_eq!(run_eps(sample, &paths).unwrap(), vec!["42", "\"Ada\"", "null", "[1,2,3]", "\"Ada\""]);
    let overlap: Vec<String> = ["user", "user.name"].iter().map(|s| s.to_string()).collect();
    assert_eq!(run_eps(sample, &overlap).unwrap(), vec!["{{\"z\":1,\"name\":\"Ada\"}}", "\"Ada\""]);
    assert_eq!(run_eps("{{\"a\": 1, \"a\": 2}}", &[String::from("a")]).unwrap(), vec!["2"]);

    // Negative / adversarial RFC 8259 inputs MUST fail on all 3 scanners
    for bad in ["{{\"a\":1}} trailing", "{{\"a\":01}}", "{{\"a\":1.}}", "{{\"a\":1e}}", "\"raw\nctrl\"", "\"\\ud800\"", "1e9999", "{{\"a\":1,}}", ""] {{
        assert!(run_compact(bad).is_err(), "compact should reject {{bad:?}}");
        assert!(run_ep(bad, &[String::from("a")], false).is_err(), "extract_path should reject {{bad:?}}");
        assert!(run_eps(bad, &[String::from("a")]).is_err(), "extract_paths should reject {{bad:?}}");
    }}

    // if/elsif mutated local with same name
    assert_eq!(run_elsif(1).unwrap(), 15);
    assert_eq!(run_elsif(2).unwrap(), 27);
    assert_eq!(run_elsif(3).unwrap(), 31);
}}
"#,
        runtime = runtime,
        h1 = b_h1.code, h2 = b_h2.code, h3 = b_h3.code,
        dom = b_dom.code, cmp = b_compact.code, ep = b_ep.code, eps = b_eps.code, els = b_elsif.code,
    );
    let dir = fresh_dir("json");
    let bin = rustc_build(&dir, "json_oracle", &program);
    let out = Command::new(&bin).output().expect("run json_oracle");
    assert!(out.status.success(), "json_oracle failed: {}", String::from_utf8_lossy(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rustc_oracle_streaming_file_stdin_and_buffered_io() {
    let b_file = compile(
        r##"count = 0
Io.buffered do
  Io.buffered do
    File.each_line!(path) do |line|
      next if line.empty?
      break if line == "STOP"
      line = line.strip
      name = JSON.extract_path!(line, ["u"], true)
      Io.puts("#{count}:#{name}")
      count += 1
    end
  end
  Io.print("DONE:")
  Io.puts(count.to_s)
end
count"##,
        vec![("path", Type::string())],
        BTreeMap::new(),
    );
    let b_stdin = compile(
        r#"Io.buffered do
  Stdin.each_line! do |line|
    Io.puts(JSON.compact!(line))
  end
end"#,
        vec![],
        BTreeMap::new(),
    );
    let b_discard = compile(
        r#"n = 0
File.each_line!(path) do |_|
  n += 1
end
n"#,
        vec![("path", Type::string())],
        BTreeMap::new(),
    );

    let mut tags = BTreeSet::new();
    for b in [&b_file, &b_stdin, &b_discard] {
        tags.extend(b.stdlib_runtime.iter().cloned());
    }
    let runtime = emit_stdlib_runtime(&tags);
    let program = format!(
        r#"
{runtime}
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {{ a.checked_add(b).ok_or_else(|| "overflow".to_string()) }}
#[allow(unused_parens)] fn run_file(path: &str) -> Result<i64, String> {{ Ok({f}) }}
#[allow(unused_parens)] fn run_stdin() -> Result<(), String> {{ {s} Ok(()) }}
#[allow(unused_parens)] fn run_discard(path: &str) -> Result<i64, String> {{ Ok({d}) }}

fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("file") {{
        let n = run_file(&args[2]).expect("run_file");
        assert_eq!(n, 2);
        assert_eq!(run_discard(&args[2]).expect("discard"), 5);
        assert!(run_file("/nonexistent/r2r/path.ndjson").is_err());
    }} else if args.get(1).map(String::as_str) == Some("stdin") {{
        run_stdin().expect("run_stdin");
    }}
}}
"#,
        runtime = runtime, f = b_file.code, s = b_stdin.code, d = b_discard.code,
    );

    let dir = fresh_dir("stream");
    let bin = rustc_build(&dir, "stream_oracle", &program);
    let data = dir.join("in.ndjson");
    fs::write(&data, "  {\"u\":\"alice\"}  \r\n\n{\"u\":\"bob\"}\nSTOP\n{\"u\":\"ignored\"}\n").unwrap();

    let out_file = Command::new(&bin).args(["file", data.to_str().unwrap()]).output().expect("exec file");
    assert!(out_file.status.success(), "file mode failed: {}", String::from_utf8_lossy(&out_file.stderr));
    assert_eq!(String::from_utf8_lossy(&out_file.stdout), "0:alice\n1:bob\nDONE:2\n");

    let mut child = Command::new(&bin).arg("stdin").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("spawn stdin");
    child.stdin.as_mut().unwrap().write_all(b" { \"a\" : 1 } \r\n [ 2 , 3 ] \n").unwrap();
    let out_stdin = child.wait_with_output().expect("wait stdin");
    assert!(out_stdin.status.success(), "stdin mode failed: {}", String::from_utf8_lossy(&out_stdin.stderr));
    assert_eq!(String::from_utf8_lossy(&out_stdin.stdout), "{\"a\":1}\n[2,3]\n");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compile_contracts_borrow_fusion_par_scan_and_memchr_tag() {
    // Borrow-only File.each_line! binds `&str`; escaping/mutated binds owned `String`.
    let b_borrow = compile(
        r#"File.each_line!(p) { |l| next if l.empty?; Io.puts(JSON.compact!(l)) }"#,
        vec![("p", Type::string())],
        BTreeMap::new(),
    );
    assert!(b_borrow.code.contains(": &str = __r2r_line;"), "expected borrowed &str: {}", b_borrow.code);
    assert!(b_borrow.code.contains("r2r_json_compact_writeln(&*l)?"), "expected compact fusion: {}", b_borrow.code);
    assert!(b_borrow.stdlib_runtime.contains("stream_line"));

    let b_escape = compile(
        r#"out = [""]
File.each_line!(p) { |l| out.push(l) }
out.length"#,
        vec![("p", Type::string())],
        BTreeMap::new(),
    );
    assert!(b_escape.code.contains("__r2r_line.to_string();"), "expected owned String fallback: {}", b_escape.code);

    // Io.puts fusion for 5-arg extract_path! and int.to_s
    let b_ep_fuse = compile(
        r#"Io.puts(JSON.extract_path!(s, ["a"], false, false, true))"#,
        vec![("s", Type::string())],
        BTreeMap::new(),
    );
    assert!(b_ep_fuse.code.contains("r2r_json_extract_path_writeln("), "code: {}", b_ep_fuse.code);
    let b_i64_fuse = compile(
        r#"Io.puts(JSON.extract_length!(s, ["a"]).to_s)"#,
        vec![("s", Type::string())],
        BTreeMap::new(),
    );
    assert!(b_i64_fuse.code.contains("r2r_io_puts_i64("), "code: {}", b_i64_fuse.code);

    // memchr vs pure-std SWAR cross-crate contract
    let mut t_swar = BTreeSet::new();
    t_swar.insert("stream_line".to_string());
    let rt_swar = emit_stdlib_runtime(&t_swar);
    assert!(rt_swar.contains("u64::from_le_bytes") && !rt_swar.contains("memchr::memchr"));
    let mut t_mc = t_swar.clone();
    t_mc.insert("memchr".to_string());
    let rt_mc = emit_stdlib_runtime(&t_mc);
    assert!(rt_mc.contains("memchr::memchr(") && rt_mc.contains("memchr::memchr2("));

    // Compile-time rejections
    assert!(compile_err(r#"n = 0; Par.each_line!(p, 2) { |l| n += 1 }"#, vec![("p", Type::string())]).contains("cannot mutate outer variable `n`"));
    assert!(compile_err(r#"Par.each_line!(p, 2)"#, vec![("p", Type::string())]).contains("requires a block"));
    assert!(compile_err(r#"JSON.scan_paths!(s, ["a"])"#, vec![("s", Type::string())]).contains("requires a block"));
    assert!(compile_err(r#"JSON.extract_path!(s, ["a"], true, true)"#, vec![("s", Type::string())]).contains("expects 3 or 5"));
    assert!(compile_err(r#"JSON.parse(s).each"#, vec![("s", Type::string())]).contains("requires a block"));
}

#[test]
fn rustc_oracle_par_scan_paths_extract_length_wide_obj_and_json_each() {
    let mut helpers = BTreeMap::new();
    helpers.insert("peek_first".to_string(), HelperSig::new(vec![Type::string()], Type::bool()));
    let b_h = compile(r#"s.start_with?("{")"#, vec![("s", Type::string())], BTreeMap::new());
    let b_len = compile(r#"JSON.extract_length!(raw, keys)"#, vec![("raw", Type::string()), ("keys", Type::list(Type::string()))], BTreeMap::new());
    let b_ep5 = compile(
        r#"JSON.extract_path!(raw, keys, rf, cmp, sk)"#,
        vec![("raw", Type::string()), ("keys", Type::list(Type::string())), ("rf", Type::bool()), ("cmp", Type::bool()), ("sk", Type::bool())],
        BTreeMap::new(),
    );
    let b_scan = compile(
        r#"JSON.scan_paths!(raw, paths) do |slots|
  if slots.str?(0) && slots.str_eq?(0, "a\"b") && slots.str_cmp(0, "z") < 0 && slots.int?(1) && slots.i64_val(1) == 7 && slots.bool?(2) && slots.bool_val(2) && slots.num?(3) && slots.f64_val(3) > 2.4 && slots.null?(4) && slots.len == 5
    slots.write_object!(["k", "n"], 0)
    Io.puts(slots.format_object(["z", "a"], 0, true, true))
    Io.puts(slots.format_object(["z", "a"], 0, false, true))
    Io.puts(slots.raw(1))
  end
end"#,
        vec![("raw", Type::string()), ("paths", Type::list(Type::string()))],
        BTreeMap::new(),
    );
    let b_each = compile(
        r#"doc = JSON.parse(raw)
sum = 0
doc.get("arr").each do |item|
  next if item.bool("skip")
  break if item.str("tag") == "stop"
  sum += item.int("v")
end
doc.get("arr").each do |_|
  sum += 1
end
sum"#,
        vec![("raw", Type::string())],
        BTreeMap::new(),
    );
    let b_par = compile(
        r#"Io.buffered do
  Par.each_line!(path, threads) do |line|
    next if line.empty? || !peek_first(line)
    Io.puts(JSON.extract_path!(line, ["v"], false, true, false))
  end
end"#,
        vec![("path", Type::string()), ("threads", Type::i64())],
        helpers,
    );
    let b_atomic = compile(
        r#"Io.puts(JSON.compact!(raw))"#,
        vec![("raw", Type::string())],
        BTreeMap::new(),
    );
    let b_len_puts = compile(
        r#"Io.puts(JSON.extract_length!(raw, keys).to_s)"#,
        vec![("raw", Type::string()), ("keys", Type::list(Type::string()))],
        BTreeMap::new(),
    );
    let b_escape = compile(
        r#"out = [""]
File.each_line!(path) do |l|
  out.push(l)
end
out.length"#,
        vec![("path", Type::string())],
        BTreeMap::new(),
    );

    let mut tags = BTreeSet::new();
    for b in [&b_h, &b_len, &b_ep5, &b_scan, &b_each, &b_par, &b_atomic, &b_len_puts, &b_escape] {
        tags.extend(b.stdlib_runtime.iter().cloned());
    }
    let runtime = emit_stdlib_runtime(&tags);
    let program = format!(
        r#"
{runtime}
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {{ a.checked_add(b).ok_or_else(|| "overflow".to_string()) }}
#[allow(unused_parens)] fn helper_peek_first(s: &str) -> bool {{ {h} }}
#[allow(unused_parens)] fn run_len(raw: &str, keys: &[String]) -> Result<i64, String> {{ Ok({len}) }}
#[allow(unused_parens)] fn run_ep5(raw: &str, keys: &[String], rf: bool, cmp: bool, sk: bool) -> Result<String, String> {{ Ok({ep5}) }}
#[allow(unused_parens)] fn run_scan(raw: &str, paths: &[String]) -> Result<(), String> {{ {scan} Ok(()) }}
#[allow(unused_parens)] fn run_each(raw: &str) -> Result<i64, String> {{ Ok({each}) }}
#[allow(unused_parens)] fn run_par(path: &str, threads: i64) -> Result<(), String> {{ {par} Ok(()) }}
#[allow(unused_parens)] fn run_atomic(raw: &str) -> Result<(), String> {{ {atomic}; Ok(()) }}
#[allow(unused_parens)] fn run_len_puts(raw: &str, keys: &[String]) -> Result<(), String> {{ {lp}; Ok(()) }}
#[allow(unused_parens)] fn run_escape(path: &str) -> Result<i64, String> {{ Ok({esc}) }}

fn main() {{
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {{
        Some("unit") => {{
            // extract_length! across array, object, dup-key object, UTF-8 + surrogate pair, null, missing, errors
            let s = "{{\"a\":[1,2,3],\"o\":{{\"x\":1,\"y\":2}},\"d\":{{\"k\":1,\"k\":2}},\"t\":\"hi\\u0021\\ud83d\\ude00\",\"n\":null,\"num\":9,\"b\":true}}";
            assert_eq!(run_len(s, &[String::from("a")]).unwrap(), 3);
            assert_eq!(run_len(s, &[String::from("o")]).unwrap(), 2);
            assert_eq!(run_len(s, &[String::from("d")]).unwrap(), 1);
            assert_eq!(run_len(s, &[String::from("t")]).unwrap(), 4);
            assert_eq!(run_len(s, &[String::from("n")]).unwrap(), 0);
            assert_eq!(run_len(s, &[String::from("missing")]).unwrap(), 0);
            assert!(run_len(s, &[String::from("num")]).is_err());
            assert!(run_len(s, &[String::from("b")]).is_err());
            assert!(run_len("{{\"a\":[1]}} junk", &[String::from("a")]).is_err());

            // 5-arg extract_path!: raw_str on "{{not obj}}" & non-string, pretty & sorted leaf
            let ep_in = "{{\"s\":\"{{not obj}}\",\"n\":42,\"o\":{{\"b\":1,\"a\":2}}}}";
            assert_eq!(run_ep5(ep_in, &[String::from("s")], true, false, true).unwrap(), "{{not obj}}");
            assert_eq!(run_ep5(ep_in, &[String::from("n")], true, false, true).unwrap(), "42");
            assert_eq!(run_ep5(ep_in, &[String::from("o")], false, true, true).unwrap(), "{{\"a\":2,\"b\":1}}");
            assert_eq!(run_ep5(ep_in, &[String::from("o")], false, false, true).unwrap(), "{{\n  \"a\": 2,\n  \"b\": 1\n}}");

            // Wide >24-key object (30 unique keys + duplicate at key #28)
            let mut wide = String::from("{{");
            for i in 0..30 {{ if i > 0 {{ wide.push(','); }} wide.push_str(&format!("\"k{{i}}\":{{i}}")); }}
            wide.push('}}');
            assert_eq!(r2r_json_compact(&wide).unwrap(), wide);
            assert_eq!(run_len(&wide, &[]).unwrap(), 30);
            assert_eq!(run_ep5(&wide, &[String::from("k29")], false, true, false).unwrap(), "29");
            let wide_dup = format!("{{}},\"k27\":999}}}}", &wide[..wide.len()-1]);
            assert_eq!(run_len(&wide_dup, &[]).unwrap(), 30);
            assert_eq!(run_ep5(&wide_dup, &[String::from("k27")], false, true, false).unwrap(), "999");

            // scan_paths! dup-key overwrite + overlapping + >16 paths fallback
            let sl_dup = r2r_json_scan_paths("{{\"a\":{{\"b\":1}},\"a\":{{\"c\":2}}}}", &[String::from("a.b")]).unwrap();
            assert!(sl_dup.is_null(0));
            let sl_ov = r2r_json_scan_paths("{{\"u\":{{\"n\":\"ok\"}}}}", &[String::from("u"), String::from("u.n")]).unwrap();
            assert_eq!(sl_ov.raw(0), "{{\"n\":\"ok\"}}");
            assert!(sl_ov.str_eq(1, "ok"));
            let p18: Vec<String> = (0..18).map(|i| format!("k{{i}}")).collect();
            let sl18 = r2r_json_scan_paths(&wide, &p18).unwrap();
            assert_eq!(sl18.i64_val(17), 17);

            // R2rJson#each (with next, break, discard, non-array)
            let arr_json = "{{\"arr\":[{{\"v\":10,\"skip\":false,\"tag\":\"ok\"}},{{\"v\":99,\"skip\":true,\"tag\":\"ok\"}},{{\"v\":5,\"skip\":false,\"tag\":\"ok\"}},{{\"v\":100,\"skip\":false,\"tag\":\"stop\"}}]}}";
            assert_eq!(run_each(arr_json).unwrap(), 19);
            assert_eq!(run_each("{{\"arr\":42}}").unwrap(), 0);

            // Atomic error on fused Io.puts(JSON.compact!) emits 0 bytes
            let cap = R2rIoCaptureGuard::enter(64);
            assert!(run_atomic("{{\"a\":1}} bad").is_err());
            assert!(cap.finish().is_empty());

            // scan_paths! + write_object! + format_object + Io.puts(extract_length!.to_s)
            let cap2 = R2rIoCaptureGuard::enter(256);
            let ps: Vec<String> = ["s", "i", "b", "f", "m"].iter().map(|x| x.to_string()).collect();
            run_scan("{{\"s\":\"a\\\"b\",\"i\":7,\"b\":true,\"f\":2.5}}", &ps).unwrap();
            run_len_puts(s, &[String::from("a")]).unwrap();
            let got = String::from_utf8(cap2.finish()).unwrap();
            assert_eq!(got, "{{\"k\":\"a\\\"b\",\"n\":7}}\n{{\"a\":7,\"z\":\"a\\\"b\"}}\n{{\n  \"a\": 7,\n  \"z\": \"a\\\"b\"\n}}\n7\n3\n");
        }}
        Some("par") => {{
            let threads: i64 = args[3].parse().unwrap();
            run_par(&args[2], threads).unwrap();
        }}
        Some("par_err") => {{
            assert!(run_par(&args[2], 4).is_err());
        }}
        Some("escape") => {{
            assert_eq!(run_escape(&args[2]).unwrap(), 4001);
        }}
        _ => panic!("unknown mode"),
    }}
}}
"#,
        runtime = runtime, h = b_h.code, len = b_len.code, ep5 = b_ep5.code,
        scan = b_scan.code, each = b_each.code, par = b_par.code,
        atomic = b_atomic.code, lp = b_len_puts.code, esc = b_escape.code,
    );

    let dir = fresh_dir("fast_par");
    let bin = rustc_build(&dir, "fast_par_oracle", &program);
    let out_unit = Command::new(&bin).arg("unit").output().expect("run unit");
    assert!(out_unit.status.success(), "unit failed: {}", String::from_utf8_lossy(&out_unit.stderr));

    // Generate >256 KiB NDJSON file (4000 lines, ~320 KiB) to exercise multi-thread Par.each_line!
    let big = dir.join("big.ndjson");
    let mut content = String::with_capacity(340_000);
    let mut expected = String::with_capacity(32_000);
    for i in 0..4000 {
        content.push_str(&format!("{{\"pad\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\",\"v\":{i}}}\n"));
        expected.push_str(&format!("{i}\n"));
    }
    assert!(content.len() > 256 * 1024);
    fs::write(&big, &content).unwrap();

    for t in ["1", "4", "0"] {
        let o = Command::new(&bin).args(["par", big.to_str().unwrap(), t]).output().expect("run par");
        assert!(o.status.success(), "par threads={t} failed: {}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(String::from_utf8_lossy(&o.stdout), expected, "order mismatch for threads={t}");
    }
    let o_esc = Command::new(&bin).args(["escape", big.to_str().unwrap()]).output().expect("run escape");
    assert!(o_esc.status.success(), "escape failed: {}", String::from_utf8_lossy(&o_esc.stderr));

    // Multi-thread error propagation when a later chunk has invalid JSON
    let bad = dir.join("bad.ndjson");
    let mut bad_content = content.clone();
    bad_content.push_str("{\"v\": bad}\n");
    fs::write(&bad, &bad_content).unwrap();
    let o_err = Command::new(&bin).args(["par_err", bad.to_str().unwrap()]).output().expect("run par_err");
    assert!(o_err.status.success(), "par_err failed: {}", String::from_utf8_lossy(&o_err.stderr));
    let _ = fs::remove_dir_all(&dir);
}
