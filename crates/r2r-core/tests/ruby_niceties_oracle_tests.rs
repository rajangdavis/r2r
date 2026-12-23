use r2r_core::body::{extract_nil_check, unwrap_parens, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::prism_util::ParsedFile;
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const MATH_PRELUDE: &str = r#"
#[allow(dead_code)]
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| "overflow".to_string()) }
#[allow(dead_code)]
fn checked_sub_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_sub(b).ok_or_else(|| "overflow".to_string()) }
#[allow(dead_code)]
fn checked_mul_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_mul(b).ok_or_else(|| "overflow".to_string()) }
"#;

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-niceties-oracle-{label}-{}-{id}", std::process::id()));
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

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    let code = strip_outer_parens(&body.code);
    if body.fallible {
        format!("fn {sig} -> Result<{ret}, String> {{ Ok({code}) }}\n")
    } else {
        format!("fn {sig} -> {ret} {{ {code} }}\n")
    }
}

fn compile(
    src: &str,
    params: Vec<(&str, Type)>,
    expected: Option<Type>,
    structs: BTreeMap<String, Vec<(String, Type)>>,
) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("oracle.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_structs(structs);
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("oracle.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

#[test]
fn flow_sensitive_nil_narrowing_branches_guards_and_short_circuit() {
    let b_present_i = compile("if x.present? then x + 10 else -1 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_present_s = compile("a = if s.present? then s.upcase else \"none\" end\nb = if s.present? then s.downcase else \"none\" end\n\"#{a}|#{b}\"", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_not_nil = compile("if !x.nil? then x * 3 else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_unless_nil = compile("unless s.nil? then s.strip else \"empty\" end", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_if_nil_else = compile("if s.nil? then \"fallback\" else s.upcase end", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_ne_nil = compile("if x != nil then x + 1 else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_nil_eq = compile("if nil == s then 0 else s.length end", vec![("s", Type::opt(Type::string()))], Some(Type::i64()), BTreeMap::new());
    let b_stmt_reuse = compile("out = \"\"\nif s.present?\n  out = s.upcase\nend\nif !s.nil?\n  out = \"#{out}:#{s.downcase}\"\nend\nout", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_guard_if = compile("return -1 if x.nil?\nx + 5", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_guard_unless = compile("return \"missing\" unless s.present?\ns.strip.upcase", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_guard_block = compile("if s.nil?\n  return \"none\"\nend\ns.downcase", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_loop_next = compile("out = \"\"\nxs.each do |raw|\n  m = raw[2..3]\n  next if m.nil?\n  out = \"#{out}#{m.upcase}|\"\nend\nout", vec![("xs", Type::list(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_loop_break = compile("acc = 0\ni = 0\nuntil i >= 10\n  cur = xs[i]\n  i += 1\n  break if cur.nil?\n  next if cur < 0\n  acc += cur\nend\nacc", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_or_i = compile("x.nil? || (x > 0)", vec![("x", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_or_s = compile("!s.present? || s.start_with?(\"/\")", vec![("s", Type::opt(Type::string()))], Some(Type::bool()), BTreeMap::new());
    let b_and_s = compile("s.present? && s.length > 2", vec![("s", Type::opt(Type::string()))], Some(Type::bool()), BTreeMap::new());
    let b_and_i = compile("!x.nil? && x > 10", vec![("x", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_or_chain = compile("a.nil? || b.nil? || (a + b > 0)", vec![("a", Type::opt(Type::i64())), ("b", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_and_reuse = compile("ok = s.present? && s.length > 1\nif ok\n  if s.present? then s.upcase else \"no\" end\nelse\n  \"no\"\nend", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_present_i(x: Option<i64>)", "i64", &b_present_i));
    prog.push_str(&wrap_fn("f_present_s(s: Option<String>)", "String", &b_present_s));
    prog.push_str(&wrap_fn("f_not_nil(x: Option<i64>)", "i64", &b_not_nil));
    prog.push_str(&wrap_fn("f_unless_nil(s: Option<String>)", "String", &b_unless_nil));
    prog.push_str(&wrap_fn("f_if_nil_else(s: Option<String>)", "String", &b_if_nil_else));
    prog.push_str(&wrap_fn("f_ne_nil(x: Option<i64>)", "i64", &b_ne_nil));
    prog.push_str(&wrap_fn("f_nil_eq(s: Option<String>)", "i64", &b_nil_eq));
    prog.push_str(&wrap_fn("f_stmt_reuse(s: Option<String>)", "String", &b_stmt_reuse));
    prog.push_str(&wrap_fn("f_guard_if(x: Option<i64>)", "i64", &b_guard_if));
    prog.push_str(&wrap_fn("f_guard_unless(s: Option<String>)", "String", &b_guard_unless));
    prog.push_str(&wrap_fn("f_guard_block(s: Option<String>)", "String", &b_guard_block));
    prog.push_str(&wrap_fn("f_loop_next(xs: &[String])", "String", &b_loop_next));
    prog.push_str(&wrap_fn("f_loop_break(xs: &[i64])", "i64", &b_loop_break));
    prog.push_str(&wrap_fn("f_or_i(x: Option<i64>)", "bool", &b_or_i));
    prog.push_str(&wrap_fn("f_or_s(s: Option<String>)", "bool", &b_or_s));
    prog.push_str(&wrap_fn("f_and_s(s: Option<String>)", "bool", &b_and_s));
    prog.push_str(&wrap_fn("f_and_i(x: Option<i64>)", "bool", &b_and_i));
    prog.push_str(&wrap_fn("f_or_chain(a: Option<i64>, b: Option<i64>)", "bool", &b_or_chain));
    prog.push_str(&wrap_fn("f_and_reuse(s: Option<String>)", "String", &b_and_reuse));
    prog.push_str(r#"fn main() {
    assert_eq!(f_present_i(Some(5)).unwrap(), 15);
    assert_eq!(f_present_i(None).unwrap(), -1);
    assert_eq!(f_present_s(Some("Ab".to_string())), "AB|ab");
    assert_eq!(f_present_s(None), "none|none");
    assert_eq!(f_not_nil(Some(4)).unwrap(), 12);
    assert_eq!(f_not_nil(None).unwrap(), 0);
    assert_eq!(f_unless_nil(Some("  hi  ".to_string())), "hi");
    assert_eq!(f_unless_nil(None), "empty");
    assert_eq!(f_if_nil_else(Some("ok".to_string())), "OK");
    assert_eq!(f_if_nil_else(None), "fallback");
    assert_eq!(f_ne_nil(Some(9)).unwrap(), 10);
    assert_eq!(f_ne_nil(None).unwrap(), 0);
    assert_eq!(f_nil_eq(Some("abcd".to_string())), 4);
    assert_eq!(f_nil_eq(None), 0);
    assert_eq!(f_stmt_reuse(Some("MiX".to_string())), "MIX:mix");
    assert_eq!(f_stmt_reuse(None), "");
    assert_eq!(f_guard_if(Some(7)).unwrap(), 12);
    assert_eq!(f_guard_if(None).unwrap(), -1);
    assert_eq!(f_guard_unless(Some(" ok ".to_string())), "OK");
    assert_eq!(f_guard_unless(None), "missing");
    assert_eq!(f_guard_block(Some("YO".to_string())), "yo");
    assert_eq!(f_guard_block(None), "none");
    let raw = vec!["ab".to_string(), "x".to_string(), "abcd".to_string(), "efg".to_string()];
    assert_eq!(f_loop_next(&raw), "|CD|G|");
    assert_eq!(f_loop_break(&[4, -2, 6, 5]).unwrap(), 15);
    assert_eq!(f_loop_break(&[]).unwrap(), 0);
    assert!(f_or_i(None));
    assert!(f_or_i(Some(3)));
    assert!(!f_or_i(Some(-2)));
    assert!(f_or_s(None));
    assert!(f_or_s(Some("/api".to_string())));
    assert!(!f_or_s(Some("api".to_string())));
    assert!(f_and_s(Some("abc".to_string())));
    assert!(!f_and_s(Some("ab".to_string())));
    assert!(!f_and_s(None));
    assert!(f_and_i(Some(11)));
    assert!(!f_and_i(Some(10)));
    assert!(!f_and_i(None));
    assert!(f_or_chain(None, Some(-5)).unwrap());
    assert!(f_or_chain(Some(-5), None).unwrap());
    assert!(f_or_chain(Some(2), Some(3)).unwrap());
    assert!(!f_or_chain(Some(-2), Some(1)).unwrap());
    assert_eq!(f_and_reuse(Some("hi".to_string())), "HI");
    assert_eq!(f_and_reuse(Some("a".to_string())), "no");
    assert_eq!(f_and_reuse(None), "no");
    println!("narrow-ok");
}
"#);
    assert_eq!(build_and_run("narrow-full", &prog).trim(), "narrow-ok");
}

#[test]
fn safe_navigation_chains_structs_and_rejections() {
    let mut structs = BTreeMap::new();
    structs.insert("Meta".to_string(), vec![("tag".to_string(), Type::string())]);
    structs.insert(
        "Entry".to_string(),
        vec![
            ("title".to_string(), Type::string()),
            ("meta".to_string(), Type::opt(Type::Struct("Meta".to_string()))),
        ],
    );
    let b_strip = compile("s&.strip", vec![("s", Type::opt(Type::string()))], Some(Type::opt(Type::string())), structs.clone());
    let b_len = compile("s&.length", vec![("s", Type::opt(Type::string()))], Some(Type::opt(Type::i64())), structs.clone());
    let b_chain = compile("s&.strip&.upcase", vec![("s", Type::opt(Type::string()))], Some(Type::opt(Type::string())), structs.clone());
    let b_field = compile("e&.title", vec![("e", Type::opt(Type::Struct("Entry".to_string())))], Some(Type::opt(Type::string())), structs.clone());
    let b_nested = compile("e&.meta&.tag&.upcase", vec![("e", Type::opt(Type::Struct("Entry".to_string())))], Some(Type::opt(Type::string())), structs);

    let mut prog = String::from("#[derive(Clone)] struct Meta { tag: String }\n#[derive(Clone)] struct Entry { title: String, meta: Option<Meta> }\n");
    prog.push_str(&wrap_fn("f_strip(s: Option<String>)", "Option<String>", &b_strip));
    prog.push_str(&wrap_fn("f_len(s: Option<String>)", "Option<i64>", &b_len));
    prog.push_str(&wrap_fn("f_chain(s: Option<String>)", "Option<String>", &b_chain));
    prog.push_str(&wrap_fn("f_field(e: Option<Entry>)", "Option<String>", &b_field));
    prog.push_str(&wrap_fn("f_nested(e: Option<Entry>)", "Option<String>", &b_nested));
    prog.push_str(r#"fn main() {
    assert_eq!(f_strip(Some("  hi  ".to_string())), Some("hi".to_string()));
    assert_eq!(f_strip(None), None);
    assert_eq!(f_len(Some("hello".to_string())), Some(5));
    assert_eq!(f_len(None), None);
    assert_eq!(f_chain(Some("  ab ".to_string())), Some("AB".to_string()));
    assert_eq!(f_chain(None), None);
    let full = Entry { title: "doc".to_string(), meta: Some(Meta { tag: "v1".to_string() }) };
    let partial = Entry { title: "doc".to_string(), meta: None };
    assert_eq!(f_field(Some(full.clone())), Some("doc".to_string()));
    assert_eq!(f_field(None), None);
    assert_eq!(f_nested(Some(full)), Some("V1".to_string()));
    assert_eq!(f_nested(Some(partial)), None);
    assert_eq!(f_nested(None), None);
    println!("safenav-ok");
}
"#);
    assert_eq!(build_and_run("safenav-full", &prog).trim(), "safenav-ok");
    assert!(compile_err("s&.strip", vec![("s", Type::string())]).contains("requires an optional receiver"));
    assert!(compile_err("n&.zero?", vec![("n", Type::i64())]).contains("requires an optional receiver"));
}

#[test]
fn range_slicing_utf8_lists_and_regex_captures_with_narrowing() {
    let b_s_inc = compile("s[a..b]", vec![("s", Type::string()), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_s_exc = compile("s[a...b]", vec![("s", Type::string()), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_vi_inc = compile("xs[a..b]", vec![("xs", Type::list(Type::i64())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::i64()))), BTreeMap::new());
    let b_vi_exc = compile("xs[a...b]", vec![("xs", Type::list(Type::i64())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::i64()))), BTreeMap::new());
    let b_vs_inc = compile("xs[a..b]", vec![("xs", Type::list(Type::string())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::string()))), BTreeMap::new());
    let b_vs_exc = compile("xs[a...b]", vec![("xs", Type::list(Type::string())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::string()))), BTreeMap::new());
    let b_cap1 = compile("s[/(\\w+)=(\\d+)/, 1]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_cap2 = compile("s[/(\\w+)=(\\d+)/, 2]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_find = compile("s[/\\d+/]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_guard_re = compile("m = s[/(\\w+)=(\\d+)/, 1]\nreturn \"\" if m.nil?\nm.upcase", vec![("s", Type::string())], Some(Type::string()), BTreeMap::new());

    let mut prog = String::from(r#"
struct Match<'a>(&'a str);
impl<'a> Match<'a> { fn as_str(&self) -> &'a str { self.0 } }
struct Caps<'a>(Vec<Option<&'a str>>);
impl<'a> Caps<'a> { fn get(&self, i: usize) -> Option<Match<'a>> { self.0.get(i).and_then(|o| *o).map(Match) } }
struct MockRe;
impl MockRe {
    fn find<'a>(&self, s: &'a str) -> Option<Match<'a>> {
        let start = s.find(|c: char| c.is_ascii_digit())?;
        let rest = &s[start..];
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        Some(Match(&rest[..end]))
    }
    fn captures<'a>(&self, s: &'a str) -> Option<Caps<'a>> {
        let (k, v) = s.split_once('=')?;
        if k.is_empty() || v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) { return None; }
        Some(Caps(vec![Some(s), Some(k), Some(v)]))
    }
}
static RE_0: MockRe = MockRe;
"#);
    prog.push_str(&wrap_fn("f_s_inc(s: &str, a: i64, b: i64)", "Option<String>", &b_s_inc));
    prog.push_str(&wrap_fn("f_s_exc(s: &str, a: i64, b: i64)", "Option<String>", &b_s_exc));
    prog.push_str(&wrap_fn("f_vi_inc(xs: &[i64], a: i64, b: i64)", "Option<Vec<i64>>", &b_vi_inc));
    prog.push_str(&wrap_fn("f_vi_exc(xs: &[i64], a: i64, b: i64)", "Option<Vec<i64>>", &b_vi_exc));
    prog.push_str(&wrap_fn("f_vs_inc(xs: &[String], a: i64, b: i64)", "Option<Vec<String>>", &b_vs_inc));
    prog.push_str(&wrap_fn("f_vs_exc(xs: &[String], a: i64, b: i64)", "Option<Vec<String>>", &b_vs_exc));
    prog.push_str(&wrap_fn("f_cap1(s: &str)", "Option<String>", &b_cap1));
    prog.push_str(&wrap_fn("f_cap2(s: &str)", "Option<String>", &b_cap2));
    prog.push_str(&wrap_fn("f_find(s: &str)", "Option<String>", &b_find));
    prog.push_str(&wrap_fn("f_guard_re(s: &str)", "String", &b_guard_re));
    prog.push_str(r#"fn main() {
    assert_eq!(f_s_inc("abcdef", 1, 3), Some("bcd".to_string()));
    assert_eq!(f_s_exc("abcdef", 1, 3), Some("bc".to_string()));
    assert_eq!(f_s_inc("café🦀", 2, 4), Some("fé🦀".to_string()));
    assert_eq!(f_s_exc("café🦀", 2, 4), Some("fé".to_string()));
    assert_eq!(f_s_inc("café🦀", 5, 6), Some(String::new()));
    assert_eq!(f_s_inc("café🦀", 6, 7), None);
    assert_eq!(f_s_inc("café🦀", -1, 2), None);
    assert_eq!(f_s_inc("café🦀", 4, 2), Some(String::new()));
    assert_eq!(f_vi_inc(&[10, 20, 30, 40], 1, 2), Some(vec![20, 30]));
    assert_eq!(f_vi_exc(&[10, 20, 30, 40], 1, 3), Some(vec![20, 30]));
    assert_eq!(f_vi_inc(&[10, 20], 2, 5), Some(vec![]));
    assert_eq!(f_vi_inc(&[10, 20], 3, 5), None);
    let ss = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    assert_eq!(f_vs_inc(&ss, 0, 1), Some(vec!["a".to_string(), "b".to_string()]));
    assert_eq!(f_vs_exc(&ss, 0, 2), Some(vec!["a".to_string(), "b".to_string()]));
    assert_eq!(f_cap1("port=8080"), Some("port".to_string()));
    assert_eq!(f_cap2("port=8080"), Some("8080".to_string()));
    assert_eq!(f_cap1("nope"), None);
    assert_eq!(f_find("v=123ms"), Some("123".to_string()));
    assert_eq!(f_find("none"), None);
    assert_eq!(f_guard_re("key=42"), "KEY");
    assert_eq!(f_guard_re("bad"), "");
    println!("slice-re-ok");
}
"#);
    assert_eq!(build_and_run("slice-re", &prog).trim(), "slice-re-ok");
    assert!(compile_err("s[/(\\d+)/, -1]", vec![("s", Type::string())]).contains("non-negative"));
    assert!(compile_err("s[/(\\d+)/, \"k\"]", vec![("s", Type::string())]).contains("must be an integer"));
    assert!(compile_err("s[/(\\d+)/, 1, 2]", vec![("s", Type::string())]).contains("1 or 2 arguments"));
}

#[test]
fn empty_array_inference_until_and_statement_case_without_else() {
    let b_strs = compile("items = []\nitems << \"a\"\nitems << \"b\"\nitems", vec![], None, BTreeMap::new());
    let b_nums = compile("nums = []\nnums.push(1)\nnums.push(2)\nnums", vec![], None, BTreeMap::new());
    let b_until = compile("i = 0\nsum = 0\nuntil i >= 5\n  i += 1\n  next if i == 2\n  break if i == 4\n  sum += i\nend\nsum", vec![], Some(Type::i64()), BTreeMap::new());
    let b_while = compile("s = raw.strip\nwhile s.end_with?(\"/\")\n  s = s.delete_suffix(\"/\")\nend\ns", vec![("raw", Type::string())], Some(Type::string()), BTreeMap::new());
    let b_case = compile("res = \"init\"\ncase tag\nwhen \"a\"\n  res = \"alpha\"\nwhen \"b\", \"c\"\n  res = \"beta\"\nend\nres", vec![("tag", Type::string())], Some(Type::string()), BTreeMap::new());

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_strs()", "Vec<String>", &b_strs));
    prog.push_str(&wrap_fn("f_nums()", "Vec<i64>", &b_nums));
    prog.push_str(&wrap_fn("f_until()", "i64", &b_until));
    prog.push_str(&wrap_fn("f_while(raw: &str)", "String", &b_while));
    prog.push_str(&wrap_fn("f_case(tag: &str)", "String", &b_case));
    prog.push_str(r#"fn main() {
    assert_eq!(f_strs(), vec!["a".to_string(), "b".to_string()]);
    assert_eq!(f_nums(), vec![1, 2]);
    assert_eq!(f_until().unwrap(), 4);
    assert_eq!(f_while("  https://x.test///  "), "https://x.test");
    assert_eq!(f_case("a"), "alpha");
    assert_eq!(f_case("b"), "beta");
    assert_eq!(f_case("c"), "beta");
    assert_eq!(f_case("z"), "init");
    println!("ctrl-ok");
}
"#);
    assert_eq!(build_and_run("ctrl-case", &prog).trim(), "ctrl-ok");
    assert!(compile_err("case tag\nwhen \"a\"\n  1\nend", vec![("tag", Type::string())]).contains("requires an `else` branch"));
    assert!(compile_err("items = []\nitems", vec![]).contains("expected list type"));
    assert!(compile_err("until 42\n  x = 1\nend\n0", vec![]).contains("condition must be bool"));
    assert!(compile_err("while 42\n  x = 1\nend\n0", vec![]).contains("condition must be bool"));
}

#[test]
fn law_numeric_and_collection_predicates_including_short_lists() {
    let b_int = compile("[x.zero?, x.positive?, x.negative?, x.even?, x.odd?, x.between?(0, 10)]", vec![("x", Type::i64())], None, BTreeMap::new());
    let b_flt = compile("[x.zero?, x.positive?, x.negative?, x.between?(-1.5, 2.5), x.finite?, x.nan?, x.infinite?]", vec![("x", Type::f64())], None, BTreeMap::new());
    let b_round = compile("[x.floor, x.ceil, x.round]", vec![("x", Type::f64())], None, BTreeMap::new());
    let b_none_one = compile("[xs.none?, xs.none? { |v| v < 0 }, xs.one? { |v| v == 7 }]", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_sum_i = compile("xs.sum", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_sum_f = compile("xs.sum", vec![("xs", Type::list(Type::f64()))], Some(Type::f64()), BTreeMap::new());
    let b_min_i = compile("xs.min", vec![("xs", Type::list(Type::i64()))], Some(Type::opt(Type::i64())), BTreeMap::new());
    let b_max_i = compile("xs.max", vec![("xs", Type::list(Type::i64()))], Some(Type::opt(Type::i64())), BTreeMap::new());
    let b_min_f = compile("xs.min", vec![("xs", Type::list(Type::f64()))], Some(Type::opt(Type::f64())), BTreeMap::new());
    let b_max_f = compile("xs.max", vec![("xs", Type::list(Type::f64()))], Some(Type::opt(Type::f64())), BTreeMap::new());
    let b_ewi = compile("acc = 0\nxs.each_with_index do |v, idx|\n  next if idx == 1\n  break if idx == 3\n  acc += v * (idx + 1)\nend\nacc", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_cons_bools = compile("[xs.each_cons(2).all? { |a, b| a <= b }, xs.each_cons(2).any? { |a, b| a == b }, xs.each_cons(2).none? { |a, b| a > b }]", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_cons_cnt = compile("xs.each_cons(2).count { |a, b| b > a }", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_cons_each = compile("acc = 0\nxs.each_cons(2).each { |a, b| acc += b - a }\nacc", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_zip_bools = compile("[xs.zip(ys).all? { |a, b| a <= b }, xs.zip(ys).any? { |a, b| a == b }, xs.zip(ys).none? { |a, b| a > b }]", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_zip_each = compile("acc = 0\nxs.zip(ys).each { |a, b| acc += a * b }\nacc", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_int(x: i64)", "Vec<bool>", &b_int));
    prog.push_str(&wrap_fn("f_flt(x: f64)", "Vec<bool>", &b_flt));
    prog.push_str(&wrap_fn("f_round(x: f64)", "Vec<f64>", &b_round));
    prog.push_str(&wrap_fn("f_none_one(xs: &[i64])", "Vec<bool>", &b_none_one));
    prog.push_str(&wrap_fn("f_sum_i(xs: &[i64])", "i64", &b_sum_i));
    prog.push_str(&wrap_fn("f_sum_f(xs: &[f64])", "f64", &b_sum_f));
    prog.push_str(&wrap_fn("f_min_i(xs: &[i64])", "Option<i64>", &b_min_i));
    prog.push_str(&wrap_fn("f_max_i(xs: &[i64])", "Option<i64>", &b_max_i));
    prog.push_str(&wrap_fn("f_min_f(xs: &[f64])", "Option<f64>", &b_min_f));
    prog.push_str(&wrap_fn("f_max_f(xs: &[f64])", "Option<f64>", &b_max_f));
    prog.push_str(&wrap_fn("f_ewi(xs: &[i64])", "i64", &b_ewi));
    prog.push_str(&wrap_fn("f_cons_bools(xs: &[i64])", "Vec<bool>", &b_cons_bools));
    prog.push_str(&wrap_fn("f_cons_cnt(xs: &[i64])", "i64", &b_cons_cnt));
    prog.push_str(&wrap_fn("f_cons_each(xs: &[i64])", "i64", &b_cons_each));
    prog.push_str(&wrap_fn("f_zip_bools(xs: &[i64], ys: &[i64])", "Vec<bool>", &b_zip_bools));
    prog.push_str(&wrap_fn("f_zip_each(xs: &[i64], ys: &[i64])", "i64", &b_zip_each));
    prog.push_str(r#"fn main() {
    assert_eq!(f_int(0), vec![true, false, false, true, false, true]);
    assert_eq!(f_int(-3), vec![false, false, true, false, true, false]);
    assert_eq!(f_int(10), vec![false, true, false, true, false, true]);
    assert_eq!(f_flt(-1.5), vec![false, false, true, true, true, false, false]);
    assert_eq!(f_flt(f64::NAN), vec![false, false, false, false, false, true, false]);
    assert_eq!(f_flt(f64::NEG_INFINITY), vec![false, false, true, false, false, false, true]);
    assert_eq!(f_round(2.3), vec![2.0, 3.0, 2.0]);
    assert_eq!(f_round(-2.6), vec![-3.0, -2.0, -3.0]);
    assert_eq!(f_none_one(&[]), vec![true, true, false]);
    assert_eq!(f_none_one(&[7]), vec![false, true, true]);
    assert_eq!(f_none_one(&[7, 7]), vec![false, true, false]);
    assert_eq!(f_none_one(&[-1, 7]), vec![false, false, true]);
    assert_eq!(f_sum_i(&[1, 2, 3]), 6);
    assert_eq!(f_sum_i(&[]), 0);
    assert_eq!(f_sum_f(&[1.25, 2.75]), 4.0);
    assert_eq!(f_sum_f(&[]), 0.0);
    assert_eq!(f_min_i(&[4, -2, 9]), Some(-2));
    assert_eq!(f_max_i(&[4, -2, 9]), Some(9));
    assert_eq!(f_min_i(&[]), None);
    assert_eq!(f_max_i(&[]), None);
    assert_eq!(f_min_f(&[3.5, 1.5]), Some(1.5));
    assert_eq!(f_max_f(&[3.5, 1.5]), Some(3.5));
    assert_eq!(f_min_f(&[]), None);
    assert_eq!(f_max_f(&[]), None);
    assert_eq!(f_ewi(&[10, 99, 20, 100]).unwrap(), 70);
    assert_eq!(f_cons_bools(&[]), vec![true, false, true]);
    assert_eq!(f_cons_bools(&[42]), vec![true, false, true]);
    assert_eq!(f_cons_bools(&[1, 2, 2, 5]), vec![true, true, true]);
    assert_eq!(f_cons_bools(&[3, 1]), vec![false, false, false]);
    assert_eq!(f_cons_cnt(&[]), 0);
    assert_eq!(f_cons_cnt(&[42]), 0);
    assert_eq!(f_cons_cnt(&[1, 3, 2, 5]), 2);
    assert_eq!(f_cons_each(&[]).unwrap(), 0);
    assert_eq!(f_cons_each(&[42]).unwrap(), 0);
    assert_eq!(f_cons_each(&[2, 5, 9]).unwrap(), 7);
    assert_eq!(f_zip_bools(&[1, 2, 9], &[1, 3]), vec![true, true, true]);
    assert_eq!(f_zip_bools(&[], &[1]), vec![true, false, true]);
    assert_eq!(f_zip_each(&[2, 3, 9], &[4, 5]).unwrap(), 23);
    println!("preds-ok");
}
"#);
    assert_eq!(build_and_run("preds-full", &prog).trim(), "preds-ok");
    assert!(compile_err("x.odd?", vec![("x", Type::f64())]).contains("integer receiver"));
    assert!(compile_err("x.nan?", vec![("x", Type::i64())]).contains("requires `f64` receiver"));
    assert!(compile_err("x.round", vec![("x", Type::i64())]).contains("requires `f64` receiver"));
    assert!(compile_err("xs.min", vec![("xs", Type::list(Type::string()))]).contains("numeric list"));
    assert!(compile_err("xs.each_cons(2)", vec![("xs", Type::list(Type::i64()))]).contains("must be chained"));
    assert!(compile_err("xs.zip(ys)", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))]).contains("must be chained"));
}

#[test]
fn adversarial_unused_narrow_mutation_and_helper_edge_cases() {
    let b_unused_if = compile("if x.present? then 1 else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_unused_guard = compile("return 0 if x.nil?\n1", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_unused_or = compile("x.nil? || flag", vec![("x", Type::opt(Type::i64())), ("flag", Type::bool())], Some(Type::bool()), BTreeMap::new());
    let b_mut_nil = compile("y = x\nif y.present?\n  y = nil\nend\ny.nil?", vec![("x", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_mut_val = compile("y = x\nif y.present?\n  y = 99\nend\ny.unwrap_or(-1)", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());

    let mut prog = String::new();
    prog.push_str(&wrap_fn("f_unused_if(x: Option<i64>)", "i64", &b_unused_if));
    prog.push_str(&wrap_fn("f_unused_guard(x: Option<i64>)", "i64", &b_unused_guard));
    prog.push_str(&wrap_fn("f_unused_or(x: Option<i64>, flag: bool)", "bool", &b_unused_or));
    prog.push_str(&wrap_fn("f_mut_nil(x: Option<i64>)", "bool", &b_mut_nil));
    prog.push_str(&wrap_fn("f_mut_val(x: Option<i64>)", "i64", &b_mut_val));
    prog.push_str(r#"fn main() {
    assert_eq!(f_unused_if(Some(5)), 1);
    assert_eq!(f_unused_if(None), 0);
    assert_eq!(f_unused_guard(Some(5)), 1);
    assert_eq!(f_unused_guard(None), 0);
    assert!(f_unused_or(None, false));
    assert!(!f_unused_or(Some(1), false));
    assert!(f_unused_or(Some(1), true));
    assert!(f_mut_nil(Some(1)));
    assert!(f_mut_nil(None));
    assert_eq!(f_mut_val(Some(1)), 99);
    assert_eq!(f_mut_val(None), -1);
    println!("adv-ok");
}
"#);
    assert_eq!(build_and_run("adversarial", &prog).trim(), "adv-ok");

    let nil_cases: &[(&str, Option<(&str, bool)>)] = &[
        ("!(nil != x)", Some(("x", false))),
        ("!(nil == (x))", Some(("x", true))),
        ("((x)).present?", Some(("x", true))),
        ("x&.nil?", None),
        ("x.present? { true }", None),
        ("x == 0", None),
    ];
    for (src, want) in nil_cases {
        let parsed = ParsedFile::parse("e.rbst", src).expect("parse");
        let node = parsed.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap();
        let got = extract_nil_check(&node);
        assert_eq!(got.as_ref().map(|(s, b)| (s.as_str(), *b)), *want, "src={src}");
    }
    let p = ParsedFile::parse("e.rbst", "(((x)))").expect("parse");
    let n = p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    assert!(unwrap_parens(&n).is_some());

    assert_eq!(strip_outer_parens("  ((a + b))  "), "a + b");
    assert_eq!(strip_outer_parens("(a) + (b)"), "(a) + (b)");
    assert_eq!(strip_outer_parens("(\"(x)\")"), "\"(x)\"");
    assert_eq!(strip_outer_parens("('(')"), "'('");
    assert_eq!(strip_outer_parens("(Foo<'a>)"), "Foo<'a>");
    assert_eq!(strip_outer_parens("()"), "");
}

#[test]
fn compound_narrowing_guard_array_inference_int_sort_and_case_reuse() {
    let b_and_ok = compile("if ok && s.present? then s.upcase else \"no\" end", vec![("ok", Type::bool()), ("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_and_two = compile("if a.present? && b.present? then a + b else -1 end", vec![("a", Type::opt(Type::i64())), ("b", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_and_not_nil = compile("if !a.nil? && !b.nil? then \"#{a.upcase}:#{b.downcase}\" else \"miss\" end", vec![("a", Type::opt(Type::string())), ("b", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_and_mut = compile("x = a\nres = 0\nif x.present? && b.present?\n  x = nil\n  res = b + 10\nend\nif x.nil? then res else -1 end", vec![("a", Type::opt(Type::i64())), ("b", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_or_guard = compile("return -1 if a.nil? || b.nil?\na + b", vec![("a", Type::opt(Type::i64())), ("b", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_guard_arr = compile("out = []\nxs.each do |r|\n  m = r[/(\\w+)=(\\d+)/, 1]\n  next if m.nil?\n  out << m.upcase\nend\nout", vec![("xs", Type::list(Type::string()))], None, BTreeMap::new());
    let b_if_arr = compile("out = []\nxs.each do |r|\n  m = r[/(\\w+)=(\\d+)/, 1]\n  if m.present?\n    out << m.downcase\n  end\nend\nout", vec![("xs", Type::list(Type::string()))], None, BTreeMap::new());
    let b_int_sort = compile("xs.sort.dedup", vec![("xs", Type::list(Type::i64()))], Some(Type::list(Type::i64())), BTreeMap::new());
    let b_case_reuse = compile("tag = s.strip\nres = \"init\"\ncase tag\nwhen \"a\"\n  res = \"alpha\"\nend\n\"#{tag}:#{res}\"", vec![("s", Type::string())], Some(Type::string()), BTreeMap::new());
    let b_re_grp0 = compile("s[/(\\w+)=(\\d+)/, 0]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_re_oob = compile("s[/(\\w+)=(\\d+)/, 9]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(r#"
struct Match<'a>(&'a str);
impl<'a> Match<'a> { fn as_str(&self) -> &'a str { self.0 } }
struct Caps<'a>(Vec<Option<&'a str>>);
impl<'a> Caps<'a> { fn get(&self, i: usize) -> Option<Match<'a>> { self.0.get(i).and_then(|o| *o).map(Match) } }
struct MockRe;
impl MockRe {
    fn captures<'a>(&self, s: &'a str) -> Option<Caps<'a>> {
        let (k, v) = s.split_once('=')?;
        if k.is_empty() || v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) { return None; }
        Some(Caps(vec![Some(s), Some(k), Some(v)]))
    }
}
static RE_0: MockRe = MockRe;
"#);
    prog.push_str(&wrap_fn("f_and_ok(ok: bool, s: Option<String>)", "String", &b_and_ok));
    prog.push_str(&wrap_fn("f_and_two(a: Option<i64>, b: Option<i64>)", "i64", &b_and_two));
    prog.push_str(&wrap_fn("f_and_not_nil(a: Option<String>, b: Option<String>)", "String", &b_and_not_nil));
    prog.push_str(&wrap_fn("f_and_mut(a: Option<i64>, b: Option<i64>)", "i64", &b_and_mut));
    prog.push_str(&wrap_fn("f_or_guard(a: Option<i64>, b: Option<i64>)", "i64", &b_or_guard));
    prog.push_str(&wrap_fn("f_guard_arr(xs: &[String])", "Vec<String>", &b_guard_arr));
    prog.push_str(&wrap_fn("f_if_arr(xs: &[String])", "Vec<String>", &b_if_arr));
    prog.push_str(&wrap_fn("f_int_sort(xs: &[i64])", "Vec<i64>", &b_int_sort));
    prog.push_str(&wrap_fn("f_case_reuse(s: &str)", "String", &b_case_reuse));
    prog.push_str(&wrap_fn("f_re_grp0(s: &str)", "Option<String>", &b_re_grp0));
    prog.push_str(&wrap_fn("f_re_oob(s: &str)", "Option<String>", &b_re_oob));
    prog.push_str(r#"fn main() {
    assert_eq!(f_and_ok(true, Some("hi".to_string())), "HI");
    assert_eq!(f_and_ok(false, Some("hi".to_string())), "no");
    assert_eq!(f_and_ok(true, None), "no");
    assert_eq!(f_and_two(Some(3), Some(4)).unwrap(), 7);
    assert_eq!(f_and_two(Some(3), None).unwrap(), -1);
    assert_eq!(f_and_not_nil(Some("ab".to_string()), Some("CD".to_string())), "AB:cd");
    assert_eq!(f_and_not_nil(None, Some("CD".to_string())), "miss");
    assert_eq!(f_and_mut(Some(1), Some(5)).unwrap(), 15);
    assert_eq!(f_and_mut(None, Some(5)).unwrap(), 0);
    assert_eq!(f_and_mut(Some(1), None).unwrap(), -1);
    assert_eq!(f_or_guard(Some(4), Some(6)).unwrap(), 10);
    assert_eq!(f_or_guard(Some(4), None).unwrap(), -1);
    let rows = vec!["k1=10".to_string(), "skip".to_string(), "k2=20".to_string()];
    assert_eq!(f_guard_arr(&rows), vec!["K1".to_string(), "K2".to_string()]);
    assert_eq!(f_if_arr(&rows), vec!["k1".to_string(), "k2".to_string()]);
    assert_eq!(f_int_sort(&[3, 1, 2, 1, 3]), vec![1, 2, 3]);
    assert_eq!(f_case_reuse(" a "), "a:alpha");
    assert_eq!(f_case_reuse(" z "), "z:init");
    assert_eq!(f_re_grp0("port=80"), Some("port=80".to_string()));
    assert_eq!(f_re_oob("port=80"), None);
    println!("r1-catches-ok");
}
"#);
    assert_eq!(build_and_run("r1-catches", &prog).trim(), "r1-catches-ok");
    assert!(compile_err("xs.sort", vec![("xs", Type::list(Type::f64()))]).contains("strings or integers"));
    assert!(compile_err("xs.dedup", vec![("xs", Type::list(Type::f64()))]).contains("strings or integers"));
    assert_eq!(strip_outer_parens("('\\'')"), "'\\''");
    assert_eq!(strip_outer_parens("('\\\\')"), "'\\\\'");
}
