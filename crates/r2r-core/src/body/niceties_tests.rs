use crate::body::{extract_nil_check, unwrap_parens, BodyCompiler, BodyConfig, LoweredBody};
use crate::domain::NoopExtension;
use crate::prism_util::ParsedFile;
use crate::types::Type;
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
    let dir = std::env::temp_dir().join(format!("r2r-niceties-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    if body.fallible {
        format!("fn {sig} -> Result<{ret}, String> {{ Ok({}) }}\n", body.code)
    } else {
        format!("fn {sig} -> {ret} {{ {} }}\n", body.code)
    }
}

fn build_and_run(label: &str, program: &str) -> String {
    let dir = fresh_dir(label);
    let path = dir.join("main.rs");
    let bin = dir.join("bin");
    fs::write(&path, program).unwrap();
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

fn compile(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>, structs: BTreeMap<String, Vec<(String, Type)>>) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_structs(structs);
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

#[test]
fn extract_nil_check_variants_and_parens() {
    let cases: &[(&str, Option<(&str, bool)>)] = &[
        ("x.nil?", Some(("x", false))),
        ("!x.nil?", Some(("x", true))),
        ("x.present?", Some(("x", true))),
        ("!x.present?", Some(("x", false))),
        ("x == nil", Some(("x", false))),
        ("nil == x", Some(("x", false))),
        ("x != nil", Some(("x", true))),
        ("nil != x", Some(("x", true))),
        ("!(x == nil)", Some(("x", true))),
        ("((x)).nil?", Some(("x", false))),
        ("x&.nil?", None),
        ("x == 1", None),
    ];
    for (src, want) in cases {
        let parsed = ParsedFile::parse("t.rbst", src).unwrap();
        let prog = parsed.result().node().as_program_node().unwrap();
        let node = prog.statements().body().iter().next().unwrap();
        let got = extract_nil_check(&node);
        assert_eq!(got.as_ref().map(|(s, b)| (s.as_str(), *b)), *want, "src={src}");
    }
    let p = ParsedFile::parse("t.rbst", "((x))").unwrap();
    let n = p.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap();
    assert!(unwrap_parens(&n).is_some());
}

#[test]
fn narrow_branches_guards_and_short_circuit_oracle() {
    let b_if = compile("if x.present? then x + 1 else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_elsif = compile("if x.nil? then 0 elsif x.positive? then x else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_unless = compile("unless s.nil? then s.upcase else \"NONE\" end", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_guard = compile("return 0 if x.nil?\nx * 2", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_guard_un = compile("return \"empty\" unless s.present?\ns.upcase", vec![("s", Type::opt(Type::string()))], Some(Type::string()), BTreeMap::new());
    let b_unused = compile("if x.present? then 1 else 0 end", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_and = compile("x.present? && y != nil && (x + y > 5)", vec![("x", Type::opt(Type::i64())), ("y", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_or = compile("x.nil? || y.nil? || (x + y > 5)", vec![("x", Type::opt(Type::i64())), ("y", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let b_fallback = compile("x || 42", vec![("x", Type::opt(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_stmt_mut = compile("y = x\nif y.present?\n  y = nil\nend\ny.nil?", vec![("x", Type::opt(Type::i64()))], Some(Type::bool()), BTreeMap::new());
    let mut prog = String::from(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_if(x: Option<i64>)", "i64", &b_if));
    prog.push_str("#[allow(unused_parens)]\n");
    prog.push_str(&wrap_fn("f_elsif(x: Option<i64>)", "i64", &b_elsif));
    prog.push_str(&wrap_fn("f_unless(s: Option<&str>)", "String", &b_unless));
    prog.push_str(&wrap_fn("f_guard(x: Option<i64>)", "i64", &b_guard));
    prog.push_str(&wrap_fn("f_guard_un(s: Option<&str>)", "String", &b_guard_un));
    prog.push_str(&wrap_fn("f_unused(x: Option<i64>)", "i64", &b_unused));
    prog.push_str(&wrap_fn("f_and(x: Option<i64>, y: Option<i64>)", "bool", &b_and));
    prog.push_str(&wrap_fn("f_or(x: Option<i64>, y: Option<i64>)", "bool", &b_or));
    prog.push_str(&wrap_fn("f_fallback(x: Option<i64>)", "i64", &b_fallback));
    prog.push_str(&wrap_fn("f_stmt_mut(x: Option<i64>)", "bool", &b_stmt_mut));
    prog.push_str(r#"fn main() {
    assert_eq!(f_if(Some(5)).unwrap(), 6);
    assert_eq!(f_if(None).unwrap(), 0);
    assert_eq!(f_elsif(None), 0);
    assert_eq!(f_elsif(Some(7)), 7);
    assert_eq!(f_elsif(Some(-3)), 0);
    assert_eq!(f_unless(Some("hi")), "HI");
    assert_eq!(f_unless(None), "NONE");
    assert_eq!(f_guard(Some(7)).unwrap(), 14);
    assert_eq!(f_guard(None).unwrap(), 0);
    assert_eq!(f_guard_un(Some("ok")), "OK");
    assert_eq!(f_guard_un(None), "empty");
    assert_eq!(f_unused(Some(1)), 1);
    assert!(f_and(Some(3), Some(4)).unwrap());
    assert!(!f_and(Some(3), None).unwrap());
    assert!(!f_and(Some(1), Some(2)).unwrap());
    assert!(f_or(None, Some(1)).unwrap());
    assert!(f_or(Some(1), None).unwrap());
    assert!(f_or(Some(3), Some(4)).unwrap());
    assert!(!f_or(Some(1), Some(2)).unwrap());
    assert_eq!(f_fallback(None), 42);
    assert_eq!(f_fallback(Some(9)), 9);
    assert!(f_stmt_mut(Some(1)));
    println!("ok");
}
"#);
    assert_eq!(build_and_run("narrow", &prog).trim(), "ok");
}

#[test]
fn safe_navigation_oracle_and_errors() {
    let mut structs = BTreeMap::new();
    structs.insert("Child".to_string(), vec![("name".to_string(), Type::string())]);
    structs.insert("User".to_string(), vec![("child".to_string(), Type::opt(Type::Struct("Child".to_string())))]);
    let b_str = compile("s&.upcase", vec![("s", Type::opt(Type::string()))], Some(Type::opt(Type::string())), structs.clone());
    let b_chain = compile("u&.child&.name&.upcase", vec![("u", Type::opt(Type::Struct("User".to_string())))], Some(Type::opt(Type::string())), structs.clone());
    let b_list = compile("xs&.first&.upcase", vec![("xs", Type::opt(Type::list(Type::string())))], Some(Type::opt(Type::string())), structs.clone());
    let b_each = compile("acc = 0\nxs&.each { |v| acc += v }\nacc", vec![("xs", Type::opt(Type::list(Type::i64())))], Some(Type::i64()), structs);
    let mut prog = String::from(MATH_PRELUDE);
    prog.push_str("#[derive(Clone)] struct Child { name: String }\n#[derive(Clone)] struct User { child: Option<Child> }\n");
    prog.push_str(&wrap_fn("f_str(s: Option<&str>)", "Option<String>", &b_str));
    prog.push_str(&wrap_fn("f_chain(u: Option<&User>)", "Option<String>", &b_chain));
    prog.push_str(&wrap_fn("f_list(xs: Option<&[String]>)", "Option<String>", &b_list));
    prog.push_str(&wrap_fn("f_each(xs: Option<&[i64]>)", "i64", &b_each));
    prog.push_str(r#"fn main() {
    assert_eq!(f_str(Some("hi")), Some("HI".to_string()));
    assert_eq!(f_str(None), None);
    let u1 = User { child: Some(Child { name: "ada".to_string() }) };
    let u2 = User { child: None };
    assert_eq!(f_chain(Some(&u1)), Some("ADA".to_string()));
    assert_eq!(f_chain(Some(&u2)), None);
    assert_eq!(f_chain(None), None);
    let v = vec!["ab".to_string()];
    assert_eq!(f_list(Some(&v)), Some("AB".to_string()));
    assert_eq!(f_list(None), None);
    assert_eq!(f_each(Some(&[1, 2, 3])).unwrap(), 6);
    assert_eq!(f_each(None).unwrap(), 0);
    println!("ok");
}
"#);
    assert_eq!(build_and_run("safenav", &prog).trim(), "ok");
    let err = compile_err("s&.upcase", vec![("s", Type::string())]);
    assert!(err.contains("requires an optional receiver"), "{err}");
}

#[test]
fn regex_capture_and_range_slice_oracle_and_errors() {
    let b_re1 = compile("s[/\\d+/]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    assert_eq!(b_re1.regexes[0].0, "RE_0");
    let b_re2 = compile("s[/(\\w+)=(\\d+)/, 2]", vec![("s", Type::string())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_re_dyn = compile("s[/(\\w+)=(\\d+)/, k]", vec![("s", Type::string()), ("k", Type::i64())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_s_inc = compile("s[a..b]", vec![("s", Type::string()), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_s_exc = compile("s[a...b]", vec![("s", Type::string()), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::string())), BTreeMap::new());
    let b_l_inc = compile("xs[a..b]", vec![("xs", Type::list(Type::i64())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::i64()))), BTreeMap::new());
    let b_l_exc = compile("xs[a...b]", vec![("xs", Type::list(Type::i64())), ("a", Type::i64()), ("b", Type::i64())], Some(Type::opt(Type::list(Type::i64()))), BTreeMap::new());
    let prog = format!(r#"
struct Match<'a>(&'a str);
impl<'a> Match<'a> {{ fn as_str(&self) -> &'a str {{ self.0 }} }}
struct Caps<'a>(Vec<Option<&'a str>>);
impl<'a> Caps<'a> {{ fn get(&self, i: usize) -> Option<Match<'a>> {{ self.0.get(i).and_then(|o| *o).map(Match) }} }}
struct FakeRe;
impl FakeRe {{
    fn find<'a>(&self, s: &'a str) -> Option<Match<'a>> {{ s.find("42").map(|i| Match(&s[i..i+2])) }}
    fn captures<'a>(&self, s: &'a str) -> Option<Caps<'a>> {{
        let (k, v) = s.split_once('=')?;
        Some(Caps(vec![Some(s), Some(k), Some(v)]))
    }}
}}
static RE_0: FakeRe = FakeRe;
fn f_re1(s: &str) -> Option<String> {{ {} }}
fn f_re2(s: &str) -> Option<String> {{ {} }}
fn f_re_dyn(s: &str, k: i64) -> Option<String> {{ {} }}
fn f_s_inc(s: &str, a: i64, b: i64) -> Option<String> {{ {} }}
fn f_s_exc(s: &str, a: i64, b: i64) -> Option<String> {{ {} }}
fn f_l_inc(xs: &[i64], a: i64, b: i64) -> Option<Vec<i64>> {{ {} }}
fn f_l_exc(xs: &[i64], a: i64, b: i64) -> Option<Vec<i64>> {{ {} }}
fn main() {{
    assert_eq!(f_re1("id=42"), Some("42".to_string()));
    assert_eq!(f_re1("none"), None);
    assert_eq!(f_re2("port=8080"), Some("8080".to_string()));
    assert_eq!(f_re_dyn("port=8080", 1), Some("port".to_string()));
    assert_eq!(f_re_dyn("port=8080", -1), None);
    assert_eq!(f_s_inc("héllo", 1, 3), Some("éll".to_string()));
    assert_eq!(f_s_exc("héllo", 1, 3), Some("él".to_string()));
    assert_eq!(f_s_inc("hi", 5, 6), None);
    assert_eq!(f_s_inc("hi", -1, 1), None);
    assert_eq!(f_s_inc("hello", 3, 1), Some(String::new()));
    assert_eq!(f_l_inc(&[10, 20, 30, 40], 1, 2), Some(vec![20, 30]));
    assert_eq!(f_l_exc(&[10, 20, 30, 40], 1, 3), Some(vec![20, 30]));
    assert_eq!(f_l_inc(&[10, 20], 0, 10), Some(vec![10, 20]));
    assert_eq!(f_l_inc(&[10, 20], 5, 6), None);
    assert_eq!(f_l_inc(&[10, 20], -1, 1), None);
    assert_eq!(f_l_inc(&[10, 20, 30], 2, 1), Some(vec![]));
    println!("ok");
}}
"#, b_re1.code, b_re2.code, b_re_dyn.code, b_s_inc.code, b_s_exc.code, b_l_inc.code, b_l_exc.code);
    assert_eq!(build_and_run("regex_range", &prog).trim(), "ok");
    assert!(compile_err("s[/(\\d+)/, -1]", vec![("s", Type::string())]).contains("non-negative"));
    assert!(compile_err("s[/(\\d+)/, \"x\"]", vec![("s", Type::string())]).contains("must be an integer"));
}

#[test]
fn empty_array_until_and_case_stmt_oracle_and_errors() {
    let b_arr1 = compile("out = []\nxs.each { |x| out << x * 2 }\nout", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_arr2 = compile("out = []\nout.push(\"a\")\nout.push(\"b\")\nout", vec![], None, BTreeMap::new());
    let b_arr3 = compile("xs.reduce([]) { |acc, x| acc.append(x + 1) }", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_until = compile("i = 0\nsum = 0\nuntil i >= n\n  i += 1\n  next if i == 2\n  break if i == 5\n  sum += i\nend\nsum", vec![("n", Type::i64())], Some(Type::i64()), BTreeMap::new());
    let b_until_mod = compile("i = 0\ni += 1 until i >= n\ni", vec![("n", Type::i64())], Some(Type::i64()), BTreeMap::new());
    let b_case = compile("acc = 0\ncase x\nwhen 1\n  acc += 10\nwhen 2, 3\n  acc += 20\nend\nacc", vec![("x", Type::i64())], Some(Type::i64()), BTreeMap::new());
    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_arr1(xs: &[i64])", "Vec<i64>", &b_arr1));
    prog.push_str(&wrap_fn("f_arr2()", "Vec<String>", &b_arr2));
    prog.push_str(&wrap_fn("f_arr3(xs: &[i64])", "Vec<i64>", &b_arr3));
    prog.push_str(&wrap_fn("f_until(n: i64)", "i64", &b_until));
    prog.push_str(&wrap_fn("f_until_mod(n: i64)", "i64", &b_until_mod));
    prog.push_str(&wrap_fn("f_case(x: i64)", "i64", &b_case));
    prog.push_str(r#"fn main() {
    assert_eq!(f_arr1(&[1, 2, 3]).unwrap(), vec![2, 4, 6]);
    assert_eq!(f_arr2(), vec!["a".to_string(), "b".to_string()]);
    assert_eq!(f_arr3(&[10, 20]).unwrap(), vec![11, 21]);
    assert_eq!(f_until(10).unwrap(), 1 + 3 + 4);
    assert_eq!(f_until_mod(4).unwrap(), 4);
    assert_eq!(f_case(1).unwrap(), 10);
    assert_eq!(f_case(3).unwrap(), 20);
    assert_eq!(f_case(99).unwrap(), 0);
    println!("ok");
}
"#);
    assert_eq!(build_and_run("ctrl_arr", &prog).trim(), "ok");
    assert!(compile_err("out = []\nout", vec![]).contains("empty array literal requires an expected list type"));
    assert!(compile_err("case x\nwhen 1\n  10\nend", vec![("x", Type::i64())]).contains("`case` expression requires an `else` branch"));
    assert!(compile_err("until 1\n  x = 2\nend\n0", vec![]).contains("condition must be bool"));
}

#[test]
fn numeric_and_collection_law_predicates_oracle_and_errors() {
    let b_int = compile("[x.zero?, x.positive?, x.negative?, x.even?, x.odd?, x.between?(1, 5)]", vec![("x", Type::i64())], None, BTreeMap::new());
    let b_flt = compile("[x.zero?, x.positive?, x.negative?, x.between?(0, 10), x.finite?, x.nan?, x.infinite?]", vec![("x", Type::f64())], None, BTreeMap::new());
    let b_rnd = compile("[x.floor, x.ceil, x.round]", vec![("x", Type::f64())], None, BTreeMap::new());
    let b_none_one = compile("[xs.none?, xs.none? { |v| v < 0 }, xs.one? { |v| v == 2 }]", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_agg_i = compile("[xs.sum, xs.min || 0, xs.max || 0]", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_agg_f = compile("[xs.sum, xs.min || -1.0, xs.max || -1.0]", vec![("xs", Type::list(Type::f64()))], None, BTreeMap::new());
    let b_ewi = compile("acc = 0\nxs.each_with_index { |v, idx| acc += v * idx }\nacc", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_cons = compile("[xs.each_cons(2).all? { |a, b| a <= b }, xs.each_cons(2).any? { |a, b| a == b }, xs.each_cons(2).none? { |a, b| a > b }]", vec![("xs", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_cons_cnt = compile("xs.each_cons(2).count { |a, b| b - a == 1 }", vec![("xs", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let b_zip = compile("[xs.zip(ys).all? { |a, b| a < b }, xs.zip(ys).any? { |a, b| a + b == 5 }, xs.zip(ys).none? { |a, b| a > b }]", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))], None, BTreeMap::new());
    let b_zip_each = compile("acc = 0\nxs.zip(ys).each { |a, b| acc += a * b }\nacc", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))], Some(Type::i64()), BTreeMap::new());
    let mut prog = String::from(MATH_PRELUDE);
    prog.push_str(&wrap_fn("f_int(x: i64)", "Vec<bool>", &b_int));
    prog.push_str(&wrap_fn("f_flt(x: f64)", "Vec<bool>", &b_flt));
    prog.push_str(&wrap_fn("f_rnd(x: f64)", "Vec<f64>", &b_rnd));
    prog.push_str(&wrap_fn("f_none_one(xs: &[i64])", "Vec<bool>", &b_none_one));
    prog.push_str(&wrap_fn("f_agg_i(xs: &[i64])", "Vec<i64>", &b_agg_i));
    prog.push_str(&wrap_fn("f_agg_f(xs: &[f64])", "Vec<f64>", &b_agg_f));
    prog.push_str(&wrap_fn("f_ewi(xs: &[i64])", "i64", &b_ewi));
    prog.push_str(&wrap_fn("f_cons(xs: &[i64])", "Vec<bool>", &b_cons));
    prog.push_str(&wrap_fn("f_cons_cnt(xs: &[i64])", "i64", &b_cons_cnt));
    prog.push_str(&wrap_fn("f_zip(xs: &[i64], ys: &[i64])", "Vec<bool>", &b_zip));
    prog.push_str(&wrap_fn("f_zip_each(xs: &[i64], ys: &[i64])", "i64", &b_zip_each));
    prog.push_str(r#"fn main() {
    assert_eq!(f_int(4), vec![false, true, false, true, false, true]);
    assert_eq!(f_int(0), vec![true, false, false, true, false, false]);
    assert_eq!(f_flt(2.5), vec![false, true, false, true, true, false, false]);
    assert_eq!(f_flt(f64::NAN), vec![false, false, false, false, false, true, false]);
    assert_eq!(f_flt(f64::INFINITY), vec![false, true, false, false, false, false, true]);
    assert_eq!(f_rnd(2.7), vec![2.0, 3.0, 3.0]);
    assert_eq!(f_none_one(&[1, 2, 3]), vec![false, true, true]);
    assert_eq!(f_none_one(&[]), vec![true, true, false]);
    assert_eq!(f_agg_i(&[3, 1, 4]), vec![8, 1, 4]);
    assert_eq!(f_agg_i(&[]), vec![0, 0, 0]);
    assert_eq!(f_agg_f(&[1.5, 2.5]), vec![4.0, 1.5, 2.5]);
    assert_eq!(f_agg_f(&[]), vec![0.0, -1.0, -1.0]);
    assert_eq!(f_ewi(&[10, 20, 30]).unwrap(), 80);
    assert_eq!(f_cons(&[1, 2, 2, 5]), vec![true, true, true]);
    assert_eq!(f_cons(&[3, 1]), vec![false, false, false]);
    assert_eq!(f_cons_cnt(&[1, 2, 3, 5, 6]).unwrap(), 3);
    assert_eq!(f_zip(&[1, 2], &[4, 5]).unwrap(), vec![true, true, true]);
    assert_eq!(f_zip_each(&[2, 3], &[4, 5]).unwrap(), 23);
    println!("ok");
}
"#);
    assert_eq!(build_and_run("predicates", &prog).trim(), "ok");
    assert!(compile_err("x.even?", vec![("x", Type::f64())]).contains("integer receiver"));
    assert!(compile_err("x.finite?", vec![("x", Type::i64())]).contains("requires `f64` receiver"));
    assert!(compile_err("x.floor", vec![("x", Type::i64())]).contains("requires `f64` receiver"));
    assert!(compile_err("xs.sum", vec![("xs", Type::list(Type::string()))]).contains("numeric list"));
    assert!(compile_err("xs.each_cons(3).all? { |a, b| a < b }", vec![("xs", Type::list(Type::i64()))]).contains("window size `2`"));
    assert!(compile_err("xs.each_cons(2)", vec![("xs", Type::list(Type::i64()))]).contains("must be chained"));
    assert!(compile_err("xs.zip(ys)", vec![("xs", Type::list(Type::i64())), ("ys", Type::list(Type::i64()))]).contains("must be chained"));
}
