use r2r_core::body::infer::{lower_modules_and_methods, InferredCallSite, SharedBodyEnv};
use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::prism_util::ParsedFile;
use r2r_core::type_def_reader::{parse_module_node, parse_struct_call_with_methods};
use r2r_core::type_defs::{emit_module_rust, emit_struct_impl_rust, type_supports_default, ParsedMethodDef, ParsedModuleDef, StructSpec};
use r2r_core::types::Type;
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-phase-a-{label}-{}-{id}", std::process::id()));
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
    let mut cfg = BodyConfig::new("phase_a.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> String {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("phase_a_err.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn wrap_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    let code = strip_outer_parens(&body.code);
    if body.fallible { format!("fn {sig} -> Result<{ret}, String> {{ Ok({code}) }}\n") }
    else { format!("fn {sig} -> {ret} {{ {code} }}\n") }
}

fn lower_modules_src(src: &str, seeds: &[InferredCallSite]) -> (String, Vec<String>, BTreeSet<String>) {
    let parsed = ParsedFile::parse("t.rbst", src).expect("parse");
    let program = parsed.result().node().as_program_node().expect("program");
    let mut struct_specs: Vec<(StructSpec, Vec<ParsedMethodDef>)> = Vec::new();
    let mut modules: Vec<ParsedModuleDef> = Vec::new();
    for node in program.statements().body().iter() {
        if let Some(call) = node.as_call_node() {
            if call.receiver().is_none() && call.name().as_slice() == b"struct" {
                struct_specs.push(parse_struct_call_with_methods("t.rbst", src, 0, &call, |_| None).expect("struct"));
            }
        }
        if let Some(m) = node.as_module_node() {
            modules.push(parse_module_node("t.rbst", src, 0, &m, &|_| None).expect("module"));
        }
    }
    let mut structs = BTreeMap::new();
    for (s, _) in &struct_specs { structs.insert(s.name.clone(), s.fields.clone()); }
    let units = vec![("t.rbst".to_string(), src.to_string())];
    let struct_methods: Vec<_> = struct_specs.iter().map(|(s, ms)| (s.name.clone(), ms.clone())).collect();
    let (te, nt, hl, ex, em, ext) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), NoopExtension);
    let env = SharedBodyEnv::new(&structs, &te, &nt, &hl, &ex, &em, &ext);
    let out = lower_modules_and_methods(&env, &units, &modules, &struct_methods, seeds).expect("lower");
    let mut rust = String::new();
    for (name, fields) in &structs {
        rust.push_str("#[derive(Default, Clone, Debug, PartialEq)]\n");
        rust.push_str(&format!("pub struct {name} {{\n"));
        for (fnm, fty) in fields { rust.push_str(&format!("    pub {fnm}: {},\n", fty.rust_type())); }
        rust.push_str("}\n");
    }
    let mut mod_codes = Vec::new();
    let mut rt_tags = BTreeSet::new();
    for s in &out.struct_impls {
        for f in &s.methods { rt_tags.extend(f.stdlib_runtime.iter().cloned()); }
        rust.push_str(&emit_struct_impl_rust(s)); rust.push('\n');
    }
    for m in &out.modules {
        for f in &m.methods { rt_tags.extend(f.stdlib_runtime.iter().cloned()); }
        let c = emit_module_rust(m); rust.push_str(&c); rust.push('\n'); mod_codes.push(c);
    }
    (rust, mod_codes, rt_tags)
}

#[test]
fn set_types_dsl_and_default_support() {
    let s_str = Type::from_dsl("set<string>").expect("set<string>");
    assert_eq!(s_str, Type::set(Type::string()));
    assert_eq!(s_str.rust_type(), "std::collections::BTreeSet<String>");
    assert_eq!(s_str.rust_param_type(), "&std::collections::BTreeSet<String>");
    assert_eq!(Type::opt(s_str.clone()).rust_param_type(), "Option<&std::collections::BTreeSet<String>>");
    assert_eq!(Type::from_dsl("set(i64)"), Some(Type::set(Type::i64())));
    assert!(type_supports_default(&s_str));
    let re = Type::from_dsl("regexp").expect("regexp");
    assert_eq!(re, Type::Opaque("R2rRegex".to_string()));
    assert_eq!(Type::from_dsl("Regexp"), Some(re.clone()));
    assert_eq!(re.rust_type(), "R2rRegex");
    assert_eq!(re.rust_param_type(), "&R2rRegex");
    assert_eq!(Type::opt(re).rust_param_type(), "Option<&R2rRegex>");
}

#[test]
fn set_full_methods_inference_and_algebra_oracle() {
    let b_dedup = compile(
        "seen = Set.new\nout = []\nitems.each do |k|\n  next unless seen.add?(k)\n  out << k\nend\nout",
        vec![("items", Type::list(Type::string()))],
        Some(Type::list(Type::string())),
    );
    assert!(!b_dedup.stdlib_runtime.contains("runtime_regex"));
    let b_ops = compile(
        "s = Set.new\ns.add(\"b\")\ns << \"a\"\na1 = s.insert(\"c\")\na2 = s.add?(\"a\")\nd1 = s.delete(\"b\")\nd2 = s.remove(\"z\")\nh1 = s.include?(\"a\")\nh2 = s.contains?(\"c\")\nh3 = s.member?(\"b\")\nl = s.length\nz = s.size\ne0 = s.empty?\narr = s.to_a\ns.clear\ne1 = s.empty?\n\"#{a1}|#{a2}|#{d1}|#{d2}|#{h1}|#{h2}|#{h3}|#{l}|#{z}|#{e0}|#{arr.join(\",\")}|#{e1}\"",
        vec![],
        Some(Type::string()),
    );
    let b_alg = compile(
        "a = Set.new([3, 1, 2, 1])\nb = Set.new([2, 3, 4])\nu = a.union(b)\nu2 = a | b\ni = a.intersection(b)\ni2 = a & b\nd = a.difference(b)\nd2 = a - b\nsum = 0\nu.each do |x|\n  sum += x\nend\nhas2 = i.include?(2)\ndel3 = a.delete(3)\neq_ok = (u == u2) && (i == i2) && (d == d2) && (a != b)\n\"#{sum}|#{i.length}|#{d.to_a.length}|#{has2}|#{del3}|#{eq_ok}\"",
        vec![],
        Some(Type::string()),
    );
    let b_from_var = compile(
        "s = Set.new(xs)\n\"#{xs.length}:#{s.length}:#{s.to_a.join(\",\")}\"",
        vec![("xs", Type::list(Type::string()))],
        Some(Type::string()),
    );
    assert!(b_from_var.borrow_only_params.contains("xs"));
    let b_sym = compile(
        "s = Set.new(:i64)\ns.add(10)\ns.add(20)\ns.include?(10) && !s.include?(99)",
        vec![],
        Some(Type::bool()),
    );
    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str("fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n");
    prog.push_str(&wrap_fn("dedup(items: &[String])", "Vec<String>", &b_dedup));
    prog.push_str(&wrap_fn("ops()", "String", &b_ops));
    prog.push_str(&wrap_fn("alg()", "String", &b_alg));
    prog.push_str(&wrap_fn("from_var(xs: &[String])", "String", &b_from_var));
    prog.push_str(&wrap_fn("sym_set()", "bool", &b_sym));
    prog.push_str(r#"fn main() {
    let xs = vec!["b".to_string(), "a".to_string(), "b".to_string(), "c".to_string()];
    assert_eq!(dedup(&xs), vec!["b".to_string(), "a".to_string(), "c".to_string()]);
    assert_eq!(ops(), "true|false|true|false|true|true|false|2|2|false|a,c|true");
    assert_eq!(alg().unwrap(), "10|2|1|true|true|true");
    assert_eq!(from_var(&xs), "4:3:a,b,c");
    assert!(sym_set());
    println!("OK");
}"#);
    assert_eq!(build_and_run("set_oracle", &prog).trim(), "OK");
}

#[test]
fn set_rbs_modules_struct_methods_and_borrow_only_oracle() {
    let src = r#"
struct :TagBag do
  field :tags, "set<string>"
  #: (String) -> bool
  def add_tag(t)
    self.tags.add?(t)
  end
  #: (String) -> bool
  def has_tag?(t)
    self.tags.include?(t)
  end
end
module SetOps
  extend self
  #: (Set[String], String) -> bool
  def has_str(s, needle)
    s.include?(needle)
  end
  #: (Set[i64], Set[i64]) -> Set[i64]
  def merge_nums(a, b)
    a | b
  end
  #: (Set[String], String) -> Set[String]
  def with_added(s, item)
    s.add(item)
    s
  end
end
"#;
    let (rust, mod_codes, rt_tags) = lower_modules_src(src, &[]);
    assert!(!rt_tags.contains("runtime_regex"));
    let mod_code = &mod_codes[0];
    assert!(mod_code.contains("fn has_str(s: &std::collections::BTreeSet<String>, needle: &str) -> bool"), "got:\n{mod_code}");
    assert!(!mod_code.contains("let s = s.clone();"), "borrow-only Set param must not clone:\n{mod_code}");
    assert!(mod_code.contains("fn merge_nums(a: &std::collections::BTreeSet<i64>, b: &std::collections::BTreeSet<i64>)"), "got:\n{mod_code}");
    assert!(mod_code.contains("let mut s = s.clone();"), "mutated Set param must clone mutably:\n{mod_code}");
    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(&rust);
    prog.push_str(r#"fn main() {
    let mut bag = TagBag::default();
    assert!(bag.add_tag("alpha"));
    assert!(!bag.add_tag("alpha"));
    assert!(bag.has_tag_q("alpha"));
    assert!(set_ops::has_str(&bag.tags, "alpha"));
    let a: std::collections::BTreeSet<i64> = [1, 2].into_iter().collect();
    let b: std::collections::BTreeSet<i64> = [2, 3].into_iter().collect();
    let m = set_ops::merge_nums(&a, &b);
    assert_eq!(m.len(), 3);
    let updated = set_ops::with_added(&bag.tags, "beta");
    assert_eq!(updated.len(), 2);
    assert_eq!(bag.tags.len(), 1);
    println!("OK");
}"#);
    assert_eq!(build_and_run("set_rbs_borrow", &prog).trim(), "OK");
}

#[test]
fn regexp_lowering_effects_runtime_tag_and_rustc_oracle() {
    let b_bang = compile(
        "re = Regexp.new!(pat, ignore_case: true)\nre.match?(s)",
        vec![("pat", Type::string()), ("s", Type::string())],
        Some(Type::bool()),
    );
    assert!(b_bang.fallible);
    assert!(b_bang.inferred_effects.contains(EffectMask::FALLIBLE));
    assert!(b_bang.stdlib_runtime.contains("runtime_regex"));
    assert!(b_bang.borrow_only_params.contains("pat"));
    assert!(b_bang.borrow_only_params.contains("s"));

    let b_nonbang = compile(
        "Regexp.new(pat)",
        vec![("pat", Type::string())],
        Some(Type::result(Type::Opaque("R2rRegex".to_string()), Type::string())),
    );
    assert!(!b_nonbang.fallible);
    assert_eq!(b_nonbang.inferred_effects, EffectMask::EMPTY);
    assert!(b_nonbang.stdlib_runtime.contains("runtime_regex"));

    let b_esc = compile("Regexp.escape(s)", vec![("s", Type::string())], Some(Type::string()));
    assert!(!b_esc.fallible);
    assert_eq!(b_esc.inferred_effects, EffectMask::EMPTY);
    assert!(b_esc.stdlib_runtime.contains("runtime_regex"));
    assert!(b_esc.code.contains("regex::escape("));

    let b_all = compile(
        "re = Regexp.compile!(pat, case_insensitive: false)\nm1 = re.match?(s)\nm2 = s.match?(re)\nf = re.find(s).unwrap_or(\"\")\nsp = re.find_span(s)\nall = re.find_all(s)\ncaps = re.captures(s)\ns1 = re.sub(s, \"X\")\ns2 = re.gsub(s, \"Y\")\nparts = re.split(s)\nsrc = re.source\n\"#{m1}|#{m2}|#{f}|#{sp.nil?}|#{all.length}|#{caps.nil?}|#{s1}|#{s2}|#{parts.length}|#{src}\"",
        vec![("pat", Type::string()), ("s", Type::string())],
        Some(Type::string()),
    );
    assert!(b_all.fallible);
    assert!(b_all.stdlib_runtime.contains("runtime_regex"));

    let mod_src = r#"
module ReOps
  extend self
  #: (Regexp, String) -> bool
  def matches_both(re, line)
    re.match?(line) && line.match?(re)
  end
  #: (Regexp, String) -> Array[String]
  def tokens(re, line)
    re.split(line)
  end
end
"#;
    let (mod_rust, mod_codes, mod_tags) = lower_modules_src(mod_src, &[]);
    assert!(mod_tags.contains("runtime_regex"));
    let mc = &mod_codes[0];
    assert!(mc.contains("fn matches_both(re: &R2rRegex, line: &str) -> bool"), "got:\n{mc}");
    assert!(!mc.contains("let re = re.clone();"), "borrow-only R2rRegex must not clone:\n{mc}");
    assert!(mc.contains("fn tokens(re: &R2rRegex, line: &str) -> Vec<String>"), "got:\n{mc}");

    // Compile emitted RUNTIME_REGEX_RUNTIME + lowered bodies + module under rustc -D warnings
    // using an API-identical minimal `mod regex` shim to verify all emitted types/borrows.
    let mut rt_tags = BTreeSet::new();
    rt_tags.insert("runtime_regex".to_string());
    let rt_code = emit_stdlib_runtime(&rt_tags);
    assert!(rt_code.contains("type R2rRegex = regex::Regex;"));
    assert!(rt_code.contains("fn r2r_regex_new("));
    assert!(rt_code.contains("fn r2r_regex_find_span("));
    assert!(rt_code.contains("fn r2r_regex_captures("));
    assert!(rt_code.contains("fn r2r_regex_split("));

    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(r#"mod regex {
    use std::borrow::Cow;
    #[derive(Clone)] pub struct Regex { pat: String, ic: bool }
    pub struct RegexBuilder { pat: String, ic: bool }
    pub struct Match<'a> { s: &'a str, start: usize, end: usize }
    pub struct Captures<'a>(Option<Match<'a>>);
    impl<'a> Match<'a> { pub fn as_str(&self) -> &'a str { self.s } pub fn start(&self) -> usize { self.start } pub fn end(&self) -> usize { self.end } }
    impl<'a> Captures<'a> { pub fn iter(&self) -> std::vec::IntoIter<Option<Match<'a>>> { vec![self.0.as_ref().map(|m| Match { s: m.s, start: m.start, end: m.end })].into_iter() } }
    impl RegexBuilder {
        pub fn new(pat: &str) -> Self { Self { pat: pat.to_string(), ic: false } }
        pub fn case_insensitive(&mut self, yes: bool) -> &mut Self { self.ic = yes; self }
        pub fn build(&self) -> Result<Regex, String> { if self.pat == "[" { Err("bad".into()) } else { Ok(Regex { pat: self.pat.clone(), ic: self.ic }) } }
    }
    impl Regex {
        pub fn is_match(&self, s: &str) -> bool { if self.ic { s.to_lowercase().contains(&self.pat.to_lowercase()) } else { s.contains(&self.pat) } }
        pub fn find<'a>(&self, s: &'a str) -> Option<Match<'a>> { s.find(&self.pat).map(|i| Match { s: &s[i..i+self.pat.len()], start: i, end: i+self.pat.len() }) }
        pub fn find_iter<'a>(&self, s: &'a str) -> std::vec::IntoIter<Match<'a>> { s.match_indices(&self.pat).map(|(i, m)| Match { s: m, start: i, end: i+m.len() }).collect::<Vec<_>>().into_iter() }
        pub fn captures<'a>(&self, s: &'a str) -> Option<Captures<'a>> { self.find(s).map(|m| Captures(Some(m))) }
        pub fn replace<'a>(&self, s: &'a str, rep: &str) -> Cow<'a, str> { Cow::Owned(s.replacen(&self.pat, rep, 1)) }
        pub fn replace_all<'a>(&self, s: &'a str, rep: &str) -> Cow<'a, str> { Cow::Owned(s.replace(&self.pat, rep)) }
        pub fn split<'a>(&self, s: &'a str) -> std::vec::IntoIter<&'a str> { s.split(&self.pat).collect::<Vec<_>>().into_iter() }
        pub fn as_str(&self) -> &str { &self.pat }
    }
    pub fn escape(s: &str) -> String { s.replace('.', "\\.") }
}
"#);
    prog.push_str(&rt_code);
    prog.push_str(&mod_rust);
    prog.push_str(&wrap_fn("re_bang(pat: &str, s: &str)", "bool", &b_bang));
    prog.push_str(&wrap_fn("re_nonbang(pat: &str)", "Result<R2rRegex, String>", &b_nonbang));
    prog.push_str(&wrap_fn("re_esc(s: &str)", "String", &b_esc));
    prog.push_str(&wrap_fn("re_all(pat: &str, s: &str)", "String", &b_all));
    prog.push_str(r#"fn main() {
    assert!(re_bang("abc", "xxABCyy").unwrap());
    assert!(re_bang("[", "x").is_err());
    assert!(re_nonbang("[").is_err());
    let re = re_nonbang(",").unwrap();
    assert!(re_ops::matches_both(&re, "a,b"));
    assert_eq!(re_ops::tokens(&re, "a,b,c"), vec!["a", "b", "c"]);
    assert_eq!(re_esc("a.b"), "a\\.b");
    assert_eq!(re_all("ab", "ab1ab").unwrap(), "true|true|ab|false|2|false|X1ab|Y1Y|3|ab");
    println!("OK");
}"#);
    assert_eq!(build_and_run("regexp_oracle", &prog).trim(), "OK");
}

#[test]
fn set_and_regexp_negative_error_paths() {
    let e1 = compile_err("Set.bogus", vec![], None);
    assert!(e1.contains("unknown method `bogus` on `Set`"), "{e1}");
    let e2 = compile_err("s = Set.new(:string)\ns.bogus", vec![], None);
    assert!(e2.contains("unknown method `bogus` on set"), "{e2}");
    let e3 = compile_err("s = Set.new(:string)\ns.add(123)", vec![], None);
    assert!(e3.contains("type mismatch"), "{e3}");
    let e4 = compile_err("s = Set.new\ns.length", vec![], None);
    assert!(e4.contains("requires an expected set type"), "{e4}");
    let e5 = compile_err("Set.new(42)", vec![], None);
    assert!(e5.contains("expects a list or type symbol"), "{e5}");
    let e6 = compile_err("s.add(\"x\")", vec![("s", Type::set(Type::string()))], None);
    assert!(e6.contains("cannot mutate parameter"), "{e6}");
    let e7 = compile_err("Regexp.bogus(\"a\")", vec![], None);
    assert!(e7.contains("unknown method `bogus` on `Regexp`"), "{e7}");
    let e8 = compile_err("Regexp.new!(\"a\", bogus: true)", vec![], None);
    assert!(e8.contains("unknown keyword argument `bogus`"), "{e8}");
    let e9 = compile_err("Regexp.new!(\"a\", ignore_case: true, case_insensitive: false)", vec![], None);
    assert!(e9.contains("duplicate case-sensitivity keyword"), "{e9}");
    let e10 = compile_err("Regexp.new!(\"a\", ignore_case: 1)", vec![], None);
    assert!(e10.contains("expects `bool`"), "{e10}");
    let e11 = compile_err("re = Regexp.new!(\"a\")\nre.bogus(\"a\")", vec![], None);
    assert!(e11.contains("unknown method `bogus` on `Regexp`"), "{e11}");
    let e12 = compile_err("\"hi\".match?(123)", vec![], None);
    assert!(e12.contains("expects a regex literal or `Regexp` value"), "{e12}");
}

#[test]
fn set_nested_non_string_borrow_param_soundness_oracle() {
    let src = r#"
module NestedSetOps
  extend self
  #: (Set[Array[String]], Array[String]) -> bool
  def has_list?(s, xs)
    s.include?(xs) && s.contains?(xs) && s.member?(xs)
  end
  #: (Set[Set[String]], Set[String]) -> bool
  def has_subset?(outer, inner)
    outer.include?(inner) && outer.contains?(inner)
  end
  #: (Set[Set[String]], Set[String]) -> Set[Set[String]]
  def drop_subset(outer, inner)
    outer.delete(inner)
    outer
  end
end
"#;
    let (rust, mod_codes, _) = lower_modules_src(src, &[]);
    let mc = &mod_codes[0];
    assert!(mc.contains("let xs = xs.to_vec();"), "non-String Set lookup arg must not stay borrowed:\n{mc}");
    assert!(mc.contains("let inner = inner.clone();"), "non-String Set lookup/delete arg must not stay borrowed:\n{mc}");
    let mut prog = String::from("#![allow(unused_parens)]\n");
    prog.push_str(&rust);
    prog.push_str(r#"fn main() {
    let a = vec!["x".to_string(), "y".to_string()];
    let b = vec!["z".to_string()];
    let mut sl: std::collections::BTreeSet<Vec<String>> = std::collections::BTreeSet::new();
    sl.insert(a.clone());
    assert!(nested_set_ops::has_list_q(&sl, &a));
    assert!(!nested_set_ops::has_list_q(&sl, &b));

    let s1: std::collections::BTreeSet<String> = ["a".to_string()].into_iter().collect();
    let s2: std::collections::BTreeSet<String> = ["b".to_string()].into_iter().collect();
    let mut outer: std::collections::BTreeSet<std::collections::BTreeSet<String>> = std::collections::BTreeSet::new();
    outer.insert(s1.clone());
    outer.insert(s2.clone());
    assert!(nested_set_ops::has_subset_q(&outer, &s1));
    let dropped = nested_set_ops::drop_subset(&outer, &s1);
    assert_eq!(dropped.len(), 1);
    assert!(!dropped.contains(&s1));
    assert!(dropped.contains(&s2));
    println!("OK");
}"#);
    assert_eq!(build_and_run("set_nested_borrow_soundness", &prog).trim(), "OK");
}
