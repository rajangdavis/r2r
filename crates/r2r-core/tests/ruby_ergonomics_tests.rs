use r2r_core::body::{BodyCompiler, BodyConfig, HelperSig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::prism_util::ParsedFile;
use r2r_core::type_def_reader::parse_struct_call;
use r2r_core::type_defs::{emit_struct_rust, StructSpec};
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-ruby-ergonomics-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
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
    structs: &BTreeMap<String, Vec<(String, Type)>>,
    helpers: BTreeMap<String, HelperSig>,
) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_structs(structs.clone())
        .with_helpers(helpers);
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for {src}: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>, structs: &BTreeMap<String, Vec<(String, Type)>>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, t)| (k.to_string(), t)).collect())
        .with_structs(structs.clone());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn parse_struct(src: &str, resolver: impl Fn(&str) -> Option<Type>) -> Result<StructSpec, String> {
    let parsed = ParsedFile::parse("app.rbst", src).map_err(|e| e.to_string())?;
    let program = parsed.result().node().as_program_node().expect("program");
    let node = program.statements().body().iter().next().expect("statement");
    let call = node.as_call_node().expect("call");
    parse_struct_call("app.rbst", src, &call, resolver).map_err(|e| e.to_string())
}

fn struct_map(spec: &StructSpec) -> BTreeMap<String, Vec<(String, Type)>> {
    let mut out = BTreeMap::new();
    out.insert(spec.name.clone(), spec.fields.clone());
    out
}

const INVENTORY: &str = "struct :Inventory do\n  field :substrate, :string\n  field :routes, :string_list\n  field :migrations, :i64\n  field :database, :\"string?\"\nend";

const ADD_PRELUDE: &str = "fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }";

#[test]
fn struct_spec_parses_and_emits_warning_free_rust() {
    let spec = parse_struct(INVENTORY, |_| None).expect("parse Inventory");
    assert_eq!(spec.name, "Inventory");
    assert_eq!(spec.line, 1);
    assert_eq!(
        spec.fields,
        vec![
            ("substrate".to_string(), Type::string()),
            ("routes".to_string(), Type::list(Type::string())),
            ("migrations".to_string(), Type::i64()),
            ("database".to_string(), Type::opt(Type::string())),
        ]
    );
    assert_eq!(
        emit_struct_rust(&spec),
        "#[derive(Clone, Debug, Default, PartialEq)]\npub struct Inventory {\n    pub substrate: String,\n    pub routes: Vec<String>,\n    pub migrations: i64,\n    pub database: Option<String>,\n}"
    );
    let program = [emit_struct_rust(&spec).as_str(), "fn main() { let s = Inventory::default(); assert_eq!(s.migrations, 0); }"].join("\n");
    build_and_run("struct-emit", &program);

    let spec2 = parse_struct(
        "struct :Node do\n  field :child, :Widget\n  field :kids, [:Widget]\nend",
        |s| (s == "Widget").then(|| Type::Struct("Widget".to_string())),
    )
    .expect("parse Node");
    assert_eq!(spec2.fields[0].1, Type::Struct("Widget".to_string()));
    assert_eq!(spec2.fields[1].1, Type::list(Type::Struct("Widget".to_string())));

    for (src, needle) in [
        ("struct :Empty", "requires a `do ... end` block"),
        ("struct :inventory do\n  field :a, :string\nend", "must be PascalCase"),
        ("struct :Dup do\n  field :a, :string\n  field :a, :i64\nend", "duplicate field `a`"),
        ("struct :Bad do\n  field :Bad, :string\nend", "snake_case"),
        ("struct :Bad do\n  field :a, :nope\nend", "unknown or unsupported type"),
        ("struct :Bad do\n  field :a\nend", "expected `field :name, :type`"),
    ] {
        let err = parse_struct(src, |_| None).expect_err(src);
        assert!(err.contains(needle), "{src}: {err}");
    }
}

#[test]
fn struct_new_reads_writes_compile_and_execute() {
    let spec = parse_struct(INVENTORY, |_| None).expect("parse");
    let structs = struct_map(&spec);
    let body = compile(
        "inv = Inventory.new(substrate: \"rails\")\ninv.routes << \"/health\"\ninv.migrations += 1\ninv.database = \"postgres\"\nname = inv.substrate\n\"#{name}:#{inv.routes.length}:#{inv.migrations}:#{inv.database.unwrap_or(\"\")}\"",
        vec![],
        Some(Type::string()),
        &structs,
        BTreeMap::new(),
    );
    assert!(body.code.contains("let mut inv = Inventory { substrate: \"rails\".to_string(), ..Inventory::default() };"), "{}", body.code);
    assert!(body.code.contains("inv.routes.push(\"/health\".to_string());"), "{}", body.code);
    assert!(body.code.contains("inv.migrations = checked_add_i64(inv.migrations, 1)?;"), "{}", body.code);
    assert!(body.code.contains("inv.database = Some(\"postgres\".to_string());"), "{}", body.code);
    assert!(body.code.contains("(inv.substrate).clone()"), "{}", body.code);
    let emitted = emit_struct_rust(&spec);
    let program = [
        ADD_PRELUDE,
        emitted.as_str(),
        "fn build() -> Result<String, String> { Ok(",
        body.code.as_str(),
        ") }",
        "fn main() { println!(\"{}\", build().unwrap()); }",
    ]
    .join("\n");
    assert_eq!(build_and_run("struct-ops", &program), "rails:1:1:postgres\n");
}

#[test]
fn strip_ruby_comment_loop_compiles_and_executes() {
    let src = "out = \"\"\nquote = \"\"\nescaped = false\nline.chars.each do |ch|\n  if escaped\n    out += ch\n    escaped = false\n    next\n  end\n  if ch == \"\\\\\"\n    out += ch\n    escaped = true\n    next\n  end\n  if ch == \"#\" && quote == \"\"\n    break\n  end\n  out += ch\n  quote = ch if ch == \"\\\"\"\nend\nout";
    let body = compile(src, vec![("line", Type::string())], Some(Type::string()), &BTreeMap::new(), BTreeMap::new());
    assert!(body.code.contains("let mut out"), "{}", body.code);
    assert!(body.code.contains("out.push_str(&*ch);"), "{}", body.code);
    assert!(body.code.contains("break;"), "{}", body.code);
    assert!(body.code.contains("continue;"), "{}", body.code);
    let program = [
        "fn strip_ruby_comment(line: String) -> String {",
        body.code.as_str(),
        "}",
        "fn main() {\n    assert_eq!(strip_ruby_comment(\"abc#def\".to_string()), \"abc\");\n    assert_eq!(strip_ruby_comment(\"no comment\".to_string()), \"no comment\");\n    assert_eq!(strip_ruby_comment(\"#all\".to_string()), \"\");\n    println!(\"ok\");\n}",
    ]
    .join("\n");
    assert_eq!(build_and_run("strip-comment", &program), "ok\n");
}

#[test]
fn each_break_next_elsif_and_reassigned_locals_compile_and_execute() {
    let body = compile(
        "count = 0\nlabel = \"\"\nitems.each do |item|\n  if item == \"skip\"\n    next\n  elsif item == \"stop\"\n    break\n  else\n    count += 1\n    label += item\n  end\nend\n\"#{label}:#{count}\"",
        vec![("items", Type::list(Type::string()))],
        Some(Type::string()),
        &BTreeMap::new(),
        BTreeMap::new(),
    );
    assert!(body.code.contains("let mut count"), "{}", body.code);
    assert!(body.code.contains("let mut label"), "{}", body.code);
    assert!(body.code.contains("count = checked_add_i64(count, 1)?;"), "{}", body.code);
    assert!(body.code.contains("label.push_str(&*item);"), "{}", body.code);
    let program = [
        ADD_PRELUDE,
        "fn walk(items: Vec<String>) -> Result<String, String> { Ok(",
        body.code.as_str(),
        ") }",
        "fn main() {\n    let items = vec![\"a\".to_string(), \"skip\".to_string(), \"b\".to_string(), \"stop\".to_string(), \"c\".to_string()];\n    println!(\"{}\", walk(items).unwrap());\n}",
    ]
    .join("\n");
    assert_eq!(build_and_run("each-break-next", &program), "ab:2\n");
}

#[test]
fn keyword_locals_are_sanitized_and_compile() {
    let body = compile(
        "dyn = 1\ntrait = 2\ntype = 3\nmatch = 4\n\"#{dyn + trait + type + match}\"",
        vec![],
        Some(Type::string()),
        &BTreeMap::new(),
        BTreeMap::new(),
    );
    assert!(body.code.contains("let r#dyn"), "{}", body.code);
    assert!(body.code.contains("let r#trait"), "{}", body.code);
    assert!(body.code.contains("let r#type"), "{}", body.code);
    assert!(body.code.contains("let r#match"), "{}", body.code);
    let program = [
        ADD_PRELUDE,
        "fn f() -> Result<String, String> { Ok(",
        body.code.as_str(),
        ") }",
        "fn main() { println!(\"{}\", f().unwrap()); }",
    ]
    .join("\n");
    assert_eq!(build_and_run("keyword-locals", &program), "10\n");
}

#[test]
fn reused_owned_locals_never_move() {
    let body = compile(
        "a = opt\nb = a\nc = b\nif c.nil?\n  \"empty\"\nelse\n  \"#{c.unwrap_or(\"x\")}:#{a.unwrap_or(\"a\")}\"\nend",
        vec![("opt", Type::opt(Type::string()))],
        Some(Type::string()),
        &BTreeMap::new(),
        BTreeMap::new(),
    );
    assert!(body.code.contains("let a = opt.clone();"), "{}", body.code);
    assert!(body.code.contains("let b = a.clone();"), "{}", body.code);
    assert!(body.code.contains("let c = b.clone();"), "{}", body.code);
    let program = [
        "fn f(opt: Option<String>) -> String {",
        body.code.as_str(),
        "}",
        "fn main() {\n    assert_eq!(f(Some(\"v\".to_string())), \"v:v\");\n    assert_eq!(f(None), \"empty\");\n    println!(\"ok\");\n}",
    ]
    .join("\n");
    assert_eq!(build_and_run("reused-locals", &program), "ok\n");
}

#[test]
fn question_suffix_helpers_use_sanitized_names() {
    let mut helpers = BTreeMap::new();
    helpers.insert(
        "skip_dir?".to_string(),
        HelperSig::new(vec![Type::string()], Type::bool()),
    );
    let body = compile(
        "skip_dir?(path)",
        vec![("path", Type::string())],
        Some(Type::bool()),
        &BTreeMap::new(),
        helpers,
    );
    assert!(body.code.contains("helper_skip_dir_q(&*path)"), "{}", body.code);
    let program = [
        "fn helper_skip_dir_q(path: &str) -> bool { path.is_empty() }",
        "fn f(path: String) -> bool {",
        body.code.as_str(),
        "}",
        "fn main() {\n    assert!(f(String::new()));\n    assert!(!f(\"x\".to_string()));\n    println!(\"ok\");\n}",
    ]
    .join("\n");
    assert_eq!(build_and_run("helper-q", &program), "ok\n");
}

#[test]
fn ruby_list_and_string_ergonomics_compile_and_execute() {
    let body = compile(
        "parts = [\"a\", \"b\", \"a\"].uniq\npicked = parts.take(1)\nrest = parts.drop(1)\npre = \"hello\".delete_prefix(\"he\")\nsuf = \"f.txt\".delete_suffix(\".txt\")\nnums = [1, 2, 2, 3].uniq\nexpanded = [1, 2].flat_map { |n| [\"#{n}\", \"#{n}#{n}\"] }\nopts = [\"x\", nil, \"y\"]\ncompact = opts.compact\n\"#{pre}#{suf}:#{picked.length}:#{rest.length}:#{nums.length}:#{expanded.length}:#{compact.length}\"",
        vec![],
        Some(Type::string()),
        &BTreeMap::new(),
        BTreeMap::new(),
    );
    assert!(body.code.contains("contains(&__x)"), "{}", body.code);
    assert!(body.code.contains("filter_map(|__x| (*__x).clone())"), "{}", body.code);
    assert!(body.code.contains("flat_map(|n|"), "{}", body.code);
    let program = [
        "fn f() -> String {",
        body.code.as_str(),
        "}",
        "fn main() { println!(\"{}\", f()); }",
    ]
    .join("\n");
    assert_eq!(build_and_run("list-ergonomics", &program), "llof:1:1:3:4:2\n");
}

#[test]
fn negative_break_next_and_struct_errors() {
    let structs = struct_map(&parse_struct(INVENTORY, |_| None).unwrap());
    let brk = compile_err("[1].map { |x| break }", vec![], &structs);
    assert!(brk.contains("`break` is only supported inside `each`"), "{brk}");
    let nxt = compile_err("[1].map { |x| next }", vec![], &structs);
    assert!(nxt.contains("`next` is only supported inside `each`"), "{nxt}");
    let cond_brk = compile_err("[1].map { |x| if true\n  break\nend }", vec![], &structs);
    assert!(cond_brk.contains("`break` is only supported inside `each`"), "{cond_brk}");
    assert!(compile_err("Inventory.new(nope: 1)", vec![], &structs).contains("unknown field `nope` on struct `Inventory`"));
    let reassign = compile_err("x = 1\nx = \"s\"", vec![], &structs);
    assert!(reassign.contains("type mismatch"), "{reassign}");
    let field_ty = compile_err("inv = Inventory.new\ninv.migrations = \"x\"", vec![], &structs);
    assert!(field_ty.contains("type mismatch"), "{field_ty}");
    let push_ty = compile_err("xs = [1]\nxs.push(\"a\")", vec![], &structs);
    assert!(push_ty.contains("type mismatch"), "{push_ty}");
    let field_name = compile_err("inv = Inventory.new\ninv.nope = 1", vec![], &structs);
    assert!(field_name.contains("unknown field `nope` on struct `Inventory`"), "{field_name}");
}
