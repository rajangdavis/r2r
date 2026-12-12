use r2r_core::body::infer::{
    lower_modules_and_methods, InferredCallSite, LoweredMethodsOutput, MethodKey, SharedBodyEnv,
};
use r2r_core::diagnostic::CompileError;
use r2r_core::domain::NoopExtension;
use r2r_core::prism_util::ParsedFile;
use r2r_core::type_def_reader::{parse_module_node, parse_struct_call_with_methods};
use r2r_core::type_defs::{
    emit_module_rust, emit_struct_impl_rust, reflect_module_methods, ParsedMethodDef,
    ParsedModuleDef, StructSpec,
};
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug)]
struct Fixture {
    out: LoweredMethodsOutput,
    structs: BTreeMap<String, Vec<(String, Type)>>,
}

fn no_resolve(_: &str) -> Option<Type> {
    None
}

fn lower_fixture(src: &str, seeds: &[InferredCallSite]) -> Result<Fixture, CompileError> {
    let parsed = ParsedFile::parse("t.rb", src)?;
    let program = parsed.result().node().as_program_node().expect("program node");
    let mut struct_specs: Vec<(StructSpec, Vec<ParsedMethodDef>)> = Vec::new();
    let mut modules: Vec<ParsedModuleDef> = Vec::new();
    for node in program.statements().body().iter() {
        if let Some(call) = node.as_call_node() {
            if call.receiver().is_none() {
                let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
                if name == "struct" {
                    struct_specs.push(parse_struct_call_with_methods("t.rb", src, 0, &call, no_resolve)?);
                }
            }
        }
        if let Some(module) = node.as_module_node() {
            modules.push(parse_module_node("t.rb", src, 0, &module, &no_resolve)?);
        }
    }
    let mut structs: BTreeMap<String, Vec<(String, Type)>> = BTreeMap::new();
    for (spec, _) in &struct_specs {
        structs.insert(spec.name.clone(), spec.fields.clone());
    }
    let units = vec![("t.rb".to_string(), src.to_string())];
    let struct_methods: Vec<(String, Vec<ParsedMethodDef>)> = struct_specs
        .iter()
        .map(|(spec, methods)| (spec.name.clone(), methods.clone()))
        .collect();
    let tagged_enums = BTreeMap::new();
    let newtypes = BTreeMap::new();
    let helpers = BTreeMap::new();
    let externs = BTreeMap::new();
    let embedded_files = BTreeMap::new();
    let extension = NoopExtension;
    let env = SharedBodyEnv::new(
        &structs,
        &tagged_enums,
        &newtypes,
        &helpers,
        &externs,
        &embedded_files,
        &extension,
    );
    let out = lower_modules_and_methods(&env, &units, &modules, &struct_methods, seeds)?;
    Ok(Fixture { out, structs })
}

fn rust_struct_defs(structs: &BTreeMap<String, Vec<(String, Type)>>) -> String {
    let mut out = String::new();
    for (name, fields) in structs {
        out.push_str("#[derive(Default, Clone, Debug)]\n");
        out.push_str(&format!("pub struct {name} {{\n"));
        for (fname, ty) in fields {
            out.push_str(&format!("    pub {fname}: {},\n", ty.rust_type()));
        }
        out.push_str("}\n");
    }
    out
}

fn emit_program(fixture: &Fixture) -> String {
    let mut program = rust_struct_defs(&fixture.structs);
    for spec in &fixture.out.struct_impls {
        program.push_str(&emit_struct_impl_rust(spec));
        program.push('\n');
    }
    for module in &fixture.out.modules {
        program.push_str(&emit_module_rust(module));
        program.push('\n');
    }
    program
}

fn run_rust(label: &str, program: &str) {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-msm-oracle-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let rs = dir.join("main.rs");
    let bin = dir.join("bin");
    fs::write(&rs, program).expect("write oracle program");
    let build = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&rs)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("invoke rustc");
    assert!(
        build.status.success(),
        "rustc failed for {label}:\n{}\n--- program ---\n{program}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    assert!(
        run.status.success(),
        "oracle run failed for {label}: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

fn err_codes(err: &CompileError) -> Vec<&str> {
    err.diagnostics.iter().filter_map(|d| d.code.as_deref()).collect()
}

#[test]
fn zero_arg_struct_methods_with_bare_and_self_fields() {
    let src = r#"struct :Inventory do
  field :name, :string
  field :items, [:i64]
  def empty?
    self.items.empty?
  end
  def loud_name
    name.upcase
  end
end
"#;
    let fixture = lower_fixture(src, &[]).expect("lower struct methods");
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn main() {
    let inv = Inventory { name: "hi".to_string(), items: vec![] };
    assert!(inv.empty_q());
    assert_eq!(inv.loud_name(), "HI");
}
"#);
    run_rust("zero-arg-struct", &program);
}

#[test]
fn mutating_struct_methods_and_borrowed_module_param() {
    let src = r#"struct :Inventory do
  field :items, [:i64]
  field :skipped, :i64
  def add(n)
    self.items << n
  end
  def skip!
    self.skipped += 1
  end
end

module InventoryOps
  extend self
  def bump(inv)
    inv.skip!
    inv.skipped
  end
  def collect
    inv = Inventory.new
    inv.add(1)
    inv.add(2)
    inv
  end
end
"#;
    let seed = InferredCallSite {
        key: MethodKey::Module("InventoryOps".to_string(), "bump".to_string()),
        arg_types: vec![Type::Struct("Inventory".to_string())],
        path: "t.rb".to_string(),
        line: 1,
    };
    let fixture = lower_fixture(src, &[seed]).expect("lower mutating methods");
    let bump_sig = fixture
        .out
        .module_sigs
        .get(&("InventoryOps".to_string(), "bump".to_string()))
        .expect("bump sig");
    assert!(bump_sig.mutated_params.contains("inv"));
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {
    a.checked_add(b).ok_or_else(|| "overflow".to_string())
}
fn main() {
    let mut inv = Inventory::default();
    assert_eq!(inventory_ops::bump(&inv).unwrap(), 1);
    assert_eq!(inv.skipped, 0);
    inv.skip_bang().unwrap();
    assert_eq!(inv.skipped, 1);
    let collected = inventory_ops::collect();
    assert_eq!(collected.items, vec![1, 2]);
}
"#);
    run_rust("mutating-struct", &program);
}

#[test]
fn multi_hop_module_inference_and_external_dispatch() {
    let src = r#"struct :Inventory do
  field :items, [:i64]
  def add(n)
    self.items << n
  end
end

module PortRails
  extend self
  # Analyze roots.
  def analyze(root)
    inv = Inventory.new
    parse_routes(inv, root)
  end
  def parse_routes(inv, text)
    inv = push_unique(inv, text.length)
    inv
  end
  def push_unique(inv, n)
    inv.add(n)
    inv
  end
  def self.version
    7
  end
  def flag
    true
  end
end

module Runner
  extend self
  def run(root)
    PortRails.analyze(root)
  end
end
"#;
    let seed = InferredCallSite {
        key: MethodKey::Module("Runner".to_string(), "run".to_string()),
        arg_types: vec![Type::string()],
        path: "t.rb".to_string(),
        line: 1,
    };
    let fixture = lower_fixture(src, &[seed]).expect("lower multi-hop modules");
    let port = fixture
        .out
        .modules
        .iter()
        .find(|m| m.name == "PortRails")
        .expect("PortRails module");
    let analyze = port.methods.iter().find(|m| m.name == "analyze").expect("analyze");
    assert_eq!(analyze.doc, vec!["Analyze roots.".to_string()]);
    let helpers = reflect_module_methods(&fixture.out.modules, &fixture.out.struct_impls);
    assert!(helpers.iter().any(|h| h.name == "PortRails.analyze"
        && h.params == vec!["root: string".to_string()]));
    assert!(helpers.iter().any(|h| h.name == "Runner.run"));
    let runner = fixture.out.modules.iter().find(|m| m.name == "Runner").unwrap();
    assert!(emit_module_rust(runner).contains("port_rails::analyze("));
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn main() {
    let inv = runner::run("abcd");
    assert_eq!(inv.items, vec![4]);
    assert_eq!(port_rails::version(), 7);
    assert!(port_rails::flag());
}
"#);
    run_rust("multi-hop", &program);
}

#[test]
fn explicit_sorbet_sig_fallibility_and_checked_arithmetic() {
    let src = r#"module Safe
  extend self
  sig { params(a: Integer, b: Integer).returns(Integer) }
  def add(a, b)
    a + b
  end
  def twice(x)
    add(x, x)
  end
end
"#;
    let seed = InferredCallSite {
        key: MethodKey::Module("Safe".to_string(), "twice".to_string()),
        arg_types: vec![Type::i64()],
        path: "t.rb".to_string(),
        line: 1,
    };
    let fixture = lower_fixture(src, &[seed]).expect("lower sorbet module");
    let add = fixture.out.module_sigs.get(&("Safe".to_string(), "add".to_string())).unwrap();
    assert!(add.fallible);
    let twice = fixture.out.module_sigs.get(&("Safe".to_string(), "twice".to_string())).unwrap();
    assert!(twice.fallible);
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {
    a.checked_add(b).ok_or_else(|| "overflow".to_string())
}
fn main() {
    assert_eq!(safe::add(2, 3).unwrap(), 5);
    assert_eq!(safe::twice(4).unwrap(), 8);
    assert!(safe::add(i64::MAX, 1).is_err());
}
"#);
    run_rust("sorbet-fallible", &program);
}

#[test]
fn conflicting_inference_is_rejected() {
    let src = r#"module Confused
  extend self
  def pick(v)
    v
  end
  def call_int
    pick(1)
  end
  def call_str
    pick("x")
  end
end
"#;
    let err = lower_fixture(src, &[]).expect_err("conflict expected");
    assert!(err_codes(&err).contains(&"E-TYPE-INFER-CONFLICT"), "{err}");
}

#[test]
fn uncalled_unannotated_method_is_rejected() {
    let src = r#"module Orphan
  extend self
  def lonely(x)
    x + 1
  end
end
"#;
    let err = lower_fixture(src, &[]).expect_err("infer error expected");
    assert!(err_codes(&err).contains(&"E-TYPE-INFER"), "{err}");
    assert!(err.to_string().contains("Orphan.lonely"));
}

#[test]
fn explicit_return_mismatch_is_rejected() {
    let src = r#"module Bad
  extend self
  #: () -> Integer
  def bad
    "hi"
  end
end
"#;
    let err = lower_fixture(src, &[]).expect_err("method sig error expected");
    assert!(err_codes(&err).contains(&"E-METHOD-SIG"), "{err}");
}

#[test]
fn wrong_call_arity_is_rejected() {
    let src = r#"module Arity
  extend self
  def one(x)
    x
  end
  def go
    one(1, 2)
  end
end
"#;
    let err = lower_fixture(src, &[]).expect_err("arity error expected");
    assert!(err_codes(&err).contains(&"E-METHOD-ARITY"), "{err}");
}

#[test]
fn unknown_module_method_suggests() {
    let src = r#"module PortRails
  extend self
  def analyze(root)
    root.length
  end
  def bogus
    PortRails.nope(1)
  end
end
"#;
    let err = lower_fixture(src, &[]).expect_err("unknown module fn expected");
    let rendered = err.to_string();
    assert!(rendered.contains("PortRails"), "{rendered}");
    assert!(rendered.contains("nope"), "{rendered}");
}

#[test]
fn inferred_local_binding_nil_return_empty_array_and_list_pop() {
    let src = r#"module Dogfood
  extend self

  #: (String) -> String
  def run(s)
    x = echo(s)
    opt = maybe_trim(x)
    items = collect_lines(x)
    items.pop
    opt || items.join(",")
  end

  def echo(s)
    s
  end

  def maybe_trim(s)
    return nil if s.empty?
    s.strip
  end

  def collect_lines(s)
    return [] if s.empty?
    out = []
    s.lines.each do |line|
      out << echo(line)
    end
    out
  end
end
"#;
    let fixture = lower_fixture(src, &[]).expect("lower dogfood idioms");
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn main() {
    assert_eq!(dogfood::run("  hi  "), "hi");
    assert_eq!(dogfood::run(""), "");
}
"#);
    run_rust("dogfood-idioms", &program);
}

#[test]
fn empty_array_infers_across_if_unless_else_and_concat_writes() {
    let src = r#"
module ListInfer
  extend self

  #: (bool, Array[String]) -> Array[String]
  def pick_if(flag, xs)
    out = flag ? xs : []
    out
  end

  #: (bool, Array[String]) -> Array[String]
  def pick_unless(skip, xs)
    out = unless skip
      xs
    else
      []
    end
    out
  end

  #: (Array[String]) -> Array[String]
  def gather_concat(parts)
    recs = []
    parts.each do |p|
      recs = recs.concat([p])
    end
    scanned = []
    all = scanned.concat(recs)
    all
  end
end
"#;
    let fixture = lower_fixture(src, &[]).expect("lower list infer");
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn main() {
    let xs = vec!["a".to_string(), "b".to_string()];
    assert_eq!(list_infer::pick_if(true, &xs), vec!["a", "b"]);
    assert!(list_infer::pick_if(false, &xs).is_empty());
    assert_eq!(list_infer::pick_unless(false, &xs), vec!["a", "b"]);
    assert!(list_infer::pick_unless(true, &xs).is_empty());
    assert_eq!(list_infer::gather_concat(&xs), vec!["a", "b"]);
}
"#);
    run_rust("empty-array-if-concat", &program);
}

#[test]
fn param_string_literal_not_mut_and_struct_field_if_clones_when_reused() {
    let src = r##"
struct :MountOpts do
  field :mount_at, :string
  field :label, :string
end

module MountHelper
  extend self

  #: (String, String) -> String
  def format_pair(app, trace_id)
    "app=#{app} WHERE trace_id = #{trace_id}"
  end

  #: (MountOpts) -> String
  def describe(opts)
    path = opts.mount_at.empty? ? "/traces" : opts.mount_at
    "#{path}:#{opts.label}"
  end

  #: (MountOpts) -> String
  def describe_unless(opts)
    path = unless opts.mount_at.empty?
      opts.mount_at
    else
      "/traces"
    end
    "#{path}:#{opts.label}"
  end
end
"##;
    let fixture = lower_fixture(src, &[]).expect("lower mount helper");
    let mut program = emit_program(&fixture);
    program.push_str(r#"
fn main() {
    assert_eq!(mount_helper::format_pair("demo", "abc"), "app=demo WHERE trace_id = abc");
    let a = MountOpts { mount_at: "".to_string(), label: "x".to_string() };
    let b = MountOpts { mount_at: "/v1".to_string(), label: "y".to_string() };
    assert_eq!(mount_helper::describe(&a), "/traces:x");
    assert_eq!(mount_helper::describe(&b), "/v1:y");
    assert_eq!(mount_helper::describe_unless(&a), "/traces:x");
    assert_eq!(mount_helper::describe_unless(&b), "/v1:y");
}
"#);
    run_rust("param-str-and-field-clone", &program);
}
