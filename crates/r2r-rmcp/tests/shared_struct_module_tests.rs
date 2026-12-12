use r2r_core::type_defs::{emit_module_rust, emit_struct_impl_rust, emit_struct_rust};
use r2r_core::CompileError;
use r2r_rmcp::{compile, emit_files, McpIr};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const SHARED: &str = r#"fragment dsl: :shared do
  struct :ReadOutcome do
    field :code, :i64
    def ok?
      self.code == 0
    end
  end

  struct :Counter do
    field :filled, :bool
    def bump
      self.filled = true
    end
  end

  module SharedCalc
    extend self
    #: (i64) -> bool
    def positive?(x)
      not_negative(x)
    end
    def not_negative(x)
      x >= 0
    end
  end
end
"#;

const MAIN: &str = r#"mcp "calc" do
  use_dsl "shared.rb"
  params :CheckIn do
    field :n, :i64
  end
  tool :check, params: :CheckIn, returns: :bool, description: "Sign check" do
    body do |n|
      SharedCalc.positive?(n)
    end
  end
  transport :stdio
end
"#;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_rmcp_shared_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile_project(tag: &str, shared: &str, main_src: &str) -> Result<McpIr, CompileError> {
    let dir = temp_dir(tag);
    fs::write(dir.join("shared.rb"), shared).expect("write shared fragment");
    let main_path = dir.join("server.rbst");
    fs::write(&main_path, main_src).expect("write main spec");
    compile(&main_path.to_string_lossy(), main_src)
}

fn err_codes(err: &CompileError) -> Vec<&str> {
    err.diagnostics
        .iter()
        .filter_map(|d| d.code.as_deref())
        .collect()
}

fn run_rust(tag: &str, program: &str) {
    let dir = temp_dir(tag);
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
        "rustc rejected emitted struct/module code:\n{}\n--- program ---\n{program}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin).output().expect("run oracle binary");
    assert!(
        run.status.success(),
        "oracle run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

fn emit_items(ir: &McpIr) -> String {
    let mut program = String::new();
    for spec in &ir.structs {
        program.push_str(&emit_struct_rust(spec));
        program.push('\n');
    }
    program.push('\n');
    for spec in &ir.struct_impls {
        program.push_str(&emit_struct_impl_rust(spec));
        program.push('\n');
    }
    for module in &ir.modules {
        program.push_str(&emit_module_rust(module));
        program.push('\n');
    }
    program
}

fn emit_program(ir: &McpIr) -> String {
    let mut program = emit_items(ir);
    program.push_str(
        r#"fn main() {
    assert!(ReadOutcome { code: 0 }.ok_q());
    assert!(!ReadOutcome { code: 9 }.ok_q());
    let mut counter = Counter::default();
    assert!(!counter.filled);
    counter.bump();
    assert!(counter.filled);
    assert!(shared_calc::positive_q(7));
    assert!(!shared_calc::positive_q(-4));
}
"#,
    );
    program
}

#[test]
fn shared_structs_and_modules_compile_and_run() {
    let ir = compile_project("positive", SHARED, MAIN).expect("shared fragment compiles");
    assert_eq!(
        ir.structs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        vec!["ReadOutcome", "Counter"]
    );
    assert_eq!(
        ir.modules.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
        vec!["SharedCalc"]
    );
    let impl_names: Vec<&str> = ir
        .struct_impls
        .iter()
        .map(|s| s.struct_name.as_str())
        .collect();
    assert_eq!(impl_names, vec!["ReadOutcome", "Counter"]);
    run_rust("positive_oracle", &emit_program(&ir));
}

#[test]
fn emitted_types_include_struct_module_and_impls() {
    let ir = compile_project("emit", SHARED, MAIN).expect("shared fragment compiles");
    let files = emit_files(&ir);
    let types = files.get("src/types.rs").expect("types.rs emitted");
    assert!(types.contains("pub struct ReadOutcome"), "{types}");
    assert!(types.contains("pub struct Counter"), "{types}");
    let main = files.get("src/main.rs").expect("main.rs emitted");
    assert!(main.contains("use types::*;"), "{main}");
    assert!(main.contains("impl Counter"), "{main}");
    assert!(main.contains("pub(crate) mod shared_calc"), "{main}");
    assert!(main.contains("fn positive_q"), "{main}");
}

#[test]
fn reflection_covers_structs_and_module_methods() {
    let ir = compile_project("reflect", SHARED, MAIN).expect("shared fragment compiles");
    let table = r2r_rmcp::build_reflection(&ir);
    let struct_kinds: Vec<&str> = table
        .types
        .iter()
        .filter(|t| t.kind == "struct")
        .map(|t| t.name.as_str())
        .collect();
    assert!(struct_kinds.contains(&"ReadOutcome"), "{struct_kinds:?}");
    assert!(struct_kinds.contains(&"Counter"), "{struct_kinds:?}");
    let helper_names: Vec<&str> = table.helpers.iter().map(|h| h.name.as_str()).collect();
    assert!(helper_names.contains(&"SharedCalc.positive?"), "{helper_names:?}");
    assert!(helper_names.contains(&"SharedCalc.not_negative"), "{helper_names:?}");
    assert!(helper_names.contains(&"ReadOutcome#ok?"), "{helper_names:?}");
    assert!(helper_names.contains(&"Counter#bump"), "{helper_names:?}");
}

#[test]
fn conflicting_module_inference_is_rejected() {
    let shared = r#"fragment dsl: :shared do
  module Confused
    extend self
    def pick(v)
      v
    end
    #: () -> i64
    def use_int
      pick(1)
    end
    #: () -> string
    def use_str
      pick("x")
    end
  end
end
"#;
    let main_src = "mcp \"conflict\" do\n  use_dsl \"shared.rb\"\n  transport :stdio\nend\n";
    let err = compile_project("conflict", shared, main_src).expect_err("conflict expected");
    assert!(
        err_codes(&err).contains(&"E-TYPE-INFER-CONFLICT"),
        "{err}"
    );
}

#[test]
fn disallowed_decl_in_shared_fragment_is_rejected() {
    let shared = r#"fragment dsl: :shared do
  tool :bad do
  end
end
"#;
    let main_src = "mcp \"bads\" do\n  use_dsl \"shared.rb\"\n  transport :stdio\nend\n";
    let err = compile_project("bads", shared, main_src).expect_err("shared decl refused");
    assert!(
        err_codes(&err).contains(&"E-RMCP-SHARED-FRAGMENT"),
        "{err}"
    );
}

#[test]
fn module_sibling_method_shadows_ext_stmt_name() {
    let shared = r##"fragment dsl: :shared do
  module Writer
    extend self
    #: (String, String, String) -> String
    def write_file(root, rel, body)
      "#{root}/#{rel}:#{body}"
    end
    #: (String) -> String
    def run(root)
      write_file(root, "a.txt", "ok")
      write_file(root, "b.txt", "done")
    end
  end
end
"##;
    let main_src = r#"mcp "shadow" do
  use_dsl "shared.rb"
  params :In do
    field :root, :string
  end
  tool :go, params: :In, returns: :string, description: "Run" do
    body do |root|
      Writer.run(root)
    end
  end
  transport :stdio
end
"#;
    let ir = compile_project("shadow", shared, main_src).expect("module write_file shadows ext stmt");
    let mut program = emit_items(&ir);
    program.push_str(
        r#"fn main() {
    assert_eq!(writer::run("/tmp"), "/tmp/b.txt:done");
}
"#,
    );
    run_rust("shadow", &program);
}

#[test]
fn emitted_struct_only_and_module_checked_ops_oracle() {
    let shared = r##"fragment dsl: :shared do
  struct :SpanCount do
    field :n, :i64
    def next_n
      self.n + 1
    end
  end

  module SpanFmt
    extend self
    #: (String, i64) -> String
    def tag(label, n)
      s = SpanCount.new(n: n)
      "#{Json.str(label)}:#{s.next_n}"
    end
  end
end
"##;
    let main_src = r#"mcp "spanfmt" do
  use_dsl "shared.rb"
  tool :ping, returns: :string, description: "Ping" do
    body do
      SpanFmt.tag("ok", 41)
    end
  end
  transport :stdio
end
"#;
    let ir = compile_project("struct_only_oracle", shared, main_src)
        .expect("struct-only shared fragment compiles");
    let files = emit_files(&ir);
    let types = files.get("src/types.rs").expect("types.rs emitted");
    assert!(types.contains("pub struct SpanCount"), "{types}");
    let main = files.get("src/main.rs").expect("main.rs emitted");
    assert!(main.contains("use types::*;"), "{main}");
    assert!(main.contains("fn checked_add_i64"), "{main}");
    assert!(main.contains("fn r2r_json_str"), "{main}");
    assert!(main.contains("pub(crate) mod span_fmt"), "{main}");

    let mut oracle = String::from("mod types {\n");
    for spec in &ir.structs {
        oracle.push_str(&emit_struct_rust(spec));
        oracle.push('\n');
    }
    oracle.push_str("}\nuse types::*;\n\n");
    r2r_rmcp::emit::handlers::emit_helpers_and_bindings(&mut oracle, &ir);
    oracle.push_str(&r2r_rmcp::emit::modules::emit_all(&ir));
    oracle.push_str(
        r#"fn main() {
    assert_eq!(span_fmt::tag("ok", 41).unwrap(), "\"ok\":42");
}
"#,
    );
    run_rust("struct_only_checked_json", &oracle);
}
