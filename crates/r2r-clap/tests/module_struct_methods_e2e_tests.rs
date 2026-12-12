use r2r_clap::{build_reflection, emit_crate, read, CliIr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn scratch_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-msm-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn shared_target_dir() -> PathBuf {
    std::env::temp_dir().join("r2r-clap-msm-target").join("emitted")
}

fn write_file(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, body).expect("write fixture");
    path
}

const SHARED_FRAGMENT: &str = r##"
fragment dsl: :shared do
  struct :ReadOutcome do
    field :accepted, :i64
    field :visited, :i64
    def ok?
      self.accepted >= self.visited
    end
    def skipped?
      self.accepted < self.visited
    end
  end

  struct :Inventory do
    field :items, [:string]
    field :skipped, :i64
    def record_skip
      self.skipped += 1
      self.skipped
    end
    def empty?
      self.items.empty?
    end
  end

  module PortShared
    extend self
    def normalize(seg)
      seg.strip.downcase
    end
    def classify(seg)
      normalize(seg).empty? ? 0 : 1
    end
    #: (String, Inventory) -> ReadOutcome
    def judge(root, inv)
      ReadOutcome.new(accepted: classify(root), visited: inv.items.length)
    end
  end

  module PortRails
    extend self
    #: (String) -> Inventory
    def analyze(root)
      inv = Inventory.new
      parse_routes(root, inv)
    end
    def parse_routes(root, inv)
      if PortShared.classify(root) > 0
        inv.items << PortShared.normalize(root)
      end
      inv
    end
  end
end
"##;

const MAIN_SPEC: &str = r##"
cli "ports", version: "0.1.0", about: "struct methods and modules" do
  use_dsl "shared.rbst"

  args :Root do
    arg :root, :string, help: "root path"
  end

  command :scan, args: :Root, about: "scan one root" do
    run do |root|
      inv = PortRails.analyze(root)
      outcome = PortShared.judge(root, inv)
      inv.record_skip if outcome.skipped?
      "ok=#{outcome.ok?} items=#{inv.items.length} skipped=#{inv.skipped}"
    end
  end

  law :skip_counter_starts_zero, forall: :Root, cases: 16 do |root|
    inv = PortRails.analyze(root)
    inv.skipped == 0
  end
end
"##;

fn read_multifile() -> (PathBuf, CliIr) {
    let root = scratch_dir("read");
    write_file(&root, "shared.rbst", SHARED_FRAGMENT);
    let main = write_file(&root, "cli.rbst", MAIN_SPEC);
    let ir = read(&main.display().to_string(), MAIN_SPEC).expect("read multifile CLI spec");
    (root, ir)
}

fn ir_has_module_fixture(ir: &CliIr) {
    assert_eq!(ir.modules.len(), 2, "two modules lowered");
    assert_eq!(ir.struct_impls.len(), 2, "two struct impls lowered");
    assert_eq!(ir.modules[0].name, "PortShared");
    assert_eq!(ir.modules[1].name, "PortRails");
    assert!(ir.struct_impls.iter().any(|s| s.struct_name == "Inventory"));
    assert!(ir.struct_impls.iter().any(|s| s.struct_name == "ReadOutcome"));
    assert!(ir.checked_ops.contains("add:i64"), "checked ops merged: {:?}", ir.checked_ops);

    let table = build_reflection(ir);
    let names: Vec<&str> = table.helpers.iter().map(|h| h.name.as_str()).collect();
    for expected in [
        "PortShared.normalize",
        "PortShared.classify",
        "PortShared.judge",
        "PortRails.analyze",
        "PortRails.parse_routes",
        "Inventory#record_skip",
        "Inventory#empty?",
        "ReadOutcome#ok?",
        "ReadOutcome#skipped?",
    ] {
        assert!(names.contains(&expected), "reflection missing {expected}: {names:?}");
    }
}

fn run_bin(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin.display()));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn multifile_modules_and_struct_methods_build_run_and_pass_laws() {
    let (root, ir) = read_multifile();
    ir_has_module_fixture(&ir);

    let crate_dir = scratch_dir("crate");
    let target_dir = shared_target_dir();
    let pinned = emit_crate(&ir, &crate_dir).expect("emit crate");
    assert!(pinned, "emitted crate must carry a pinned Cargo.lock for --locked");

    let build = Command::new("cargo")
        .args(["build", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo build");
    assert!(
        build.status.success(),
        "cargo build failed:\n{}\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let bin = target_dir.join("debug").join("ports");
    let (code, stdout, stderr) = run_bin(&bin, &["scan", "a/b"]);
    assert_eq!(code, 0, "scan failed: {stderr}");
    assert_eq!(stdout.trim(), "ok=true items=1 skipped=0");

    let test_out = Command::new("cargo")
        .args(["test", "--locked", "--target-dir"])
        .arg(&target_dir)
        .current_dir(&crate_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("spawn cargo test");
    assert!(
        test_out.status.success(),
        "cargo test failed:\n{}\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    let test_stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(
        test_stdout.contains("test laws::skip_counter_starts_zero ... ok"),
        "law did not run/pass:\n{test_stdout}"
    );

    let _ = std::fs::remove_dir_all(&crate_dir);
    let _ = std::fs::remove_dir_all(&root);
}

fn methods_program(ir: &CliIr) -> String {
    let mut out = String::new();
    for spec in &ir.structs {
        out.push_str(&r2r_core::type_defs::emit_struct_rust(spec));
        out.push('\n');
    }
    for spec in &ir.struct_impls {
        out.push_str(&r2r_core::type_defs::emit_struct_impl_rust(spec));
        out.push('\n');
    }
    for spec in &ir.modules {
        out.push_str(&r2r_core::type_defs::emit_module_rust(spec));
        out.push('\n');
    }
    out.push_str(
        "fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {\n    a.checked_add(b).ok_or_else(|| \"overflow\".to_string())\n}\n",
    );
    out.push_str(
        "fn main() {\n    let inv = port_rails::analyze(\"a/b\");\n    assert_eq!(inv.items.len(), 1);\n    assert_eq!(inv.skipped, 0);\n    assert!(inv.empty_q() == false);\n    let outcome = port_shared::judge(\"a/b\", &inv);\n    assert!(outcome.ok_q());\n    assert!(!outcome.skipped_q());\n    let mut bumped = inv;\n    bumped.record_skip().unwrap();\n    assert_eq!(bumped.skipped, 1);\n    assert_eq!(port_shared::classify(\"   \"), 0);\n    assert_eq!(port_shared::normalize(\" AB \"), \"ab\");\n}\n",
    );
    out
}

#[test]
fn emitted_methods_compile_under_rustc_dwarnings_and_execute() {
    let (_root_binding, ir) = read_multifile();
    let dir = scratch_dir("rustc");
    let rs = dir.join("main.rs");
    let bin = dir.join("bin");
    std::fs::write(&rs, methods_program(&ir)).expect("write rustc program");
    let build = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&rs)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("invoke rustc");
    assert!(
        build.status.success(),
        "rustc failed:\n{}\n--- program ---\n{}",
        String::from_utf8_lossy(&build.stderr),
        std::fs::read_to_string(&rs).unwrap_or_default()
    );
    let run = Command::new(&bin).output().expect("run rustc binary");
    assert!(
        run.status.success(),
        "rustc binary failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn base_cli(body: &str) -> String {
    format!(
        "cli \"neg\", version: \"0.1.0\" do\n{body}\n  command :hi do\n    run do\n      \"hi\"\n    end\n  end\nend\n"
    )
}

fn expect_code(src: &str, code: &str) {
    let err = read("neg.rbst", src).expect_err("expected refusal");
    assert!(
        err.diagnostics.iter().any(|d| d.code.as_deref() == Some(code)),
        "expected {code}, got {err}"
    );
}

#[test]
fn conflicting_inferred_module_params_are_rejected() {
    let src = base_cli(
        "  module Confused\n    extend self\n    def pick(v)\n      v\n    end\n    def call_int\n      pick(1)\n    end\n    def call_str\n      pick(\"x\")\n    end\n  end",
    );
    expect_code(&src, "E-TYPE-INFER-CONFLICT");
}

#[test]
fn uncalled_unannotated_module_function_is_rejected() {
    let src = base_cli(
        "  module Orphan\n    extend self\n    def lonely(x)\n      x + 1\n    end\n  end",
    );
    expect_code(&src, "E-TYPE-INFER");
}

#[test]
fn explicit_module_signature_mismatch_is_rejected() {
    let src = base_cli(
        "  module Bad\n    extend self\n    #: () -> Integer\n    def bad\n      \"hi\"\n    end\n  end",
    );
    expect_code(&src, "E-METHOD-SIG");
}

#[test]
fn module_and_struct_name_collision_is_rejected() {
    let src = base_cli(
        "  module Foo\n    extend self\n    def hi\n      \"hi\"\n    end\n  end\n  struct :Foo do\n    field :x, :i64\n  end",
    );
    expect_code(&src, "E-TYPEDEF");
}
