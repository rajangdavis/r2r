use r2r_clap::{read, ClapDomain};
use r2r_core::{BuildManifest, CompilePolicy, DomainRegistry, Effect, InvariantSuite, ResourceBudget};
use std::process::Command;

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

const FULL_LANG2_SPEC: &str = r##"
cli "netctl", version: "0.1.0", about: "Lang-2 CLI pilot" do
  budget max_binary_kb: 4096, max_rss_mb: 16, max_p99_ms: 5

  enum :Msg do
    variant :Quit
    variant :Tick, :i64
    variant :Resize, w: :i64, h: :i64
  end

  newtype :Port, :i64, min: 1, max: 65535

  args :PortArgs do
    arg :port, :i64, min: 0, max: 70000
  end

  helper :describe_msg, args: %i[Msg], returns: :string, effects: %i[pure] do |m|
    case m
    in Msg::Quit
      "quit"
    in Msg::Tick(n)
      "tick:#{n}"
    in Msg::Resize(w:, h:)
      "resize:#{w}x#{h}"
    end
  end

  helper :format_port, args: %i[i64], returns: :string, effects: %i[fallible] do |raw|
    p = Port.new(raw).try!
    "port=#{p.get}"
  end

  command :demo, effects: %i[pure] do
    run do
      a = describe_msg(Msg::Quit)
      b = describe_msg(Msg::Tick(7))
      c = describe_msg(Msg::Resize(w: 80, h: 24))
      "#{a}|#{b}|#{c}"
    end
  end

  command :check_port, args: :PortArgs, effects: %i[fallible] do
    run do |port|
      format_port(port)
    end
  end
end
"##;

#[test]
fn lang2_spec_compiles_reflects_manifests_and_niche_packs_port() {
    let reg = clap_registry();
    let policy = CompilePolicy::default();
    let suite = InvariantSuite::default_universal();
    assert!(suite.pass_names().contains(&"effect_policy"));

    let ir = read("netctl.rbst", FULL_LANG2_SPEC).expect("read Lang-2 cli spec");
    assert_eq!(ir.tagged_enums.len(), 1);
    assert_eq!(ir.newtypes.len(), 1);
    let expected_budget = ResourceBudget {
        max_binary_kb: Some(4096),
        max_rss_mb: Some(16),
        max_p99_ms: Some(5),
        ..Default::default()
    };
    assert_eq!(ir.resource_budget, Some(expected_budget.clone()));

    // CliIr JSON round-trip preserves Lang-2 fields.
    let json = serde_json::to_string(&ir).expect("serialize CliIr");
    let roundtrip: r2r_clap::CliIr = serde_json::from_str(&json).expect("deserialize CliIr");
    assert_eq!(roundtrip, ir);

    let unit = reg
        .emit_unit("netctl.rbst", FULL_LANG2_SPEC, &policy, &suite)
        .expect("emit_unit through all universal passes");
    let refl = &unit.reflection;

    let msg_ty = refl.types.iter().find(|t| t.name == "Msg").expect("Msg reflected");
    assert_eq!(msg_ty.kind, "enum");
    assert_eq!(msg_ty.fields.len(), 3);

    let port_ty = refl.types.iter().find(|t| t.name == "Port").expect("Port reflected");
    assert_eq!(port_ty.kind, "newtype");
    assert_eq!(port_ty.fields[0].rust_type, "std::num::NonZeroI64");
    assert_eq!(port_ty.fields[0].constraints.min.as_deref(), Some("1"));
    assert_eq!(port_ty.fields[0].constraints.max.as_deref(), Some("65535"));

    let h_desc = refl.helpers.iter().find(|h| h.name == "describe_msg").unwrap();
    assert_eq!(h_desc.declared_effects, Some(vec![Effect::Pure]));
    let ep_demo = refl.entrypoints.iter().find(|e| e.name == "demo").unwrap();
    assert_eq!(ep_demo.declared_effects, Some(vec![Effect::Pure]));
    assert_eq!(refl.resource_budget, Some(expected_budget.clone()));

    let manifest = BuildManifest::from_unit(&unit, &policy, &suite.pass_names());
    assert_eq!(manifest.resource_budget, Some(expected_budget));

    let main_rs = unit.files.get("src/main.rs").expect("src/main.rs emitted");
    assert!(main_rs.contains("pub enum Msg {"));
    assert!(main_rs.contains("pub struct Port(std::num::NonZeroI64);"));

    // Extract emitted Lang-2 type defs + helper fns from src/main.rs and verify with rustc -D warnings.
    let start = main_rs.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub enum Msg").expect("Msg block");
    let stop = main_rs.find("#[derive(Args").expect("args struct boundary");
    let emitted_slice = &main_rs[start..stop];

    let tmp = std::env::temp_dir().join(format!("r2r_clap_lang2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tmp dir");
    let lib_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted_slice}\npub fn exercise() -> String {{\n    assert_eq!(std::mem::size_of::<Option<Port>>(), 8);\n    let a = helper_describe_msg(&Msg::Resize {{ w: 80, h: 24 }});\n    let b = helper_format_port(443).unwrap();\n    format!(\"{{a}}|{{b}}\")\n}}\n#[test]\nfn niche_and_runtime_work() {{\n    assert_eq!(std::mem::size_of::<Option<Port>>(), 8);\n    assert_eq!(exercise(), \"resize:80x24|port=443\");\n    assert!(Port::new(0).is_err());\n    assert!(Port::new(65536).is_err());\n    assert_eq!(helper_describe_msg(&Msg::Quit), \"quit\");\n    assert_eq!(helper_describe_msg(&Msg::Tick(9)), \"tick:9\");\n}}\n"
    );
    let rs_path = tmp.join("lang2_check.rs");
    std::fs::write(&rs_path, &lib_src).expect("write rs_path");

    let lib_out = tmp.join("liblang2_check.rlib");
    let st_lib = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings", "-o"])
        .arg(&lib_out)
        .arg(&rs_path)
        .output()
        .expect("run rustc --crate-type lib");
    assert!(
        st_lib.status.success(),
        "rustc lib failed:\n{}",
        String::from_utf8_lossy(&st_lib.stderr)
    );

    let test_bin = tmp.join("lang2_check_test");
    let st_test = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&test_bin)
        .arg(&rs_path)
        .output()
        .expect("run rustc --test");
    assert!(
        st_test.status.success(),
        "rustc --test failed:\n{}",
        String::from_utf8_lossy(&st_test.stderr)
    );
    let run_out = Command::new(&test_bin).output().expect("execute test_bin");
    assert!(
        run_out.status.success(),
        "test_bin failed:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn refuses_pure_command_calling_extern_net_rust_fn() {
    let src = r#"
cli "impure", version: "0.1.0" do
  rust_item "fn fetch_url(u: &str) -> String { u.to_string() }"
  rust_fn :fetch_url, args: %i[string], returns: :string, effects: %i[net]

  command :fetch, effects: %i[pure] do
    run do
      fetch_url("https://example.test")
    end
  end
end
"#;
    let reg = clap_registry();
    let err = reg
        .check_unit("impure.rbst", src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("EffectPolicyPass must refuse pure command calling net/extern rust_fn");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err.diagnostics[0].message.contains("extern"));
    assert!(err.diagnostics[0].message.contains("net"));
}

#[test]
fn refuses_pure_conflict_on_helper_and_command() {
    let src = r#"
cli "conflict", version: "0.1.0" do
  helper :greet, args: %i[string], returns: :string, effects: %i[pure io] do |s|
    s
  end
  command :hi, effects: %i[pure net] do
    run do
      greet("hi")
    end
  end
end
"#;
    let reg = clap_registry();
    let err = reg
        .check_unit("conflict.rbst", src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("EffectPolicyPass must refuse pure + side-effect conflict");
    assert!(err.diagnostics.len() >= 2);
    assert!(err.diagnostics.iter().all(|d| d.code.as_deref() == Some("E-EFFECT-PURE-CONFLICT")));
}

#[test]
fn refuses_unknown_effect_name() {
    let src = r#"
cli "badeff", version: "0.1.0" do
  command :hi, effects: %i[teleport] do
    run do
      "hi"
    end
  end
end
"#;
    let err = read("badeff.rbst", src).expect_err("unknown effect must be refused");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT"));
    assert!(err.diagnostics[0].message.contains("teleport"));
}

#[test]
fn refuses_duplicate_enum_newtype_and_budget() {
    let dup_enum = r#"
cli "de", version: "0.1.0" do
  enum :Msg do
    variant :A
  end
  enum :Msg do
    variant :B
  end
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let err = read("de.rbst", dup_enum).expect_err("duplicate enum must be refused");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"));
    assert!(err.diagnostics[0].message.contains("duplicate enum"));

    let dup_nt = r#"
cli "dn", version: "0.1.0" do
  newtype :Port, :i64, min: 1
  newtype :Port, :i64, min: 1
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let err = read("dn.rbst", dup_nt).expect_err("duplicate newtype must be refused");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"));
    assert!(err.diagnostics[0].message.contains("duplicate newtype"));

    let dup_budget = r#"
cli "db", version: "0.1.0" do
  budget max_binary_kb: 2048
  resource_budget max_rss_mb: 32
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let err = read("db.rbst", dup_budget).expect_err("duplicate budget must be refused");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-BUDGET"));
    assert!(err.diagnostics[0].message.contains("duplicate"));
}
