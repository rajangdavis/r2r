use r2r_core::{Domain, DomainRegistry, Profiler};
use r2r_ratatui::ir::Backend;
use r2r_ratatui::{compile, emit_files, RatatuiDomain, TuiIr};
use std::path::PathBuf;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn read_example(name: &str) -> (String, String) {
    let path = fixtures_root()
        .join("ratatui_dsl")
        .join("examples")
        .join(name);
    let src = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    (path.display().to_string(), src)
}

#[test]
fn compiles_reflects_and_emits_counter_example() {
    let (path, src) = read_example("counter.rbst");
    let ir = compile(&path, &src).expect("counter.rbst compiles");
    assert_eq!(ir.name, "counter");
    assert_eq!(ir.backend, Backend::Buffer);
    assert_eq!(ir.tick_ms, 500);
    assert_eq!(ir.root_view, "Main");
    assert_eq!(ir.actions.len(), 6);
    assert_eq!(ir.keys.len(), 5);
    assert_eq!(ir.scopes.len(), 1);
    assert!(ir.scopes[0].modal);
    assert_eq!(ir.laws.len(), 5);

    // Serde round-trip
    let json = serde_json::to_string(&ir).expect("serialize TuiIr");
    let roundtrip: TuiIr = serde_json::from_str(&json).expect("deserialize TuiIr");
    assert_eq!(roundtrip, ir);

    // Domain compile_emit + Profiler phases
    let domain = RatatuiDomain;
    let mut profiler = Profiler::new(&path, src.len());
    let (refl, files) = domain
        .compile_emit(&path, &src, &mut profiler)
        .expect("compile_emit counter.rbst");

    assert_eq!(refl.compiler, "r2r-ratatui");
    assert_eq!(refl.domain, "terminal");
    assert_eq!(refl.root_keyword, "tui");
    assert_eq!(refl.unit_name, "counter");
    assert!(refl.schema_fp.starts_with("r2r1:"));
    assert_eq!(refl.laws.len(), 5);

    let report = profiler.finish("r2r-ratatui", files.len(), 0);
    let phase_names: Vec<&str> = report.phases.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        phase_names,
        vec!["parse_and_read", "analyze", "reflect", "emit_code"]
    );

    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains("ratatui-core"));
    assert!(cargo.contains("ratatui-widgets"));
    assert!(!cargo.contains("crossterm"));

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(lib_rs.contains("Clear.render("));
    assert!(lib_rs.contains("pub fn dispatch_key"));
    assert!(lib_rs.contains("mod laws"));
    assert!(!lib_rs.contains("KITTY_ENHANCED"));

    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("use counter::run_from;"));
}

#[test]
fn compiles_reflects_and_emits_live_demo_example() {
    let (path, src) = read_example("live_demo.rbst");
    let ir = compile(&path, &src).expect("live_demo.rbst compiles");
    assert_eq!(ir.name, "live_demo");
    assert_eq!(ir.backend, Backend::Crossterm);
    assert_eq!(ir.tick_ms, 200);
    assert_eq!(ir.actions.len(), 3);
    assert_eq!(ir.laws.len(), 2);

    let files = emit_files(&ir);
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains("crossterm = "));
    assert!(cargo.contains("ratatui-crossterm = "));

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(lib_rs.contains("KITTY_ENHANCED"));
    assert!(lib_rs.contains("struct TerminalGuard;"));
    assert!(lib_rs.contains("pub fn crossterm_key_name"));
    assert!(lib_rs.contains("fn run_terminal"));
    assert!(lib_rs.contains("\"space\" | \" \""));
}

#[test]
fn compiles_reflects_and_emits_runs_demo_example() {
    let (path, src) = read_example("runs_demo.rbst");
    let ir = compile(&path, &src).expect("runs_demo.rbst compiles");
    assert_eq!(ir.name, "runs_demo");
    assert_eq!(ir.models.len(), 1);
    assert_eq!(ir.models[0].name, "Run");
    assert_eq!(ir.models[0].key, "id");
    assert_eq!(ir.views.len(), 2);
    assert_eq!(ir.root_view, "Main");
    assert_eq!(ir.scopes.len(), 3);
    assert_eq!(ir.laws.len(), 5);
    assert_eq!(ir.laws[4].forall.as_deref(), Some("Run"));
    assert_eq!(ir.laws[4].cases, 16);

    let files = emit_files(&ir);
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains("[dev-dependencies]"));
    assert!(cargo.contains("proptest = "));

    let lib_rs = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(lib_rs.contains("pub struct Run"));
    assert!(lib_rs.contains("impl HasKey for Run"));
    assert!(lib_rs.contains("pub struct HeaderProps"));
    assert!(lib_rs.contains("Tabs::new("));
    assert!(lib_rs.contains("Table::new("));
    assert!(lib_rs.contains("List::new("));
    assert!(lib_rs.contains("RATATUI_DSL_SEED"));
    assert!(lib_rs.contains("fn add_run_increases_count()"));
}

#[test]
fn compiles_and_emits_r2r_new_tui_starter_template() {
    let starter = r#"# frozen_string_literal: true

tui "demo_tui", backend: :buffer do
  state do
    field :count, :i64, default: 0
  end

  action :inc do
    @count = @count + 1
  end

  action :quit do
    quit!
  end

  key "+", :inc
  key "q", :quit, always: true

  view :Main do
    vstack do
      text "Count: #{@count}", len: 1
    end
  end
end
"#;
    let domain = RatatuiDomain;
    domain.check("demo_tui.rbst", starter).expect("starter checks");
    let files = domain.emit("demo_tui.rbst", starter).expect("starter emits");
    assert_eq!(files.len(), 3);
    assert!(files["src/lib.rs"].contains("pub fn inc(&mut self)"));
    assert!(files["src/lib.rs"].contains("self.__quit = true;"));
    assert!(files["src/main.rs"].contains("use demo_tui::run_from;"));
}

#[test]
fn refuses_unknown_action_in_keybind() {
    let src = r#"
tui "bad_key" do
  action :quit do
    quit!
  end
  key "x", :missing_act
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile("bad_key.rbst", src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-KEY"));
    assert!(err.diagnostics[0].message.contains("unknown action"));
}

#[test]
fn refuses_duplicate_state_field() {
    let src = r#"
tui "dup_state" do
  state do
    field :count, :i64, default: 0
    field :count, :i64, default: 1
  end
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile("dup_state.rbst", src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-STATE"));
    assert!(err.diagnostics[0].message.contains("duplicate state slot"));
}

#[test]
fn refuses_unknown_root_keyword() {
    let src = r#"
cli "wrong_root" do
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile("wrong_root.rbst", src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-ROOT"));
}

#[test]
fn refuses_action_cycle_and_invalid_view_and_use_bindings() {
    let cycle_src = r#"
tui "cycle" do
  action :a do
    b
  end
  action :b do
    a
  end
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile("cycle.rbst", cycle_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-CYCLE"));

    let multi_constraint_src = r#"
tui "mc" do
  view :Main do
    vstack do
      text "hi", len: 1, fill: 1
    end
  end
end
"#;
    let err = compile("mc.rbst", multi_constraint_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-VIEW"));

    let bindings_src = r#"
tui "bind" do
  use_bindings :jiff
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile("bind.rbst", bindings_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));
}

#[test]
fn policy_settings_and_schema_fp_sensitivity_and_registry_dispatch() {
    let base_src = |extra: &str| {
        format!(
            r#"
tui "policy_demo" do
  {extra}
  state do
    field :count, :i64, default: 0
  end
  view :Main do
    text "Count: #{{@count}}"
  end
end
"#
        )
    };

    let mut reg = DomainRegistry::new();
    reg.register(Box::new(RatatuiDomain))
        .expect("register RatatuiDomain");
    let domain = reg.get_by_root("tui").expect("lookup tui domain");
    assert_eq!(domain.name(), "r2r-ratatui");
    assert_eq!(domain.domain(), "terminal");
    assert_eq!(
        DomainRegistry::detect_root(&base_src(""))
            .unwrap()
            .as_deref(),
        Some("tui")
    );

    let check_table = |extra: &str| {
        let src = base_src(extra);
        let mut prof = Profiler::new("policy_demo.rbst", src.len());
        domain
            .compile_check("policy_demo.rbst", &src, &mut prof)
            .expect("compile_check")
    };

    let t_plain = check_table("");
    let t_pure = check_table("set :rust, :none");
    let t_fips = check_table("set :fips, :strict");
    let t_pqc = check_table("set :pqc, :strict");
    let t_all = check_table("set :rust, :none\n  set :fips, :strict\n  set :pqc, :strict");

    assert!(!t_plain.pure_dsl && !t_plain.fips_strict && !t_plain.pqc_strict);
    assert!(t_pure.pure_dsl && !t_pure.fips_strict && !t_pure.pqc_strict);
    assert!(!t_fips.pure_dsl && t_fips.fips_strict && !t_fips.pqc_strict);
    assert!(!t_pqc.pure_dsl && !t_pqc.fips_strict && t_pqc.pqc_strict);
    assert!(t_all.pure_dsl && t_all.fips_strict && t_all.pqc_strict);

    assert_ne!(t_plain.schema_fp, t_pure.schema_fp);
    assert_ne!(t_plain.schema_fp, t_fips.schema_fp);
    assert_ne!(t_plain.schema_fp, t_pqc.schema_fp);
    assert_ne!(t_fips.schema_fp, t_pqc.schema_fp);
    assert_ne!(t_all.schema_fp, t_pqc.schema_fp);
}

#[test]
fn fragment_traversal_glob_and_symlink_escape_refused() {
    let base = std::env::temp_dir().join(format!(
        "r2r_ratatui_audit_frag_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let app_dir = base.join("app");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");
    let outside = base.join("outside.rbst");
    std::fs::write(
        &outside,
        "fragment dsl: :tui do\n  view :Main do\n    text \"hi\"\n  end\nend\n",
    )
    .expect("write outside");

    let app_path = app_dir.join("app.rbst");
    let app_str = app_path.to_string_lossy().into_owned();
    for bad_rel in ["../outside", "/etc/passwd", "views*/*"] {
        let src = format!(
            "tui \"sec\" do\n  require_relative \"{bad_rel}\"\n  view :Main do\n    text \"ok\"\n  end\nend\n"
        );
        let err = compile(&app_str, &src).expect_err(&format!("expected refusal for {bad_rel}"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-FRAGMENT"));
    }

    #[cfg(unix)]
    {
        let link = app_dir.join("leak.rbst");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink fragment");
        let src = "tui \"sec\" do\n  require_relative \"leak\"\n  view :Main do\n    text \"ok\"\n  end\nend\n";
        let err = compile(&app_str, src).expect_err("symlink escape must fail");
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-FRAGMENT"));
        assert!(err.to_string().contains("symlink"), "err={err}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn binding_crate_name_validation_symlink_escape_and_dep_dedup() {
    let base = std::env::temp_dir().join(format!(
        "r2r_ratatui_audit_bind_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let app_dir = base.join("app");
    let bind_dir = app_dir.join("bindings");
    std::fs::create_dir_all(&bind_dir).expect("mkdir bindings");
    let app_path = app_dir.join("app.rbst");
    let app_str = app_path.to_string_lossy().into_owned();

    // 1. Invalid crate name (TOML injection attempt) refused
    std::fs::write(
        bind_dir.join("bad_crate.rb"),
        "module BadCrate\n  extend T::Sig\n  extend R2rCore::BindingDsl\n  crate \"foo\n[patch]\", \"1.0\"\n  rust \"1i64\"\n  sig { returns(I64) }\n  def self.one = 1\nend\n",
    )
    .expect("write bad_crate.rb");
    let bad_src = "tui \"sec\" do\n  use_bindings :bad_crate\n  view :Main do\n    text \"ok\"\n  end\nend\n";
    let err = compile(&app_str, bad_src).expect_err("invalid crate name must fail");
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));

    // 2. Duplicate identical crate across two bindings deduplicates cleanly in standalone Cargo.toml
    std::fs::write(
        bind_dir.join("alpha.rb"),
        "module Alpha\n  extend T::Sig\n  extend R2rCore::BindingDsl\n  crate \"itoa\", \"1.0\"\n  rust \"1i64\"\n  sig { returns(I64) }\n  def self.one = 1\nend\n",
    )
    .expect("write alpha.rb");
    std::fs::write(
        bind_dir.join("beta.rb"),
        "module Beta\n  extend T::Sig\n  extend R2rCore::BindingDsl\n  crate \"itoa\", \"1.0\"\n  rust \"2i64\"\n  sig { returns(I64) }\n  def self.two = 2\nend\n",
    )
    .expect("write beta.rb");
    let dedup_src = "tui \"dedup\" do\n  use_bindings :alpha\n  use_bindings :beta\n  view :Main do\n    text \"#{Alpha.one + Beta.two}\"\n  end\nend\n";
    let ir = compile(&app_str, dedup_src).expect("compile dedup bindings");
    let cargo = r2r_ratatui::emit::cargo_toml(&ir);
    assert_eq!(cargo.matches("itoa = ").count(), 1, "duplicate itoa in Cargo.toml:\n{cargo}");

    // 3. Symlink escape in bindings/<name>.rb and rust_file refused
    #[cfg(unix)]
    {
        let out_rs = base.join("outside.rs");
        std::fs::write(&out_rs, "pub fn one() -> i64 { 1 }\n").expect("write outside.rs");
        std::os::unix::fs::symlink(&out_rs, bind_dir.join("leak.rs")).expect("symlink rs");
        std::fs::write(
            bind_dir.join("leak_rs.rb"),
            "module LeakRs\n  extend T::Sig\n  extend R2rCore::BindingDsl\n  rust_file \"leak.rs\", as: :leak_rt\n  rust \"leak_rt::one()\"\n  sig { returns(I64) }\n  def self.one = 1\nend\n",
        )
        .expect("write leak_rs.rb");
        let src_rs = "tui \"sec\" do\n  use_bindings :leak_rs\n  view :Main do\n    text \"ok\"\n  end\nend\n";
        let err_rs = compile(&app_str, src_rs).expect_err("rust_file symlink escape must fail");
        assert_eq!(err_rs.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));
        assert!(err_rs.to_string().contains("symlink"), "err={err_rs}");

        let out_rb = base.join("outside_bind.rb");
        std::fs::write(
            &out_rb,
            "module OutsideBind\n  extend T::Sig\n  extend R2rCore::BindingDsl\n  rust \"1i64\"\n  sig { returns(I64) }\n  def self.one = 1\nend\n",
        )
        .expect("write outside_bind.rb");
        std::os::unix::fs::symlink(&out_rb, bind_dir.join("sym.rb")).expect("symlink rb");
        let src_rb = "tui \"sec\" do\n  use_bindings :sym\n  view :Main do\n    text \"ok\"\n  end\nend\n";
        let err_rb = compile(&app_str, src_rb).expect_err("binding symlink escape must fail");
        assert_eq!(err_rb.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));
        assert!(err_rb.to_string().contains("symlink"), "err={err_rb}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn connected_i32_required_and_optional_lowers_to_i32() {
    let mut ops = std::collections::BTreeMap::new();
    ops.insert(
        "query".to_string(),
        r2r_ratatui::ConnectedOp {
            name: "query".to_string(),
            operation: "query".to_string(),
            params: vec![
                r2r_ratatui::ConnectedParam {
                    name: "count".to_string(),
                    ty: r2r_ratatui::ConnectedTy::I32,
                    optional: false,
                },
                r2r_ratatui::ConnectedParam {
                    name: "offset".to_string(),
                    ty: r2r_ratatui::ConnectedTy::I32,
                    optional: true,
                },
            ],
            client_mod: "backend_client".to_string(),
        },
    );
    let connected = vec![r2r_ratatui::ConnectedModule {
        provider: "backend".to_string(),
        module_name: "Backend".to_string(),
        client_mod: "backend_client".to_string(),
        ops,
        has_events: false,
    }];
    let src = r#"
tui "i32_demo", backend: :crossterm do
  state do
    field :out, :string, default: ""
  end
  action :on_ok, s: :string do
    @out = s
  end
  action :run_both do
    Backend.query(5, then: :on_ok)
    Backend.query(5, 2, then: :on_ok)
  end
  view :Main do
    text @out
  end
  law :sends_i32 do
    run_both
    sent?(Backend.query(5, 2, then: :on_ok))
  end
end
"#;
    let ir = r2r_ratatui::compile_with_connected("i32_demo.rbst", src, &connected)
        .expect("compile connected i32");
    let part = r2r_ratatui::part_files(&ir);
    assert!(
        part.mod_rs.contains("BackendQuery(i32, Option<i32>, BackendQueryThen, Option<BackendQueryThen>),"),
        "expected i32/Option<i32> in Effect:\n{}",
        part.mod_rs
    );
    assert!(
        part.mod_rs.contains("Effect::BackendQuery((5i64) as i32, Some((2i64) as i32), BackendQueryThen::OnOk, None)"),
        "expected i32 cast in Effect value:\n{}",
        part.mod_rs
    );
    assert!(part.mod_rs.contains("crate::backend_client::query(a0, a1).await;"));
}

#[test]
fn refuses_bad_on_event_canvas_and_collapse_below() {
    let event_src = r#"
tui "bad_event" do
  state do
    field :log, :string, default: ""
  end

  action :on_daemon, kind: :string, data: :string do
    @log = kind
  end

  on_event from: :Daemon, call: :on_daemon

  view :Main do
    text @log
  end
end
"#;
    let err = compile("bad_event.rbst", event_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"));
    assert!(err.diagnostics[0].message.contains("unknown provider"), "{:?}", err.diagnostics[0].message);

    let canvas_src = r#"
tui "bad_canvas" do
  view :Main do
    vstack do
      canvas title: "x" do |i|
        [i.id, i.id]
      end
    end
  end
end
"#;
    let err = compile("bad_canvas.rbst", canvas_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-VIEW"));

    let collapse_src = r#"
tui "bad_collapse" do
  view :Main do
    vstack collapse_below: 60 do
      text "a"
    end
  end
end
"#;
    let err = compile("bad_collapse.rbst", collapse_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-VIEW"));
    assert!(err.diagnostics[0].message.contains("collapse_below"), "{:?}", err.diagnostics[0].message);
}
