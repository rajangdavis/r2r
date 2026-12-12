use r2r_core::Profiler;
use r2r_ratatui::{
    compile, compile_with_connected, compile_with_connected_profiled, emit, ConnectedModule,
    ConnectedOp, ConnectedParam, ConnectedTy,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r_ratatui_parity_{tag}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file(base: &Path, rel: &str, body: &str) -> PathBuf {
    let path = base.join(rel);
    if let Some(par) = path.parent() {
        fs::create_dir_all(par).expect("create parent dirs");
    }
    fs::write(&path, body).expect("write fixture file");
    path
}

fn sample_connected_modules() -> Vec<ConnectedModule> {
    let mut backend_ops = BTreeMap::new();
    backend_ops.insert(
        "status".to_string(),
        ConnectedOp {
            name: "status".to_string(),
            operation: "status".to_string(),
            params: vec![],
            client_mod: "backend_client".to_string(),
        },
    );
    backend_ops.insert(
        "open".to_string(),
        ConnectedOp {
            name: "open".to_string(),
            operation: "open".to_string(),
            params: vec![ConnectedParam {
                name: "path".to_string(),
                ty: ConnectedTy::String,
                optional: false,
            }],
            client_mod: "backend_client".to_string(),
        },
    );
    backend_ops.insert(
        "inspect".to_string(),
        ConnectedOp {
            name: "inspect".to_string(),
            operation: "inspect".to_string(),
            params: vec![
                ConnectedParam {
                    name: "path".to_string(),
                    ty: ConnectedTy::String,
                    optional: false,
                },
                ConnectedParam {
                    name: "verbose".to_string(),
                    ty: ConnectedTy::Bool,
                    optional: true,
                },
                ConnectedParam {
                    name: "limit".to_string(),
                    ty: ConnectedTy::I64,
                    optional: true,
                },
            ],
            client_mod: "backend_client".to_string(),
        },
    );

    let mut worker_ops = BTreeMap::new();
    worker_ops.insert(
        "check".to_string(),
        ConnectedOp {
            name: "check".to_string(),
            operation: "ping".to_string(),
            params: vec![],
            client_mod: "worker_client".to_string(),
        },
    );
    worker_ops.insert(
        "batch".to_string(),
        ConnectedOp {
            name: "batch".to_string(),
            operation: "batch".to_string(),
            params: vec![
                ConnectedParam {
                    name: "tags".to_string(),
                    ty: ConnectedTy::StringList,
                    optional: false,
                },
                ConnectedParam {
                    name: "ids".to_string(),
                    ty: ConnectedTy::I64List,
                    optional: false,
                },
                ConnectedParam {
                    name: "weights".to_string(),
                    ty: ConnectedTy::F64List,
                    optional: true,
                },
            ],
            client_mod: "worker_client".to_string(),
        },
    );

    vec![
        ConnectedModule {
            provider: "backend".to_string(),
            module_name: "Backend".to_string(),
            client_mod: "backend_client".to_string(),
            ops: backend_ops,
            has_events: false,
        },
        ConnectedModule {
            provider: "worker".to_string(),
            module_name: "Worker".to_string(),
            client_mod: "worker_client".to_string(),
            ops: worker_ops,
            has_events: false,
        },
    ]
}

#[test]
fn recursive_fragments_glob_and_error_diagnostics() {
    let dir = fresh_temp_dir("fragments");
    write_file(
        &dir,
        "state/models.rbst",
        r#"
fragment dsl: :tui do
  model :NoteRow, key: :id do
    field :id, :i64
    field :title, :string
  end
end
"#,
    );
    write_file(
        &dir,
        "state/all.rbst",
        r#"
fragment dsl: :tui do
  require_relative "models"
  state do
    list :notes, of: :NoteRow
    field :banner, :string, default: "ok"
    derive :note_count, :i64 do
      @notes.size
    end
  end
end
"#,
    );
    write_file(
        &dir,
        "actions/ops.rb",
        r#"
fragment dsl: :tui do
  action :add_note, title: :string do
    @notes << NoteRow.new(id: @notes.size + 1, title: title)
  end
end
"#,
    );
    write_file(
        &dir,
        "views/a_header.rbst",
        r##"
fragment dsl: :tui do
  view :Header do
    text "Notes: #{@note_count} (#{@banner})"
  end
end
"##,
    );
    write_file(
        &dir,
        "views/b_main.rbst",
        r#"
fragment dsl: :tui do
  view :Main do
    vstack do
      header len: 1
      text "body", fill: 1
    end
  end
end
"#,
    );
    let root_src = r#"
tui "notes_app" do
  require_relative "state/all"
  require_relative "actions/ops"
  require_relative "views/*"
  root :Main
end
"#;
    let root_path = write_file(&dir, "notes.rbst", root_src);
    let ir = compile(&root_path.to_string_lossy(), root_src).expect("compile multi-fragment app");
    assert_eq!(ir.models.len(), 1);
    assert_eq!(ir.views.len(), 2);
    assert_eq!(ir.actions.len(), 1);
    assert_eq!(ir.root_view, "Main");

    // Duplicate include is rejected with E-TUI-FRAGMENT
    let dup_src = r#"
tui "dup_app" do
  require_relative "state/models"
  require_relative "state/models"
  view :Main do
    text "hi"
  end
end
"#;
    let dup_path = write_file(&dir, "dup.rbst", dup_src);
    let err = compile(&dup_path.to_string_lossy(), dup_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-FRAGMENT"));

    // Fragment with wrong header is rejected with E-TUI-FRAGMENT
    write_file(&dir, "bad_frag.rbst", "fragment dsl: :cli do\nend\n");
    let bad_src = r#"
tui "bad_app" do
  require_relative "bad_frag"
  view :Main do
    text "hi"
  end
end
"#;
    let bad_path = write_file(&dir, "bad.rbst", bad_src);
    let err = compile(&bad_path.to_string_lossy(), bad_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-FRAGMENT"));

    // Error inside a fragment reports the fragment's own path
    write_file(
        &dir,
        "broken_action.rbst",
        r#"
fragment dsl: :tui do
  action :oops do
    @missing_slot = 1
  end
end
"#,
    );
    let broken_src = r#"
tui "broken_app" do
  require_relative "broken_action"
  view :Main do
    text "hi"
  end
end
"#;
    let broken_path = write_file(&dir, "broken.rbst", broken_src);
    let err = compile(&broken_path.to_string_lossy(), broken_src).unwrap_err();
    assert!(err.diagnostics[0].path.as_deref().unwrap_or("").ends_with("broken_action.rbst"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bindings_local_crate_rust_file_examples_and_errors() {
    let dir = fresh_temp_dir("bindings");
    write_file(
        &dir,
        "local_math/Cargo.toml",
        "[package]\nname = \"local-math\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&dir, "local_math/src/lib.rs", "pub fn twice(n: i64) -> i64 { n * 2 }\n");
    write_file(
        &dir,
        "app/bindings/calc_rt.rs",
        "pub fn tag() -> String { String::from(\"calc\") }\npub fn label(prefix: &str, n: i64) -> String { format!(\"{prefix}:{n}\") }\npub fn scale(x: f64, k: f64) -> f64 { x * k }\npub fn is_pos(n: i64) -> bool { n > 0 }\n",
    );
    write_file(
        &dir,
        "app/bindings/calc.rb",
        r##"
module Calc
  extend T::Sig
  extend R2rCore::BindingDsl

  crate "local-math", path: "../../local_math"
  rust_file "calc_rt.rs", as: :calc_rt

  def self.ruby_only_helper(v) = v

  rust "calc_rt::tag()"
  sig { returns(String) }
  def self.tag = "calc"

  rust "calc_rt::label(prefix, n)"
  sig { params(prefix: String, n: I64).returns(String) }
  def self.label(prefix, n) = "#{prefix}:#{n}"

  rust "calc_rt::scale(x, k)"
  sig { params(x: Float, k: Float).returns(Float) }
  def self.scale(x, k) = x * k

  rust "calc_rt::is_pos(n)"
  sig { params(n: I64).returns(T::Boolean) }
  def self.is_pos(n) = n > 0

  example :tag, expect: "calc"
  example :label, "v", -3, expect: "v:-3"
  example :scale, 2, 1.5, expect: 3.0
  example :is_pos, 5, expect: true
end
"##,
    );

    let app_src = r#"
tui "calc_app", backend: :crossterm do
  use_bindings :calc

  state do
    field :count, :i64, default: 2
    field :summary, :string, default: ""
    field :ratio, :f64, default: 1.5
    derive :positive, :bool do
      Calc.is_pos(@count)
    end
  end

  action :refresh do
    t = Calc.tag
    if Calc.is_pos(@count)
      @summary = Calc.label(t, @count)
      @ratio = Calc.scale(@ratio, 2.0)
    end
  end

  view :Main do
    text Calc.label(Calc.tag, @count)
  end

  law :binding_works_in_law do
    refresh
    @positive && @summary == Calc.label(Calc.tag, 2)
  end
end
"#;
    let app_path = write_file(&dir, "app/calc_app.rbst", app_src);
    let ir = compile(&app_path.to_string_lossy(), app_src).expect("compile app with bindings");
    assert_eq!(ir.bindings.len(), 1);
    assert_eq!(ir.bindings[0].module_name, "Calc");
    assert_eq!(ir.bindings[0].examples.len(), 4);

    // Standalone emission
    let standalone = emit::files(&ir);
    assert!(standalone.contains_key("src/calc_rt.rs"));
    let cargo = &standalone["Cargo.toml"];
    assert!(cargo.contains("local-math = { path = "));
    let lib_rs = &standalone["src/lib.rs"];
    assert!(lib_rs.contains("pub mod calc_rt;"));
    assert!(lib_rs.contains("pub fn calc_tag() -> String"));
    assert!(lib_rs.contains("pub fn calc_label(prefix: &str, n: i64) -> String"));
    assert!(lib_rs.contains("mod binding_examples {"));
    assert!(lib_rs.contains("calc_label(&t.clone(), self.count)"));

    // Composed emission
    let part = emit::part_files(&ir);
    assert!(!part.mod_rs.contains("#![forbid(unsafe_code)]"));
    assert!(part.mod_rs.contains("pub mod calc_rt;"));
    assert!(part.mod_rs.contains("pub fn run() -> std::process::ExitCode"));
    assert!(part.extra_files.contains_key("calc_rt.rs"));
    assert!(part.deps.contains_key("local-math"));
    assert!(!part.deps.contains_key("tokio"));

    // Calling a pure binding as a bare statement is rejected
    let stmt_err_src = r#"
tui "bad_stmt" do
  use_bindings :calc
  action :go do
    Calc.tag
  end
  view :Main do
    text "hi"
  end
end
"#;
    let stmt_path = write_file(&dir, "app/bad_stmt.rbst", stmt_err_src);
    let err = compile(&stmt_path.to_string_lossy(), stmt_err_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));

    // Model / binding name collision is rejected
    let coll_src = r#"
tui "coll" do
  use_bindings :calc
  model :Calc, key: :id do
    field :id, :i64
  end
  view :Main do
    text "hi"
  end
end
"#;
    let coll_path = write_file(&dir, "app/coll.rbst", coll_src);
    let err = compile(&coll_path.to_string_lossy(), coll_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-BINDING"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn connected_mcp_effects_sent_laws_optional_and_list_params_and_composed_part() {
    let connected = sample_connected_modules();
    let src = r##"
tui "ledger_tui", backend: :crossterm do
  state do
    field :status, :string, default: "idle"
    field :detail, :string, default: ""
    field :banner, :string, default: ""
  end

  on_start do
    Backend.status(then: :on_status, fail: :on_err)
    Worker.check(then: :on_status, fail: :on_err)
  end

  on_tick every: 1000 do
    Backend.status(then: :on_status, fail: :on_err)
  end

  action :open_note, path: :string do
    Backend.open(path, then: :on_detail, fail: :on_err)
    Backend.inspect(path, then: :on_detail)
    Backend.inspect(path, true, 40, then: :on_detail)
    Backend.inspect(path, nil, 10, then: :on_detail)
    Worker.batch(["alpha", "beta"], [1, 2], [0.5, 1.5], then: :on_detail, fail: :on_err)
    Worker.batch([], [], then: :on_detail)
  end

  action :on_status, raw: :string do
    @status = raw
  end

  action :on_detail, raw: :string do
    @detail = raw
  end

  action :on_err, msg: :string do
    @banner = msg
  end

  view :Main do
    text "#{@status}: #{@detail}"
  end

  law :startup_and_actions_queue_expected_effects do
    open_note("plan.md")
    sent?(Backend.status(then: :on_status, fail: :on_err)) &&
      sent?(Worker.check(then: :on_status, fail: :on_err)) &&
      sent?(Backend.open("plan.md", then: :on_detail, fail: :on_err)) &&
      sent?(Backend.inspect("plan.md", then: :on_detail)) &&
      sent?(Backend.inspect("plan.md", true, 40, then: :on_detail)) &&
      sent?(Backend.inspect("plan.md", nil, 10, then: :on_detail)) &&
      sent?(Worker.batch(["alpha", "beta"], [1, 2], [0.5, 1.5], then: :on_detail, fail: :on_err)) &&
      sent?(Worker.batch([], [], then: :on_detail)) &&
      !sent?(Backend.open("other.md", then: :on_detail, fail: :on_err))
  end
end
"##;

    let mut profiler = Profiler::new("ledger.rbst", src.len());
    let ir = compile_with_connected_profiled("ledger.rbst", src, &connected, &mut profiler)
        .expect("compile connected app");
    assert_eq!(ir.connected.len(), 2);
    assert_eq!(ir.used_effects.len(), 5);

    let part = emit::part_files(&ir);
    assert!(!part.mod_rs.contains("#![forbid(unsafe_code)]"));
    assert_eq!(
        part.deps.get("tokio").map(String::as_str),
        Some(r#"{ version = "1", features = ["rt-multi-thread", "sync"] }"#)
    );
    assert_eq!(part.dev_deps.get("proptest").map(String::as_str), Some("\"1.5\""));

    // Verify Effect / EffectResult / Then enums and composed Tokio wiring
    for needle in [
        "pub enum BackendOpenThen",
        "pub enum BackendInspectThen",
        "pub enum WorkerCheckThen",
        "pub enum WorkerBatchThen",
        "pub enum Effect {",
        "BackendInspect(String, Option<bool>, Option<i64>, BackendInspectThen, Option<BackendInspectThen>),",
        "WorkerBatch(Vec<String>, Vec<i64>, Option<Vec<f64>>, WorkerBatchThen, Option<WorkerBatchThen>),",
        "pub enum EffectResult {",
        "pub fn spawn_effect(rt: &tokio::runtime::Handle, tx: &tokio::sync::mpsc::UnboundedSender<EffectResult>, eff: Effect)",
        "crate::backend_client::open(a0).await;",
        "crate::worker_client::ping().await;",
        "crate::worker_client::batch(a0, a1, a2).await;",
        "pub __effects: Vec<Effect>,",
        "pub fn drain_effects(&mut self) -> Vec<Effect>",
        "pub fn apply_effect_result(&mut self, res: EffectResult)",
        "\"--backend-addr\"",
        "\"--backend-addr=\"",
        "crate::backend_client::set_addr(backend_addr);",
        "\"--worker-addr\"",
        "\"--worker-addr=\"",
        "crate::worker_client::set_addr(worker_addr);",
        "tokio::sync::mpsc::unbounded_channel::<EffectResult>()",
        "while let Ok(res) = eff_rx.try_recv()",
        "pub fn run() -> std::process::ExitCode",
        "pub fn run_from(args: Vec<std::ffi::OsString>) -> std::process::ExitCode",
        "st.__effects.contains(&Effect::BackendInspect(String::from(\"plan.md\"), None, None, BackendInspectThen::OnDetail, None))",
        "st.__effects.contains(&Effect::BackendInspect(String::from(\"plan.md\"), Some(true), Some(40i64), BackendInspectThen::OnDetail, None))",
        "st.__effects.contains(&Effect::WorkerBatch(Vec::<String>::new(), Vec::<i64>::new(), None, WorkerBatchThen::OnDetail, None))",
    ] {
        assert!(
            part.mod_rs.contains(needle),
            "composed mod_rs missing expected snippet:\n  {needle}"
        );
    }

    // Error: connected op in expression position
    let expr_err = r#"
tui "bad_expr" do
  state do
    field :x, :string, default: ""
  end
  action :on_s, s: :string do
    @x = s
  end
  action :go do
    @x = Backend.status(then: :on_s)
  end
  view :Main do
    text @x
  end
end
"#;
    let err = compile_with_connected("bad_expr.rbst", expr_err, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EFFECT"));

    // Error: missing then:
    let no_then = r#"
tui "no_then" do
  action :go do
    Backend.status
  end
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile_with_connected("no_then.rbst", no_then, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EFFECT"));

    // Error: then: action taking wrong param type
    let bad_taker = r#"
tui "bad_taker" do
  action :on_num, n: :i64 do
    @x = n
  end
  state do
    field :x, :i64, default: 0
  end
  action :go do
    Backend.status(then: :on_num)
  end
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile_with_connected("bad_taker.rbst", bad_taker, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EFFECT"));

    // Error: sent? outside law
    let bad_sent = r#"
tui "bad_sent" do
  state do
    field :ok, :bool, default: false
  end
  action :on_s, s: :string do
    @ok = !s.empty?
  end
  action :go do
    @ok = sent?(Backend.status(then: :on_s))
  end
  view :Main do
    text "hi"
  end
end
"#;
    let err = compile_with_connected("bad_sent.rbst", bad_sent, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-LAW"));
}

fn event_connected_modules() -> Vec<ConnectedModule> {
    let mut daemon_ops = BTreeMap::new();
    daemon_ops.insert(
        "status".to_string(),
        ConnectedOp {
            name: "status".to_string(),
            operation: "status".to_string(),
            params: vec![],
            client_mod: "daemon_client".to_string(),
        },
    );
    vec![
        ConnectedModule {
            provider: "daemon".to_string(),
            module_name: "Daemon".to_string(),
            client_mod: "daemon_client".to_string(),
            ops: daemon_ops,
            has_events: true,
        },
        ConnectedModule {
            provider: "backend".to_string(),
            module_name: "Backend".to_string(),
            client_mod: "backend_client".to_string(),
            ops: BTreeMap::new(),
            has_events: false,
        },
    ]
}

const EVENT_APP: &str = r##"tui "events_tui", backend: :crossterm do
  state do
    field :log, :string, default: ""
    field :last, :string, default: ""
  end

  action :on_any, source: :string, kind: :string, data: :string do
    @log = "#{source}:#{kind}:#{data}"
  end

  action :on_daemon, kind: :string, data: :string do
    @last = "#{kind}:#{data}"
  end

  on_event call: :on_any
  on_event from: :daemon, call: :on_daemon

  view :Main do
    text "#{@log} #{@last}"
  end
end
"##;

#[test]
fn on_event_subscriptions_emit_stream_runtime_and_diagnostics() {
    let connected = event_connected_modules();
    let ir = compile_with_connected("events_tui.rbst", EVENT_APP, &connected).expect("on_event app compiles");
    assert_eq!(ir.event_subs.len(), 2);
    assert_eq!(ir.event_subs[0].provider, None);
    assert_eq!(ir.event_subs[0].action, "on_any");
    assert_eq!(ir.event_subs[1].provider.as_deref(), Some("daemon"));
    assert_eq!(ir.event_subs[1].action, "on_daemon");

    let part = emit::part_files(&ir);
    assert_eq!(
        part.deps.get("tokio").map(String::as_str),
        Some(r#"{ version = "1", features = ["rt-multi-thread", "sync"] }"#)
    );
    for needle in [
        "pub fn apply_stream_event(&mut self, source: String, kind: String, data: String)",
        "self.on_any(source.clone(), kind.clone(), data.clone());",
        "if source == \"daemon\" {",
        "self.on_daemon(kind.clone(), data.clone());",
        "let (sse_tx, mut sse_rx) = tokio::sync::mpsc::unbounded_channel::<(String, String, String)>();",
        "crate::daemon_client::subscribe_events(tx).await;",
        "while let Ok((source, kind, data)) = sse_rx.try_recv() {",
        "state.apply_stream_event(source, kind, data);",
        "remaining.min(std::time::Duration::from_millis(25))",
    ] {
        assert!(part.mod_rs.contains(needle), "composed mod_rs missing:\n  {needle}");
    }
    assert!(!part.mod_rs.contains("crate::backend_client::subscribe_events"));

    // Standalone builds never reference a composed client module.
    let standalone = emit::files(&ir);
    let lib = &standalone["src/lib.rs"];
    assert!(lib.contains("pub fn apply_stream_event"));
    assert!(!lib.contains("subscribe_events"));

    let no_events = r#"
tui "no_events" do
  state do
    field :last, :string, default: ""
  end

  action :on_daemon, kind: :string, data: :string do
    @last = kind
  end

  on_event from: :Backend, call: :on_daemon

  view :Main do
    text @last
  end
end
"#;
    let err = compile_with_connected("no_events.rbst", no_events, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"));
    assert!(err.diagnostics[0].message.contains("events_route:"), "{:?}", err.diagnostics[0].message);

    let unknown = no_events.replace(":Backend", ":Nope");
    let err = compile_with_connected("unknown.rbst", &unknown, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"));

    let bad_arity = no_events
        .replace("from: :Backend", "from: :Daemon")
        .replace("kind: :string, data: :string", "kind: :string");
    let err = compile_with_connected("bad_arity.rbst", &bad_arity, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"));

    let all_arity = EVENT_APP
        .replace("on_event call: :on_any\n", "")
        .replace("on_event from: :daemon, call: :on_daemon", "on_event call: :on_daemon");
    let err = compile_with_connected("all_arity.rbst", &all_arity, &connected).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"));
}

#[test]
fn on_event_rejects_malformed_subscriptions() {
    let base = |decl: &str| {
        format!(
            r#"
tui "event_parse" do
  state do
    field :log, :string, default: ""
  end

  action :on_any, source: :string, kind: :string, data: :string do
    @log = source
  end

  {decl}

  view :Main do
    text @log
  end
end
"#
        )
    };
    for decl in [
        "on_event :on_any",
        "on_event call: :on_any do\n  end",
        "on_event from: :Daemon",
        "on_event call: :on_any, bogus: 1",
    ] {
        let src = base(decl);
        let err = compile("event_parse.rbst", &src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TUI-EVENT"), "decl={decl}");
    }
}
