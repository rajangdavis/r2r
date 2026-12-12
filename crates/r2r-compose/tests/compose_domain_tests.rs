use r2r_compose::{
    compile, emit_crate, verify_against_lock, ComposeDomain, McpClientArtifact, PartArtifact,
    PartProvider, PartSpec,
};
use r2r_core::{CompileError, CompilePolicy, Domain, DomainRegistry, InvariantSuite};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_test_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).expect("create parent dir");
        }
        fs::write(&full, content).expect("write fixture");
        full
    }

    fn path_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn assert_code(res: Result<impl std::fmt::Debug, CompileError>, expected: &str) {
    let err = res.expect_err(&format!("expected error code {expected}, but succeeded"));
    let codes: Vec<&str> = err
        .diagnostics
        .iter()
        .filter_map(|d| d.code.as_deref())
        .collect();
    assert!(
        codes.contains(&expected),
        "expected code {expected}, got {:?}: {}",
        codes,
        err
    );
}

const CLI_BASIC: &str = r#"
cli "demo_cli", version: "0.1.0" do
  command :status do
  end
end
"#;

const MCP_HTTP_7400: &str = r#"
mcp "svc_a", version: "0.1.0" do
  setting :port, env: "A_PORT", type: :i64, default: 7400
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
  tool :shared_op, params: :PingParams do
  end
end
"#;

const MCP_HTTP_7401: &str = r#"
mcp "svc_b", version: "0.1.0" do
  setting :port, env: "B_PORT", type: :i64, default: 7401
  params :EchoParams do
    field :msg, :string
  end
  tool :echo, params: :EchoParams do
  end
  tool :shared_op, params: :EchoParams do
  end
end
"#;

const CORE_PURE: &str = r#"
core "math_core", version: "0.1.0" do
  step :add, returns: :i64, effects: [:pure] do
    param :a, :i64
    param :b, :i64
  end
end
"#;

const CORE_IMPURE: &str = r#"
core "io_core", version: "0.1.0" do
  step :fetch, returns: :string, effects: [:io, :net] do
    param :url, :string
  end
end
"#;

struct MockProvider {
    artifacts: BTreeMap<String, PartArtifact>,
}

impl PartProvider for MockProvider {
    fn compile_part(
        &self,
        part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        Ok(self.artifacts.get(&part.name).cloned())
    }
}

// ---------- POSITIVE TESTS ----------

#[test]
fn positive_mcp_serve_entry_resolve_shapes_and_sibling_path() {
    let dir = TempDir::new("pos_mcp");
    dir.write("sibling/svc_a.rbst", MCP_HTTP_7400);
    dir.write("app/svc_b.rbst", MCP_HTTP_7401);
    dir.write("app/cli.rbst", CLI_BASIC);
    dir.write(
        "app/common_shapes.rbst",
        r#"
shapes do
  shape :echo_req do
    field :msg, :string
  end
end
"#,
    );
    let compose_src = r#"
compose :my_app do
  shapes "common_shapes.rbst"
  shape :ping_req do
    field :msg, :string
  end

  part :svc_a, "../sibling/svc_a.rbst", dsl: :mcp
  part :svc_b, dsl: :mcp
  part :cli, dsl: :cli

  output :binary do
    serve :svc_a, :svc_b
    entry :cli
    connect :cli, to: [:svc_a, :svc_b], over: :mcp do
      resolve :shared_op, from: :svc_a, as: :a_shared
      resolve :shared_op, from: :svc_b, hide: true
      operation :ping, takes: :ping_req
      operation :echo, takes: :echo_req
    end
  end
end
"#;
    let compose_path = dir.path_str("app/compose.rbst");
    let domain = ComposeDomain::standalone();
    let files = domain.emit(&compose_path, compose_src).expect("emit ok");

    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("rust-toolchain.toml"));
    assert!(files.contains_key("boundary.lock"));
    assert!(files.contains_key("src/main.rs"));
    assert!(files.contains_key("src/svc_a/client.rs"));
    assert!(files.contains_key("src/svc_b/client.rs"));
    assert!(files["src/svc_a/client.rs"].contains("pub fn a_shared"));
    assert!(!files["src/svc_b/client.rs"].contains("pub fn shared_op"));
    assert!(files["src/svc_a/client.rs"].contains("SVC_A_ADDR"));
}

#[test]
fn positive_external_contract_and_lsp_program() {
    let dir = TempDir::new("pos_lsp");
    dir.write("editor.rbst", "ui \"editor\" do\nend\n");
    let compose_src = r#"
compose :editor_app do
  shape :pair do
    field :a, :i32
    field :b, :i32
  end

  part :editor, dsl: :ui, crate: :gpui
  part :calc, external: true do
    operation :add, takes: :pair, gives: :i64, effects: [:pure]
  end
  part :language, external: true, command: "r2r lsp"

  output :binary do
    entry :editor
    connect :editor, to: :calc, over: :mcp do
      operation :add, takes: :pair
    end
    connect :editor, to: :language, over: :lsp
  end
end
"#;
    let path = dir.path_str("compose.rbst");
    let (ir, analyzed) = compile(&path, compose_src).expect("compile ok");
    assert_eq!(ir.name, "editor_app");
    assert_eq!(analyzed.links.len(), 2);
}

#[test]
fn positive_k14_direct_boundary_and_interior_edit_conservation() {
    let dir = TempDir::new("pos_k14");
    dir.write("math.rbst", CORE_PURE);
    dir.write("cli.rbst", CLI_BASIC);

    let compose_src = r#"
compose :calc_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  part :math, dsl: :zero_core
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let domain = ComposeDomain::standalone();
    let files = domain.emit(&compose_path, compose_src).expect("emit ok");

    let direct_rs = files.get("src/math_direct.rs").expect("math_direct.rs");
    assert!(direct_rs.contains("pub const EFFECT_MASK: u16 = 0x0000;"));
    assert!(direct_rs.contains("pub struct Pair"));
    assert!(direct_rs.contains("pub trait MathCap: Send + Sync"));
    assert!(direct_rs.contains("pub struct InProcessMathCap;"));
    assert!(direct_rs.contains("crate::math::add(req.a, req.b)"));

    let lock_json = files.get("boundary.lock").expect("boundary.lock");
    dir.write("boundary.lock", lock_json);

    // Interior edit to math.rbst that preserves boundary signature and effects MUST PASS!
    dir.write(
        "math.rbst",
        r#"
core "math_core", version: "0.1.0" do
  # Interior comment & helper changed; boundary op add(a: i64, b: i64) -> i64 [:pure] preserved!
  step :add, returns: :i64, effects: [:pure] do
    param :a, :i64
    param :b, :i64
  end
end
"#,
    );
    domain
        .check(&compose_path, compose_src)
        .expect("interior part edit must pass committed boundary.lock");
}

#[test]
fn positive_cargo_feature_union_and_universal_invariant_suite() {
    let dir = TempDir::new("pos_union");
    dir.write("math.rbst", CORE_PURE);
    dir.write("cli.rbst", CLI_BASIC);
    let compose_src = r#"
compose :union_app do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end
  part :math, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let mut a1 = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    a1.deps.insert("serde".into(), r#"{ version = "1", features = ["derive"] }"#.into());
    a1.deps.insert("tokio".into(), r#"{ version = "1", features = ["sync"] }"#.into());
    let mut a2 = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    a2.deps.insert("tokio".into(), r#"{ version = "1", features = ["time"] }"#.into());

    let mut map = BTreeMap::new();
    map.insert("math".into(), a1);
    map.insert("cli".into(), a2);
    let provider = Arc::new(MockProvider { artifacts: map });

    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ComposeDomain::with_provider(provider)))
        .expect("register compose");

    let path = dir.path_str("compose.rbst");
    let suite = InvariantSuite::default_universal();
    let policy = CompilePolicy::default();

    let checked = reg.check_unit(&path, compose_src, &policy, &suite).expect("check_unit ok");
    assert_eq!(checked.reflection.compiler, "r2r-compose");
    assert_eq!(checked.reflection.root_keyword, "compose");
    assert!(!checked.reflection.schema_fp.is_empty());

    let emitted = reg.emit_unit(&path, compose_src, &policy, &suite).expect("emit_unit ok");
    let cargo = emitted.files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains(r#"tokio = { version = "1", features = ["sync", "time"] }"#));
}

// ---------- NEGATIVE TESTS (1) Output & Top-Level ----------

#[test]
fn negative_output_and_top_level_statements() {
    let dir = TempDir::new("neg_top");
    dir.write("cli.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    assert_code(compile(&p, "compose :a do
  part :cli, dsl: :cli
end
"), "E-COMPOSE-NO-OUTPUT");
    assert_code(
        compile(
            &p,
            "compose :a do
  part :cli, dsl: :cli
  output :binary do
    entry :cli
  end
  output :binary do
    entry :cli
  end
end
",
        ),
        "E-COMPOSE-DUPLICATE-OUTPUT",
    );
    assert_code(
        compile(&p, "compose :a do
  bogus :x
  output :binary do
  end
end
"),
        "E-COMPOSE-UNKNOWN-STATEMENT",
    );
}

// ---------- NEGATIVE TESTS (2) Crate & Part Naming ----------

#[test]
fn negative_crate_and_part_names() {
    let dir = TempDir::new("neg_names");
    dir.write("cli.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    assert_code(
        compile(&p, "compose :BadCrate do
  output :binary do
  end
end
"),
        "E-COMPOSE-CRATE-NAME",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :BadPart, dsl: :cli
  output :binary do
  end
end
"),
        "E-COMPOSE-PART-NAME",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :serve, dsl: :cli
  output :binary do
  end
end
"),
        "E-COMPOSE-PART-NAME-SERVE",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :cli, dsl: :cli
  output :binary do
    entry :cli
  end
end
"),
        "E-COMPOSE-PART-DUPLICATE",
    );
}

// ---------- NEGATIVE TESTS (3) Part Files, DSL Mismatch & UI Crate ----------

#[test]
fn negative_part_files_dsl_mismatch_and_ui_crate() {
    let dir = TempDir::new("neg_parts");
    dir.write("wrong.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    assert_code(
        compile(&p, "compose :ok do
  part :missing, dsl: :cli
  output :binary do
    entry :missing
  end
end
"),
        "E-COMPOSE-PART-NO-FILE",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :wrong, dsl: :mcp
  output :binary do
    serve :wrong
  end
end
"),
        "E-COMPOSE-DSL-MISMATCH",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :ed, dsl: :ui
  output :binary do
    entry :ed
  end
end
"),
        "E-COMPOSE-PART-NEEDS-CRATE",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :ed, dsl: :ui, crate: :egui
  output :binary do
    entry :ed
  end
end
"),
        "E-COMPOSE-PART-CRATE-MISMATCH",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :wrong, dsl: :cli, crate: :gpui
  output :binary do
    entry :wrong
  end
end
"),
        "E-COMPOSE-PART-CRATE-NOT-UI",
    );
}

// ---------- NEGATIVE TESTS (4) Serve / Entry / Port Clash ----------

#[test]
fn negative_serve_entry_and_port_clashes() {
    let dir = TempDir::new("neg_serve");
    dir.write("cli.rbst", CLI_BASIC);
    dir.write("cli2.rbst", CLI_BASIC);
    dir.write("svc_a.rbst", MCP_HTTP_7400);
    dir.write("svc_dup_port.rbst", MCP_HTTP_7400);
    let p = dir.path_str("compose.rbst");

    assert_code(
        compile(&p, "compose :ok do
  part :ext, external: true do
    operation :ping
  end
  output :binary do
    serve :ext
  end
end
"),
        "E-COMPOSE-SERVE-CONTRACT",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  output :binary do
    serve :cli
  end
end
"),
        "E-COMPOSE-SERVE-NOT-SERVER",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a, :svc_a
  end
end
"),
        "E-COMPOSE-SERVE-TWICE",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :svc_a
  end
end
"),
        "E-COMPOSE-ENTRY-SERVED",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :ext, external: true do
    operation :ping
  end
  output :binary do
    entry :ext
  end
end
"),
        "E-COMPOSE-ENTRY-CONTRACT",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :cli2, dsl: :cli
  output :binary do
  end
end
"),
        "E-COMPOSE-ENTRY-AMBIGUOUS",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  output :binary do
    entry :cli
  end
end
"),
        "E-COMPOSE-SERVER-NOT-SERVED",
    );
    assert_code(
        compile(&p, "compose :ok do
  part :svc_a, dsl: :mcp
  part :svc_dup_port, dsl: :mcp
  output :binary do
    serve :svc_a, :svc_dup_port
  end
end
"),
        "E-COMPOSE-PORT-CLASH",
    );
}

// ---------- NEGATIVE TESTS (5) Connect, Resolve & Shapes ----------

#[test]
fn negative_connect_resolve_and_shapes() {
    let dir = TempDir::new("neg_conn");
    dir.write("cli.rbst", CLI_BASIC);
    dir.write("status.rbst", CLI_BASIC);
    dir.write("svc_a.rbst", MCP_HTTP_7400);
    dir.write("svc_b.rbst", MCP_HTTP_7401);
    dir.write(
        "svc_clash.rbst",
        r#"mcp "c" do
  setting :port, env: "P", type: :i64, default: 7405
  tool :status do
  end
end
"#,
    );
    dir.write("editor.rbst", "ui \"ed\" do\nend\n");
    let p = dir.path_str("compose.rbst");

    // Self-connect
    assert_code(
        compile(&p, "compose :ok do
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    connect :svc_a, to: :svc_a, over: :mcp
  end
end
"),
        "E-COMPOSE-CONNECT-SELF",
    );
    // Contract consumer
    assert_code(
        compile(&p, "compose :ok do
  part :ext, external: true do
    operation :op
  end
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    connect :ext, to: :svc_a, over: :mcp
  end
end
"),
        "E-COMPOSE-CONNECT-CONTRACT-CONSUMER",
    );
    // Duplicate connect
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :cli
    connect :cli, to: :svc_a, over: :mcp
    connect :cli, to: :svc_a, over: :mcp
  end
end
"),
        "E-COMPOSE-CONNECT-DUPLICATE",
    );
    // LSP not a program
    assert_code(
        compile(&p, "compose :ok do
  part :editor, dsl: :ui, crate: :gpui
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :editor
    connect :editor, to: :svc_a, over: :lsp
  end
end
"),
        "E-COMPOSE-LSP-NOT-A-PROGRAM",
    );
    // Consumer no LSP
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :lang, external: true, command: \"r2r lsp\"
  output :binary do
    entry :cli
    connect :cli, to: :lang, over: :lsp
  end
end
"),
        "E-COMPOSE-CONSUMER-NO-LSP",
    );
    // Shared op across two providers without resolve
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  part :svc_b, dsl: :mcp
  output :binary do
    serve :svc_a, :svc_b
    entry :cli
    connect :cli, to: [:svc_a, :svc_b], over: :mcp
  end
end
"),
        "E-COMPOSE-OPERATION-SHARED",
    );
    // Operation clash with consumer's own command
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_clash, dsl: :mcp
  output :binary do
    serve :svc_clash
    entry :cli
    connect :cli, to: :svc_clash, over: :mcp
  end
end
"),
        "E-COMPOSE-OPERATION-CLASH",
    );
    // Part shadows entry command (:status)
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :status, dsl: :cli
  output :binary do
    entry :cli
  end
end
"),
        "E-COMPOSE-PART-SHADOWS-COMMAND",
    );
    // Unknown shape
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :cli
    connect :cli, to: :svc_a, over: :mcp do
      operation :ping, takes: :missing_shape
    end
  end
end
"),
        "E-COMPOSE-UNKNOWN-SHAPE",
    );
    // Shape unsatisfied (wrong field type)
    assert_code(
        compile(&p, "compose :ok do
  shape :bad_ping do
    field :msg, :i64
  end
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :cli
    connect :cli, to: :svc_a, over: :mcp do
      operation :ping, takes: :bad_ping
    end
  end
end
"),
        "E-COMPOSE-SHAPE-UNSATISFIED",
    );
    // Invalid resolve operation target
    assert_code(
        compile(&p, "compose :ok do
  part :cli, dsl: :cli
  part :svc_a, dsl: :mcp
  output :binary do
    serve :svc_a
    entry :cli
    connect :cli, to: :svc_a, over: :mcp do
      resolve :no_such_op, from: :svc_a, hide: true
    end
  end
end
"),
        "E-COMPOSE-RESOLVE-OPERATION",
    );
}

// ---------- NEGATIVE TESTS (6) K14, Boundary Drift, Cargo Conflict & Asset Hygiene ----------

#[test]
fn negative_k14_direct_cycle_shape_and_effect_ceiling() {
    let dir = TempDir::new("neg_k14");
    dir.write("a.rbst", r#"cli "a" do
  command :op_a do
  end
end
"#);
    dir.write("b.rbst", r#"cli "b" do
  command :op_b do
  end
end
"#);
    dir.write("c.rbst", r#"cli "c" do
  command :op_c do
  end
end
"#);
    dir.write("math.rbst", CORE_PURE);
    dir.write("io_core.rbst", CORE_IMPURE);
    dir.write("cli.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    // 2-node direct cycle A -> B -> A
    assert_code(
        compile(&p, "compose :cyc2 do
  part :a, dsl: :cli
  part :b, dsl: :cli
  output :binary do
    entry :a
    connect :a, to: :b, over: :direct
    connect :b, to: :a, over: :direct
  end
end
"),
        "E-COMPOSE-DIRECT-CYCLE",
    );
    // 3-node direct cycle A -> B -> C -> A
    assert_code(
        compile(&p, "compose :cyc3 do
  part :a, dsl: :cli
  part :b, dsl: :cli
  part :c, dsl: :cli
  output :binary do
    entry :a
    connect :a, to: :b, over: :direct
    connect :b, to: :c, over: :direct
    connect :c, to: :a, over: :direct
  end
end
"),
        "E-COMPOSE-DIRECT-CYCLE",
    );
    // K14 shape/return mismatch (E-CAP-SHAPE)
    assert_code(
        compile(&p, "compose :bad_shape do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end
  part :math, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      operation :add, takes: :pair, gives: :string, effects: [:pure]
    end
  end
end
"),
        "E-CAP-SHAPE",
    );
    // K14 effect ceiling violation (pure boundary calling [:io, :net] op -> E-CAP-EFFECT)
    assert_code(
        compile(&p, "compose :bad_eff do
  shape :url_req do
    field :url, :string
  end
  part :io_core, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :io_core, over: :direct do
      operation :fetch, takes: :url_req, gives: :string, effects: [:pure]
    end
  end
end
"),
        "E-CAP-EFFECT",
    );
}

#[test]
fn negative_boundary_lock_drift_removed_changed_and_widened() {
    let dir = TempDir::new("neg_drift");
    dir.write("math.rbst", CORE_PURE);
    dir.write("cli.rbst", CLI_BASIC);

    let baseline_src = r#"
compose :lock_test do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end
  part :math, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let p = dir.path_str("compose.rbst");
    let (_, base) = compile(&p, baseline_src).expect("baseline ok");
    let pinned_json = r2r_compose::render_boundary_lock(&base.boundary_lock);

    // 1. Removed op (hide :add)
    let removed_src = r#"
compose :lock_test do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end
  part :math, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      resolve :add, from: :math, hide: true
    end
  end
end
"#;
    let (_, removed) = compile(&p, removed_src).expect("removed compiles alone");
    assert_code(verify_against_lock(&removed.boundary_lock, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    // 2. Changed field type (a: :i64 -> :string)
    dir.write(
        "math.rbst",
        r#"core "math_core" do
  step :add, returns: :i64, effects: [:pure] do
    param :a, :string
    param :b, :i64
  end
end
"#,
    );
    let changed_src = baseline_src.replace("field :a, :i64", "field :a, :string");
    let (_, changed) = compile(&p, &changed_src).expect("changed compiles alone");
    assert_code(verify_against_lock(&changed.boundary_lock, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    // 3. Widened effect mask ([:pure] -> [:io])
    dir.write(
        "math.rbst",
        r#"core "math_core" do
  step :add, returns: :i64, effects: [:io] do
    param :a, :i64
    param :b, :i64
  end
end
"#,
    );
    let widened_src = baseline_src.replace("effects: [:pure]", "effects: [:io]");
    let (_, widened) = compile(&p, &widened_src).expect("widened compiles alone");
    assert_code(verify_against_lock(&widened.boundary_lock, &pinned_json), "E-COMPOSE-BOUNDARY-DRIFT");

    // Also verify automatic sibling boundary.lock check fails closed during compile()
    dir.write("boundary.lock", &pinned_json);
    assert_code(compile(&p, &widened_src), "E-COMPOSE-BOUNDARY-DRIFT");
}

#[test]
fn negative_cargo_crate_conflict_and_asset_hygiene() {
    let dir = TempDir::new("neg_emit");
    dir.write("math.rbst", CORE_PURE);
    dir.write("cli.rbst", CLI_BASIC);
    let src = "compose :emit_err do
  part :math, dsl: :zero_core
  part :cli, dsl: :cli
  output :binary do
    entry :cli
  end
end
";
    let p = dir.path_str("compose.rbst");
    let (ir, analyzed) = compile(&p, src).expect("compile ok");

    // 1. Conflicting crate versions -> E-COMPOSE-CRATE-CONFLICT
    let mut a1 = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    a1.deps.insert("anyhow".into(), r#""1""#.into());
    let mut a2 = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    a2.deps.insert("anyhow".into(), r#""2""#.into());
    let mut map = BTreeMap::new();
    map.insert("math".into(), a1);
    map.insert("cli".into(), a2);
    assert_code(emit_crate(&ir, &analyzed, &MockProvider { artifacts: map }), "E-COMPOSE-CRATE-CONFLICT");

    // 2. Escaping asset path (../escape) -> E-COMPOSE-ASSET-CLASH
    let mut bad_escape = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    bad_escape.assets.insert("../escape.txt".into(), "nope".into());
    let mut map2 = BTreeMap::new();
    map2.insert("cli".into(), bad_escape);
    assert_code(emit_crate(&ir, &analyzed, &MockProvider { artifacts: map2 }), "E-COMPOSE-ASSET-CLASH");

    // 3. Reserved Cargo.toml asset collision -> E-COMPOSE-ASSET-CLASH
    let mut bad_reserved = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }
");
    bad_reserved.assets.insert("Cargo.toml".into(), "hijack".into());
    let mut map3 = BTreeMap::new();
    map3.insert("cli".into(), bad_reserved);
    assert_code(emit_crate(&ir, &analyzed, &MockProvider { artifacts: map3 }), "E-COMPOSE-ASSET-CLASH");
}

#[test]
fn negative_extra_edge_cases_stdio_clash_lock_json_and_direct_program() {
    let dir = TempDir::new("neg_extra");
    dir.write("stdio_a.rbst", "mcp \"a\" do\n  tool :ping do\n  end\nend\n");
    dir.write("stdio_b.rbst", "mcp \"b\" do\n  tool :pong do\n  end\nend\n");
    dir.write("cli.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    // Two stdio MCP servers served together -> E-COMPOSE-PORT-CLASH
    assert_code(
        compile(&p, "compose :st do\n  part :stdio_a, dsl: :mcp\n  part :stdio_b, dsl: :mcp\n  output :binary do\n    serve :stdio_a, :stdio_b\n  end\nend\n"),
        "E-COMPOSE-PORT-CLASH",
    );
    // over: :direct to external program -> E-COMPOSE-DIRECT-PROVIDER
    assert_code(
        compile(&p, "compose :dp do\n  part :cli, dsl: :cli\n  part :lang, external: true, command: \"r2r lsp\"\n  output :binary do\n    entry :cli\n    connect :cli, to: :lang, over: :direct\n  end\nend\n"),
        "E-COMPOSE-DIRECT-PROVIDER",
    );
    // Unsupported contract field type -> E-COMPOSE-FIELD-TYPE
    assert_code(
        compile(&p, "compose :ft do\n  shape :bad do\n    field :x, :u128\n  end\n  part :cli, dsl: :cli\n  output :binary do\n    entry :cli\n  end\nend\n"),
        "E-COMPOSE-FIELD-TYPE",
    );
    // Redundant explicit file path matching <name>.rbst -> E-COMPOSE-PART-FILE-REDUNDANT
    assert_code(
        compile(&p, "compose :rd do\n  part :cli, \"cli.rbst\", dsl: :cli\n  output :binary do\n    entry :cli\n  end\nend\n"),
        "E-COMPOSE-PART-FILE-REDUNDANT",
    );
    // Invalid boundary.lock JSON -> E-COMPOSE-BOUNDARY-LOCK
    let (_, ok) = compile(&p, "compose :ok do\n  part :cli, dsl: :cli\n  output :binary do\n    entry :cli\n  end\nend\n").expect("ok");
    assert_code(verify_against_lock(&ok.boundary_lock, "{not valid json"), "E-COMPOSE-BOUNDARY-LOCK");
}

// ---------- AUDIO (midi root) POSITIVE, NEGATIVE & LIVE RUSTC SMOKE TESTS ----------

const AUDIO_MIDI_DIRECT: &str = r#"
midi :synth_in do
  input  :controller, match: "Controller"
  output :pedalboard, match: "Morningstar"
  device :meris, port: :pedalboard, channel: 2 do
    cc :gain, number: 14, range: 0..127
  end
  operation :send_cc, returns: :i64, effects: [:io] do
    param :channel, :i64
    param :cc, :i64
    param :value, :i64
  end
end
"#;

const AUDIO_MIDI_REAL: &str = r#"
midi :synth_in, version: "0.2.0" do
  set :rust, :none
  input  :controller, match: "Controller"
  output :pedalboard, match: "Morningstar"
  device :meris, port: :pedalboard, channel: 2 do
    cc :gain, number: 14, range: 0..127
    pc :preset, range: 0..15
  end
  on :cc, from: :controller, channel: 1, cc: 14 do
    send_cc :pedalboard, channel: 2, cc: 14
  end
  analyze :harmony, from: :controller, mode: :chroma_dft, decay_ms: 250
end
"#;

#[test]
fn positive_audio_midi_part_direct_boundary_and_lock() {
    let dir = TempDir::new("pos_audio");
    dir.write("midi.rbst", AUDIO_MIDI_DIRECT);
    dir.write("app.rbst", CLI_BASIC);

    let compose_src = r#"
compose :audio_rig do
  shape :cc_msg do
    field :channel, :i64
    field :cc, :i64
    field :value, :i64
  end

  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct do
      operation :send_cc, takes: :cc_msg, gives: :i64, effects: [:io]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (_, analyzed) = compile(&compose_path, compose_src).expect("audio compose analyze ok");
    let midi_info = analyzed.parts.get("midi_in").expect("midi_in part analysis");
    assert_eq!(midi_info.dsl.as_deref(), Some("audio"));
    assert_eq!(midi_info.detected_root.as_deref(), Some("midi"));

    let domain = ComposeDomain::standalone();
    let files1 = domain.emit(&compose_path, compose_src).expect("emit 1 ok");
    let files2 = domain.emit(&compose_path, compose_src).expect("emit 2 ok");

    let lock1 = files1.get("boundary.lock").expect("boundary.lock");
    let lock2 = files2.get("boundary.lock").expect("boundary.lock");
    assert_eq!(lock1, lock2, "boundary.lock must be byte-deterministic for audio parts");

    let expected_mask = format!(
        "pub const EFFECT_MASK: u16 = 0x{:04x};",
        r2r_core::Effect::Io.to_mask().bits()
    );
    let direct_rs = files1.get("src/midi_in_direct.rs").expect("src/midi_in_direct.rs");
    assert!(direct_rs.contains(&expected_mask), "direct_rs={direct_rs}");
    assert!(direct_rs.contains("pub struct CcMsg"), "direct_rs={direct_rs}");
    assert!(direct_rs.contains("pub trait MidiInCap: Send + Sync"), "direct_rs={direct_rs}");
    assert!(direct_rs.contains("pub struct InProcessMidiInCap;"), "direct_rs={direct_rs}");
    assert!(
        direct_rs.contains("crate::midi_in::send_cc(req.channel, req.cc, req.value)"),
        "direct_rs={direct_rs}"
    );
    assert!(
        !direct_rs.contains("Ok(crate::midi_in::send_cc"),
        "audio direct call must return Result directly without double-Ok wrapping"
    );

    let stub_rs = files1.get("src/midi_in.rs").expect("src/midi_in.rs");
    assert!(
        stub_rs.contains("pub fn send_cc(_channel: i64, _cc: i64, _value: i64) -> Result<i64, String>"),
        "stub_rs={stub_rs}"
    );
    let main_rs = files1.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("mod midi_in;"));
    assert!(main_rs.contains("mod midi_in_direct;"));

    // Pin boundary.lock and verify interior edit to midi.rbst preserves the lock.
    dir.write("boundary.lock", lock1);
    dir.write(
        "midi.rbst",
        r#"
midi :synth_in do
  input  :controller, match: "Updated Controller"
  output :pedalboard, match: "Morningstar"
  operation :send_cc, returns: :i64, effects: [:io] do
    param :channel, :i64
    param :cc, :i64
    param :value, :i64
  end
end
"#,
    );
    domain
        .check(&compose_path, compose_src)
        .expect("interior audio part edit must pass committed boundary.lock");

    // Also verify a pure r2r-midir spec (no operation blocks) passes analyze + emit.
    let dir_real = TempDir::new("pos_audio_real");
    dir_real.write("midi.rbst", AUDIO_MIDI_REAL);
    dir_real.write("app.rbst", CLI_BASIC);
    let real_path = dir_real.path_str("compose.rbst");
    let real_compose = r#"
compose :audio_real_rig do
  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct
  end
end
"#;
    let real_files = domain.emit(&real_path, real_compose).expect("pure midi emit ok");
    assert!(real_files.contains_key("src/midi_in.rs"));
    assert!(real_files.contains_key("src/midi_in_direct.rs"));
    assert!(real_files.contains_key("boundary.lock"));
}

#[test]
fn negative_audio_root_mismatch_cycle_effect_and_shape() {
    let dir = TempDir::new("neg_audio");
    dir.write("bad.rbst", "cli :oops do\n  command :ping do\n  end\nend\n");
    dir.write("midi.rbst", AUDIO_MIDI_DIRECT);
    dir.write("midi_b.rbst", AUDIO_MIDI_REAL);
    dir.write("app.rbst", CLI_BASIC);
    let p = dir.path_str("compose.rbst");

    // 1. Wrong root for dsl: :audio -> E-COMPOSE-DSL-MISMATCH mentioning expected root midi
    let mismatch_err = compile(
        &p,
        r#"compose :bad_root do
  part :bad_audio, "bad.rbst", dsl: :audio
  part :app, dsl: :cli
  output :binary do
    entry :app
  end
end
"#,
    )
    .expect_err("wrong root for dsl: :audio must fail");
    assert!(
        mismatch_err
            .diagnostics
            .iter()
            .any(|d| d.code.as_deref() == Some("E-COMPOSE-DSL-MISMATCH")
                && d.message.contains("expected root midi")),
        "expected E-COMPOSE-DSL-MISMATCH with 'expected root midi', got: {mismatch_err}"
    );

    // 2. Direct cycle between two dsl: :audio parts -> E-COMPOSE-DIRECT-CYCLE
    assert_code(
        compile(
            &p,
            r#"compose :audio_cycle do
  part :midi_a, "midi.rbst", dsl: :audio
  part :midi_b, dsl: :audio
  part :app, dsl: :cli
  output :binary do
    entry :app
    connect :midi_a, to: :midi_b, over: :direct
    connect :midi_b, to: :midi_a, over: :direct
  end
end
"#,
        ),
        "E-COMPOSE-DIRECT-CYCLE",
    );

    // 3. Effect ceiling violation on dsl: :audio provider ([:io] vs allowed [:pure]) -> E-CAP-EFFECT
    assert_code(
        compile(
            &p,
            r#"compose :audio_eff do
  shape :cc_msg do
    field :channel, :i64
    field :cc, :i64
    field :value, :i64
  end
  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli
  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct do
      operation :send_cc, takes: :cc_msg, gives: :i64, effects: [:pure]
    end
  end
end
"#,
        ),
        "E-CAP-EFFECT",
    );

    // 4. Shape field type mismatch on dsl: :audio provider -> E-CAP-SHAPE
    assert_code(
        compile(
            &p,
            r#"compose :audio_shape_bad do
  shape :bad_cc do
    field :channel, :string
    field :cc, :i64
    field :value, :i64
  end
  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli
  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct do
      operation :send_cc, takes: :bad_cc, gives: :i64, effects: [:io]
    end
  end
end
"#,
        ),
        "E-CAP-SHAPE",
    );

    // 5. Return type (gives:) mismatch on dsl: :audio provider -> E-CAP-SHAPE
    assert_code(
        compile(
            &p,
            r#"compose :audio_gives_bad do
  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli
  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct do
      operation :send_cc, gives: :string, effects: [:io]
    end
  end
end
"#,
        ),
        "E-CAP-SHAPE",
    );
}

#[test]
fn live_rustc_deny_warnings_audio_direct_capability_smoke() {
    let dir = TempDir::new("rustc_audio_direct");
    dir.write("midi.rbst", AUDIO_MIDI_DIRECT);
    dir.write("app.rbst", CLI_BASIC);

    let compose_src = r#"
compose :audio_smoke do
  part :midi_in, "midi.rbst", dsl: :audio
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :midi_in, over: :direct do
      operation :send_cc, gives: :i64, effects: [:io]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let files = ComposeDomain::standalone()
        .emit(&compose_path, compose_src)
        .expect("emit audio smoke crate ok");

    for rel in [
        "src/main.rs",
        "src/app.rs",
        "src/midi_in.rs",
        "src/midi_in_direct.rs",
    ] {
        let body = files
            .get(rel)
            .unwrap_or_else(|| panic!("missing emitted file {rel}"));
        dir.write(rel, body);
    }

    // 1. Compile and run the unmodified emitted binary under rustc --edition 2021 -D warnings.
    let bin_path = dir.path.join("audio_smoke_bin");
    let bin_out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "--crate-type", "bin"])
        .arg(dir.path.join("src/main.rs"))
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("spawn rustc for emitted audio binary");
    assert!(
        bin_out.status.success(),
        "rustc -D warnings failed on emitted audio src/main.rs:\n{}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let bin_run = std::process::Command::new(&bin_path)
        .output()
        .expect("execute compiled audio smoke binary");
    assert!(
        bin_run.status.success(),
        "compiled audio smoke binary exited non-zero: {}",
        String::from_utf8_lossy(&bin_run.stderr)
    );

    // 2. Compile and run a --test harness exercising the emitted midi_in_direct capability trait.
    let expected_bits = r2r_core::Effect::Io.to_mask().bits();
    dir.write(
        "src/direct_test.rs",
        &format!(
            "mod midi_in;\nmod midi_in_direct;\n\n#[test]\nfn audio_direct_cap_delegates() {{\n    use midi_in_direct::{{InProcessMidiInCap, MidiInCap, EFFECT_MASK}};\n    assert_eq!(EFFECT_MASK, 0x{expected_bits:04x});\n    let cap = InProcessMidiInCap;\n    let err = cap.send_cc(2, 14, 64).expect_err(\"stub returns Err\");\n    assert!(err.contains(\"midi_in::send_cc\"), \"err={{err}}\");\n}}\n"
        ),
    );
    let test_bin = dir.path.join("audio_direct_test_bin");
    let test_out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(dir.path.join("src/direct_test.rs"))
        .arg("-o")
        .arg(&test_bin)
        .output()
        .expect("spawn rustc --test for audio direct capability");
    assert!(
        test_out.status.success(),
        "rustc --test -D warnings failed on emitted midi_in_direct.rs:\n{}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let test_run = std::process::Command::new(&test_bin)
        .output()
        .expect("run compiled audio direct capability test");
    assert!(
        test_run.status.success(),
        "audio direct capability test failed:\n{}{}",
        String::from_utf8_lossy(&test_run.stdout),
        String::from_utf8_lossy(&test_run.stderr)
    );
}

const AUDIO_DSP_REAL: &str = r#"
audio "guitar_dsp", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 44100
  set :channels, 1
  set :block_size, 256
  set :ring_capacity, 8192

  input :mic, backend: :cpal, match: "Default", channels: 1
  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512
  frame :analysis, from: :harmony, stft: :transients, threshold: 0.15
end
"#;

#[test]
fn positive_audio_dsp_part_direct_boundary_and_lock() {
    let dir = TempDir::new("pos_audio_dsp");
    dir.write("dsp.rbst", AUDIO_DSP_REAL);
    dir.write("app.rbst", CLI_BASIC);

    let compose_src = r#"
compose :audio_dsp_rig do
  part :dsp, dsl: :audio
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :dsp, over: :direct
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (_, analyzed) = compile(&compose_path, compose_src).expect("audio dsp compose analyze ok");
    let dsp_info = analyzed.parts.get("dsp").expect("dsp part analysis");
    assert_eq!(dsp_info.dsl.as_deref(), Some("audio"));
    assert_eq!(dsp_info.detected_root.as_deref(), Some("audio"));

    let domain = ComposeDomain::standalone();
    let files1 = domain.emit(&compose_path, compose_src).expect("audio dsp emit 1 ok");
    let files2 = domain.emit(&compose_path, compose_src).expect("audio dsp emit 2 ok");

    let lock1 = files1.get("boundary.lock").expect("boundary.lock");
    let lock2 = files2.get("boundary.lock").expect("boundary.lock");
    assert_eq!(lock1, lock2, "boundary.lock must be byte-deterministic for audio dsp parts");
    assert!(files1.contains_key("src/dsp.rs"));
    assert!(files1.contains_key("src/dsp_direct.rs"));
    assert!(files1.get("src/main.rs").unwrap().contains("mod dsp;"));

    // Pin boundary.lock and verify interior audio DSP edit preserves the lock.
    dir.write("boundary.lock", lock1);
    dir.write(
        "dsp.rbst",
        &AUDIO_DSP_REAL.replace("threshold: 0.15", "threshold: 0.25"),
    );
    domain
        .check(&compose_path, compose_src)
        .expect("interior audio dsp edit must pass committed boundary.lock");
}

const AUDIO_DSP_ENGINE_REAL: &str = r#"# frozen_string_literal: true
dsp "tape_drive", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :all

  param :drive,  type: :float, min: 0.0,  max: 24.0,    default: 6.0,    unit: :db,     curve: :linear, smooth_ms: 5.0
  param :cutoff, type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz,     curve: :log,    smooth_ms: 8.0
  param :mix,    type: :float, min: 0.0,  max: 1.0,     default: 1.0,    unit: :linear, curve: :linear, smooth_ms: 5.0
  param :bypass, type: :bool,  default: false

  node :sat,  :tanh_drive, drive: :drive
  node :filt, :lowpass,    cutoff: :cutoff, q: 0.707
  node :wet,  :mix,        mix: :mix

  chain [:input, :sat, :filt, :wet, :output]

  law :no_nan_output
  law :bypass_identity
end
"#;

#[test]
fn positive_audio_dsp_engine_part_direct_boundary_and_lock() {
    let dir = TempDir::new("pos_audio_dsp_engine");
    dir.write("fx.rbst", AUDIO_DSP_ENGINE_REAL);
    dir.write("app.rbst", CLI_BASIC);

    let compose_src = r#"
compose :audio_dsp_engine_rig do
  part :fx, dsl: :audio
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :fx, over: :direct
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (_, analyzed) =
        compile(&compose_path, compose_src).expect("audio dsp engine compose analyze ok");
    let fx_info = analyzed.parts.get("fx").expect("fx part analysis");
    assert_eq!(fx_info.dsl.as_deref(), Some("audio"));
    assert_eq!(fx_info.detected_root.as_deref(), Some("dsp"));

    let domain = ComposeDomain::standalone();
    let files1 = domain
        .emit(&compose_path, compose_src)
        .expect("audio dsp engine emit 1 ok");
    let files2 = domain
        .emit(&compose_path, compose_src)
        .expect("audio dsp engine emit 2 ok");

    let lock1 = files1.get("boundary.lock").expect("boundary.lock");
    let lock2 = files2.get("boundary.lock").expect("boundary.lock");
    assert_eq!(
        lock1, lock2,
        "boundary.lock must be byte-deterministic for dsp parts"
    );
    assert!(files1.contains_key("src/fx.rs"));
    assert!(files1.contains_key("src/fx_direct.rs"));
    assert!(files1.get("src/main.rs").unwrap().contains("mod fx;"));

    // Pin boundary.lock and verify interior DSP parameter edit preserves the lock.
    dir.write("boundary.lock", lock1);
    dir.write(
        "fx.rbst",
        &AUDIO_DSP_ENGINE_REAL.replace("default: 6.0", "default: 9.0"),
    );
    domain
        .check(&compose_path, compose_src)
        .expect("interior dsp parameter edit must pass committed boundary.lock");
}

struct MockMcpClientProvider;

impl PartProvider for MockMcpClientProvider {
    fn compile_part(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        Ok(None)
    }

    fn compile_mcp_client(
        &self,
        provider_part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
        bin_name: &str,
    ) -> Result<Option<McpClientArtifact>, CompileError> {
        let mut deps = BTreeMap::new();
        deps.insert(
            "rmcp".to_string(),
            r#"{ version = "=3.10.0", features = ["client", "transport-streamable-http-client"] }"#.to_string(),
        );
        deps.insert("sse-stream".to_string(), r#""0.2.4""#.to_string());
        Ok(Some(McpClientArtifact {
            source: format!(
                "// mock real client for {} (bin {})\npub fn set_addr(_flag: Option<String>) {{}}\npub async fn ping(msg: String) -> Result<String, String> {{ Ok(format!(\"pong:{{msg}}\")) }}\n",
                provider_part.name, bin_name
            ),
            default_addr: Some("127.0.0.1:7400".to_string()),
            deps,
        }))
    }
}

#[test]
fn positive_synthesized_fileless_mcp_cli_and_custom_mcp_client_artifact() {
    let dir = TempDir::new("synth_mcp_cli");
    dir.write("server.rbst", MCP_HTTP_7400);
    let compose_src = r#"
compose "my-tool" do
  part :daemon, "server.rbst", dsl: :mcp
  part :cli, dsl: :cli

  output :binary do
    serve :daemon
    connect :cli, to: :daemon, over: :mcp
    entry :cli
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");

    // 1. Standalone (NoopPartProvider): fileless cli is marked synthesized and emits fallback stub dispatch.
    let (_, analyzed) = compile(&compose_path, compose_src).expect("fileless mcp cli analyzes ok");
    assert!(analyzed.parts["cli"].synthesized, "cli part must be marked synthesized");
    assert!(!analyzed.parts["daemon"].synthesized, "daemon part must not be synthesized");

    let standalone_files = ComposeDomain::standalone()
        .emit(&compose_path, compose_src)
        .expect("standalone emit ok");
    let stub_cli = standalone_files.get("src/cli.rs").expect("src/cli.rs");
    assert!(stub_cli.contains("pub fn run_from(args: &[String]) -> std::process::ExitCode"));
    assert!(stub_cli.contains("--daemon-addr"));
    assert!(stub_cli.contains("crate::daemon_client::set_addr("));
    assert!(stub_cli.contains("\"ping\" => cmd_ping(cmd_args)"));
    assert!(stub_cli.contains("DaemonClient::from_env()"));
    let stub_client = standalone_files.get("src/daemon/client.rs").expect("src/daemon/client.rs");
    assert!(stub_client.contains("pub fn set_addr(flag: Option<String>)"));

    // 2. Custom provider returning McpClientArtifact: merges deps and wires async client calls.
    let provider_files = ComposeDomain::with_provider(Arc::new(MockMcpClientProvider))
        .emit(&compose_path, compose_src)
        .expect("provider emit ok");
    let real_client = provider_files.get("src/daemon/client.rs").expect("src/daemon/client.rs");
    assert!(real_client.contains("// mock real client for daemon (bin my-tool)"));
    let cargo_toml = provider_files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo_toml.contains("rmcp ="), "Cargo.toml missing rmcp:\n{cargo_toml}");
    assert!(cargo_toml.contains("sse-stream = \"0.2.4\""), "Cargo.toml missing sse-stream:\n{cargo_toml}");
    let real_cli = provider_files.get("src/cli.rs").expect("src/cli.rs");
    assert!(real_cli.contains("crate::daemon_client::ping(val_msg)"), "cli.rs={real_cli}");
    let main_rs = provider_files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("cli::run_from(&args)"), "main.rs={main_rs}");
    assert!(main_rs.contains("dispatch_serve(target, &args)"), "main.rs={main_rs}");

    // 3. Explicit missing file path on :cli MUST still fail with E-COMPOSE-PART-NO-FILE.
    assert_code(
        compile(
            &compose_path,
            r#"
compose "my-tool" do
  part :daemon, "server.rbst", dsl: :mcp
  part :cli, "missing_explicit.rbst", dsl: :cli
  output :binary do
    serve :daemon
    connect :cli, to: :daemon, over: :mcp
    entry :cli
  end
end
"#,
        ),
        "E-COMPOSE-PART-NO-FILE",
    );
}

#[test]
fn live_rustc_deny_warnings_empty_shape_direct_ergonomics() {
    let dir = TempDir::new("rustc_direct_empty_shape");
    dir.write(
        "eng.rbst",
        r#"
core "eng_core", version: "0.1.0" do
  step :ping, returns: :i64, effects: [:pure] do
  end
end
"#,
    );
    dir.write("app.rbst", CLI_BASIC);
    let compose_src = r#"
compose :empty_shape_smoke do
  part :eng, dsl: :zero_core
  part :app, dsl: :cli

  output :binary do
    entry :app
    connect :app, to: :eng, over: :direct do
      operation :ping, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let files = ComposeDomain::standalone()
        .emit(&compose_path, compose_src)
        .expect("emit ok");
    let direct_rs = files.get("src/eng_direct.rs").expect("src/eng_direct.rs");
    assert!(direct_rs.contains("pub const PROVIDER: &str = \"eng\";"));
    assert!(direct_rs.contains("pub const OPERATIONS: &[&str] = &[\"ping\"];"));
    assert!(direct_rs.contains("pub type DynEngCap = std::sync::Arc<dyn EngCap>;"));
    assert!(direct_rs.contains("pub const fn new() -> Self"));

    for rel in ["src/main.rs", "src/app.rs", "src/eng.rs", "src/eng_direct.rs"] {
        dir.write(rel, files.get(rel).expect(rel));
    }
    let bin_path = dir.path.join("empty_shape_smoke_bin");
    let out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings", "--crate-type", "bin"])
        .arg(dir.path.join("src/main.rs"))
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("spawn rustc");
    assert!(
        out.status.success(),
        "rustc -D warnings failed on empty_shape_smoke:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ui_nsh_part_detection_mismatches_and_features_cargo_emission() {
    let dir = TempDir::new("ui_nsh_compose");
    dir.write(
        "nsh_short.rbst",
        r#"
nsh "counter" do
  state :open, :bool, default: false
  view :App do
    when "@open" do
      text "hi"
    end
  end
end
"#,
    );
    dir.write(
        "nsh_ui.rbst",
        r#"
ui "counter", crate: :nsh do
  view :App do
    text "hi"
  end
end
"#,
    );
    dir.write(
        "gpui_ui.rbst",
        r#"
ui "editor" do
  window :main do
  end
end
"#,
    );

    let p = dir.path_str("compose.rbst");

    // 1. part :app, dsl: :ui, crate: :nsh with nsh "..." file containing when -> OK
    let (ir_short, an_short) = compile(
        &p,
        r#"
compose :nsh_short_app do
  part :app, "nsh_short.rbst", dsl: :ui, crate: :nsh
  output :binary do
    entry :app
  end
end
"#,
    )
    .expect("nsh shorthand with when compiles");
    assert_eq!(an_short.parts["app"].detected_root.as_deref(), Some("nsh"));
    // Empty PartArtifact::features omits [features] in Cargo.toml.
    let no_feat_files = emit_crate(&ir_short, &an_short, &r2r_compose::NoopPartProvider).expect("emit ok");
    assert!(!no_feat_files["Cargo.toml"].contains("[features]"));

    // 2. part :app, dsl: :ui, crate: :nsh with ui "...", crate: :nsh -> OK
    let (_, an_ui) = compile(
        &p,
        r#"
compose :nsh_ui_app do
  part :app, "nsh_ui.rbst", dsl: :ui, crate: :nsh
  output :binary do
    entry :app
  end
end
"#,
    )
    .expect("ui with crate: :nsh compiles");
    assert_eq!(an_ui.parts["app"].detected_root.as_deref(), Some("ui"));

    // 3. part :app, dsl: :ui, crate: :nsh with GPUI file -> E-COMPOSE-DSL-MISMATCH
    assert_code(
        compile(
            &p,
            r#"
compose :bad_nsh do
  part :app, "gpui_ui.rbst", dsl: :ui, crate: :nsh
  output :binary do
    entry :app
  end
end
"#,
        ),
        "E-COMPOSE-DSL-MISMATCH",
    );

    // 4. part :app, dsl: :ui, crate: :gpui with ui "...", crate: :nsh, nsh "..." (with when), or unknown crate -> E-COMPOSE-DSL-MISMATCH
    assert_code(
        compile(
            &p,
            r#"
compose :bad_gpui do
  part :app, "nsh_ui.rbst", dsl: :ui, crate: :gpui
  output :binary do
    entry :app
  end
end
"#,
        ),
        "E-COMPOSE-DSL-MISMATCH",
    );
    assert_code(
        compile(
            &p,
            r#"
compose :bad_gpui_short do
  part :app, "nsh_short.rbst", dsl: :ui, crate: :gpui
  output :binary do
    entry :app
  end
end
"#,
        ),
        "E-COMPOSE-DSL-MISMATCH",
    );
    dir.write(
        "other_ui.rbst",
        r#"
ui "other", crate: :egui do
  window :main do
  end
end
"#,
    );
    assert_code(
        compile(
            &p,
            r#"
compose :bad_gpui_other do
  part :app, "other_ui.rbst", dsl: :ui, crate: :gpui
  output :binary do
    entry :app
  end
end
"#,
        ),
        "E-COMPOSE-DSL-MISMATCH",
    );

    // 5. PartArtifact::features merged & deduplicated into [features] + optional = true preserved
    let mut art = PartArtifact::new("pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n");
    art.deps.insert(
        "nsh-platform-macos".into(),
        r#"{ version = "0.8.1", default-features = false, optional = true }"#.into(),
    );
    art.features.insert(
        "desktop-macos".into(),
        vec!["dep:nsh-platform-macos".into(), "dep:nsh-platform-macos".into()],
    );
    art.features.insert("desktop-windows".into(), vec!["dep:nsh-platform-windows".into()]);
    let mut prov = MockProvider { artifacts: BTreeMap::new() };
    prov.artifacts.insert("app".into(), art);
    let with_feat_files = emit_crate(&ir_short, &an_short, &prov).expect("emit with features ok");
    let cargo = &with_feat_files["Cargo.toml"];
    assert!(cargo.contains(r#"nsh-platform-macos = { version = "0.8.1", default-features = false, optional = true }"#), "cargo={cargo}");
    assert!(cargo.contains("[features]\ndefault = []\ndesktop-macos = [\"dep:nsh-platform-macos\"]\ndesktop-windows = [\"dep:nsh-platform-windows\"]\n"), "cargo={cargo}");

    // 6. Updated crate error wording mentions :gpui or :nsh
    let needs_err = compile(&p, "compose :e1 do\n  part :ed, dsl: :ui\n  output :binary do\n    entry :ed\n  end\nend\n").unwrap_err();
    assert!(needs_err.diagnostics[0].message.contains(":gpui or :nsh"));
    let bad_crate_err = compile(&p, "compose :e2 do\n  part :ed, dsl: :ui, crate: :egui\n  output :binary do\n    entry :ed\n  end\nend\n").unwrap_err();
    assert!(bad_crate_err.diagnostics[0].message.contains(":gpui or :nsh"));
}

#[test]
fn emit_binary_forwards_over_lsp_links_to_provider_and_skips_program_part() {
    use std::sync::Mutex;

    let dir = TempDir::new("compose_lsp_forward");
    dir.write(
        "app.rbst",
        r#"
ui "editor_ui", crate: :gpui do
  window :main do
  end
end
"#,
    );
    let compose_src = r#"
compose :editor_app do
  part :language, external: true, command: "r2r lsp"
  part :app, dsl: :ui, crate: :gpui
  output :binary do
    entry :app
    connect :app, to: :language, over: :lsp
  end
end
"#;
    let p = dir.path_str("compose.rb");
    let (ir, an) = compile(&p, compose_src).expect("compile compose with :lsp link");

    struct RecordingProvider {
        seen_links: Mutex<Vec<(String, Vec<r2r_compose::AnalyzedLink>)>>,
    }
    impl PartProvider for RecordingProvider {
        fn compile_part(
            &self,
            _part: &r2r_compose::PartSpec,
            _resolved_path: &str,
            _source: &str,
        ) -> Result<Option<PartArtifact>, r2r_core::diagnostic::CompileError> {
            Ok(None)
        }

        fn compile_part_with_links(
            &self,
            part: &r2r_compose::PartSpec,
            _resolved_path: &str,
            _source: &str,
            links: &[r2r_compose::AnalyzedLink],
        ) -> Result<Option<PartArtifact>, r2r_core::diagnostic::CompileError> {
            self.seen_links
                .lock()
                .unwrap()
                .push((part.name.clone(), links.to_vec()));
            Ok(Some(PartArtifact::new(
                "pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n",
            )))
        }
    }

    let prov = RecordingProvider {
        seen_links: Mutex::new(Vec::new()),
    };
    let files = emit_crate(&ir, &an, &prov).expect("emit composed binary with :lsp");
    let seen = prov.seen_links.lock().unwrap();
    assert_eq!(seen.len(), 1, "only domain part :app should be compiled");
    assert_eq!(seen[0].0, "app");
    assert_eq!(seen[0].1.len(), 1, "over: :lsp link must be forwarded to :app");
    assert_eq!(seen[0].1[0].consumer, "app");
    assert_eq!(seen[0].1[0].provider, "language");
    assert_eq!(seen[0].1[0].over, r2r_compose::Transport::Lsp);
    assert_eq!(seen[0].1[0].provider_command, vec!["r2r".to_string(), "lsp".to_string()]);
    assert!(!files.contains_key("src/language.rs"), "program part must not emit a Rust module");
    assert!(!files.contains_key("src/language/client.rs"), "LSP link must not emit an MCP client");
}

#[test]
fn lsp_link_populates_provider_command_from_program_part() {
    let dir = TempDir::new("compose_lsp_provider_cmd");
    dir.write(
        "editor.rbst",
        r#"
ui "editor_ui", crate: :gpui do
  window :main do
  end
end
"#,
    );
    let compose_src = r#"
compose :editor_workspace do
  part :language, external: true, command: "rust-analyzer --stdio"
  part :editor, dsl: :ui, crate: :gpui
  output :binary do
    entry :editor
    connect :editor, to: :language, over: :lsp
  end
end
"#;
    let p = dir.path_str("compose.rb");
    let (_ir, an) = compile(&p, compose_src).expect("compile compose with :lsp link");
    assert_eq!(an.links.len(), 1);
    let link = &an.links[0];
    assert_eq!(link.consumer, "editor");
    assert_eq!(link.provider, "language");
    assert_eq!(link.over, r2r_compose::Transport::Lsp);
    assert_eq!(
        link.provider_command,
        vec!["rust-analyzer".to_string(), "--stdio".to_string()]
    );
}


#[test]
fn mcp_events_route_propagates_to_analyzed_link() {
    let dir = TempDir::new("events_route_link");
    dir.write(
        "daemon.rbst",
        r#"
mcp "daemon", version: "0.1.0" do
  setting :port, env: "EV_PORT", type: :i64, default: 7420
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
  transport :http, port: setting(:port), events_route: "/events", events_handler: "sse_mod::events"
end
"#,
    );
    let with_route = r#"
compose :events_workspace do
  shape :ping_req do
    field :msg, :string
  end

  part :daemon, dsl: :mcp
  part :client, dsl: :cli

  output :binary do
    serve :daemon
    entry :client
    connect :client, to: :daemon, over: :mcp do
      operation :ping, takes: :ping_req
    end
  end
end
"#;
    let path = dir.path_str("compose.rbst");
    let (_ir, analyzed) = compile(&path, with_route).expect("events_route compose ok");
    assert_eq!(analyzed.links.len(), 1);
    assert_eq!(
        analyzed.links[0].events_route.as_deref(),
        Some("/events"),
        "events_route must propagate to the :mcp link"
    );

    dir.write(
        "plain.rbst",
        r#"
mcp "plain", version: "0.1.0" do
  setting :port, env: "PLAIN_PORT", type: :i64, default: 7421
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
  transport :http, port: setting(:port)
end
"#,
    );
    let without_route = r#"
compose :plain_workspace do
  shape :ping_req do
    field :msg, :string
  end

  part :plain, dsl: :mcp
  part :client, dsl: :cli

  output :binary do
    serve :plain
    entry :client
    connect :client, to: :plain, over: :mcp do
      operation :ping, takes: :ping_req
    end
  end
end
"#;
    let (_ir, plain) = compile(&path, without_route).expect("plain compose ok");
    assert_eq!(plain.links.len(), 1);
    assert_eq!(
        plain.links[0].events_route, None,
        "omitted events_route must yield None on the link"
    );
}



#[test]
fn mcp_declarative_event_stream_propagates_to_analyzed_link() {
    let dir = TempDir::new("decl_event_stream_link");
    dir.write(
        "daemon.rbst",
        r#"
mcp "daemon", version: "0.1.0" do
  setting :port, env: "EV_PORT", type: :i64, default: 7422
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
  transport :http, port: setting(:port)
  event_stream "/events", ring: 512, keepalive_secs: 15
end
"#,
    );
    let spec = r#"
compose :decl_events_workspace do
  shape :ping_req do
    field :msg, :string
  end

  part :daemon, dsl: :mcp
  part :client, dsl: :cli

  output :binary do
    serve :daemon
    entry :client
    connect :client, to: :daemon, over: :mcp do
      operation :ping, takes: :ping_req
    end
  end
end
"#;
    let path = dir.path_str("compose.rbst");
    let (_ir, analyzed) = compile(&path, spec).expect("declarative event_stream compose ok");
    assert_eq!(analyzed.links.len(), 1);
    assert_eq!(
        analyzed.links[0].events_route.as_deref(),
        Some("/events"),
        "declarative event_stream must propagate to AnalyzedLink.events_route"
    );
}
