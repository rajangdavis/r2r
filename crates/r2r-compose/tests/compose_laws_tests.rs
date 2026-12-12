use r2r_compose::{
    build_reflection, compile, emit_crate, ComposeDomain, PartArtifact, PartProvider, PartSpec,
};
use r2r_core::{CompileError, CompilePolicy, Domain, InvariantSuite};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir { path: PathBuf }

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "r2r_compose_laws_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, content: &str) {
        fs::write(self.path.join(rel), content).expect("write fixture");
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

const AUTH_PURE: &str = r#"
core "auth_core", version: "0.1.0" do
  step :scope_union, returns: :i64, effects: [:pure] do
    param :a, :i64
    param :b, :i64
  end
  step :scope_contains, returns: :bool, effects: [:pure] do
    param :x, :i64
    param :y, :i64
  end
end
"#;

const AUTH_IO: &str = r#"
core "auth_core", version: "0.1.0" do
  step :fetch, returns: :i64, effects: [:io] do
    param :a, :i64
  end
end
"#;

const WEB_SRC: &str = r##"
application "hello_web", version: "0.1.0" do
  set :rust, :none
  set :port, 8080
  get "/", description: "Root greeting" do
    text("hello")
  end
end
"##;

const MCP_SRC: &str = r#"
mcp "mcp_server", version: "0.1.0" do
  setting :port, env: "MCP_PORT", type: :i64, default: 7411
  params :PingParams do
    field :msg, :string
  end
  tool :ping, params: :PingParams do
  end
end
"#;

fn write_base(dir: &TempDir) {
    dir.write("auth.rbst", AUTH_PURE);
    dir.write("web.rbst", WEB_SRC);
    dir.write("mcp_server.rbst", MCP_SRC);
}

#[derive(Clone)]
struct FakeMcpProvider {
    artifact: PartArtifact,
}

impl PartProvider for FakeMcpProvider {
    fn compile_part(
        &self,
        part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        if part.name == "mcp_server" {
            Ok(Some(self.artifact.clone()))
        } else {
            Ok(None)
        }
    }
}

fn fake_mcp_provider() -> Arc<FakeMcpProvider> {
    let mut artifact = PartArtifact::new(
        "pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n",
    );
    artifact.deps.insert("rmcp".to_string(), "\"3.10.0\"".to_string());
    Arc::new(FakeMcpProvider { artifact })
}

const COMPOSE_LAWS: &str = r#"
compose :campfire_laws do
  shape :Pair do
    field :a, :i64
    field :b, :i64
  end

  shape :Scope do
    field :x, :i64
    field :y, :i64
  end

  part :auth, dsl: :zero_core
  part :web, dsl: :web
  part :mcp_server, dsl: :mcp, optional: true

  output :binary do
    serve :mcp_server
    entry :web
    connect :web, to: :auth, over: :direct do
      operation :scope_union, takes: :Pair, gives: :i64, effects: [:pure]
      operation :scope_contains, takes: :Scope, gives: :bool, effects: [:pure]
    end
  end

  law :direct_contract do
    require_acyclic :direct
    require_pure :direct
    forbid_external
    require_direct :web, to: :auth, ops: [:scope_union, :scope_contains]
    shared_provider :auth, consumers: [:web], over: :direct
    require_optional :mcp_server
  end

  law :union_contains, cases: 64 do
    forall :a, :i64, range: 0..64
    forall :b, :i64, range: 0..64
    assert auth.scope_contains(auth.scope_union(a, b), a)
  end
end
"#;

#[test]
fn composes_zero_core_web_optional_mcp_and_composition_laws() {
    let dir = TempDir::new("positive");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");
    let provider = fake_mcp_provider();
    let (ir, analyzed) = compile(&path, COMPOSE_LAWS).expect("compile compose laws");
    let files = emit_crate(&ir, &analyzed, provider.as_ref()).expect("emit compose laws");

    let laws_rs = files.get("src/compose_laws.rs").expect("compose_laws.rs emitted");
    assert!(laws_rs.contains("fn law_direct_contract()"));
    assert!(laws_rs.contains("fn law_union_contains()"));
    assert!(laws_rs.contains("for _ in 0..64u32 {"));
    assert!(laws_rs.contains("use crate::auth;"));
    assert!(laws_rs.contains("auth::scope_contains(auth::scope_union(a, b), a)"));
    assert!(laws_rs.contains("const OPTIONAL_PARTS: &[&str] = &[\"mcp_server\"];"));
    assert!(laws_rs.contains("const ENTRY_PART: Option<&str> = Some(\"web\");"));
    assert!(laws_rs.contains("direct_edges_acyclic()"));
    assert_eq!(laws_rs.matches("fn law_direct_contract()").count(), 1, "duplicate structural law fns:\n{laws_rs}");
    assert!(laws_rs.contains("require_acyclic :direct violated for law 'direct_contract'"), "{laws_rs}");
    assert!(laws_rs.contains("require_pure :direct violated for law 'direct_contract'"), "{laws_rs}");
    assert!(laws_rs.contains("forbid_external violated for law 'direct_contract'"), "{laws_rs}");

    let main_rs = files.get("src/main.rs").expect("main.rs emitted");
    assert!(main_rs.contains("#[allow(dead_code)]\nmod auth_direct;"));
    assert!(main_rs.contains("#[allow(dead_code)]\nmod web;"));
    assert!(main_rs.contains("#[cfg(feature = \"mcp_server\")]\n#[allow(dead_code)]\nmod mcp_server;"));
    assert!(main_rs.contains("#[cfg(not(feature = \"mcp_server\"))]"));
    assert!(main_rs.contains("optional part 'mcp_server' was disabled at build time"));
    assert!(main_rs.contains("no default serve target; run with 'serve <part>'"));
    assert!(main_rs.contains("#[cfg(test)]\nmod compose_laws;"));
    assert!(!main_rs.contains("None => mcp_server::run()"));

    let cargo = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo.contains("default = [\"mcp_server\"]"), "cargo:\n{cargo}");
    assert!(cargo.contains("mcp_server = [\"dep:rmcp\"]"), "cargo:\n{cargo}");
    assert!(cargo.contains("rmcp = { version = \"3.10.0\", optional = true }"), "cargo:\n{cargo}");
    assert!(cargo.contains("[lints.rust]"), "cargo:\n{cargo}");
    assert!(cargo.contains("unexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(kani)'] }"), "cargo:\n{cargo}");

    let table = build_reflection(&ir, &analyzed);
    assert_eq!(table.laws.len(), 2);
    let direct = table.laws.iter().find(|l| l.name == "direct_contract").expect("structural law");
    assert_eq!(direct.cases, 1);
    assert!(!direct.is_property);
    let prop = table.laws.iter().find(|l| l.name == "union_contains").expect("property law");
    assert_eq!(prop.cases, 64);
    assert!(prop.is_property);

    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("reflected laws satisfy universal invariants (not vacuous)");
}

fn assert_code(res: Result<impl std::fmt::Debug, CompileError>, expected: &str) {
    let err = res.expect_err(&format!("expected {expected}, but succeeded"));
    let codes: Vec<&str> = err.diagnostics.iter().filter_map(|d| d.code.as_deref()).collect();
    assert!(codes.contains(&expected), "expected {expected}, got {codes:?}: {err}");
}

fn minimal_parts() -> &'static str {
    "  part :auth, dsl: :zero_core\n  part :web, dsl: :web\n"
}

#[test]
fn negative_law_bodies_empty_duplicate_and_vacuous() {
    let dir = TempDir::new("neg_law_bodies");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");
    let empty = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :empty do\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &empty), "E-COMPOSE-LAW-EMPTY");

    let dup = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :d do\n    forbid_external\n  end\n  law :d do\n    forbid_external\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &dup), "E-COMPOSE-LAW-DUP");

    let vacuous = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :v, cases: 0 do\n    assert true\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &vacuous), "E-COMPOSE-LAW-VACUOUS");
}

#[test]
fn negative_optional_entry_and_optional_law_violation() {
    let dir = TempDir::new("neg_optional");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");
    let entry = r#"
compose :x do
  part :mcp_server, dsl: :mcp, optional: true
  output :binary do
    entry :mcp_server
  end
end
"#;
    assert_code(compile(&path, entry), "E-COMPOSE-OPTIONAL-ENTRY");

    let law = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :opt do\n    require_optional :web\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &law), "E-COMPOSE-LAW-OPTIONAL");
}

#[test]
fn negative_unknown_op_and_impure_op_and_require_pure() {
    let dir = TempDir::new("neg_ops");
    dir.write("auth.rbst", AUTH_IO);
    dir.write("web.rbst", WEB_SRC);
    let path = dir.path_str("compose.rbst");

    let unknown = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct
  end
  law :u, cases: 4 do
    forall :a, :i64, range: 0..4
    assert auth.nope(a)
  end
end
"#;
    assert_code(compile(&path, unknown), "E-COMPOSE-LAW-UNKNOWN-OP");

    let impure_body = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct
  end
  law :u, cases: 4 do
    forall :a, :i64, range: 0..4
    assert auth.fetch(a)
  end
end
"#;
    assert_code(compile(&path, impure_body), "E-COMPOSE-LAW-IMPURE");

    let pure_law = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct
  end
  law :p do
    require_pure :direct
  end
end
"#;
    assert_code(compile(&path, pure_law), "E-COMPOSE-LAW-PURE");
}

#[test]
fn negative_external_direct_and_shared_provider_laws() {
    let dir = TempDir::new("neg_struct");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");

    let external = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  part :remote, external: true do
    operation :ping
  end
  output :binary do
    entry :web
  end
  law :f do
    forbid_external
  end
end
"#;
    assert_code(compile(&path, external), "E-COMPOSE-LAW-EXTERNAL");

    let require_direct = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct
  end
  law :d do
    require_direct :web, to: :auth, ops: [:not_wired]
  end
end
"#;
    assert_code(compile(&path, require_direct), "E-COMPOSE-LAW-DIRECT");

    let shared = r#"
compose :x do
  part :auth, dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct
  end
  law :s do
    shared_provider :auth, consumers: [:web, :ghost], over: :direct
  end
end
"#;
    assert_code(compile(&path, shared), "E-COMPOSE-LAW-SHARED");
}

#[test]
fn compose_domain_standalone_still_emits_laws_without_a_provider() {
    let dir = TempDir::new("standalone");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");
    let files = ComposeDomain::standalone()
        .emit(&path, COMPOSE_LAWS)
        .expect("standalone emit");
    assert!(files.contains_key("src/compose_laws.rs"));
    assert!(files.contains_key("src/main.rs"));
}

const COMPOSE_INCLUSIVE_LAWS: &str = r#"
compose :campfire_inclusive do
  shape :Pair do
    field :a, :i64
    field :b, :i64
  end

  shape :Scope do
    field :x, :i64
    field :y, :i64
  end

  part :auth, dsl: :zero_core
  part :web, dsl: :web

  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct do
      operation :scope_union, takes: :Pair, gives: :i64, effects: [:pure]
      operation :scope_contains, takes: :Scope, gives: :bool, effects: [:pure]
    end
  end

  law :arch do
    require_acyclic :direct
    require_pure :direct
    forbid_external
    require_direct :web, to: :auth, ops: [:scope_union]
    shared_provider :auth, consumers: [:web], over: :direct
  end

  law :incl, cases: 8 do
    forall :b, :i64, range: 0..=63
    assert auth.scope_contains(b, b)
  end
end
"#;

#[test]
fn multi_assertion_structural_law_emits_single_fn_and_inclusive_ranges() {
    let dir = TempDir::new("inclusive");
    write_base(&dir);
    let path = dir.path_str("compose.rbst");
    let provider = fake_mcp_provider();
    let (ir, analyzed) = compile(&path, COMPOSE_INCLUSIVE_LAWS).expect("compile inclusive law");
    let files = emit_crate(&ir, &analyzed, provider.as_ref()).expect("emit inclusive law");
    let laws = files.get("src/compose_laws.rs").expect("laws emitted");

    assert_eq!(laws.matches("fn law_arch()").count(), 1, "duplicate structural law fns:\n{laws}");
    assert!(laws.contains("assert!(direct_edges_acyclic()"));
    assert!(laws.contains("DIRECT_OP_MASKS.iter().all(|&(_, _, mask)| mask == 0)"));
    assert!(laws.contains("assert!(EXTERNAL_PARTS.is_empty()"));
    assert!(laws.contains("has_link(\"web\", \"auth\", \"direct\")"));
    assert!(laws.contains("fn law_incl()"));
    assert!(laws.contains("(0i128 + (next_u64(&mut seed) % 64u64) as i128) as i64"), "inclusive sampling:\n{laws}");

    let empty_excl = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :e, cases: 4 do\n    forall :a, :i64, range: 5...5\n    assert true\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &empty_excl), "E-COMPOSE-LAW-USAGE");
    let empty_incl = format!("compose :x do\n{}  output :binary do\n    entry :web\n  end\n  law :e, cases: 4 do\n    forall :a, :i64, range: 5..=4\n    assert true\n  end\nend\n", minimal_parts());
    assert_code(compile(&path, &empty_incl), "E-COMPOSE-LAW-USAGE");
}

#[test]
fn inclusive_range_normalization_preserves_strings_and_comments() {
    let dir = TempDir::new("range_str_safe");
    dir.write("auth..=v1.rbst", AUTH_PURE);
    dir.write("web.rbst", WEB_SRC);
    let path = dir.path_str("compose.rbst");
    let src = r#"
# comment mentioning 0..=63 must stay untouched
compose :range_str_safe do
  part :auth, "auth..=v1.rbst", dsl: :zero_core
  part :web, dsl: :web
  output :binary do
    entry :web
    connect :web, to: :auth, over: :direct do
      operation :scope_contains, gives: :bool, effects: [:pure]
    end
  end
  law :incl_safe, cases: 4 do
    forall :b, :i64, range: 0..=63
    assert auth.scope_contains(b, b)
  end
end
"#;
    let (ir, _analyzed) = compile(&path, src).expect("string path containing ..= must not be corrupted");
    let auth = ir.part("auth").expect("auth part present");
    match &auth.kind {
        r2r_compose::PartKind::DomainFile { file, .. } => assert_eq!(file, "auth..=v1.rbst"),
        other => panic!("unexpected part kind: {other:?}"),
    }
}
