use r2r_compose::{
    build_reflection, compile, emit_crate, PartArtifact, PartProvider, PartSpec,
};
use r2r_core::reflect::{ReflectCrate, ReflectExtern, ReflectionTable, REFLECTION_SCHEMA_VERSION};
use r2r_core::CompileError;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "r2r_compose_pure_dsl_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, body: &str) {
        fs::write(self.path.join(rel), body).expect("write fixture");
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

const AUTH_SRC: &str = r#"
core "pure_auth", version: "0.1.0" do
  step :scope_union, returns: :i64, effects: [:pure] do
    param :a, :i64
    param :b, :i64
  end
end
"#;

const WEB_SRC: &str = r##"
application "pure_web", version: "0.1.0" do
  set :rust, :none
  get "/", description: "Root greeting" do
    text("hello")
  end
end
"##;

fn fixtures(tag: &str) -> (TempDir, String) {
    let dir = TempDir::new(tag);
    dir.write("auth.rbst", AUTH_SRC);
    dir.write("web.rbst", WEB_SRC);
    let path = dir.path_str("compose.rbst");
    (dir, path)
}

fn compose_src(set_line: &str) -> String {
    format!(
        "compose :pure_demo do\n{set_line}  part :auth, dsl: :zero_core\n  part :web, dsl: :web\n  output :binary do\n    entry :web\n  end\nend\n"
    )
}

fn table(part: &str, items: usize, externs: usize, crates: usize) -> ReflectionTable {
    let mut table = ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "mock".to_string(),
        domain: "mock".to_string(),
        root_keyword: "mock".to_string(),
        unit_name: part.to_string(),
        version: "0.1.0".to_string(),
        source: format!("{part}.rbst"),
        pure_dsl: true,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: items,
        types: Vec::new(),
        entrypoints: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    };
    for i in 0..externs {
        table.externs.push(ReflectExtern {
            name: format!("ffi_{i}"),
            line: 1,
            params: Vec::new(),
            return_type: "()".to_string(),
            fallible: false,
            effects: Vec::new(),
        });
    }
    for i in 0..crates {
        table.crates.push(ReflectCrate { name: format!("crate_{i}"), version: "1".to_string() });
    }
    table
}

struct TableProvider {
    tables: BTreeMap<String, ReflectionTable>,
}

impl PartProvider for TableProvider {
    fn compile_part(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        Ok(None)
    }

    fn part_reflection(
        &self,
        part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<ReflectionTable>, CompileError> {
        Ok(self.tables.get(&part.name).cloned())
    }
}

fn clean_provider() -> TableProvider {
    let mut tables = BTreeMap::new();
    tables.insert("auth".to_string(), table("auth", 0, 0, 0));
    tables.insert("web".to_string(), table("web", 0, 0, 0));
    TableProvider { tables }
}

const RUSQLITE: &str = r#"{ version = "0.42", features = ["bundled"] }"#;

struct DepProvider;

impl PartProvider for DepProvider {
    fn compile_part(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        let mut artifact = PartArtifact::new(
            "pub fn run() -> std::process::ExitCode { std::process::ExitCode::SUCCESS }\n",
        );
        artifact.deps.insert("rusqlite".to_string(), RUSQLITE.to_string());
        Ok(Some(artifact))
    }
}

fn error_codes(err: &CompileError) -> Vec<&str> {
    err.diagnostics.iter().filter_map(|d| d.code.as_deref()).collect()
}

#[test]
fn pure_dsl_none_passes_when_all_parts_are_escape_free() {
    let (_dir, path) = fixtures("clean");
    let (ir, analyzed) = compile(&path, &compose_src("  set :rust, :none\n")).expect("compile");
    assert!(ir.pure_dsl);
    assert!(build_reflection(&ir, &analyzed).pure_dsl);
    let files = emit_crate(&ir, &analyzed, &clean_provider()).expect("pure parts emit");
    assert!(files.get("Cargo.toml").is_some());
}

#[test]
fn pure_dsl_none_rejects_rust_items_externs_and_crates() {
    let (_dir, path) = fixtures("escapes");
    let (ir, analyzed) = compile(&path, &compose_src("  set :rust, :none\n")).expect("compile");
    for (items, externs, crates) in [(1usize, 0usize, 0usize), (0, 1, 0), (0, 0, 1)] {
        let mut tables = clean_provider().tables;
        tables.insert("web".to_string(), table("web", items, externs, crates));
        let err = emit_crate(&ir, &analyzed, &TableProvider { tables })
            .expect_err("rust escape must be rejected");
        assert!(
            error_codes(&err).contains(&"E-INV-RUST-ESCAPE"),
            "codes: {:?}: {err}",
            error_codes(&err)
        );
        assert!(err.to_string().contains("'web'"), "must name the offending part: {err}");
    }
}

#[test]
fn rust_allow_and_omitted_policy_permit_rust_items() {
    let (_dir, path) = fixtures("allow");
    for set_line in ["  set :rust, :allow\n", ""] {
        let (ir, analyzed) = compile(&path, &compose_src(set_line)).expect("compile");
        assert!(!ir.pure_dsl);
        assert!(!build_reflection(&ir, &analyzed).pure_dsl);
        let mut tables = BTreeMap::new();
        tables.insert("auth".to_string(), table("auth", 0, 0, 0));
        tables.insert("web".to_string(), table("web", 3, 2, 1));
        emit_crate(&ir, &analyzed, &TableProvider { tables }).expect("escape allowed");
    }
}

#[test]
fn invalid_set_rust_values_duplicates_and_unknown_keys_are_rejected() {
    let (_dir, path) = fixtures("bad_set");
    for (src, label) in [
        (compose_src("  set :rust, :bogus\n"), "invalid value"),
        (compose_src("  set :rust, :none\n  set :rust, :allow\n"), "duplicate"),
        (compose_src("  set :lang, :none\n"), "unknown key"),
    ] {
        let err = compile(&path, &src).expect_err(label);
        assert!(
            error_codes(&err).contains(&"E-COMPOSE-SET"),
            "{label}: {:?}",
            error_codes(&err)
        );
    }
}

#[test]
fn duplicate_rusqlite_dependency_merges_into_single_entry() {
    let (_dir, path) = fixtures("rusqlite");
    let (ir, analyzed) = compile(&path, &compose_src("")).expect("compile");
    let files = emit_crate(&ir, &analyzed, &DepProvider).expect("emit");
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert_eq!(cargo.matches("rusqlite").count(), 1, "cargo:\n{cargo}");
    assert!(cargo.contains(&format!("rusqlite = {RUSQLITE}")), "cargo:\n{cargo}");
}

const ALIAS_CLI: &str = r#"
cli "alias_cli", version: "0.1.0" do
  command :status do
  end
end
"#;

const ALIAS_ENTRY: &str = r#"
cli "alias_entry", version: "0.1.0" do
  command :status do
  end
end
"#;

const ALIAS_MCP: &str = r#"
mcp "alias_mcp" do
  tool :whoami, gives: :string do
  end
end
"#;

fn alias_fixtures(tag: &str) -> (TempDir, String) {
    let dir = TempDir::new(tag);
    dir.write("cli.rbst", ALIAS_CLI);
    dir.write("entry_cli.rbst", ALIAS_ENTRY);
    dir.write("mcp.rbst", ALIAS_MCP);
    let path = dir.path_str("compose.rbst");
    (dir, path)
}

fn alias_compose(serve_line: &str) -> String {
    format!(
        "compose :alias_demo do\n  part :cli, dsl: :cli\n  part :entry_cli, dsl: :cli\n  part :mcp_server, \"mcp.rbst\", dsl: :mcp\n  output :binary do\n    entry :entry_cli\n{serve_line}  end\nend\n"
    )
}

fn alias_provider() -> TableProvider {
    let mut tables = BTreeMap::new();
    for name in ["cli", "entry_cli", "mcp_server"] {
        tables.insert(name.to_string(), table(name, 0, 0, 0));
    }
    TableProvider { tables }
}

#[test]
fn serve_alias_parses_analyzes_and_emits_dispatch() {
    let (_dir, path) = alias_fixtures("serve_alias_ok");
    let (ir, analyzed) = compile(&path, &alias_compose("    serve :mcp_server, as: :mcp\n")).expect("compile");
    assert_eq!(ir.output.serve_aliases.get("mcp").map(String::as_str), Some("mcp_server"));
    assert_eq!(analyzed.serve_aliases.get("mcp").map(String::as_str), Some("mcp_server"));
    let files = emit_crate(&ir, &analyzed, &alias_provider()).expect("emit");
    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(
        main_rs.contains(r#"if first == Some("mcp") && !args[1..].iter().any(|a| a == "-h" || a == "--help") {"#),
        "main.rs:\n{main_rs}"
    );
    assert!(
        main_rs.contains(r#"return dispatch_serve(Some("mcp_server"), &args);"#),
        "main.rs:\n{main_rs}"
    );
}

#[test]
fn serve_alias_rejects_multi_part_reserved_and_invalid_names() {
    let (_dir, path) = alias_fixtures("serve_alias_bad");
    for serve_line in [
        "    serve :mcp_server, :entry_cli, as: :mcp\n",
        "    serve :mcp_server, as: :serve\n",
        "    serve :mcp_server, as: \"9bad\"\n",
    ] {
        let err = compile(&path, &alias_compose(serve_line)).expect_err(serve_line);
        assert!(
            error_codes(&err).contains(&"E-COMPOSE-SERVE-ALIAS"),
            "{serve_line}: {:?}",
            error_codes(&err)
        );
    }
}

#[test]
fn serve_alias_rejects_unknown_keywords() {
    let (_dir, path) = alias_fixtures("serve_alias_kw");
    let err = compile(&path, &alias_compose("    serve :mcp_server, foo: :x\n"))
        .expect_err("unknown serve keyword");
    assert!(
        error_codes(&err).contains(&"E-COMPOSE-NAMES-EXPECTED"),
        "{:?}",
        error_codes(&err)
    );
}

#[test]
fn serve_alias_collides_with_dispatched_command_part() {
    let (_dir, path) = alias_fixtures("serve_alias_clash");
    let err = compile(&path, &alias_compose("    serve :mcp_server, as: :cli\n"))
        .expect_err("alias clash");
    assert!(
        error_codes(&err).contains(&"E-COMPOSE-CMD-CLASH"),
        "{:?}",
        error_codes(&err)
    );
}
