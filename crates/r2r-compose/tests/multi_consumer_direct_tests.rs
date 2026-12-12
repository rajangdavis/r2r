use r2r_compose::{
    compile, emit_crate, normalize_dsl, AnalyzedLink, BoundaryLock, ComposeDomain, PartArtifact,
    PartProvider, PartSpec, Transport,
};
use r2r_core::{CompileError, Domain};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_multi_direct_{}_{}_{}",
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

const AUTH_CORE_SPEC: &str = r#"
core "auth_core", version: "0.1.0" do
  fn :verify_session, returns: :bool, effects: [:pure] do
    param :user_id, :i64
    param :role_mask, :i64
  end
  fn :check_epoch, returns: :bool, effects: [:pure] do
    param :epoch, :i64
  end
  step :health_code, returns: :i64, effects: [:pure] do
  end
end
"#;

const WEB_AXUM_SPEC: &str = r#"
application "web_surface", port: 8080 do
  get "/health" do
  end
end
"#;

const MCP_RMCP_SPEC: &str = r#"
mcp "mcp_surface" do
  tool :whoami, gives: :string do
  end
end
"#;

struct RecordingProvider {
    seen_links: Mutex<Vec<(String, Vec<AnalyzedLink>)>>,
}

impl RecordingProvider {
    fn new() -> Self {
        Self { seen_links: Mutex::new(Vec::new()) }
    }
}

impl PartProvider for RecordingProvider {
    fn compile_part(
        &self,
        _part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
    ) -> Result<Option<PartArtifact>, CompileError> {
        Ok(None)
    }

    fn compile_part_with_links(
        &self,
        part: &PartSpec,
        _resolved_path: &str,
        _source: &str,
        links: &[AnalyzedLink],
    ) -> Result<Option<PartArtifact>, CompileError> {
        self.seen_links
            .lock()
            .unwrap()
            .push((part.name.clone(), links.to_vec()));
        Ok(None)
    }
}

fn assert_code<T: std::fmt::Debug>(res: Result<T, CompileError>, expected: &str) {
    let err = res.expect_err(&format!("expected error {expected}"));
    assert!(
        err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected)),
        "expected {expected}, got {:?}",
        err.diagnostics
    );
}

#[test]
fn dsl_aliases_normalize_axum_and_rmcp() {
    assert_eq!(normalize_dsl("axum"), "web");
    assert_eq!(normalize_dsl("web"), "web");
    assert_eq!(normalize_dsl("rmcp"), "mcp");
    assert_eq!(normalize_dsl("mcp"), "mcp");
    assert_eq!(normalize_dsl("zero_core"), "zero_core");
}

#[test]
fn multi_consumer_web_and_mcp_direct_auth_core_emit_links_and_lock() {
    let dir = TempDir::new("web_mcp_auth");
    dir.write("auth_core.rbst", AUTH_CORE_SPEC);
    dir.write("web.rbst", WEB_AXUM_SPEC);
    dir.write("mcp.rbst", MCP_RMCP_SPEC);

    let compose_src = r#"
compose :auth_gateway do
  shape :session_req do
    field :user_id, :i64
    field :role_mask, :i64
  end

  part :auth_core, dsl: :zero_core
  part :web, dsl: :axum
  part :mcp, dsl: :rmcp

  output :binary do
    serve :web, :mcp
    link :web, to: :auth_core, over: :direct do
      operation :verify_session, takes: :session_req, gives: :bool, effects: [:pure]
      operation :check_epoch, takes: :i64, gives: :bool, effects: [:pure]
      operation :health_code, gives: :i64, effects: [:pure]
    end
    link :mcp, to: :auth_core, over: :direct do
      resolve :health_code, from: :auth_core, hide: true
      operation :verify_session, takes: :session_req, gives: :bool, effects: [:pure]
      operation :check_epoch, takes: :i64, gives: :bool, effects: [:pure]
    end
  end
end
"#;

    let p = dir.path_str("compose.rbst");
    let (ir, analyzed) = compile(&p, compose_src).expect("multi-consumer compose compiles");
    assert_eq!(ir.part("web").and_then(|pt| pt.dsl()), Some("web"));
    assert_eq!(ir.part("mcp").and_then(|pt| pt.dsl()), Some("mcp"));
    assert_eq!(analyzed.links.len(), 2);

    let prov = RecordingProvider::new();
    let files = emit_crate(&ir, &analyzed, &prov).expect("emit_crate succeeds");

    // Both :web and :mcp receive their Transport::Direct links via compile_part_with_links.
    let seen = prov.seen_links.lock().unwrap();
    let web_links = &seen.iter().find(|(n, _)| n == "web").expect("web compiled").1;
    let mcp_links = &seen.iter().find(|(n, _)| n == "mcp").expect("mcp compiled").1;
    assert_eq!(web_links.len(), 1);
    assert_eq!(web_links[0].over, Transport::Direct);
    assert_eq!(web_links[0].provider, "auth_core");
    assert_eq!(web_links[0].direct_module_name().as_deref(), Some("auth_core_direct"));
    assert_eq!(web_links[0].operations.len(), 3);
    assert_eq!(mcp_links.len(), 1);
    assert_eq!(mcp_links[0].over, Transport::Direct);
    assert_eq!(mcp_links[0].provider, "auth_core");
    assert_eq!(mcp_links[0].operations.len(), 2);

    // Emitted src/auth_core_direct.rs has deduplicated structs/methods, CONSUMERS, in_process(), EFFECT_MASK.
    let direct_rs = files.get("src/auth_core_direct.rs").expect("src/auth_core_direct.rs");
    assert!(direct_rs.contains("pub const PROVIDER: &str = \"auth_core\";"), "{direct_rs}");
    assert!(direct_rs.contains("pub const CONSUMERS: &[&str] = &[\"mcp\", \"web\"];"), "{direct_rs}");
    assert!(direct_rs.contains("pub const EFFECT_MASK: u16 = 0x0000;"), "{direct_rs}");
    assert!(
        direct_rs.contains("pub const OPERATIONS: &[&str] = &[\"check_epoch\", \"health_code\", \"verify_session\"];"),
        "{direct_rs}"
    );
    assert_eq!(direct_rs.matches("pub struct SessionReq").count(), 1, "no duplicate SessionReq");
    assert_eq!(direct_rs.matches("fn verify_session(").count(), 2, "trait + impl only");
    assert_eq!(direct_rs.matches("fn check_epoch(").count(), 2, "trait + impl only");
    assert_eq!(direct_rs.matches("fn health_code(").count(), 2, "trait + impl only");
    assert!(direct_rs.contains("#[derive(Debug, Default, Clone, Copy)]"), "{direct_rs}");
    assert!(direct_rs.contains("pub struct InProcessAuthCoreCap;"), "{direct_rs}");
    assert!(direct_rs.contains("pub const fn in_process() -> InProcessAuthCoreCap"), "{direct_rs}");
    assert!(direct_rs.contains("fn check_epoch(&self, req: i64) -> Result<bool, String>"), "{direct_rs}");
    assert!(direct_rs.contains("Ok(crate::auth_core::check_epoch(req))"), "{direct_rs}");
    assert!(direct_rs.contains("Ok(crate::auth_core::health_code())"), "{direct_rs}");
    assert!(direct_rs.contains("Ok(crate::auth_core::verify_session(req.user_id, req.role_mask))"), "{direct_rs}");

    // main.rs wires mod auth_core_direct; alongside web, mcp, and auth_core.
    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("mod auth_core;"), "{main_rs}");
    assert!(main_rs.contains("mod web;"), "{main_rs}");
    assert!(main_rs.contains("mod mcp;"), "{main_rs}");
    assert!(main_rs.contains("mod auth_core_direct;"), "{main_rs}");

    // boundary.lock is deterministic and captures both mcp -> auth_core and web -> auth_core.
    let lock_json = files.get("boundary.lock").expect("boundary.lock");
    let files2 = ComposeDomain::standalone().emit(&p, compose_src).expect("second emit");
    assert_eq!(lock_json, files2.get("boundary.lock").unwrap(), "boundary.lock must be deterministic");
    let parsed_lock: BoundaryLock = serde_json::from_str(lock_json).expect("valid lock JSON");
    assert_eq!(parsed_lock.boundaries.len(), 2);
    assert_eq!(parsed_lock.boundaries[0].consumer, "mcp");
    assert_eq!(parsed_lock.boundaries[0].provider, "auth_core");
    assert_eq!(parsed_lock.boundaries[0].over, "direct");
    assert_eq!(parsed_lock.boundaries[0].operations.len(), 2);
    assert_eq!(parsed_lock.boundaries[1].consumer, "web");
    assert_eq!(parsed_lock.boundaries[1].provider, "auth_core");
    assert_eq!(parsed_lock.boundaries[1].over, "direct");
    assert_eq!(parsed_lock.boundaries[1].operations.len(), 3);
    for b in &parsed_lock.boundaries {
        for op in &b.operations {
            assert!(op.op_fp.starts_with("r2r1:"), "op_fp={}", op.op_fp);
            assert_eq!(op.effect_mask_bits, 0);
        }
    }

    // Pin boundary.lock and verify drift on EITHER surface (:web or :mcp) is refused.
    dir.write("boundary.lock", lock_json);
    compile(&p, compose_src).expect("exact pinned lock passes");

    // Drift on :web surface (hide health_code on :web)
    let drift_web = compose_src.replace(
        "operation :health_code, gives: :i64, effects: [:pure]",
        "resolve :health_code, from: :auth_core, hide: true",
    );
    assert_code(compile(&p, &drift_web), "E-COMPOSE-BOUNDARY-DRIFT");

    // Drift on :mcp surface (remove :mcp link altogether)
    let drift_mcp = r#"
compose :auth_gateway do
  shape :session_req do
    field :user_id, :i64
    field :role_mask, :i64
  end
  part :auth_core, dsl: :zero_core
  part :web, dsl: :axum
  part :mcp, dsl: :rmcp
  output :binary do
    serve :web, :mcp
    link :web, to: :auth_core, over: :direct do
      operation :verify_session, takes: :session_req, gives: :bool, effects: [:pure]
      operation :check_epoch, takes: :i64, gives: :bool, effects: [:pure]
      operation :health_code, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    assert_code(compile(&p, drift_mcp), "E-COMPOSE-BOUNDARY-DRIFT");

    // Drift via effect widening on auth_core
    dir.write(
        "auth_core.rbst",
        &AUTH_CORE_SPEC.replace("effects: [:pure]", "effects: [:io]"),
    );
    let widened = compose_src.replace("effects: [:pure]", "effects: [:io]");
    assert_code(compile(&p, &widened), "E-COMPOSE-BOUNDARY-DRIFT");
}

#[test]
fn primitive_takes_rejects_type_or_arity_mismatch() {
    let dir = TempDir::new("prim_takes_neg");
    dir.write("auth_core.rbst", AUTH_CORE_SPEC);
    dir.write("web.rbst", WEB_AXUM_SPEC);
    let p = dir.path_str("compose.rbst");

    // Wrong primitive type (:string instead of :i64)
    assert_code(
        compile(
            &p,
            r#"
compose :bad_prim_ty do
  part :auth_core, dsl: :zero_core
  part :web, dsl: :axum
  output :binary do
    serve :web
    link :web, to: :auth_core, over: :direct do
      operation :check_epoch, takes: :string, gives: :bool, effects: [:pure]
    end
  end
end
"#,
        ),
        "E-CAP-SHAPE",
    );

    // Primitive takes on a 2-param op
    assert_code(
        compile(
            &p,
            r#"
compose :bad_prim_arity do
  part :auth_core, dsl: :zero_core
  part :web, dsl: :axum
  output :binary do
    serve :web
    link :web, to: :auth_core, over: :direct do
      operation :verify_session, takes: :i64, gives: :bool, effects: [:pure]
    end
  end
end
"#,
        ),
        "E-CAP-SHAPE",
    );
}

#[test]
fn live_rustc_deny_warnings_multi_consumer_auth_core_direct_lib_and_test() {
    let dir = TempDir::new("rustc_multi_direct");
    dir.write("auth_core.rbst", AUTH_CORE_SPEC);
    dir.write("web.rbst", WEB_AXUM_SPEC);
    dir.write("mcp.rbst", MCP_RMCP_SPEC);

    let compose_src = r#"
compose :auth_dual_surface do
  part :auth_core, dsl: :zero_core
  part :web, dsl: :axum
  part :mcp, dsl: :rmcp

  output :binary do
    serve :web, :mcp
    link :web, to: :auth_core, over: :direct do
      operation :verify_session, gives: :bool, effects: [:pure]
      operation :check_epoch, takes: :i64, gives: :bool, effects: [:pure]
      operation :health_code, gives: :i64, effects: [:pure]
    end
    link :mcp, to: :auth_core, over: :direct do
      operation :verify_session, gives: :bool, effects: [:pure]
      operation :check_epoch, takes: :i64, gives: :bool, effects: [:pure]
    end
  end
end
"#;
    let p = dir.path_str("compose.rbst");
    let files = ComposeDomain::standalone()
        .emit(&p, compose_src)
        .expect("emit dual surface compose");

    dir.write("src/auth_core_direct.rs", files.get("src/auth_core_direct.rs").unwrap());
    dir.write(
        "src/auth_core.rs",
        r#"
pub fn verify_session(user_id: i64, role_mask: i64) -> bool {
    user_id > 0 && (role_mask & 1) == 1
}
pub fn check_epoch(epoch: i64) -> bool {
    epoch >= 2026
}
pub fn health_code() -> i64 {
    200
}
"#,
    );
    dir.write(
        "src/lib.rs",
        r#"
pub mod auth_core;
pub mod auth_core_direct;

pub mod web {
    use crate::auth_core_direct::{in_process, AuthCoreCap};
    pub fn check_web_session() -> bool {
        let cap = in_process();
        cap.verify_session(42, 3).unwrap() && cap.health_code().unwrap() == 200
    }
}

pub mod mcp {
    use crate::auth_core_direct::{in_process, AuthCoreCap, InProcessAuthCoreCap};
    pub fn check_mcp_epoch(epoch: i64) -> bool {
        let cap: InProcessAuthCoreCap = in_process();
        let cap_copy = cap;
        let _dbg = format!("{cap_copy:?}");
        let _def = InProcessAuthCoreCap::default();
        cap_copy.check_epoch(epoch).unwrap()
    }
}
"#,
    );

    // 1. Compile emitted auth_core_direct.rs via rustc --crate-type lib -D warnings.
    let lib_out = dir.path.join("libauth_dual.rlib");
    let compile_lib = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
        .arg(dir.path.join("src/lib.rs"))
        .arg("-o")
        .arg(&lib_out)
        .output()
        .expect("spawn rustc --crate-type lib");
    assert!(
        compile_lib.status.success(),
        "rustc --crate-type lib -D warnings failed:\n{}",
        String::from_utf8_lossy(&compile_lib.stderr)
    );

    // 2. Compile and run a --test binary exercising both web and mcp direct calls.
    dir.write(
        "src/harness.rs",
        r#"
mod auth_core;
mod auth_core_direct;

#[test]
fn dual_surface_in_process_calls_succeed() {
    use auth_core_direct::{in_process, AuthCoreCap, CONSUMERS, EFFECT_MASK, OPERATIONS, PROVIDER};
    assert_eq!(PROVIDER, "auth_core");
    assert_eq!(CONSUMERS, &["mcp", "web"]);
    assert_eq!(EFFECT_MASK, 0x0000);
    assert_eq!(OPERATIONS, &["check_epoch", "health_code", "verify_session"]);
    let cap = in_process();
    assert_eq!(cap.health_code(), Ok(200));
    assert_eq!(cap.check_epoch(2026), Ok(true));
    assert_eq!(cap.check_epoch(1999), Ok(false));
    assert_eq!(cap.verify_session(7, 1), Ok(true));
    assert_eq!(cap.verify_session(7, 2), Ok(false));
}
"#,
    );
    let test_bin = dir.path.join("auth_dual_test");
    let compile_test = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(dir.path.join("src/harness.rs"))
        .arg("-o")
        .arg(&test_bin)
        .output()
        .expect("spawn rustc --test");
    assert!(
        compile_test.status.success(),
        "rustc --test -D warnings failed:\n{}",
        String::from_utf8_lossy(&compile_test.stderr)
    );
    let run_test = Command::new(&test_bin).output().expect("run auth_dual_test");
    assert!(
        run_test.status.success(),
        "auth_dual_test failed:\n{}{}",
        String::from_utf8_lossy(&run_test.stdout),
        String::from_utf8_lossy(&run_test.stderr)
    );
}
