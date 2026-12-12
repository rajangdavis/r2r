#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str { env!("CARGO_BIN_EXE_r2r") }

fn jiff_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/fixtures/jiff_dsl/examples")
        .join(name)
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("r2r-cli-sim-tests")
            .join(format!("{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create sim test temp dir");
        Self(dir)
    }
    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.0.join(rel);
        fs::write(&full, content).expect("write fixture file");
        full
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const CORE_LEDGER_SPEC: &str = r#"
core "ledger_sim", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  const :MAX_BALANCE, :u64, 1_000_000
  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :seq, :u64, default: 0
    invariant :bounded_balance do |s|
      s.balance <= MAX_BALANCE
    end
  end
  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      next_bal = state.balance.saturating_add(amount)
      if next_bal > MAX_BALANCE
        state.balance = MAX_BALANCE
      else
        state.balance = next_bal
      end
      state.seq = state.seq.saturating_add(1)
      state.balance
    end
  end
end
"#;

const CORE_FAILING_SPEC: &str = r#"
core "broken_sim", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  state :Counter do
    field :count, :u64, default: 0
    invariant :never_exceeds_two do |s|
      s.count <= 2
    end
  end
  step :bump, state: :Counter, returns: :u64 do
    param :delta, :u64, min: 1, max: 10
    body do |state, delta|
      state.count = state.count.saturating_add(delta)
      state.count
    end
  end
end
"#;

const CLI_PART_SPEC: &str = r#"
cli "demo_cli", version: "0.1.0" do
  command :status do
  end
end
"#;

const CORE_MATH_PROVIDER: &str = r#"
core "math_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none
  fn :add, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      a.saturating_add(b)
    end
  end
end
"#;

const COMPOSE_DIRECT_SPEC: &str = r#"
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

#[test]
fn sim_core_spec_is_deterministic_and_writes_replay_trace() {
    let dir = TempDirGuard::new("core_ledger");
    let spec_path = dir.write("ledger.rbst", CORE_LEDGER_SPEC);
    let trace_path = dir.0.join("trace.json");
    let spec_str = spec_path.to_str().unwrap();
    let trace_str = trace_path.to_str().unwrap();

    let (c1, o1, e1) = run_r2r(&[
        "sim", spec_str, "--seed", "42", "--steps", "64", "--format", "json", "--trace", trace_str,
    ]);
    assert_eq!(c1, 0, "stderr: {e1}");
    let j1: Value = serde_json::from_str(&o1).expect("valid sim JSON");
    assert_eq!(j1["passed"], true);
    assert_eq!(j1["steps_executed"], 64);
    assert!(j1["invariants_checked"].as_u64().unwrap() >= 64);
    assert_eq!(j1["seed"], 42);
    assert_eq!(j1["trace_file"], trace_str);
    let sha1 = j1["trace_sha256"].as_str().expect("trace_sha256");
    assert_eq!(sha1.len(), 64);

    let trace_json: Value =
        serde_json::from_str(&fs::read_to_string(&trace_path).expect("trace written"))
            .expect("valid trace JSON");
    assert_eq!(trace_json["seed"], 42);
    assert!(trace_json["events"].as_array().unwrap().len() >= 64);

    let (c2, o2, e2) = run_r2r(&["sim", spec_str, "--seed", "42", "--steps", "64", "--format", "json"]);
    assert_eq!(c2, 0, "stderr: {e2}");
    let j2: Value = serde_json::from_str(&o2).expect("valid sim JSON 2");
    assert_eq!(j2["trace_sha256"].as_str().unwrap(), sha1);

    let (ct, ot, et) = run_r2r(&["sim", spec_str, "--seed", "42", "--steps", "16"]);
    assert_eq!(ct, 0, "stderr: {et}");
    assert!(ot.contains("r2r sim") && ot.contains("result: PASS"));
}

#[test]
fn sim_compose_direct_auto_mounts_local_zero_core_provider() {
    let dir = TempDirGuard::new("compose_direct");
    dir.write("cli.rbst", CLI_PART_SPEC);
    dir.write("math.rbst", CORE_MATH_PROVIDER);
    let compose_path = dir.write("compose.rbst", COMPOSE_DIRECT_SPEC);
    let compose_str = compose_path.to_str().unwrap();

    let (c1, o1, e1) = run_r2r(&["sim", compose_str, "--seed", "7", "--steps", "32", "--format", "json"]);
    assert_eq!(c1, 0, "stderr: {e1}");
    let j1: Value = serde_json::from_str(&o1).expect("valid compose sim JSON");
    assert_eq!(j1["passed"], true);
    assert_eq!(j1["domain"], "compose");
    assert_eq!(j1["steps_executed"], 32);
    assert!(j1["events_count"].as_u64().unwrap() >= 32);

    let (c2, o2, e2) = run_r2r(&["sim", compose_str, "--seed", "7", "--steps", "32", "--format", "json"]);
    assert_eq!(c2, 0, "stderr: {e2}");
    let j2: Value = serde_json::from_str(&o2).expect("valid compose sim JSON 2");
    assert_eq!(j1["trace_sha256"], j2["trace_sha256"]);
}

#[test]
fn sim_temporal_real_fixtures_pass_deterministically() {
    for fixture in ["billing_sla.rbst", "oncall_cron.rbst"] {
        let path = jiff_fixture(fixture);
        let p = path.to_str().unwrap();
        let (c1, o1, e1) = run_r2r(&["sim", p, "--seed", "1", "--steps", "64", "--format", "json"]);
        assert_eq!(c1, 0, "{fixture} stderr: {e1}");
        let j1: Value = serde_json::from_str(&o1).expect("valid temporal JSON");
        assert_eq!(j1["passed"], true, "{fixture} failed: {j1}");
        assert_eq!(j1["domain"], "temporal");
        assert!(j1["invariants_checked"].as_u64().unwrap() > 0);

        let (c2, o2, e2) = run_r2r(&["sim", p, "--seed", "1", "--steps", "64", "--format", "json"]);
        assert_eq!(c2, 0, "{fixture} run 2 stderr: {e2}");
        let j2: Value = serde_json::from_str(&o2).expect("valid temporal JSON 2");
        assert_eq!(j1["trace_sha256"], j2["trace_sha256"], "{fixture} nondeterministic");
    }
}

#[test]
fn sim_fault_profiles_and_refusals() {
    let dir = TempDirGuard::new("faults_and_refusals");
    let ledger = dir.write("ledger.rbst", CORE_LEDGER_SPEC);
    let broken = dir.write("broken.rbst", CORE_FAILING_SPEC);
    let cli_file = dir.write("cli.rbst", CLI_PART_SPEC);

    let billing = jiff_fixture("billing_sla.rbst");
    let (c_ok, o_ok, e_ok) = run_r2r(&[
        "sim", billing.to_str().unwrap(), "--seed", "99", "--steps", "64",
        "--faults", "drop,delay,clock", "--format", "json",
    ]);
    assert_eq!(c_ok, 0, "faults profile failed: {e_ok}");
    let j_ok: Value = serde_json::from_str(&o_ok).expect("valid fault sim JSON");
    assert_eq!(j_ok["passed"], true);

    let (c_bogus, _, e_bogus) = run_r2r(&["sim", ledger.to_str().unwrap(), "--faults", "bogus"]);
    assert_ne!(c_bogus, 0);
    assert!(e_bogus.contains("bogus"), "stderr: {e_bogus}");

    let (c_zero, _, e_zero) = run_r2r(&["sim", ledger.to_str().unwrap(), "--steps", "0"]);
    assert_ne!(c_zero, 0);
    assert!(e_zero.contains("vacuous"), "stderr: {e_zero}");

    let (c_unsup, _, e_unsup) = run_r2r(&["sim", cli_file.to_str().unwrap()]);
    assert_ne!(c_unsup, 0);
    assert!(e_unsup.contains("core") && e_unsup.contains("compose") && e_unsup.contains("temporal"));

    let (c_fail, _, e_fail) = run_r2r(&["sim", broken.to_str().unwrap(), "--seed", "1", "--steps", "32"]);
    assert_ne!(c_fail, 0);
    assert!(e_fail.contains("FAIL") && e_fail.contains("Counter"), "stderr: {e_fail}");
}
