use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
fn r2r_bin() -> &'static str { env!("CARGO_BIN_EXE_r2r") }

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(label: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = base.join("r2r-cli-lock-cache-tests").join(format!("{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}
impl Drop for TempDirGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn run_r2r(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(r2r_bin());
    cmd.args(args).env("R2R_NO_RUBY_FALLBACK", "1");
    for (k, v) in envs { cmd.env(k, v); }
    let out = cmd.output().unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn write_compose_fixture(dir: &Path, extra_field: bool) -> PathBuf {
    let (p2, f2) = if extra_field { ("    param :memo, :i32\n", "    field :memo, :i32\n") } else { ("", "") };
    let core_src = format!("core \"ledger_core\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  fn :double_it, returns: :i64 do\n    param :amount, :i64\n{p2}    body do |amount| amount.saturating_mul(2) end\n  end\nend\n");
    fs::write(dir.join("ledger.rbst"), core_src).unwrap();
    fs::write(dir.join("cli.rbst"), "cli \"ledger_cli\", version: \"0.1.0\" do\n  set :rust, :none\n  command :ping do\n    run do \"ok\" end\n  end\nend\n").unwrap();
    let compose_src = format!("compose :ledger_app do\n  shape :credit_input do\n    field :amount, :i64\n{f2}  end\n  part :ledger, dsl: :zero_core\n  part :cli, dsl: :cli\n  output :binary do\n    entry :cli\n    connect :cli, to: :ledger, over: :direct do\n      operation :double_it, takes: :credit_input, gives: :i64, effects: [:pure]\n    end\n  end\nend\n");
    let compose_path = dir.join("compose.rbst");
    fs::write(&compose_path, compose_src).unwrap();
    compose_path
}

#[test]
fn lock_write_check_tamper_drift_and_custom_output_e2e() {
    let tmp = TempDirGuard::new("lock-e2e");
    let compose_path = write_compose_fixture(&tmp.0, false);
    let p = compose_path.to_str().unwrap();
    let lock_path = tmp.0.join("boundary.lock");

    let (code, _out, err) = run_r2r(&["lock", p, "--check"], &[]);
    assert_ne!(code, 0, "missing boundary.lock must fail closed");
    assert!(err.contains("boundary.lock missing"), "err={err}");

    let (code, out, err) = run_r2r(&["lock", p, "--format", "json"], &[]);
    assert_eq!(code, 0, "r2r lock write failed: stdout={out} stderr={err}");
    let wv: Value = serde_json::from_str(&out).expect("valid lock write json");
    assert_eq!(wv["ok"], true);
    assert_eq!(wv["mode"], "write");
    assert_eq!(wv["schema_version"], 2);
    assert_eq!(wv["boundaries"], 1);
    assert!(lock_path.is_file());

    let (code, out, err) = run_r2r(&["lock", p, "--check"], &[]);
    assert_eq!(code, 0, "r2r lock --check text failed: stdout={out} stderr={err}");
    assert!(out.contains("ok (verified)"), "out={out}");
    let (code, out, err) = run_r2r(&["lock", p, "--check", "--format", "json"], &[]);
    assert_eq!(code, 0, "r2r lock --check json failed: stdout={out} stderr={err}");
    let cv: Value = serde_json::from_str(&out).expect("valid lock check json");
    assert_eq!(cv["ok"], true);
    assert_eq!(cv["mode"], "check");

    let raw_lock = fs::read_to_string(&lock_path).unwrap();
    fs::write(&lock_path, raw_lock.replace("double_it", "double_tampered")).unwrap();
    let (code, _out, err) = run_r2r(&["lock", p, "--check", "--format", "json"], &[]);
    assert_ne!(code, 0, "tampered boundary.lock must fail closed");
    let json_err = err.trim().strip_prefix("error:").unwrap_or(&err).trim();
    let tv: Value = serde_json::from_str(json_err).unwrap_or_else(|e| panic!("tampered lock check returns JSON error ({e}): {err}"));
    assert_eq!(tv["ok"], false);
    let terr = tv["error"].as_str().unwrap_or("");
    assert!(terr.contains("TAMPERED") || terr.contains("mismatch") || terr.contains("digest"), "err={err}");

    let (code, _out, err) = run_r2r(&["lock", p], &[]);
    assert_eq!(code, 0, "re-lock failed: {err}");
    write_compose_fixture(&tmp.0, true);
    let (code, _out, err) = run_r2r(&["lock", p, "--check"], &[]);
    assert_ne!(code, 0, "drifted compose must fail --check");
    assert!(err.contains("DRIFT") || err.contains("changed") || err.contains("signature"), "err={err}");

    let (code, _out, err) = run_r2r(&["lock", p], &[]);
    assert_eq!(code, 0, "re-lock after drift failed: {err}");
    let (code, _out, err) = run_r2r(&["lock", p, "--check"], &[]);
    assert_eq!(code, 0, "check after re-lock failed: {err}");

    let custom = tmp.0.join("nested").join("custom.lock");
    let custom_s = custom.to_str().unwrap();
    let (code, _out, err) = run_r2r(&["lock", p, "--output", custom_s], &[]);
    assert_eq!(code, 0, "custom --output write failed: {err}");
    assert!(custom.is_file());
    let (code, _out, err) = run_r2r(&["lock", p, "--check", "-o", custom_s], &[]);
    assert_eq!(code, 0, "custom --output check failed: {err}");
}

#[test]
fn law_per_law_cache_partial_invalidation_and_no_cache_e2e() {
    let tmp = TempDirGuard::new("law-cache");
    let spec_path = tmp.0.join("laws.rbst");
    let p = spec_path.to_str().unwrap();
    let make_spec = |limit_b: u64| format!("core \"cache_probe\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :CAP, :u64, 100\n  law :law_a, cases: 32 do\n    forall :x, :u64, min: 0, max: 100\n    body do |x| x <= 100 end\n  end\n  law :law_b, cases: 32 do\n    forall :y, :u64, min: 0, max: 100\n    body do |y| y <= {limit_b} end\n  end\nend\n");
    fs::write(&spec_path, make_spec(100)).unwrap();

    let (code, out1, err) = run_r2r(&["law", p, "--format", "json"], &[]);
    assert_eq!(code, 0, "1st law run failed: {err}");
    let v1: Value = serde_json::from_str(&out1).unwrap();
    assert_eq!(v1["cache_hits"], 0);
    assert_eq!(v1["cache_misses"], 2);

    let (code, out2, err) = run_r2r(&["law", p, "--format", "json"], &[]);
    assert_eq!(code, 0, "2nd law run failed: {err}");
    let v2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(v2["cache_hits"], 2);
    assert_eq!(v2["cache_misses"], 0);

    fs::write(&spec_path, make_spec(200)).unwrap();
    let (code, out3, err) = run_r2r(&["law", p, "--format", "json"], &[]);
    assert_eq!(code, 0, "3rd law run failed: {err}");
    let v3: Value = serde_json::from_str(&out3).unwrap();
    assert_eq!(v3["cache_hits"], 1);
    assert_eq!(v3["cache_misses"], 1);

    let (code, out4, err) = run_r2r(&["law", p, "--no-cache", "--format", "json"], &[]);
    assert_eq!(code, 0, "no-cache law run failed: {err}");
    let v4: Value = serde_json::from_str(&out4).unwrap();
    assert_eq!(v4["cache_hits"], 0);
    assert_eq!(v4["cache_misses"], 2);
}

#[cfg(unix)]
#[test]
fn kani_per_harness_cache_hits_and_invalidates_on_version_or_source_change() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDirGuard::new("kani-cache");
    let spec_path = tmp.0.join("two_laws.rbst");
    let spec = "core \"kani_cache_probe\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :CAP, :u32, 100\n  law :prop_one, cases: 16 do\n    forall :a, :u32, min: 0, max: 100\n    body do |a| a <= 100 end\n  end\n  law :prop_two, cases: 16 do\n    forall :b, :u32, min: 0, max: 100\n    body do |b| b <= 100 end\n  end\nend\n";
    fs::write(&spec_path, spec).unwrap();
    let log_path = tmp.0.join("kani_calls.log");
    let ver_file = tmp.0.join("kani_version.txt");
    fs::write(&ver_file, "kani 0.61.0\n").unwrap();
    let mock_bin = tmp.0.join("mock_kani.sh");
    let script = format!("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then cat '{}'; exit 0; fi\necho \"$*\" >> '{}'\necho 'Checking harness kani_ok...'\necho '1 of 1 cover properties satisfied'\necho 'VERIFICATION:- SUCCESSFUL'\nexit 0\n", ver_file.display(), log_path.display());
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let env = [("R2R_KANI_BIN", mock_bin.to_str().unwrap())];
    let p = spec_path.to_str().unwrap();

    let (code, out1, err) = run_r2r(&["verify", p, "--kani", "--strict", "--format", "json"], &env);
    assert_eq!(code, 0, "1st kani verify failed: {err}");
    let j1: Value = serde_json::from_str(&out1).unwrap();
    assert_eq!(j1["kani_status"], "proved");
    assert_eq!(fs::read_to_string(&log_path).unwrap_or_default().lines().count(), 2);

    let (code, out2, err) = run_r2r(&["verify", p, "--kani", "--strict", "--format", "json"], &env);
    assert_eq!(code, 0, "2nd kani verify failed: {err}");
    let j2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(j2["kani_status"], "proved");
    assert_eq!(fs::read_to_string(&log_path).unwrap_or_default().lines().count(), 2);

    fs::write(&ver_file, "kani 0.62.0\n").unwrap();
    let (code, _out3, err) = run_r2r(&["verify", p, "--kani", "--strict", "--format", "json"], &env);
    assert_eq!(code, 0, "3rd kani verify failed: {err}");
    assert_eq!(fs::read_to_string(&log_path).unwrap_or_default().lines().count(), 4);

    let (code, _out4, err) = run_r2r(&["verify", p, "--kani", "--strict", "--no-cache", "--format", "json"], &env);
    assert_eq!(code, 0, "4th kani verify failed: {err}");
    assert_eq!(fs::read_to_string(&log_path).unwrap_or_default().lines().count(), 6);

    // Regression (#1): verifying an emitted build dir twice must ignore .r2r-cache/ artifacts.
    let out_dir = tmp.0.join("emitted_build");
    let od = out_dir.to_str().unwrap();
    let (code, _b, err) = run_r2r(&["build", p, "--emit-only", "-o", od], &[]);
    assert_eq!(code, 0, "build --emit-only failed: {err}");
    let (code, _v1, err) = run_r2r(&["verify", od, "--kani", "--strict", "--format", "json"], &env);
    assert_eq!(code, 0, "1st build-dir kani verify failed: {err}");
    assert!(out_dir.join(".r2r-cache").join("kani").is_dir(), "expected .r2r-cache/kani in build dir");
    let (code, _v2, err) = run_r2r(&["verify", od, "--kani", "--strict", "--format", "json"], &env);
    assert_eq!(code, 0, "2nd build-dir kani verify must ignore .r2r-cache: {err}");
}
