use r2r_core::manifest::{ArtifactDigest, BuildManifest};
use r2r_core::r2r_laws::ct_verify::{env_flag_enabled, find_objdump};
use r2r_core::r2r_laws::{sha256_hex, CtReceipt};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-wave2c-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn fixtures_zero_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test")
        .join("fixtures")
        .join("zero_dsl")
}

fn run_r2r(args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(r2r_bin());
    cmd.args(args).env("R2R_NO_RUBY_FALLBACK", "1");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sha384_hex(bytes: &[u8]) -> String {
    let hex = r2r_core::r2r_zero::sha384_hex_bytes(bytes);
    std::str::from_utf8(&hex).unwrap_or_default().to_string()
}

fn make_artifact(path: &str, bytes: &[u8]) -> ArtifactDigest {
    let s256 = sha256_hex(bytes);
    let s384 = sha384_hex(bytes);
    let mut digests = BTreeMap::new();
    digests.insert("sha256".to_string(), s256.clone());
    digests.insert("sha384".to_string(), s384);
    ArtifactDigest {
        path: path.to_string(),
        bytes: bytes.len(),
        sha256: s256,
        digests,
    }
}

fn compile_rust_bin(src_path: &Path, bin_path: &Path, crate_name: &str, src: &str) {
    fs::write(src_path, src).expect("write rust source");
    let out = Command::new("rustc")
        .args(["--edition=2021", "-C", "opt-level=2", "--crate-name", crate_name])
        .arg(src_path)
        .arg("-o")
        .arg(bin_path)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "rustc failed for {}: {}",
        crate_name,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_ct_verify_real_binary_positive_mutant_and_plain_oracles() {
    if find_objdump().is_none() {
        assert!(
            !env_flag_enabled("R2R_REQUIRE_OBJDUMP"),
            "R2R_REQUIRE_OBJDUMP=1 set but no objdump binary found"
        );
        return;
    }

    let dir = temp_dir("ct-verify-cli");
    let good_rs = dir.0.join("good.rs");
    let good_bin = dir.0.join("good_bin");
    let good_src = concat!(
        "#![forbid(unsafe_code)]\n",
        "use std::hint::black_box;\n",
        "use std::sync::atomic::{compiler_fence, Ordering};\n\n",
        "#[inline(never)]\n",
        "pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {\n",
        "    let mut diff: u8 = 0;\n",
        "    let mut i = 0;\n",
        "    while i < 32 {\n",
        "        diff |= a[i] ^ b[i];\n",
        "        i += 1;\n",
        "    }\n",
        "    black_box(diff) == 0\n",
        "}\n\n",
        "#[inline(never)]\n",
        "pub fn scrub_bytes(buf: &mut [u8]) {\n",
        "    for b in buf.iter_mut() {\n",
        "        *b = 0;\n",
        "    }\n",
        "    compiler_fence(Ordering::SeqCst);\n",
        "}\n\n",
        "fn main() {\n",
        "    let mut a = black_box([0x11u8; 32]);\n",
        "    let b = black_box([0x11u8; 32]);\n",
        "    black_box(ct_eq_32(&a, &b));\n",
        "    scrub_bytes(&mut a);\n",
        "    black_box(a);\n",
        "}\n",
    );
    compile_rust_bin(&good_rs, &good_bin, "cli_ct_good", good_src);

    let receipt_path = dir.0.join("nested/good_receipt.json");
    let good_s = good_bin.to_str().unwrap();
    let rec_s = receipt_path.to_str().unwrap();
    let (code, out, err) = run_r2r(
        &["ct-verify", good_s, "--require-dse", "--format", "json", "--receipt", rec_s],
        &[],
    );
    assert_eq!(code, 0, "ct-verify failed: stdout={out}\nstderr={err}");
    let stdout_receipt = CtReceipt::from_json(&out).expect("valid stdout CtReceipt");
    stdout_receipt.verify_self_digest().expect("stdout receipt self-digest");
    assert!(stdout_receipt.all_ct_passed);
    assert!(stdout_receipt.all_dse_passed);
    let bin_bytes = fs::read(&good_bin).expect("read good_bin");
    assert_eq!(stdout_receipt.binary_sha256, sha256_hex(&bin_bytes));

    let file_json = fs::read_to_string(&receipt_path).expect("read written receipt");
    let file_receipt = CtReceipt::from_json(&file_json).expect("valid written CtReceipt");
    file_receipt.verify_self_digest().expect("file receipt self-digest");
    assert_eq!(file_receipt, stdout_receipt);

    let (tcode, tout, terr) = run_r2r(&["ct-verify", good_s, "--require-dse"], &[]);
    assert_eq!(tcode, 0, "ct-verify text failed: stderr={terr}");
    assert!(tout.contains("ct-verify: PASS"), "tout={tout}");
    assert!(tout.contains("verified_ct:"), "tout={tout}");
    assert!(tout.contains("verified_dse:"), "tout={tout}");

    let (scode, _sout, serr) = run_r2r(&["ct-verify", good_s, "--symbol", "ct_eq_32, "], &[]);
    assert_ne!(scode, 0, "malformed --symbol list must fail closed: {serr}");

    let bad_rs = dir.0.join("bad.rs");
    let bad_bin = dir.0.join("bad_bin");
    let bad_src = concat!(
        "#![forbid(unsafe_code)]\n",
        "use std::hint::black_box;\n\n",
        "#[inline(never)]\n",
        "pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {\n",
        "    let mut i = 0;\n",
        "    while i < 32 {\n",
        "        if black_box(a[i] != b[i]) {\n",
        "            return false;\n",
        "        }\n",
        "        i += 1;\n",
        "    }\n",
        "    true\n",
        "}\n\n",
        "fn main() {\n",
        "    let a = black_box([0x11u8; 32]);\n",
        "    let b = black_box([0x22u8; 32]);\n",
        "    black_box(ct_eq_32(&a, &b));\n",
        "}\n",
    );
    compile_rust_bin(&bad_rs, &bad_bin, "cli_ct_mutant", bad_src);
    let (mcode, _mout, merr) = run_r2r(&["ct-verify", bad_bin.to_str().unwrap()], &[]);
    assert_ne!(mcode, 0, "branchy mutant must fail closed: {merr}");

    let plain_rs = dir.0.join("plain.rs");
    let plain_bin = dir.0.join("plain_bin");
    compile_rust_bin(&plain_rs, &plain_bin, "cli_ct_plain", "#![forbid(unsafe_code)]\nfn main() {}\n");
    let (pcode, _pout, perr) = run_r2r(&["ct-verify", plain_bin.to_str().unwrap()], &[]);
    assert_ne!(pcode, 0, "plain no-CT binary must fail closed: {perr}");
}

#[test]
fn zero_dsl_all_three_fixtures_check_law_build_and_rustc_oracle() {
    let dir = temp_dir("zero-fixtures");
    let fixtures = ["bounded_counter", "monotonic_cursor", "token_compare"];
    for name in fixtures {
        let spec = fixtures_zero_dir().join(format!("{name}.rbst"));
        assert!(spec.is_file(), "missing fixture {}", spec.display());
        let spec_s = spec.to_str().unwrap();

        let (ccode, _cout, cerr) = run_r2r(&["check", spec_s, "--pure"], &[]);
        assert_eq!(ccode, 0, "{name} check --pure failed: {cerr}");

        let (lcode, _lout, lerr) = run_r2r(&["law", spec_s], &[]);
        assert_eq!(lcode, 0, "{name} law failed: {lerr}");

        let out_dir = dir.0.join(name);
        let out_s = out_dir.to_str().unwrap();
        let (bcode, _bout, berr) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s], &[]);
        assert_eq!(bcode, 0, "{name} build failed: {berr}");

        let lib_rs = out_dir.join("src").join("lib.rs");
        let lib_src = fs::read_to_string(&lib_rs).expect("read emitted src/lib.rs");
        assert!(lib_src.contains("#[kani::proof]"), "{name}: missing #[kani::proof]");
        assert!(lib_src.contains("kani::cover!(true"), "{name}: missing non-vacuous cover");

        let rlib = dir.0.join(format!("lib{name}.rlib"));
        let rc = Command::new("rustc")
            .args(["--crate-type=lib", "--edition=2021", "-D", "warnings", "--crate-name", name])
            .arg(&lib_rs)
            .arg("-o")
            .arg(&rlib)
            .output()
            .expect("run rustc on emitted zero_dsl crate");
        assert!(
            rc.status.success(),
            "{name} rustc failed:\n{}",
            String::from_utf8_lossy(&rc.stderr)
        );
    }
}

fn write_fake_kani_script(path: &Path, log_path: &Path) {
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"cargo-kani 0.61.0\"\n  exit 0\nfi\nprintf '%s\t%s\n' \"$(pwd -P)\" \"$*\" >> '{}'\necho \"Checking harness k_ok...\"\necho \"Status: SATISFIED\"\necho \"1 of 1 cover properties satisfied\"\necho \"VERIFICATION:- SUCCESSFUL\"\n",
        log_path.display()
    );
    fs::write(path, script).expect("write fake kani script");
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod fake kani");
}

#[test]
fn emitted_crate_kani_runs_in_out_dir_and_invalidates_cache_on_secondary_file() {
    let dir = temp_dir("kani-outdir");
    let spec = fixtures_zero_dir().join("bounded_counter.rbst");
    let emitted = dir.0.join("emitted");
    let (bcode, _bout, berr) = run_r2r(
        &["build", spec.to_str().unwrap(), "--emit-only", "-o", emitted.to_str().unwrap()],
        &[],
    );
    assert_eq!(bcode, 0, "build failed: {berr}");

    let log_path = dir.0.join("kani_pwd.log");
    let fake_kani = dir.0.join("fake-kani.sh");
    write_fake_kani_script(&fake_kani, &log_path);
    let fake_s = fake_kani.to_str().unwrap();

    let (vcode, vout, verr) = run_r2r(
        &["verify", emitted.to_str().unwrap(), "--kani", "--strict"],
        &[("R2R_KANI_BIN", fake_s)],
    );
    assert_eq!(vcode, 0, "verify --kani --strict failed: out={vout}\nerr={verr}");
    let log1 = fs::read_to_string(&log_path).expect("read kani pwd log");
    let lines1: Vec<&str> = log1.lines().collect();
    assert!(!lines1.is_empty(), "expected fake kani invocation");
    let canon_emitted = fs::canonicalize(&emitted).unwrap();
    for l in &lines1 {
        let dir_part = l.split('\t').next().unwrap_or(l);
        assert_eq!(Path::new(dir_part), canon_emitted.as_path(), "must run in emitted out_dir, not temp crate");
    }

    // External src/kani_proofs.rs crate: src/lib.rs has NO #[kani::proof], src/kani_proofs.rs does.
    let ext = dir.0.join("ext_crate");
    fs::create_dir_all(ext.join("src")).unwrap();
    fs::copy(emitted.join("Cargo.toml"), ext.join("Cargo.toml")).unwrap();
    fs::create_dir_all(ext.join("tests")).unwrap();
    fs::copy(emitted.join("tests/laws.rs"), ext.join("tests/laws.rs")).unwrap();

    let ext_lib_src = b"#![no_std]\n#[cfg(kani)]\nmod kani_proofs;\npub fn value() -> u64 { 1 }\n";
    let ext_kani_src = b"#[kani::proof]\nfn kani_ext_one() { kani::cover!(true); }\n#[kani::proof]\nfn kani_ext_two() { kani::cover!(true); }\n";
    fs::write(ext.join("src/lib.rs"), ext_lib_src).unwrap();
    fs::write(ext.join("src/kani_proofs.rs"), ext_kani_src).unwrap();

    let mut manifest: BuildManifest = serde_json::from_str(
        &fs::read_to_string(emitted.join("r2r-manifest.json")).unwrap(),
    )
    .unwrap();
    manifest.source = "nonexistent_external_only.rbst".to_string();
    manifest.artifacts.retain(|a| a.path != "src/lib.rs");
    manifest.artifacts.push(make_artifact("src/lib.rs", ext_lib_src));
    manifest.artifacts.push(make_artifact("src/kani_proofs.rs", ext_kani_src));
    manifest.artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    manifest = manifest.seal_digest();
    fs::write(ext.join("r2r-manifest.json"), manifest.to_json_pretty().unwrap()).unwrap();

    let ext_log = dir.0.join("ext_pwd.log");
    let ext_fake = dir.0.join("ext-kani.sh");
    write_fake_kani_script(&ext_fake, &ext_log);
    let ext_fake_s = ext_fake.to_str().unwrap();

    let (e1, eo1, ee1) = run_r2r(
        &["verify", ext.to_str().unwrap(), "--kani", "--strict"],
        &[("R2R_KANI_BIN", ext_fake_s)],
    );
    assert_eq!(e1, 0, "ext verify 1 failed: out={eo1}\nerr={ee1}");
    let el1: Vec<String> = fs::read_to_string(&ext_log).unwrap().lines().map(str::to_string).collect();
    let canon_ext = fs::canonicalize(&ext).unwrap();
    assert_eq!(el1.len(), 2, "expected 2 external harnesses executed: {el1:?}");
    for line in &el1 {
        let dir_part = line.split('\t').next().unwrap_or(line);
        assert_eq!(Path::new(dir_part), canon_ext.as_path());
    }
    assert!(el1.iter().any(|l| l.contains("--harness kani_ext_one")), "missing kani_ext_one: {el1:?}");
    assert!(el1.iter().any(|l| l.contains("--harness kani_ext_two")), "missing kani_ext_two: {el1:?}");

    // Mutate secondary file src/lib.rs (NOT src/kani_proofs.rs) and verify cache invalidates!
    let mutated_lib = b"#![no_std]\n#[cfg(kani)]\nmod kani_proofs;\npub fn value() -> u64 { 2 }\n";
    fs::write(ext.join("src/lib.rs"), mutated_lib).unwrap();
    manifest.artifacts.retain(|a| a.path != "src/lib.rs");
    manifest.artifacts.push(make_artifact("src/lib.rs", mutated_lib));
    manifest.artifacts.sort_by(|a, b| a.path.cmp(&b.path));
    manifest = manifest.seal_digest();
    fs::write(ext.join("r2r-manifest.json"), manifest.to_json_pretty().unwrap()).unwrap();

    let (e2, eo2, ee2) = run_r2r(
        &["verify", ext.to_str().unwrap(), "--kani", "--strict"],
        &[("R2R_KANI_BIN", ext_fake_s)],
    );
    assert_eq!(e2, 0, "ext verify 2 failed: out={eo2}\nerr={ee2}");
    let el2: Vec<String> = fs::read_to_string(&ext_log).unwrap().lines().map(str::to_string).collect();
    assert!(el2.len() > el1.len(), "editing src/lib.rs must invalidate Kani cache");
}
