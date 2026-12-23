use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestRunner};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn r2r_repo_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r-repo")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-pkg-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_r2r_repo(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_repo_bin())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r-repo {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sha_linux_x86_64() -> String { "1".repeat(64) }
fn sha_linux_aarch64() -> String { "2".repeat(64) }
fn sha_darwin_arm64() -> String { "3".repeat(64) }
fn sha_darwin_x86_64() -> String { "4".repeat(64) }
fn sha_source() -> String { "a".repeat(64) }

fn write_valid_checksums(path: &Path, ver: &str, include_source: bool) {
    let mut lines = vec![
        format!("{}  r2r-v{ver}-aarch64-apple-darwin.tar.gz", sha_darwin_arm64()),
        format!("{}  r2r-v{ver}-aarch64-unknown-linux-gnu.tar.gz", sha_linux_aarch64()),
        format!("{}  r2r-v{ver}-x86_64-apple-darwin.tar.gz", sha_darwin_x86_64()),
        format!("{}  r2r-v{ver}-x86_64-unknown-linux-gnu.tar.gz", sha_linux_x86_64()),
    ];
    if include_source {
        lines.push(format!("{}  r2r-v{ver}-source.tar.gz", sha_source()));
    }
    fs::write(path, format!("{}\n", lines.join("\n"))).expect("write SHA256SUMS");
}

fn forbidden_public_terms() -> Vec<String> {
    vec![
        ["raj", "daemon"].join("-"),
        ["exec", "mcp", "server"].join("-"),
        ["openmidi", "mcp"].join("_"),
        ["in", "this", "monorepo"].join(" "),
        ["raj", "gpui"].join("_"),
        ["macrocosm", "gpui"].join("_"),
        ["raj", "tui"].join("-"),
        ["raj", "cockpit"].join("-"),
        ["r", "rails"].join(""),
    ]
}

#[test]
fn release_workflow_contract_and_zero_ruby() {
    let root = repo_root();
    let raw = fs::read_to_string(root.join(".github/workflows/release.yml")).expect("read release.yml");
    assert!(raw.contains("name: release"));
    assert!(raw.contains("tags:\n      - \"v*\""));
    assert!(raw.contains("workflow_dispatch:"));
    assert!(raw.contains("permissions:\n  contents: read"));
    assert!(raw.contains("  build:"));
    assert!(raw.contains("  release:"));
    assert!(raw.contains("  publish-packages:"));
    assert!(raw.contains("contents: write"));
    assert!(raw.contains("id-token: write"));
    assert!(raw.contains("attestations: write"));
    assert!(raw.contains("permissions: {}"));
    assert!(raw.contains("!contains(github.ref, '-')"));
    assert!(!raw.contains("\"${{ inputs.version }}\""));
    assert!(raw.contains("INPUT_VERSION: ${{ inputs.version }}"));
    for triple in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ] {
        assert!(raw.contains(triple), "release.yml missing target {triple}");
    }
    assert!(raw.contains("cargo build --release --locked -p r2r-cli --bin r2r --target ${{ matrix.target }}"));
    assert!(raw.contains("SHA256SUMS"));
    assert!(raw.contains("actions/attest-build-provenance@v2"));
    assert!(raw.contains("github:rajangdavis/r2r"));
    assert!(!raw.contains("ubi:"), "release.yml must never recommend deprecated ubi: backend");
    assert!(raw.contains("assemble_monorepo"));
    assert!(raw.contains("exec_count"));
    assert!(!raw.contains("ruby/setup-ruby"), "release.yml must not use ruby/setup-ruby");
    assert!(!raw.contains("render_packages.rb"), "release.yml must not invoke render_packages.rb");
    assert!(!raw.contains("python3"), "release.yml must not invoke python3");
    assert!(!raw.contains("awk"), "release.yml must not invoke awk");
    assert!(!raw.contains("lsp_protocol.rbst"), "release.yml must not reference deleted shadow lsp_protocol.rbst");
    assert!(raw.contains("law test/fixtures/zero_dsl/bounded_counter.rbst"), "release.yml must run r2r law on bounded_counter.rbst");
    assert!(raw.contains("lsp --stdio"), "release.yml must run lsp --stdio handshake");
    assert!(raw.contains("r2r-repo -- render-packages"), "release.yml must invoke r2r-repo render-packages");
}

#[test]
fn ci_and_release_workflows_use_laws_and_zero_python_or_awk() {
    let root = repo_root();
    for rel in [".github/workflows/ci.yml", ".github/workflows/release.yml"] {
        let raw = fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(!raw.contains("python3"), "{rel} must contain zero python3");
        assert!(!raw.contains("awk"), "{rel} must contain zero awk");
        assert!(!raw.contains("lsp_protocol.rbst"), "{rel} must not reference deleted shadow lsp_protocol.rbst");
        assert!(raw.contains("lsp --stdio"), "{rel} must run lsp --stdio handshake");
    }
    let ci_raw = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    for line in ci_raw.lines() {
        if line.contains("verify ") && line.contains("--kani") {
            assert!(line.contains("--strict"), "ci.yml must not invoke verify --kani without --strict: {line}");
        }
    }
    assert!(ci_raw.contains("render-packages --verify-cli-version --repo-root ."), "ci.yml must run r2r-repo render-packages --verify-cli-version --repo-root .");
    for needle in [
        "kani-proofs:",
        "cargo kani -p r2r-zero --locked",
        "cargo kani -p r2r-cli --no-default-features --features web --bin r2r --locked",
        "build test/fixtures/zero_dsl/bounded_counter.rbst -o /tmp/r2r-kani-emitted",
        "verify /tmp/r2r-kani-emitted --kani --strict",
        "post-llvm-ct:",
        "R2R_REQUIRE_VALGRIND: \"1\"",
        "R2R_REQUIRE_OBJDUMP: \"1\"",
        "make ct-verify",
        "binsec/binsec",
        "shopt -s nullglob",
    ] {
        assert!(ci_raw.contains(needle), "ci.yml must contain {needle}");
    }
}

#[test]
fn render_packages_succeeds_and_matches_contracts() {
    let root = repo_root();
    let root_s = root.to_str().unwrap();
    let tmp = temp_dir("render-ok");
    let ver = "0.1.0";
    let sums_file = tmp.join("SHA256SUMS");
    write_valid_checksums(&sums_file, ver, false);
    let out_dir = tmp.join("dist-packages");

    let src_upper = sha_source().to_uppercase();
    let (code, out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", "v0.1.0",
        "--checksums", sums_file.to_str().unwrap(),
        "--source-sha256", &src_upper,
        "--out", out_dir.to_str().unwrap(),
        "--repo-root", root_s,
        "--check",
    ]);
    assert_eq!(code, 0, "--check failed: out={out} err={err}");
    assert!(!out_dir.exists(), "--check must not create output directory");

    let (code, out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", sums_file.to_str().unwrap(),
        "--source-sha256", &src_upper,
        "--out", out_dir.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_eq!(code, 0, "render-packages failed: out={out} err={err}");

    for rel in [
        "aur/r2r-bin/PKGBUILD",
        "aur/r2r-bin/.SRCINFO",
        "aur/r2r/PKGBUILD",
        "aur/r2r/.SRCINFO",
        "homebrew/Formula/r2r.rb",
    ] {
        let p = out_dir.join(rel);
        assert!(p.is_file(), "missing rendered file {rel}");
        let content = fs::read_to_string(&p).expect("read rendered");
        assert!(!content.contains("{{"), "leftover placeholder in {rel}");
        assert!(!content.contains("SKIP"), "SKIP checksum must never appear in {rel}");
    }

    let formula_path = out_dir.join("homebrew/Formula/r2r.rb");
    if let Ok(ruby_out) = Command::new("ruby").arg("-c").arg(&formula_path).output() {
        assert!(
            ruby_out.status.success(),
            "ruby -c failed for Formula/r2r.rb: {}",
            String::from_utf8_lossy(&ruby_out.stderr)
        );
    }

    let formula = fs::read_to_string(&formula_path).unwrap();
    assert!(formula.contains("class R2r < Formula"));
    assert!(formula.contains("license \"LicenseRef-MITNCO-1.0\""));
    assert!(formula.contains(&format!("version \"{ver}\"")));
    assert!(formula.contains(&format!("r2r-v{ver}-aarch64-apple-darwin.tar.gz")));
    assert!(formula.contains(&format!("r2r-v{ver}-x86_64-apple-darwin.tar.gz")));
    assert!(formula.contains(&format!("r2r-v{ver}-aarch64-unknown-linux-gnu.tar.gz")));
    assert!(formula.contains(&format!("r2r-v{ver}-x86_64-unknown-linux-gnu.tar.gz")));
    assert!(formula.contains(&sha_darwin_arm64()));
    assert!(formula.contains(&sha_darwin_x86_64()));
    assert!(formula.contains(&sha_linux_aarch64()));
    assert!(formula.contains(&sha_linux_x86_64()));
    assert!(formula.contains("lsp"));
    assert!(formula.contains("--stdio"));
    assert!(formula.contains("initialize"));
    assert!(formula.contains("shutdown"));
    assert!(formula.contains("r2r-lsp"));
    assert!(formula.contains("capabilities"));
    assert!(formula.contains("assert_match version.to_s, lsp_out"));

    let bin_pkg = fs::read_to_string(out_dir.join("aur/r2r-bin/PKGBUILD")).unwrap();
    let bin_srcinfo = fs::read_to_string(out_dir.join("aur/r2r-bin/.SRCINFO")).unwrap();
    assert!(bin_pkg.contains("pkgname=r2r-bin"));
    assert!(bin_pkg.contains(&format!("_pkgver={ver}")));
    assert!(bin_pkg.contains(&format!("pkgver={ver}")));
    assert!(bin_pkg.contains("license=('LicenseRef-MITNCO-1.0')"));
    assert!(bin_pkg.contains("provides=('r2r')"));
    assert!(bin_pkg.contains("conflicts=('r2r')"));
    assert!(bin_pkg.contains("optdepends=("));
    assert!(bin_pkg.contains("rust: compile emitted crates with cargo"));
    assert!(bin_pkg.contains("r2r-v${_pkgver}-x86_64-unknown-linux-gnu.tar.gz"));
    assert!(bin_pkg.contains("r2r-v${_pkgver}-aarch64-unknown-linux-gnu.tar.gz"));
    assert!(bin_pkg.contains(&format!("sha256sums_x86_64=('{}')", sha_linux_x86_64())));
    assert!(bin_pkg.contains(&format!("sha256sums_aarch64=('{}')", sha_linux_aarch64())));
    assert!(bin_srcinfo.contains("pkgbase = r2r-bin"));
    assert!(bin_srcinfo.contains(&format!("\tpkgver = {ver}")));
    assert!(bin_srcinfo.contains("\tlicense = LicenseRef-MITNCO-1.0"));
    assert!(bin_srcinfo.contains("\tprovides = r2r"));
    assert!(bin_srcinfo.contains("\tconflicts = r2r"));
    assert!(bin_srcinfo.contains("\tsource_x86_64 = "));
    assert!(bin_srcinfo.contains(&format!("\tsha256sums_x86_64 = {}", sha_linux_x86_64())));
    assert!(bin_srcinfo.contains("\tsource_aarch64 = "));
    assert!(bin_srcinfo.contains(&format!("\tsha256sums_aarch64 = {}", sha_linux_aarch64())));
    assert!(bin_srcinfo.contains("pkgname = r2r-bin"));

    let src_pkg = fs::read_to_string(out_dir.join("aur/r2r/PKGBUILD")).unwrap();
    let src_srcinfo = fs::read_to_string(out_dir.join("aur/r2r/.SRCINFO")).unwrap();
    assert!(src_pkg.contains("pkgname=r2r"));
    assert!(src_pkg.contains(&format!("_pkgver={ver}")));
    assert!(src_pkg.contains(&format!("pkgver={ver}")));
    assert!(!src_pkg.contains("provides=('r2r')"));
    assert!(src_pkg.contains("makedepends=('cargo')"));
    assert!(src_pkg.contains("options=('!lto')"));
    assert!(src_pkg.contains("--locked"));
    assert!(src_pkg.contains("--frozen"));
    assert!(src_pkg.contains(&format!("sha256sums=('{}')", sha_source())));
    assert!(src_srcinfo.contains("pkgbase = r2r"));
    assert!(src_srcinfo.contains(&format!("\tpkgver = {ver}")));
    assert!(src_srcinfo.contains("\tmakedepends = cargo"));
    assert!(src_srcinfo.contains("\toptions = !lto"));
    assert!(src_srcinfo.contains("\tsource = "));
    assert!(src_srcinfo.contains(&format!("\tsha256sums = {}", sha_source())));
    assert!(!src_srcinfo.contains("provides = r2r"));
    assert!(src_srcinfo.contains("pkgname = r2r"));

    let sums_with_src = tmp.join("SHA256SUMS.with_source");
    write_valid_checksums(&sums_with_src, ver, true);
    let out_dir2 = tmp.join("dist-packages-from-sums");
    let (code2, out2, err2) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", sums_with_src.to_str().unwrap(),
        "--out", out_dir2.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_eq!(code2, 0, "render with source in SHA256SUMS failed: out={out2} err={err2}");
    assert!(fs::read_to_string(out_dir2.join("aur/r2r/PKGBUILD")).unwrap().contains(&sha_source()));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn render_packages_fails_closed_on_missing_malformed_or_skip_checksums() {
    let root = repo_root();
    let root_s = root.to_str().unwrap();
    let tmp = temp_dir("render-fail");
    let ver = "0.1.0";
    let src_sha = sha_source();

    // 1. Missing target tarball checksum
    let missing_sums = tmp.join("SHA256SUMS.missing");
    fs::write(
        &missing_sums,
        format!(
            "{}  r2r-v{ver}-x86_64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-apple-darwin.tar.gz\n",
            sha_linux_x86_64(), sha_linux_aarch64(), sha_darwin_arm64()
        ),
    ).unwrap();
    let out_missing = tmp.join("out-missing");
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", missing_sums.to_str().unwrap(),
        "--source-sha256", &src_sha,
        "--out", out_missing.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected failure on missing tarball checksum");
    assert!(err.contains("x86_64-apple-darwin"), "err={err}");
    assert!(!out_missing.exists(), "must leave no partial output on failure");

    // 2. Malformed checksum
    let bad_sums = tmp.join("SHA256SUMS.bad");
    fs::write(
        &bad_sums,
        format!(
            "deadbeef  r2r-v{ver}-x86_64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-apple-darwin.tar.gz\n{}  r2r-v{ver}-x86_64-apple-darwin.tar.gz\n",
            sha_linux_aarch64(), sha_darwin_arm64(), sha_darwin_x86_64()
        ),
    ).unwrap();
    let out_bad = tmp.join("out-bad");
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", bad_sums.to_str().unwrap(),
        "--source-sha256", &src_sha,
        "--out", out_bad.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected failure on malformed checksum");
    assert!(err.contains("invalid SHA-256"), "err={err}");
    assert!(!out_bad.exists(), "must leave no partial output on malformed checksum");

    // 3. SKIP in SHA256SUMS
    let skip_sums = tmp.join("SHA256SUMS.skip");
    fs::write(
        &skip_sums,
        format!(
            "SKIP  r2r-v{ver}-x86_64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-unknown-linux-gnu.tar.gz\n{}  r2r-v{ver}-aarch64-apple-darwin.tar.gz\n{}  r2r-v{ver}-x86_64-apple-darwin.tar.gz\n",
            sha_linux_aarch64(), sha_darwin_arm64(), sha_darwin_x86_64()
        ),
    ).unwrap();
    let out_skip = tmp.join("out-skip");
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", skip_sums.to_str().unwrap(),
        "--source-sha256", &src_sha,
        "--out", out_skip.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected failure on SKIP checksum");
    assert!(err.contains("SKIP"), "err={err}");
    assert!(!out_skip.exists(), "must leave no partial output on SKIP checksum");

    // 4. SKIP in --source-sha256
    let valid_sums = tmp.join("SHA256SUMS.valid");
    write_valid_checksums(&valid_sums, ver, false);
    let out_skip_src = tmp.join("out-skip-src");
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", ver,
        "--checksums", valid_sums.to_str().unwrap(),
        "--source-sha256", "SKIP",
        "--out", out_skip_src.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected failure on --source-sha256 SKIP");
    assert!(err.contains("SKIP"), "err={err}");
    assert!(!out_skip_src.exists(), "must leave no partial output on --source-sha256 SKIP");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn prerelease_semver_sanitizes_aur_pkgver_without_hyphens() {
    let root = repo_root();
    let root_s = root.to_str().unwrap();
    let tmp = temp_dir("render-pre");
    let ver = "0.1.0-rc.1";
    let sums_file = tmp.join("SHA256SUMS");
    write_valid_checksums(&sums_file, ver, false);
    let out_dir = tmp.join("dist-pre");
    let src_sha = sha_source();

    let (code, out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", "v0.1.0-rc.1",
        "--checksums", sums_file.to_str().unwrap(),
        "--source-sha256", &src_sha,
        "--out", out_dir.to_str().unwrap(),
        "--repo-root", root_s,
    ]);
    assert_eq!(code, 0, "prerelease render failed: out={out} err={err}");

    let bin_pkg = fs::read_to_string(out_dir.join("aur/r2r-bin/PKGBUILD")).unwrap();
    let bin_srcinfo = fs::read_to_string(out_dir.join("aur/r2r-bin/.SRCINFO")).unwrap();
    let src_pkg = fs::read_to_string(out_dir.join("aur/r2r/PKGBUILD")).unwrap();
    let src_srcinfo = fs::read_to_string(out_dir.join("aur/r2r/.SRCINFO")).unwrap();

    assert!(bin_pkg.contains("_pkgver=0.1.0-rc.1"));
    assert!(bin_pkg.contains("pkgver=0.1.0.rc.1"));
    assert!(bin_srcinfo.contains("\tpkgver = 0.1.0.rc.1"));
    assert!(bin_srcinfo.contains("r2r-v0.1.0-rc.1-x86_64-unknown-linux-gnu.tar.gz"));
    assert!(src_pkg.contains("_pkgver=0.1.0-rc.1"));
    assert!(src_pkg.contains("pkgver=0.1.0.rc.1"));
    assert!(src_srcinfo.contains("\tpkgver = 0.1.0.rc.1"));
    assert!(src_srcinfo.contains("tags/v0.1.0-rc.1.tar.gz"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn verify_cli_version_matches_repo_and_rejects_mismatch() {
    let root = repo_root();
    let root_s = root.to_str().unwrap();

    for v in ["0.2.0", "v0.2.0"] {
        let (code, out, err) = run_r2r_repo(&[
            "render-packages",
            "--version", v,
            "--verify-cli-version",
            "--repo-root", root_s,
        ]);
        assert_eq!(code, 0, "--verify-cli-version {v} failed: out={out} err={err}");
        assert!(out.contains("0.2.0 verified"), "out={out}");
    }

    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--version", "9.9.9",
        "--verify-cli-version",
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected --verify-cli-version 9.9.9 to fail");
    assert!(err.contains("CLI version drift"), "err={err}");
    assert!(err.contains("crates/r2r-cli/Cargo.toml=0.2.0"), "err={err}");
    assert!(err.contains("crates/r2r-cli/cli.rbst=0.2.0"), "err={err}");
    assert!(err.contains("crates/r2r-cli/src/main.rs=0.2.0"), "err={err}");

    // Without --version, --verify-cli-version auto-reads Cargo.toml and verifies cli.rbst + main.rs.
    let (code, out, err) = run_r2r_repo(&[
        "render-packages",
        "--verify-cli-version",
        "--repo-root", root_s,
    ]);
    assert_eq!(code, 0, "--verify-cli-version without --version failed: out={out} err={err}");
    assert!(out.contains("0.2.0 verified"), "out={out}");

    // Without --version and without --verify-cli-version, render-packages must fail closed.
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--repo-root", root_s,
    ]);
    assert_ne!(code, 0, "expected render-packages without --version to fail");
    assert!(err.contains("missing --version"), "err={err}");

    // With --checksums and --verify-cli-version, --version is still required fail-closed.
    let tmp = temp_dir("verify-cli-needs-ver-with-sums");
    let sums_file = tmp.join("SHA256SUMS");
    write_valid_checksums(&sums_file, "0.2.0", true);
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--verify-cli-version",
        "--checksums", sums_file.to_str().unwrap(),
        "--repo-root", root_s,
        "--check",
    ]);
    assert_ne!(code, 0, "expected render-packages with --checksums and no --version to fail");
    assert!(err.contains("missing --version"), "err={err}");

    // Workspace version fallback (version.workspace = true) without --version.
    let ws_tmp = tmp.join("ws-fallback");
    fs::create_dir_all(ws_tmp.join("crates/r2r-cli/src")).unwrap();
    fs::write(ws_tmp.join("Cargo.toml"), "[workspace.package]\nversion = \"0.2.3\"\n").unwrap();
    fs::write(ws_tmp.join("crates/r2r-cli/Cargo.toml"), "[package]\nname = \"r2r-cli\"\nversion.workspace = true\n").unwrap();
    fs::write(ws_tmp.join("crates/r2r-cli/cli.rbst"), "cli \"r2r\", version: \"0.2.3\" do\nend\n").unwrap();
    fs::write(ws_tmp.join("crates/r2r-cli/src/main.rs"), "#[command(name = \"r2r\", version = \"0.2.3\")]\n").unwrap();
    let (code, out, err) = run_r2r_repo(&[
        "render-packages",
        "--verify-cli-version",
        "--repo-root", ws_tmp.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "workspace fallback verify failed: out={out} err={err}");
    assert!(out.contains("0.2.3 verified"), "out={out}");

    // Workspace fallback detects cli.rbst drift without --version.
    fs::write(ws_tmp.join("crates/r2r-cli/cli.rbst"), "cli \"r2r\", version: \"0.2.2\" do\nend\n").unwrap();
    let (code, _out, err) = run_r2r_repo(&[
        "render-packages",
        "--verify-cli-version",
        "--repo-root", ws_tmp.to_str().unwrap(),
    ]);
    assert_ne!(code, 0, "expected drift failure without --version");
    assert!(err.contains("CLI version drift (expected 0.2.3)"), "err={err}");
    assert!(err.contains("crates/r2r-cli/cli.rbst=0.2.2"), "err={err}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn all_packaging_files_pass_public_scrub() {
    let root = repo_root();
    let files = [
        "packaging/aur/r2r-bin/PKGBUILD.tmpl",
        "packaging/aur/r2r/PKGBUILD.tmpl",
        "packaging/homebrew/r2r.rb.tmpl",
        ".github/workflows/release.yml",
        "crates/r2r-cli/repo_tools.rbst",
        "crates/r2r-cli/tests/packaging_tests.rs",
    ];
    let terms = forbidden_public_terms();
    for rel in files {
        let p = root.join(rel);
        assert!(p.is_file(), "expected {rel} to exist");
        let down = fs::read_to_string(&p).unwrap().to_lowercase();
        for term in &terms {
            assert!(!down.contains(&term.to_lowercase()), "{rel} leaked forbidden term: {term}");
        }
    }
}

#[test]
fn prop_prerelease_semver_replaces_dashes_in_aur_pkgver() {
    let root = repo_root();
    let root_s = root.to_str().unwrap().to_string();
    let tmp = temp_dir("prop-pre");
    let src_sha = sha_source();
    let mut runner = TestRunner::new(Config {
        cases: 24,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5A30_C0DE_0000_0042),
        ..Config::default()
    });
    let strat = (0u8..=9, 0u8..=9, 0u8..=9, "[a-z]{1,4}", 1u8..=9);
    runner.run(&strat, |(maj, min, pat, tag, num)| {
        let ver = format!("{maj}.{min}.{pat}-{tag}.{num}");
        let expected_pkgver = format!("{maj}.{min}.{pat}.{tag}.{num}");
        let case_dir = tmp.join(&ver);
        let _ = fs::remove_dir_all(&case_dir);
        fs::create_dir_all(&case_dir).unwrap();
        let sums_file = case_dir.join("SHA256SUMS");
        write_valid_checksums(&sums_file, &ver, false);
        let out_dir = case_dir.join("out");
        let (code, out, err) = run_r2r_repo(&[
            "render-packages",
            "--version", &ver,
            "--checksums", sums_file.to_str().unwrap(),
            "--source-sha256", &src_sha,
            "--out", out_dir.to_str().unwrap(),
            "--repo-root", &root_s,
        ]);
        prop_assert_eq!(code, 0, "failed for {}: out={} err={}", ver, out, err);
        let pkg = fs::read_to_string(out_dir.join("aur/r2r/PKGBUILD")).unwrap();
        let has_raw = pkg.contains(&format!("_pkgver={ver}"));
        let has_sanitized = pkg.contains(&format!("pkgver={expected_pkgver}"));
        let no_unexpanded = !pkg.contains("{{");
        prop_assert!(has_raw);
        prop_assert!(has_sanitized);
        prop_assert!(no_unexpanded);
        Ok(())
    }).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn prop_invalid_sha256_always_rejected() {
    let root = repo_root();
    let root_s = root.to_str().unwrap().to_string();
    let tmp = temp_dir("prop-bad-sha");
    let ver = "0.1.0";
    let sums_file = tmp.join("SHA256SUMS");
    write_valid_checksums(&sums_file, ver, false);
    let sums_s = sums_file.to_str().unwrap().to_string();

    let mut runner = TestRunner::new(Config {
        cases: 32,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5A30_C0DE_0000_0099),
        ..Config::default()
    });
    let strat = prop::string::string_regex("[0-9a-zA-Z_-]{1,70}").unwrap();
    runner.run(&strat, |bad_sha| {
        let trimmed = bad_sha.trim();
        prop_assume!(!trimmed.starts_with('-'));
        prop_assume!(!(trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())));
        let out_dir = tmp.join("never-created");
        let _ = fs::remove_dir_all(&out_dir);
        let (code, _out, _err) = run_r2r_repo(&[
            "render-packages",
            "--version", ver,
            "--checksums", &sums_s,
            "--source-sha256", &bad_sha,
            "--out", out_dir.to_str().unwrap(),
            "--repo-root", &root_s,
        ]);
        prop_assert_ne!(code, 0, "expected invalid sha256 {:?} to be rejected", bad_sha);
        prop_assert!(!out_dir.exists(), "must not create output dir on invalid sha256");
        Ok(())
    }).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}
