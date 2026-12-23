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
        .join("r2r-repo-hygiene-tests")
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

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, content).expect("write file");
}

const CANONICAL_DOMAINS: &[&str] = &[
    "web", "ai", "terminal", "gpu", "audio", "video", "core", "compose",
];

const WORKSPACE_CRATES: &[&str] = &[
    "r2r-zero",
    "r2r-ir",
    "r2r-core",
    "r2r-clap",
    "r2r-jiff",
    "r2r-i18n",
    "r2r-glsl",
    "r2r-fframes",
    "r2r-gpui",
    "r2r-ratatui",
    "r2r-rmcp",
    "r2r-hyper",
    "r2r-tower",
    "r2r-record",
    "r2r-sql",
    "r2r-html",
    "r2r-jobs",
    "r2r-axum",
    "r2r-zero-dsl",
    "r2r-midir",
    "r2r-audio",
    "r2r-dsp",
    "r2r-slm",
    "r2r-nsh",
    "r2r-compose",
    "r2r-cli",
];

#[test]
fn self_hosted_repo_tools_matches_r2r_clap_output() {
    let src = include_str!("../repo_tools.rbst");
    let ir = r2r_clap::read("repo_tools.rbst", src).expect("r2r-clap must parse repo_tools.rbst");
    let generated = r2r_clap::emit::main_rs(&ir);
    let checked_in = include_str!("../src/repo_tools_main.rs");

    if generated != checked_in {
        let gen_lines: Vec<&str> = generated.lines().collect();
        let chk_lines: Vec<&str> = checked_in.lines().collect();
        let max = gen_lines.len().max(chk_lines.len());
        let mut first_diff = String::new();
        for i in 0..max {
            if gen_lines.get(i) != chk_lines.get(i) {
                first_diff = format!(
                    "first diff at line {}:\n  checked_in: {:?}\n  generated:  {:?}",
                    i + 1,
                    chk_lines.get(i),
                    gen_lines.get(i)
                );
                break;
            }
        }
        panic!("src/repo_tools_main.rs is out of sync with repo_tools.rbst ({first_diff})");
    }
}

#[test]
fn gitignore_excludes_target_and_build_artifacts() {
    let root = repo_root();
    let raw = fs::read_to_string(root.join(".gitignore")).expect("read .gitignore");
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    for entry in ["/target/", "/build/", "/dist/", ".DS_Store", "*.swp", ".ruby-lsp/"] {
        assert!(lines.contains(&entry), ".gitignore must exclude {entry}");
    }
}

#[test]
fn license_is_mitnco_1_0() {
    let root = repo_root();
    let lic = fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    let head: String = lic.chars().take(512).collect();
    assert!(head.contains("MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0)"));
    assert!(head.contains("SPDX-License-Identifier: LicenseRef-MITNCO-1.0"));
    assert!(head.contains("Copyright (c) 2026 Rajan Gordon Davis"));
    assert!(lic.contains("Anthropic, PBC"));
    assert!(lic.contains("OpenAI, Inc."));
}

#[test]
fn readme_contains_exact_license_notice_all_domains_and_passes_scrub() {
    let root = repo_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let notice = "MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).\n\nNote: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).";
    assert!(readme.contains(notice), "README.md missing exact license notice");

    for domain in CANONICAL_DOMAINS {
        let pat = format!("`{domain}`");
        assert!(readme.contains(&pat), "README.md missing canonical domain {domain}");
    }
    for krate in WORKSPACE_CRATES {
        assert!(readme.contains(krate), "README.md missing workspace crate {krate}");
    }
    assert!(readme.contains("r2r-repo"), "README.md should document r2r-repo tooling");

    let down = readme.to_lowercase();
    for term in forbidden_public_terms() {
        assert!(!down.contains(&term.to_lowercase()), "README.md leaked forbidden term: {term}");
    }
}

#[test]
fn dockerfiles_native_and_fips_posture() {
    let root = repo_root();
    let df = fs::read_to_string(root.join("Dockerfile")).expect("read Dockerfile");
    assert_eq!(df.lines().next().map(str::trim), Some("# syntax=docker/dockerfile:1"));
    assert!(df.contains("FROM rust:1.100.0-bookworm AS native-build"));
    assert!(df.contains("FROM rust:1.100.0-bookworm AS runtime"));
    for line in df.lines() {
        let low = line.trim().to_ascii_lowercase();
        assert!(!low.starts_with("from ruby:"), "Dockerfile must not use ruby base image: {line}");
    }
    assert!(df.contains("cargo auditable build --release --locked -p r2r-cli --bin r2r"));
    assert!(df.contains("RUSTFLAGS=\"-Dwarnings\""));
    assert!(df.contains("COPY --from=native-build /target/release/r2r /usr/local/bin/r2r"));
    assert!(df.contains("ENTRYPOINT [\"r2r\"]"));

    let fips = fs::read_to_string(root.join("Dockerfile.fips")).expect("read Dockerfile.fips");
    assert_eq!(fips.lines().next().map(str::trim), Some("# syntax=docker/dockerfile:1"));
    assert!(fips.contains("cargo auditable build --release --locked -p r2r-cli --bin r2r"));
    assert!(fips.contains("doctor --fips --pqc"));
    assert!(fips.contains("FROM gcr.io/distroless/cc-debian12:nonroot"));
    assert!(fips.contains("R2R_FIPS=strict"));
    assert!(fips.contains("R2R_PQC=strict"));
    assert!(!fips.contains("OPENSSL_FORCE_FIPS_MODE"), "Dockerfile.fips must not set inert OPENSSL_FORCE_FIPS_MODE");
    assert!(!fips.contains("AWS_LC_FIPS_MODE"), "Dockerfile.fips must not set inert AWS_LC_FIPS_MODE");
    assert!(fips.contains("ENTRYPOINT [\"/usr/local/bin/r2r\"]"));
}

#[test]
fn ci_workflow_valid_and_zero_ruby() {
    let root = repo_root();
    let raw = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    assert!(raw.contains("name: ci"));
    assert!(raw.contains("\non:"));
    assert!(raw.contains("permissions:\n  contents: read"));
    assert!(raw.contains("rust-workspace:"));
    assert!(raw.contains("hygiene-and-packaging:"));
    assert!(raw.contains("supply-chain:"));
    assert!(raw.contains("r2r-repo"));
    assert!(!raw.contains("dialects:"), "ci.yml must not carry legacy dialects matrix");
    assert!(!raw.contains("kernel-and-cli:"), "ci.yml must not carry legacy kernel-and-cli job");
    assert!(!raw.contains("dialects/"), "ci.yml must not reference legacy dialects/ paths");
    assert!(!raw.contains("4.0.7"), "ci.yml must not pin legacy Ruby 4.0.7");
    assert!(!raw.contains("ruby/setup-ruby"), "ci.yml must not use ruby/setup-ruby");
    assert!(!raw.contains("render_packages.rb"), "ci.yml must not call render_packages.rb");
}

#[test]
fn workspace_lockfile_covers_all_crates() {
    let root = repo_root();
    let lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    for krate in WORKSPACE_CRATES {
        let pat = format!("name = \"{krate}\"");
        assert!(lock.contains(&pat), "Cargo.lock must cover {krate}");
    }
    for extra in ["r2r-laws", "r2r-otel"] {
        let pat = format!("name = \"{extra}\"");
        assert!(lock.contains(&pat), "Cargo.lock must cover {extra}");
    }
}

#[test]
fn zero_ruby_tests_and_scripts_remain() {
    let root = repo_root();
    let test_dir = root.join("test");
    assert!(test_dir.join("fixtures").is_dir(), "r2r/test/fixtures must remain intact");
    for ent in fs::read_dir(&test_dir).expect("read test dir") {
        let path = ent.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) == Some("rb") {
            panic!("legacy Ruby test must be deleted: {}", path.display());
        }
    }
    assert!(!root.join("packaging/render_packages.rb").exists(), "render_packages.rb must be deleted");
    for legacy in ["bin/check_loc", "bin/check_scrub", "bin/assemble_monorepo", "bin/r2r"] {
        assert!(!root.join(legacy).exists(), "{legacy} must be deleted");
    }
}

#[test]
fn live_r2r_repo_assemble_check_loc_and_scrub() {
    let root = repo_root();
    let root_s = root.to_str().expect("utf8 root");

    let (code, out, err) = run_r2r_repo(&["assemble-check", "--dest", root_s, "--check"]);
    assert_eq!(code, 0, "assemble-check failed:\nstdout={out}\nstderr={err}");
    assert!(out.contains("check OK"), "out={out}");

    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", root_s]);
    assert_eq!(code, 0, "check-loc failed:\nstdout={out}\nstderr={err}");
    assert!(out.contains("check_loc: OK"), "out={out}");

    let (code, out, err) = run_r2r_repo(&["check-scrub", "--root", root_s]);
    assert_eq!(code, 0, "check-scrub failed:\nstdout={out}\nstderr={err}");
    assert!(out.contains("check_scrub: OK"), "out={out}");
}

#[test]
fn assemble_check_and_scrub_fail_closed_fixtures() {
    let tmp = temp_dir("assemble-fail");
    let tmp_s = tmp.to_str().unwrap();
    let required = [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "Makefile",
        "Dockerfile",
        "Dockerfile.fips",
        ".gitignore",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "packaging/homebrew/r2r.rb.tmpl",
        "crates/r2r-cli/Cargo.toml",
        "crates/r2r-cli/repo_tools.rbst",
    ];
    for rel in required {
        write_file(&tmp.join(rel), &format!("# mock {rel}\n"));
    }

    let (code, out, err) = run_r2r_repo(&["assemble-check", "--dest", tmp_s, "--check"]);
    assert_eq!(code, 0, "clean mock failed: out={out} err={err}");
    let (code, out, err) = run_r2r_repo(&["check-scrub", "--root", tmp_s]);
    assert_eq!(code, 0, "clean mock scrub failed: out={out} err={err}");

    let leaked = forbidden_public_terms().remove(0);
    write_file(&tmp.join("README.md"), &format!("# r2r\n\nLeaked: {leaked}.\n"));
    let (code, _out, err) = run_r2r_repo(&["assemble-check", "--dest", tmp_s, "--check"]);
    assert_ne!(code, 0, "expected assemble-check to fail on leaked term");
    assert!(err.contains(&leaked), "stderr missing leaked term: {err}");
    let (code, _out, err) = run_r2r_repo(&["check-scrub", "--root", tmp_s]);
    assert_ne!(code, 0, "expected check-scrub to fail on leaked term");
    assert!(err.contains(&leaked), "stderr missing leaked term: {err}");

    write_file(&tmp.join("README.md"), "# r2r\n\nClean docs.\n");
    fs::remove_file(tmp.join(".gitignore")).expect("remove .gitignore");
    let (code, _out, err) = run_r2r_repo(&["assemble-check", "--dest", tmp_s, "--check"]);
    assert_ne!(code, 0, "expected assemble-check to fail when .gitignore missing");
    assert!(err.contains(".gitignore"), "stderr missing .gitignore: {err}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn check_loc_soft_hard_ratchet_and_generated_fixtures() {
    let tmp = temp_dir("loc-rules");
    let tmp_s = tmp.to_str().unwrap();
    let src_dir = tmp.join("crates/r2r-demo/src");
    let rb_dir = tmp.join("kernel/r2r-core/lib/r2r_core");

    // (a) <= 600 LOC passes cleanly
    write_file(&src_dir.join("ok.rs"), &"// line\n".repeat(600));
    write_file(&rb_dir.join("body.rb"), &"# line\n".repeat(400));
    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_eq!(code, 0, "out={out} err={err}");
    assert!(out.contains("2 files checked, 0 generated skipped, 0 soft warning(s)"), "out={out}");

    // (b) 601..700 LOC warns and fails under --strict-soft
    write_file(&src_dir.join("soft.rs"), &"// line\n".repeat(650));
    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_eq!(code, 0, "out={out} err={err}");
    assert!(out.contains("WARN [soft-split 600-700]: crates/r2r-demo/src/soft.rs (650 LOC)"), "out={out}");
    assert!(out.contains("1 soft warning(s)"), "out={out}");

    let (code, _out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s, "--strict-soft"]);
    assert_ne!(code, 0, "strict-soft should fail on 650 LOC");
    assert!(err.contains("WARN [soft-split 600-700]: crates/r2r-demo/src/soft.rs"), "err={err}");

    // (c) > 700 LOC fails hard limit
    write_file(&src_dir.join("big.rs"), &"// line\n".repeat(701));
    write_file(&rb_dir.join("body/fat.rb"), &"# line\n".repeat(705));
    let (code, _out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_ne!(code, 0, "> 700 LOC should fail");
    assert!(err.contains("FAIL [hard-limit 700]: crates/r2r-demo/src/big.rs (701 LOC > 700)"), "err={err}");
    assert!(err.contains("FAIL [hard-limit 700]: r2r-core/lib/r2r_core/body/fat.rb (705 LOC > 700)"), "err={err}");

    // (d) Grandfathered ratchet + ratchet-ready + generated exemption
    fs::remove_file(src_dir.join("big.rs")).unwrap();
    fs::remove_file(rb_dir.join("body/fat.rb")).unwrap();
    fs::remove_file(src_dir.join("soft.rs")).unwrap();
    let emit_rs = tmp.join("crates/r2r-clap/src/emit.rs");
    write_file(&emit_rs, &"// line\n".repeat(730));
    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_eq!(code, 0, "grandfathered at exact ceiling should pass: out={out} err={err}");

    write_file(&emit_rs, &"// line\n".repeat(731));
    let (code, _out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_ne!(code, 0, "grandfathered above ceiling should fail");
    assert!(err.contains("FAIL [ratchet-exceeded]: crates/r2r-clap/src/emit.rs (731 LOC > frozen ceiling 730)"), "err={err}");

    write_file(&emit_rs, &"// line\n".repeat(500));
    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_eq!(code, 0, "shrunk grandfathered file should pass: out={out} err={err}");
    assert!(out.contains("NOTE [ratchet-ready]: crates/r2r-clap/src/emit.rs (500 LOC <= 700)"), "out={out}");

    write_file(&src_dir.join("main.rs"), &format!("// Generated by r2r-clap 0.1.0 from cli.rbst.\n{}", "// line\n".repeat(850)));
    let (code, out, err) = run_r2r_repo(&["check-loc", "--root", tmp_s]);
    assert_eq!(code, 0, "generated file should be skipped: out={out} err={err}");
    assert!(out.contains("1 generated skipped"), "out={out}");

    let _ = fs::remove_dir_all(&tmp);
}
