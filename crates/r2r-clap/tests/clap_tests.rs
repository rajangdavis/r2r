use r2r_core::Domain;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
}

fn read_example(name: &str) -> r2r_clap::CliIr {
    let abs = fixtures_root().join("clap_dsl").join("examples").join(name);
    let src = std::fs::read_to_string(&abs)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs.display()));
    let canonical = format!("clap_dsl/examples/{name}");
    r2r_clap::read(&canonical, &src)
        .unwrap_or_else(|e| panic!("failed to parse {name}: {e}"))
}

fn assert_snapshot(name: &str, actual: &str) {
    let snap_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}_main.rs"));

    if std::env::var("UPDATE_SNAPSHOTS").as_deref() == Ok("1") {
        if let Some(parent) = snap_path.parent() {
            std::fs::create_dir_all(parent).expect("create snapshots dir");
        }
        std::fs::write(&snap_path, actual).expect("write snapshot");
        return;
    }

    let expected = std::fs::read_to_string(&snap_path).unwrap_or_else(|e| {
        panic!(
            "missing snapshot {}: {e}\nRun with UPDATE_SNAPSHOTS=1 to create it.",
            snap_path.display()
        )
    });

    if actual == expected {
        return;
    }

    let act_lines: Vec<&str> = actual.lines().collect();
    let exp_lines: Vec<&str> = expected.lines().collect();
    let max = act_lines.len().max(exp_lines.len());
    for i in 0..max {
        let a = act_lines.get(i).copied();
        let e = exp_lines.get(i).copied();
        if a != e {
            panic!(
                "snapshot mismatch in {} at line {} (expected {} lines, got {} lines):\n  expected: {:?}\n  actual:   {:?}",
                snap_path.display(),
                i + 1,
                exp_lines.len(),
                act_lines.len(),
                e,
                a,
            );
        }
    }
    panic!(
        "snapshot mismatch in {} (trailing newline or whitespace difference)",
        snap_path.display()
    );
}

#[test]
fn snapshot_calc_main_rs() {
    let ir = read_example("calc.rbst");
    let files = r2r_clap::emit_files(&ir);
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("Cargo.lock"));
    assert_snapshot("calc", &files["src/main.rs"]);
}

#[test]
fn snapshot_text_main_rs() {
    let ir = read_example("text.rbst");
    let files = r2r_clap::emit_files(&ir);
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("Cargo.lock"));
    assert_snapshot("text", &files["src/main.rs"]);
}

#[test]
fn snapshot_goldcrest_main_rs() {
    let ir = read_example("goldcrest.rbst");
    let files = r2r_clap::emit_files(&ir);
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("Cargo.lock"));
    assert_snapshot("goldcrest", &files["src/main.rs"]);
}

#[test]
fn refuses_all_17_refusal_fixtures() {
    let dir = fixtures_root().join("clap_dsl").join("test").join("refusals");
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("read refusals dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rbst"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 17, "expected 17 refusal fixtures");

    for path in entries {
        let fname = path.file_name().unwrap().to_string_lossy().into_owned();
        let src = std::fs::read_to_string(&path).expect("read refusal file");
        assert!(
            r2r_clap::read(&fname, &src).is_err(),
            "{fname}: expected refusal error, got Ok"
        );
    }
}

#[test]
fn lockfile_pin_covers_examples_and_refuses_unvetted() {
    let calc = read_example("calc.rbst");
    assert!(r2r_clap::lockfile::is_pinned(&calc));
    let calc_lock = r2r_clap::lockfile::pin(&calc).expect("calc pinned");
    assert!(calc_lock.contains("name = \"calc\""));
    assert!(calc_lock.contains("name = \"clap\""));
    assert!(calc_lock.contains("name = \"proptest\""));
    assert!(!calc_lock.contains("name = \"regex\""));
    assert!(!calc_lock.contains("name = \"clap_dsl_vetted\""));
    // Single remaining syn version should be normalized to "syn" (not "syn 3.0.10").
    assert!(!calc_lock.contains("\"syn 3.0.10\""));

    let text = read_example("text.rbst");
    assert!(r2r_clap::lockfile::is_pinned(&text));
    let text_lock = r2r_clap::lockfile::pin(&text).expect("text pinned");
    assert!(text_lock.contains("name = \"text\""));
    assert!(text_lock.contains("name = \"regex\""));
    assert!(text_lock.contains("name = \"proptest\""));

    let goldcrest = read_example("goldcrest.rbst");
    assert!(r2r_clap::lockfile::is_pinned(&goldcrest));
    let gold_lock = r2r_clap::lockfile::pin(&goldcrest).expect("goldcrest pinned");
    assert!(gold_lock.contains("name = \"goldcrest\""));
    assert!(gold_lock.contains("name = \"regex\""));

    // Minimal CLI with no args/laws/regexes omits both regex and proptest.
    let minimal_src = r#"
cli "mini", version: "0.1.0" do
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let mini = r2r_clap::read("mini.rbst", minimal_src).expect("parse mini");
    let mini_files = r2r_clap::emit_files(&mini);
    assert!(!mini_files["Cargo.toml"].contains("regex"));
    assert!(!mini_files["Cargo.toml"].contains("proptest"));
    let mini_lock = &mini_files["Cargo.lock"];
    assert!(!mini_lock.contains("name = \"regex\""));
    assert!(!mini_lock.contains("name = \"proptest\""));

    // Unvetted rust_crate returns None from pin() and omits Cargo.lock.
    let unvetted_src = r#"
cli "unvet", version: "0.1.0" do
  rust_crate "definitely-not-in-vetted-lock", "0.1.0"
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
    let unvet = r2r_clap::read("unvet.rbst", unvetted_src).expect("parse unvet");
    assert!(!r2r_clap::lockfile::is_pinned(&unvet));
    assert!(r2r_clap::lockfile::pin(&unvet).is_none());
    let unvet_files = r2r_clap::emit_files(&unvet);
    assert!(!unvet_files.contains_key("Cargo.lock"));
    assert!(unvet_files["Cargo.toml"].contains("definitely-not-in-vetted-lock = \"0.1.0\""));
}

#[test]
fn clap_domain_emit_returns_crate_files() {
    let domain = r2r_clap::ClapDomain;
    let abs = fixtures_root().join("clap_dsl").join("examples").join("calc.rbst");
    let src = std::fs::read_to_string(&abs).expect("read calc.rbst");
    let files = domain.emit("clap_dsl/examples/calc.rbst", &src).expect("emit");
    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/main.rs"));
    assert!(files.contains_key("Cargo.lock"));
}

fn run_bin(bin: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} {:?}: {e}", bin.display(), args));
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn emitted_crates_compile_and_pass_laws_and_cli() {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    let crates_dir = base.join("r2r-clap-smoke-crates");
    let shared_target = base.join("emitted-smoke");

    for (name, file) in [
        ("calc", "calc.rbst"),
        ("text", "text.rbst"),
        ("goldcrest", "goldcrest.rbst"),
    ] {
        let ir = read_example(file);
        let dir = crates_dir.join(name);
        let pinned = r2r_clap::emit_crate(&ir, &dir).expect("emit_crate");
        assert!(pinned, "{name} must be pinned to vetted Cargo.lock");

        // 1. cargo test --locked with RUSTFLAGS=-Dwarnings (laws + domain roundtrips + regex tests)
        let test_out = Command::new("cargo")
            .args(["test", "--locked", "--target-dir"])
            .arg(&shared_target)
            .current_dir(&dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .unwrap_or_else(|e| panic!("failed to spawn cargo test for {name}: {e}"));
        assert!(
            test_out.status.success(),
            "cargo test --locked failed for {name}:\n--- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&test_out.stdout),
            String::from_utf8_lossy(&test_out.stderr),
        );

        // 2. cargo build --locked with RUSTFLAGS=-Dwarnings (verifies 0 non-test warnings & builds bin)
        let build_out = Command::new("cargo")
            .args(["build", "--locked", "--target-dir"])
            .arg(&shared_target)
            .current_dir(&dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .unwrap_or_else(|e| panic!("failed to spawn cargo build for {name}: {e}"));
        assert!(
            build_out.status.success(),
            "cargo build --locked failed for {name}:\n--- stdout ---\n{}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&build_out.stdout),
            String::from_utf8_lossy(&build_out.stderr),
        );
    }

    // 3. Real CLI execution assertions on the compiled binaries.
    let calc_bin = shared_target.join("debug").join("calc");
    let (code, out, err) = run_bin(&calc_bin, &["add", "2", "3"]);
    assert_eq!((code, out.as_str()), (0, "5\n"), "stderr={err}");

    let (code, out, err) = run_bin(&calc_bin, &["add", "2", "3", "--json"]);
    assert_eq!(
        (code, out.as_str()),
        (0, "{\"ok\":true,\"output\":\"5\"}\n"),
        "stderr={err}"
    );

    let (code, out, err) = run_bin(&calc_bin, &["scale", "5", "-t", "3", "-n"]);
    assert_eq!((code, out.as_str()), (0, "-15\n"), "stderr={err}");

    let text_bin = shared_target.join("debug").join("text");
    let (code, out, err) = run_bin(
        &text_bin,
        &["join", "hello", "world", "-c", "--case-mode", "upper"],
    );
    assert_eq!((code, out.as_str()), (0, "HELLO, WORLD\n"), "stderr={err}");

    let (code, out, err) = run_bin(&text_bin, &["tag", "foo", "--prefix", "bar", "--hash"]);
    assert_eq!((code, out.as_str()), (0, "#bar-foo\n"), "stderr={err}");

    let gold_bin = shared_target.join("debug").join("goldcrest");
    let (code, out, err) = run_bin(&gold_bin, &["note", "c#"]);
    assert_eq!((code, out.as_str()), (0, "C♯\n"), "stderr={err}");

    let (code, out, err) = run_bin(&gold_bin, &["chord", "c", "major_seventh"]);
    assert_eq!((code, out.as_str()), (0, "C, E, G, B\n"), "stderr={err}");

    let (code, out, _err) = run_bin(&gold_bin, &["interval", "B##", "major_seventh", "--json"]);
    assert_eq!(code, 1, "expected exit 1, stdout={out}");
    assert!(
        out.contains("\"ok\":false") && out.contains("\"exit\":1"),
        "expected JSON error payload, got: {out}"
    );
}
