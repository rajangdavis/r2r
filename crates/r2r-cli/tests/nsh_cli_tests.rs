use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-nsh-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn write_file(base: &Path, rel: &str, content: &str) -> PathBuf {
    let full = base.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write fixture");
    full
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

fn counter_spec(header: &str) -> String {
    format!(
        r##"{header}
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict
  set :target, :all
  set :linux_gtk, :opt_in

  state :count, :i64, default: 0
  derive :doubled, :i64, expr: "@count * 2"

  action :increment do
    inc :count, 1
  end

  theme do
    color :bg, "#0b0f14"
    color :fg, "#f3f6fa"
    color :accent, "#ff4d6d"
    size :sm, 8
    size :md, 16
    control :button, style: "px-3 py-2 rounded bg-accent text-fg"
  end

  view :App do
    vstack gap: :md, padding: :md, bg: "theme.color.bg" do
      text "Count: #{{@count}}", color: "theme.color.fg"
      text "Doubled: #{{@doubled}}", color: "theme.color.fg"
      when "@count > 0" do
        text "Positive!", color: "theme.color.accent"
      end
      button "Increment", on_press: :increment, style: "theme.control.button"
    end
  end

  law :counter_increments do
    viewport 400, 600
    color_scheme :dark
    wait_for "Count: 0"
    press "Increment"
    wait_for "Count: 1"
    assert_text "Doubled: 2"
    assert_text "Positive!"
    max_recomputes 4
  end
end
"##
    )
}

#[test]
fn doctor_and_packs_register_r2r_nsh() {
    // 1. doctor --format json
    let (code, out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("valid doctor json");

    let mut engines: BTreeMap<String, String> = BTreeMap::new();
    for d in doc["domains"].as_array().expect("domains array") {
        let gem = d["gem"].as_str().expect("gem").to_string();
        let engine = d["engine"].as_str().expect("engine").to_string();
        engines.insert(gem, engine);
    }
    assert_eq!(engines.len(), 15, "engines={engines:?}");
    assert_eq!(
        engines.get("r2r-nsh").map(String::as_str),
        Some("native"),
        "expected r2r-nsh native in doctor; engines={engines:?}"
    );

    let tools = doc["tools"].as_array().expect("tools array");
    let nsh_tool = tools
        .iter()
        .find(|t| t["name"] == "nsh")
        .unwrap_or_else(|| panic!("expected nsh in doctor tools; tools={tools:?}"));
    assert_eq!(
        nsh_tool["required"], false,
        "expected nsh tool optional; nsh_tool={nsh_tool}"
    );

    // 2. packs --format json
    let (code, out, err) = run_r2r(&["packs", "--format", "json"]);
    assert_eq!(code, 0, "packs failed: stderr={err}");
    let packs: serde_json::Value = serde_json::from_str(&out).expect("valid packs json");
    let gpu_pack = packs
        .as_array()
        .expect("packs array")
        .iter()
        .find(|p| p["domain"] == "gpu")
        .unwrap_or_else(|| panic!("expected gpu domain; packs={packs}"));
    let gpu_gems: Vec<&str> = gpu_pack["compilers"]
        .as_array()
        .expect("gpu compilers")
        .iter()
        .filter_map(|d| d["gem"].as_str())
        .collect();
    assert!(
        gpu_gems.contains(&"gpui_dsl"),
        "gpu domain missing gpui_dsl: {gpu_gems:?}"
    );
    assert!(
        gpu_gems.contains(&"r2r-nsh"),
        "gpu domain missing r2r-nsh: {gpu_gems:?}"
    );
}

#[test]
fn check_inspect_and_build_emit_only_for_both_nsh_roots() {
    let cases = [
        (
            "nsh-short",
            r#"nsh "counter_app", version: "0.1.0", title: "Counter", appearance: :dark do"#,
        ),
        (
            "ui-crate-nsh",
            r#"ui "counter_app", crate: :nsh, version: "0.1.0", title: "Counter", appearance: :dark do"#,
        ),
    ];

    for (label, header) in cases {
        let dir = temp_dir(label);
        let spec = write_file(&dir, "counter_app.rbst", &counter_spec(header));
        let spec_s = spec.to_str().unwrap();

        let (code, out, err) = run_r2r(&["check", spec_s]);
        assert_eq!(code, 0, "{label} check failed: stdout={out} stderr={err}");
        assert!(out.contains("r2r-nsh"), "{label} check out={out}");

        let (code, out, err) = run_r2r(&["inspect", spec_s]);
        assert_eq!(code, 0, "{label} inspect failed: stdout={out} stderr={err}");
        assert!(
            out.contains("r2r-nsh") || out.contains("counter_app"),
            "{label} inspect out={out}"
        );

        let out_dir = dir.join("out");
        let out_s = out_dir.to_str().unwrap();
        let (code, out, err) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s]);
        assert_eq!(code, 0, "{label} build failed: stdout={out} stderr={err}");

        for rel in [
            "Cargo.toml",
            "nsh.json",
            "theme.json",
            "src/lib.rs",
            "src/store.rs",
            "src/views.rs",
            "src/theme_tokens.rs",
            "src/main.rs",
            "tests/laws.rs",
            "r2r-manifest.json",
        ] {
            let p = out_dir.join(rel);
            assert!(p.is_file(), "{label}: expected emitted file {}", p.display());
        }

        let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
        assert!(
            cargo_toml.contains("default-features = false"),
            "{label}: Cargo.toml missing default-features = false:
{cargo_toml}"
        );
        assert!(
            cargo_toml.contains("desktop-linux") && cargo_toml.contains("optional = true"),
            "{label}: Cargo.toml missing optional desktop-linux:
{cargo_toml}"
        );

        let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
        let manifest: serde_json::Value =
            serde_json::from_str(&manifest_raw).expect("valid r2r-manifest.json");
        assert_eq!(
            manifest["compiler"], "r2r-nsh",
            "{label}: manifest={manifest}"
        );
    }
}

#[test]
fn domains_scan_distinguishes_nsh_roots_from_gpui() {
    let dir = temp_dir("domains-scan");
    write_file(
        &dir,
        "short.rbst",
        &counter_spec(r#"nsh "short_app", version: "0.1.0" do"#),
    );
    write_file(
        &dir,
        "explicit.rbst",
        &counter_spec(r#"ui "explicit_app", crate: :nsh, version: "0.1.0" do"#),
    );
    write_file(
        &dir,
        "gpui.rbst",
        r#"ui "gpui_app" do
  state do
    field :count, :i64, default: 0
  end
  view :Main do
    column :size_full do
      text "Count: #{@count}"
    end
  end
end
"#,
    );

    let (code, out, err) = run_r2r(&["domains", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "domains failed: stdout={out} stderr={err}");
    assert!(!out.contains("unknown"), "unexpected unknown in out={out}");

    let mut current: Option<&str> = None;
    let mut grouped: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("r2r-nsh") {
            current = Some("r2r-nsh");
        } else if trimmed.starts_with("gpui_dsl") {
            current = Some("gpui_dsl");
        } else if let Some(file) = trimmed.strip_prefix("- ") {
            if let Some(gem) = current {
                grouped.entry(gem).or_default().push(file.to_string());
            }
        }
    }

    let nsh_files = grouped.get("r2r-nsh").cloned().unwrap_or_default();
    let gpui_files = grouped.get("gpui_dsl").cloned().unwrap_or_default();
    assert_eq!(
        nsh_files,
        vec!["explicit.rbst".to_string(), "short.rbst".to_string()],
        "out={out}"
    );
    assert_eq!(gpui_files, vec!["gpui.rbst".to_string()], "out={out}");
}

#[test]
fn check_rejects_nsh_footguns_for_both_roots() {
    let cases = [
        (
            "nsh-raw-color",
            r##"nsh "bad_raw" do
  view :App do
    text "nope", color: "#ff0000"
  end
end
"##,
            "E-NSH-RAW-COLOR",
        ),
        (
            "ui-nsh-raw-color",
            r##"ui "bad_raw", crate: :nsh do
  view :App do
    text "nope", color: "#ff0000"
  end
end
"##,
            "E-NSH-RAW-COLOR",
        ),
        (
            "nsh-static-when",
            r#"nsh "bad_when" do
  view :App do
    when "true" do
      text "frozen"
    end
  end
end
"#,
            "E-NSH-STATIC-WHEN",
        ),
        (
            "ui-nsh-static-when",
            r#"ui "bad_when", crate: :nsh do
  view :App do
    when "true" do
      text "frozen"
    end
  end
end
"#,
            "E-NSH-STATIC-WHEN",
        ),
    ];

    for (label, src, expected_code) in cases {
        let dir = temp_dir(label);
        let spec = write_file(&dir, "bad.rbst", src);
        let (code, out, err) = run_r2r(&["check", spec.to_str().unwrap()]);
        assert_ne!(
            code, 0,
            "{label}: expected non-zero exit; stdout={out} stderr={err}"
        );
        let combined = format!("{out}
{err}");
        assert!(
            combined.contains(expected_code),
            "{label}: expected {expected_code}; output={combined}"
        );
    }
}

#[test]
fn compose_binary_with_nsh_part_and_zero_core_emits_features_and_assets() {
    let dir = temp_dir("compose-nsh-bin");
    write_file(
        &dir,
        "app.rbst",
        &counter_spec(r#"ui "counter_app", crate: :nsh, version: "0.1.0", title: "Counter" do"#),
    );
    write_file(
        &dir,
        "core.rbst",
        r#"core "studio_core", version: "0.1.0" do
  set :profile, :no_std_core
  set :rust, :none

  fn :add, returns: :i64 do
    param :a, :i64
    param :b, :i64
    body do |a, b|
      a + b
    end
  end
end
"#,
    );
    let compose_spec = write_file(
        &dir,
        "compose.rbst",
        r#"compose :nsh_studio do
  shape :add_req do
    field :a, :i64
    field :b, :i64
  end

  part :app, dsl: :ui, crate: :nsh
  part :core, dsl: :zero_core

  output :binary do
    entry :app
    connect :app, to: :core, over: :direct do
      operation :add, takes: :add_req, gives: :i64, effects: [:pure]
    end
  end
end
"#,
    );
    let spec_s = compose_spec.to_str().unwrap();

    let (code, out, err) = run_r2r(&["check", spec_s]);
    assert_eq!(code, 0, "compose check failed: stdout={out} stderr={err}");

    let out_dir = dir.join("out");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "compose build failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/app.rs",
        "src/app/store.rs",
        "src/app/theme_tokens.rs",
        "src/app/views.rs",
        "nsh.json",
        "theme.json",
    ] {
        let p = out_dir.join(rel);
        assert!(p.is_file(), "expected composed file {}", p.display());
    }

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(
        cargo_toml.contains("[features]"),
        "composed Cargo.toml missing [features]:
{cargo_toml}"
    );
    for feat in ["desktop-linux", "desktop-macos", "desktop-windows"] {
        assert!(
            cargo_toml.contains(feat),
            "composed Cargo.toml missing feature {feat}:
{cargo_toml}"
        );
    }
    let has_core_no_default = cargo_toml
        .lines()
        .any(|l| l.starts_with("nsh-core =") && l.contains("default-features = false"));
    let has_base_no_default = cargo_toml
        .lines()
        .any(|l| l.starts_with("nsh-base =") && l.contains("default-features = false"));
    assert!(
        has_core_no_default && has_base_no_default,
        "composed Cargo.toml missing default-features = false on nsh-core/nsh-base:
{cargo_toml}"
    );

    let main_rs = fs::read_to_string(out_dir.join("src/main.rs")).unwrap();
    assert!(
        main_rs.contains("app::run()"),
        "composed src/main.rs missing app::run():
{main_rs}"
    );
}
