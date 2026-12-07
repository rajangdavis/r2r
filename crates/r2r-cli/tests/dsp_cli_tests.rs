use std::fs;
use std::path::PathBuf;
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
        .join("r2r-cli-dsp-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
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

fn is_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[test]
fn dsp_new_starter_checks_emits_all_and_embedded_targets_cleanly() {
    let dir = temp_dir("dsp-new");
    let dir_s = dir.to_str().unwrap();

    // 1. Canonical + alias scaffolding names all resolve to r2r-dsp
    for (alias, unit) in [
        ("dsp", "starter_tape"),
        ("r2r-dsp", "alias_crate"),
        ("dsp_dsl", "alias_dsl"),
    ] {
        let (code, out, err) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(code, 0, "new {alias} failed: stderr={err}");
        let spec_path = dir.join(format!("{unit}.rbst"));
        assert!(spec_path.is_file(), "expected {}", spec_path.display());
        assert!(out.contains(&format!("{unit}.rbst")), "out={out}");

        let spec_s = spec_path.to_str().unwrap();
        let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec_s, "--pure"]);
        assert_eq!(chk_code, 0, "check {alias} --pure failed: stderr={chk_err}");
        assert!(chk_out.contains("r2r-dsp"), "chk_out={chk_out}");
        assert!(chk_out.contains("fp=r2r1:"), "chk_out={chk_out}");
    }

    // 2a. Emit the scaffolded :all starter via build --emit-only and verify manifest + digests
    let starter_s = dir.join("starter_tape.rbst");
    let out_dir = dir.join("starter_emitted");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&[
        "build",
        starter_s.to_str().unwrap(),
        "--emit-only",
        "-o",
        out_s,
    ]);
    assert_eq!(code, 0, "build starter --emit-only failed: stderr={err}");
    assert!(out.contains("emitted"), "out={out}");

    for expected in [
        "Cargo.toml",
        "src/lib.rs",
        "src/frame.rs",
        "src/graph.rs",
        "src/fundsp_bridge.rs",
        "src/standalone.rs",
        "src/main.rs",
        "src/plugin.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted :all file {expected}"
        );
    }

    let lib_rs = fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
    assert!(lib_rs.contains("forbid(unsafe_code)"));

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("valid r2r-manifest.json");
    assert_eq!(manifest["compiler"], "r2r-dsp");
    let artifacts = manifest["artifacts"].as_array().expect("artifacts array");
    for art in artifacts {
        let rel = art["path"].as_str().expect("artifact path");
        let s256 = art["digests"]["sha256"].as_str().expect("sha256");
        let s384 = art["digests"]["sha384"].as_str().expect("sha384");
        assert!(is_hex(s256, 64), "invalid sha256 for {rel}: {s256}");
        assert!(is_hex(s384, 96), "invalid sha384 for {rel}: {s384}");
    }

    let (vcode, _vout, verr) = run_r2r(&["verify", out_s]);
    assert_eq!(vcode, 0, "r2r verify (:all) failed: stderr={verr}");

    // 2b. Emit an :embedded target and verify #![no_std] + zero std target files
    let emb_spec = dir.join("tiny_pedal.rbst");
    let emb_src = r#"# frozen_string_literal: true

dsp "tiny_pedal", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 1
  set :block_size, 64
  set :target, :embedded

  param :drive,  type: :float, min: 1.0,   max: 12.0,    default: 3.0,    unit: :db, curve: :linear, smooth_ms: 4.0
  param :cutoff, type: :float, min: 100.0, max: 12000.0, default: 4000.0, unit: :hz, curve: :log,    smooth_ms: 5.0

  node :sat, :tanh_drive, drive: :drive
  node :lpf, :lowpass,    cutoff: :cutoff, q: 0.707

  chain [:input, :sat, :lpf, :output]

  law :no_nan_output
  law :dc_safe
end
"#;
    fs::write(&emb_spec, emb_src).expect("write tiny_pedal.rbst");
    let emb_out = dir.join("embedded_emitted");
    let emb_out_s = emb_out.to_str().unwrap();
    let (code, _out, err) = run_r2r(&[
        "build",
        emb_spec.to_str().unwrap(),
        "--emit-only",
        "-o",
        emb_out_s,
    ]);
    assert_eq!(code, 0, "build :embedded --emit-only failed: stderr={err}");

    for expected in [
        "Cargo.toml",
        "src/lib.rs",
        "src/frame.rs",
        "src/graph.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            emb_out.join(expected).is_file(),
            "missing emitted :embedded file {expected}"
        );
    }
    for forbidden in ["src/standalone.rs", "src/main.rs", "src/plugin.rs"] {
        assert!(
            !emb_out.join(forbidden).exists(),
            ":embedded target must not emit std target file {forbidden}"
        );
    }
    let emb_lib = fs::read_to_string(emb_out.join("src/lib.rs")).unwrap();
    assert!(emb_lib.contains("#![forbid(unsafe_code)]"));
    assert!(
        emb_lib.contains("#![no_std]"),
        ":embedded src/lib.rs must declare #![no_std]:\n{emb_lib}"
    );
    let emb_manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(emb_out.join("r2r-manifest.json")).unwrap(),
    )
    .expect("valid embedded manifest");
    assert_eq!(emb_manifest["compiler"], "r2r-dsp");

    let (vcode, _vout, verr) = run_r2r(&["verify", emb_out_s]);
    assert_eq!(vcode, 0, "r2r verify (:embedded) failed: stderr={verr}");
}

#[test]
fn dsp_inspect_reflection_is_deterministic_with_r2r1_schema_fp() {
    let dir = temp_dir("dsp-inspect");
    let spec_path = dir.join("warm_drive.rbst");
    let spec_src = r#"# frozen_string_literal: true

dsp "warm_drive", version: "0.2.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :all

  param :drive,  type: :float, min: 0.0,  max: 24.0,    default: 6.0,    unit: :db,     curve: :linear, smooth_ms: 5.0
  param :cutoff, type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz,     curve: :log,    smooth_ms: 8.0
  param :mix,    type: :float, min: 0.0,  max: 1.0,     default: 1.0,    unit: :linear, curve: :linear, smooth_ms: 5.0
  param :bypass, type: :bool,  default: false

  node :sat,  :tanh_drive, drive: :drive
  node :filt, :lowpass,    cutoff: :cutoff, q: 0.707
  node :wet,  :mix,        mix: :mix

  chain [:input, :sat, :filt, :wet, :output]

  law :no_nan_output
  law :bypass_identity
end
"#;
    fs::write(&spec_path, spec_src).expect("write warm_drive.rbst");
    let spec_s = spec_path.to_str().unwrap();

    let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec_s, "--pure"]);
    assert_eq!(chk_code, 0, "check failed: stderr={chk_err}");

    let (code1, insp1, err1) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code1, 0, "inspect 1 failed: stderr={err1}");
    let refl1: serde_json::Value = serde_json::from_str(&insp1).expect("valid inspect json 1");
    assert_eq!(refl1["compiler"], "r2r-dsp");
    assert_eq!(refl1["domain"], "audio");
    assert_eq!(refl1["root_keyword"], "dsp");
    assert_eq!(refl1["unit_name"], "warm_drive");
    assert_eq!(refl1["pure_dsl"], true);
    let fp1 = refl1["schema_fp"].as_str().expect("schema_fp string");
    assert!(fp1.starts_with("r2r1:"), "unexpected schema_fp={fp1}");
    assert!(
        chk_out.contains(fp1),
        "check output must contain schema_fp {fp1}: {chk_out}"
    );

    let types = refl1["types"].as_array().expect("types array");
    assert!(types.iter().any(|t| t["name"] == "DspConfig"));
    assert!(types.iter().any(|t| t["name"] == "AudioBlock"));
    assert!(types.iter().any(|t| t["name"] == "ParamBlock"));
    assert!(types.iter().any(|t| t["name"] == "SignalGraph"));

    let (code2, insp2, err2) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code2, 0, "inspect 2 failed: stderr={err2}");
    let refl2: serde_json::Value = serde_json::from_str(&insp2).expect("valid inspect json 2");
    assert_eq!(refl2["schema_fp"].as_str(), Some(fp1));
}

#[test]
fn dsp_audio_and_midir_all_appear_in_doctor_and_packs_under_audio_pack() {
    let (code, doc_out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor --format json failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&doc_out).expect("valid doctor json");
    assert_eq!(doc["ok"], true);
    let domains = doc["domains"].as_array().expect("domains array");

    for (gem, root) in [
        ("r2r-midir", "midi"),
        ("r2r-audio", "audio"),
        ("r2r-dsp", "dsp"),
    ] {
        let entry = domains
            .iter()
            .find(|d| d["gem"] == gem)
            .unwrap_or_else(|| panic!("{gem} missing from doctor json: {doc_out}"));
        assert_eq!(entry["domain"], "audio");
        assert_eq!(entry["engine"], "native");
        assert_eq!(entry["roots"], serde_json::json!([root]));
    }

    let (code, packs_out, err) = run_r2r(&["packs", "--format", "json"]);
    assert_eq!(code, 0, "packs --format json failed: stderr={err}");
    let packs: serde_json::Value = serde_json::from_str(&packs_out).expect("valid packs json");
    let audio_pack = packs
        .as_array()
        .expect("packs array")
        .iter()
        .find(|p| p["domain"] == "audio")
        .unwrap_or_else(|| panic!("audio domain missing from packs json: {packs_out}"));
    let audio_compilers = audio_pack["compilers"]
        .as_array()
        .expect("audio domain compilers array");
    assert!(audio_compilers.iter().any(|d| d["gem"] == "r2r-midir"));
    assert!(audio_compilers.iter().any(|d| d["gem"] == "r2r-audio"));
    assert!(audio_compilers.iter().any(|d| d["gem"] == "r2r-dsp"));
}

#[test]
fn dsp_check_refuses_param_range_cycle_block_channels_and_rt_alloc() {
    let dir = temp_dir("dsp-negatives");

    let cases: &[(&str, &str, &str)] = &[
        (
            "bad_param_range_order.rbst",
            "E-DSP-PARAM-RANGE",
            r#"dsp "bad_range" do
  param :drive, type: :float, min: 12.0, max: 6.0, default: 8.0
  node :sat, :tanh_drive, drive: :drive
  chain [:input, :sat, :output]
end
"#,
        ),
        (
            "bad_param_log_min.rbst",
            "E-DSP-PARAM-RANGE",
            r#"dsp "bad_log" do
  param :cutoff, type: :float, min: 0.0, max: 12000.0, default: 1000.0, curve: :log
  node :lpf, :lowpass, cutoff: :cutoff
  chain [:input, :lpf, :output]
end
"#,
        ),
        (
            "bad_cycle_zero_delay.rbst",
            "E-DSP-CYCLE",
            r#"dsp "bad_cycle" do
  node :a, :gain, gain: 1.0
  node :b, :lowpass, cutoff: 2000.0
  route :input, to: :a
  route :a, to: :b
  route :b, to: :a
  route :b, to: :output
end
"#,
        ),
        (
            "bad_block_pow2.rbst",
            "E-DSP-BLOCK",
            r#"dsp "bad_block" do
  set :block_size, 100
  node :g, :gain, gain: 1.0
  chain [:input, :g, :output]
end
"#,
        ),
        (
            "bad_channels.rbst",
            "E-DSP-CHANNELS",
            r#"dsp "bad_ch" do
  set :channels, 32
  node :g, :gain, gain: 1.0
  chain [:input, :g, :output]
end
"#,
        ),
        (
            "bad_rt_alloc_call.rbst",
            "E-DSP-RT-ALLOC",
            r#"dsp "bad_rt" do
  alloc "Vec::new()"
  node :g, :gain, gain: 1.0
  chain [:input, :g, :output]
end
"#,
        ),
        (
            "bad_rt_alloc_node_kw.rbst",
            "E-DSP-RT-ALLOC",
            r#"dsp "bad_rt_node" do
  node :g, :gain, gain: 1.0, alloc: true
  chain [:input, :g, :output]
end
"#,
        ),
    ];

    for (file, expected_code, src) in cases {
        let spec_path = dir.join(file);
        fs::write(&spec_path, src).expect("write negative dsp spec");
        let (code, _out, err) = run_r2r(&["check", spec_path.to_str().unwrap()]);
        assert_ne!(code, 0, "expected non-zero exit for {file}");
        assert!(
            err.contains(expected_code),
            "case {file}: expected {expected_code}, got stderr={err}"
        );
    }
}

#[test]
fn dsp_compose_build_emit_only_uses_native_part_provider() {
    let dir = temp_dir("dsp-compose-native");

    let fx_src = r#"# frozen_string_literal: true
dsp "tape_fx", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :embedded

  param :drive,  type: :float, min: 0.0,  max: 24.0,    default: 6.0,    unit: :db, curve: :linear, smooth_ms: 5.0
  param :cutoff, type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz, curve: :log,    smooth_ms: 8.0

  node :sat,  :tanh_drive, drive: :drive
  node :filt, :lowpass,    cutoff: :cutoff, q: 0.707

  chain [:input, :sat, :filt, :output]

  law :no_nan_output
end
"#;
    let cli_src = r#"# frozen_string_literal: true
cli "rig_cli", version: "0.1.0", about: "DSP rig CLI" do
  command :status, about: "Show rig status" do
    run do
      "ok"
    end
  end
end
"#;
    let compose_src = r#"# frozen_string_literal: true
compose :dsp_rig do
  part :fx, dsl: :audio
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :fx, over: :direct
  end
end
"#;

    fs::write(dir.join("fx.rbst"), fx_src).expect("write fx.rbst");
    fs::write(dir.join("cli.rbst"), cli_src).expect("write cli.rbst");
    let compose_path = dir.join("compose.rbst");
    fs::write(&compose_path, compose_src).expect("write compose.rbst");

    let out_dir = dir.join("composed_out");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&[
        "build",
        compose_path.to_str().unwrap(),
        "--emit-only",
        "-o",
        out_s,
    ]);
    assert_eq!(
        code, 0,
        "compose build --emit-only failed: stdout={out} stderr={err}"
    );

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/cli.rs",
        "src/fx.rs",
        "src/fx/frame.rs",
        "src/fx/graph.rs",
        "src/fx_direct.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "missing composed artifact {rel} under {}",
            out_dir.display()
        );
    }

    let fx_mod = fs::read_to_string(out_dir.join("src/fx.rs")).unwrap();
    assert!(fx_mod.contains("pub mod frame;"), "fx.rs={fx_mod}");
    assert!(fx_mod.contains("pub mod graph;"), "fx.rs={fx_mod}");
    assert!(
        !fx_mod.contains("\n#![no_std]"),
        "unstripped crate attr in fx.rs"
    );

    let manifest: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap(),
    )
    .expect("valid manifest");
    assert_eq!(manifest["compiler"], "r2r-compose");

    let (vcode, _vout, verr) = run_r2r(&["verify", out_s]);
    assert_eq!(vcode, 0, "r2r verify on composed output failed: stderr={verr}");
}
