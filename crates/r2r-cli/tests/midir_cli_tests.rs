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
        .join("r2r-cli-midir-tests")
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
fn midir_new_starter_checks_and_emits_cleanly() {
    let dir = temp_dir("midir-new");
    let dir_s = dir.to_str().unwrap();

    // Verify canonical + alias scaffolding names all resolve to r2r-midir
    for (alias, unit) in [
        ("midi", "starter_rig"),
        ("r2r-midir", "alias_crate"),
        ("midir", "alias_short"),
        ("midir_dsl", "alias_dsl"),
    ] {
        let (code, out, err) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(code, 0, "new {alias} failed: stderr={err}");
        let spec_path = dir.join(format!("{unit}.rbst"));
        assert!(spec_path.is_file(), "expected {}", spec_path.display());
        assert!(out.contains(&format!("{unit}.rbst")), "out={out}");

        let spec_s = spec_path.to_str().unwrap();
        let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec_s, "--pure"]);
        assert_eq!(chk_code, 0, "check {alias} --pure failed: stderr={chk_err}");
        assert!(chk_out.contains("r2r-midir"), "chk_out={chk_out}");
        assert!(chk_out.contains("fp=r2r1:"), "chk_out={chk_out}");
    }

    // Emit the scaffolded starter via build --emit-only
    let starter_s = dir.join("starter_rig.rbst");
    let out_dir = dir.join("starter_emitted");
    let (code, out, err) = run_r2r(&[
        "build",
        starter_s.to_str().unwrap(),
        "--emit-only",
        "-o",
        out_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "build starter --emit-only failed: stderr={err}");
    assert!(out.contains("emitted"), "out={out}");
    for expected in [
        "Cargo.toml",
        "src/lib.rs",
        "src/main.rs",
        "src/protocol.rs",
        "src/analysis.rs",
        "src/runtime.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted file {expected}"
        );
    }
}

#[test]
fn midir_goldcrest_live_check_inspect_emit_and_manifest() {
    let dir = temp_dir("goldcrest-live");
    let spec_path = dir.join("goldcrest_live.rbst");
    let spec_src = r#"# frozen_string_literal: true

midi "goldcrest_live", version: "0.2.0" do
  set :rust, :none
  set :ignore, :active_sensing

  input  :controller, match: "Controller"
  input  :virt_in,    virtual: true, name: "Goldcrest In"
  output :pedalboard, match: "Morningstar"
  output :virt_out,   virtual: true, name: "Goldcrest Out"

  device :meris, port: :pedalboard, channel: 2 do
    cc :gain, number: 14, range: 0..127
    cc :mix,  number: 15, range: 0...128
    pc :preset, range: 0..15
    sysex :handshake, hex: "F0 00 20 6B 7F F7"
  end

  on :cc, from: :controller, channel: 1, cc: 14 do
    send_cc :pedalboard, channel: 2, cc: 14
    forward :virt_out
    log "cc14"
  end

  on :note_on, from: :virt_in do
    send_pc :pedalboard, channel: 2, program: 3
    send_sysex :pedalboard, preset: :handshake
  end

  analyze :harmony, from: :controller, mode: :chroma_dft, decay_ms: 250

  law :meris_checks do
    assert_cc :meris, :gain, value: 64, bytes: "B1 0E 40"
    assert_pc :meris, :preset, value: 5, bytes: "C1 05"
    assert_sysex :meris, :handshake, bytes: "F0 00 20 6B 7F F7"
  end
end
"#;
    fs::write(&spec_path, spec_src).expect("write goldcrest_live.rbst");
    let spec_s = spec_path.to_str().unwrap();

    // 1. Check
    let (code, chk_out, err) = run_r2r(&["check", spec_s, "--pure"]);
    assert_eq!(code, 0, "check goldcrest_live failed: stderr={err}");
    assert!(chk_out.contains("r2r-midir"), "chk_out={chk_out}");
    assert!(chk_out.contains("fp=r2r1:"), "chk_out={chk_out}");

    // 2. Inspect JSON + deterministic schema_fp
    let (code, insp1, err) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code, 0, "inspect 1 failed: stderr={err}");
    let refl1: serde_json::Value = serde_json::from_str(&insp1).expect("valid inspect json");
    assert_eq!(refl1["compiler"], "r2r-midir");
    assert_eq!(refl1["domain"], "audio");
    assert_eq!(refl1["root_keyword"], "midi");
    assert_eq!(refl1["unit_name"], "goldcrest_live");
    assert_eq!(refl1["pure_dsl"], true);
    let fp1 = refl1["schema_fp"].as_str().expect("schema_fp string");
    assert!(fp1.starts_with("r2r1:"), "unexpected schema_fp={fp1}");
    assert!(
        chk_out.contains(fp1),
        "check output must contain schema_fp {fp1}: {chk_out}"
    );

    let (code, insp2, err) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code, 0, "inspect 2 failed: stderr={err}");
    let refl2: serde_json::Value = serde_json::from_str(&insp2).expect("valid inspect json 2");
    assert_eq!(refl2["schema_fp"].as_str(), Some(fp1));

    // 3. Build --emit-only + verify generated modules and r2r-manifest.json
    let out_dir = dir.join("emitted");
    let out_s = out_dir.to_str().unwrap();
    let (code, build_out, err) = run_r2r(&["build", spec_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "build --emit-only failed: stderr={err}");
    assert!(build_out.contains("emitted"), "build_out={build_out}");

    for expected in [
        "Cargo.toml",
        "src/lib.rs",
        "src/main.rs",
        "src/protocol.rs",
        "src/analysis.rs",
        "src/runtime.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted file {expected}"
        );
    }

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(
        cargo_toml.contains(r#"midir = "0.10""#),
        "expected midir 0.10 in Cargo.toml:\n{cargo_toml}"
    );
    let lib_rs = fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    assert!(lib_rs.contains("pub mod analysis;"));
    let analysis_rs = fs::read_to_string(out_dir.join("src/analysis.rs")).unwrap();
    assert!(analysis_rs.contains("#[repr(C)]"));
    assert!(analysis_rs.contains("pub struct MidiAnalysisFrame"));
    let runtime_rs = fs::read_to_string(out_dir.join("src/runtime.rs")).unwrap();
    assert!(runtime_rs.contains("#[cfg(unix)]"));
    assert!(runtime_rs.contains("#[cfg(not(unix))]"));

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("valid r2r-manifest.json");
    assert_eq!(manifest["compiler"], "r2r-midir");
    assert_eq!(manifest["schema_fp"].as_str(), Some(fp1));
    let artifacts = manifest["artifacts"]
        .as_array()
        .expect("manifest.artifacts array");
    assert!(
        artifacts.iter().any(|a| a["path"] == "src/analysis.rs"),
        "manifest missing src/analysis.rs: {manifest_raw}"
    );
    assert!(
        artifacts.iter().any(|a| a["path"] == "src/protocol.rs"),
        "manifest missing src/protocol.rs: {manifest_raw}"
    );
    for art in artifacts {
        let rel = art["path"].as_str().expect("artifact path");
        let s256 = art["digests"]["sha256"]
            .as_str()
            .unwrap_or_else(|| panic!("missing sha256 for {rel}"));
        let s384 = art["digests"]["sha384"]
            .as_str()
            .unwrap_or_else(|| panic!("missing sha384 for {rel}"));
        assert!(is_hex(s256, 64), "invalid sha256 for {rel}: {s256}");
        assert!(is_hex(s384, 96), "invalid sha384 for {rel}: {s384}");
    }

    let (code, _vout, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "r2r verify failed: stderr={err}");
}

#[test]
fn midir_check_refuses_invalid_channel_and_bad_sysex() {
    let dir = temp_dir("midir-refusal");

    // Invalid MIDI channel 17 (must be 1..=16)
    let bad_ch = dir.join("bad_channel.rbst");
    fs::write(
        &bad_ch,
        r#"midi "bad_channel" do
  output :out, match: "Synth"
  device :rig, port: :out, channel: 17 do
    cc :gain, number: 14, range: 0..127
  end
end
"#,
    )
    .expect("write bad_channel.rbst");
    let (code, _out, err) = run_r2r(&["check", bad_ch.to_str().unwrap()]);
    assert_ne!(code, 0, "expected non-zero exit for channel 17");
    assert!(
        err.contains("E-MIDI-CHANNEL"),
        "expected E-MIDI-CHANNEL diagnostic, got: {err}"
    );

    // Invalid SysEx hex (data byte > 0x7F)
    let bad_sysex = dir.join("bad_sysex.rbst");
    fs::write(
        &bad_sysex,
        r#"midi "bad_sysex" do
  output :out, match: "Synth"
  device :rig, port: :out, channel: 1 do
    sysex :broken, hex: "F0 80 F7"
  end
end
"#,
    )
    .expect("write bad_sysex.rbst");
    let (code, _out, err) = run_r2r(&["check", bad_sysex.to_str().unwrap()]);
    assert_ne!(code, 0, "expected non-zero exit for bad sysex");
    assert!(
        err.contains("E-MIDI-SYSEX"),
        "expected E-MIDI-SYSEX diagnostic, got: {err}"
    );
}

#[test]
fn midir_appears_in_doctor_and_packs_under_audio_pack() {
    let (code, doc_out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor --format json failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&doc_out).expect("valid doctor json");
    assert_eq!(doc["ok"], true);
    let domains = doc["domains"].as_array().expect("domains array");
    let midir = domains
        .iter()
        .find(|d| d["gem"] == "r2r-midir")
        .unwrap_or_else(|| panic!("r2r-midir missing from doctor json: {doc_out}"));
    assert_eq!(midir["domain"], "audio");
    assert_eq!(midir["engine"], "native");
    assert_eq!(midir["roots"], serde_json::json!(["midi"]));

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
    assert!(
        audio_compilers.iter().any(|d| d["gem"] == "r2r-midir"),
        "expected r2r-midir under audio domain: {audio_pack}"
    );
}
