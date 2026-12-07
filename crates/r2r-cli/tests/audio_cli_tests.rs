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
        .join("r2r-cli-audio-tests")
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
fn audio_new_starter_checks_emits_and_verifies_cleanly() {
    let dir = temp_dir("audio-new");
    let dir_s = dir.to_str().unwrap();

    // Verify canonical + alias scaffolding names all resolve to r2r-audio
    for (alias, unit) in [
        ("audio", "starter_dsp"),
        ("r2r-audio", "alias_crate"),
        ("audio_dsl", "alias_dsl"),
    ] {
        let (code, out, err) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(code, 0, "new {alias} failed: stderr={err}");
        let spec_path = dir.join(format!("{unit}.rbst"));
        assert!(spec_path.is_file(), "expected {}", spec_path.display());
        assert!(out.contains(&format!("{unit}.rbst")), "out={out}");

        let spec_s = spec_path.to_str().unwrap();
        let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec_s, "--pure"]);
        assert_eq!(chk_code, 0, "check {alias} --pure failed: stderr={chk_err}");
        assert!(chk_out.contains("r2r-audio"), "chk_out={chk_out}");
        assert!(chk_out.contains("fp=r2r1:"), "chk_out={chk_out}");
    }

    // Emit the scaffolded starter via build --emit-only and verify manifest + digests
    let starter_s = dir.join("starter_dsp.rbst");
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
        "src/wav.rs",
        "src/spectral.rs",
        "src/runtime.rs",
        "src/main.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted file {expected}"
        );
    }

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    for dep in ["cpal", "ringbuf", "hound"] {
        assert!(cargo_toml.contains(dep), "Cargo.toml missing {dep}:\n{cargo_toml}");
    }
    let lib_rs = fs::read_to_string(out_dir.join("src/lib.rs")).unwrap();
    assert!(lib_rs.contains("#![forbid(unsafe_code)]"));
    let frame_rs = fs::read_to_string(out_dir.join("src/frame.rs")).unwrap();
    assert!(frame_rs.contains("#[repr(C)]"));
    assert!(frame_rs.contains("pub struct AudioAnalysisFrame"));

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_raw).expect("valid r2r-manifest.json");
    assert_eq!(manifest["compiler"], "r2r-audio");
    let artifacts = manifest["artifacts"].as_array().expect("artifacts array");
    for art in artifacts {
        let rel = art["path"].as_str().expect("artifact path");
        let s256 = art["digests"]["sha256"].as_str().expect("sha256");
        let s384 = art["digests"]["sha384"].as_str().expect("sha384");
        assert!(is_hex(s256, 64), "invalid sha256 for {rel}: {s256}");
        assert!(is_hex(s384, 96), "invalid sha384 for {rel}: {s384}");
    }

    let (vcode, _vout, verr) = run_r2r(&["verify", out_s]);
    assert_eq!(vcode, 0, "r2r verify failed: stderr={verr}");
}

#[test]
fn audio_inspect_json_is_deterministic_with_r2r1_schema_fp() {
    let dir = temp_dir("audio-inspect");
    let spec_path = dir.join("guitar_analyzer.rbst");
    let spec_src = r#"# frozen_string_literal: true

audio "guitar_analyzer", version: "0.2.0" do
  set :rust, :none
  set :sample_rate, 44100
  set :channels, 1
  set :block_size, 256
  set :ring_capacity, 8192

  input       :mic,     backend: :cpal, match: "USB Audio", channels: 1
  output      :monitor, backend: :cpal, match: "Monitors",  channels: 2
  file_input  :dry,     path: "take.wav", format: :wav
  file_output :out,     path: "out.wav"

  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512
  frame :analysis,  from: :harmony, stft: :transients, threshold: 0.15

  law :a440_sine do
    assert_sine_pc freq_hz: 440.0, expected_pc: 9
  end
end
"#;
    fs::write(&spec_path, spec_src).expect("write guitar_analyzer.rbst");
    let spec_s = spec_path.to_str().unwrap();

    let (chk_code, chk_out, chk_err) = run_r2r(&["check", spec_s, "--pure"]);
    assert_eq!(chk_code, 0, "check failed: stderr={chk_err}");

    let (code1, insp1, err1) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code1, 0, "inspect 1 failed: stderr={err1}");
    let refl1: serde_json::Value = serde_json::from_str(&insp1).expect("valid inspect json 1");
    assert_eq!(refl1["compiler"], "r2r-audio");
    assert_eq!(refl1["domain"], "audio");
    assert_eq!(refl1["root_keyword"], "audio");
    assert_eq!(refl1["unit_name"], "guitar_analyzer");
    assert_eq!(refl1["pure_dsl"], true);
    let fp1 = refl1["schema_fp"].as_str().expect("schema_fp string");
    assert!(fp1.starts_with("r2r1:"), "unexpected schema_fp={fp1}");
    assert!(chk_out.contains(fp1), "check output must contain schema_fp {fp1}: {chk_out}");

    let types = refl1["types"].as_array().expect("types array");
    assert!(types.iter().any(|t| t["name"] == "AudioAnalysisFrame"));
    assert!(types.iter().any(|t| t["name"] == "AudioBlock"));

    let (code2, insp2, err2) = run_r2r(&["inspect", spec_s, "--format", "json"]);
    assert_eq!(code2, 0, "inspect 2 failed: stderr={err2}");
    let refl2: serde_json::Value = serde_json::from_str(&insp2).expect("valid inspect json 2");
    assert_eq!(refl2["schema_fp"].as_str(), Some(fp1));
}

#[test]
fn audio_and_midir_both_appear_in_doctor_and_packs_under_audio_pack() {
    let (code, doc_out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor --format json failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&doc_out).expect("valid doctor json");
    assert_eq!(doc["ok"], true);
    let domains = doc["domains"].as_array().expect("domains array");

    for (gem, root) in [("r2r-audio", "audio"), ("r2r-midir", "midi")] {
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
    assert!(audio_compilers.iter().any(|d| d["gem"] == "r2r-audio"));
    assert!(audio_compilers.iter().any(|d| d["gem"] == "r2r-midir"));
}

#[test]
fn audio_check_refuses_fft_pow2_nyquist_and_cqt_bin_boundaries() {
    let dir = temp_dir("audio-negatives");

    let cases: &[(&str, &str, &str)] = &[
        (
            "bad_fft_pow2.rbst",
            "E-AUDIO-FFT-POW2",
            r#"audio "bad_fft" do
  set :sample_rate, 44100
  input :mic, backend: :cpal, match: "Default", channels: 1
  stft :t, from: :mic, fft_size: 1000, hop_size: 256, window: :hann
end
"#,
        ),
        (
            "bad_ring_boundary.rbst",
            "E-AUDIO-FFT-POW2",
            r#"audio "bad_ring" do
  set :sample_rate, 44100
  set :block_size, 512
  set :ring_capacity, 512
  input :mic, backend: :cpal, match: "Default", channels: 1
end
"#,
        ),
        (
            "bad_nyquist_exact.rbst",
            "E-AUDIO-NYQUIST",
            r#"audio "bad_nyq" do
  set :sample_rate, 44100
  input :mic, backend: :cpal, match: "Default", channels: 1
  cqt :h, from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 22050.0, hop_size: 512
end
"#,
        ),
        (
            "bad_nyquist_low_band.rbst",
            "E-AUDIO-NYQUIST",
            r#"audio "bad_low_band" do
  set :sample_rate, 44100
  input :mic, backend: :cpal, match: "Default", channels: 1
  stft :t, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, low_band_hz: 70..22050
end
"#,
        ),
        (
            "bad_cqt_bpo_non_mult12.rbst",
            "E-AUDIO-CQT-BINS",
            r#"audio "bad_bpo18" do
  set :sample_rate, 44100
  input :mic, backend: :cpal, match: "Default", channels: 1
  cqt :h, from: :mic, bins_per_octave: 18, min_hz: 32.7, max_hz: 4186.0, hop_size: 512
end
"#,
        ),
        (
            "bad_cqt_bpo_gt72.rbst",
            "E-AUDIO-CQT-BINS",
            r#"audio "bad_bpo84" do
  set :sample_rate, 44100
  input :mic, backend: :cpal, match: "Default", channels: 1
  cqt :h, from: :mic, bins_per_octave: 84, min_hz: 32.7, max_hz: 4186.0, hop_size: 512
end
"#,
        ),
    ];

    for (file, expected_code, src) in cases {
        let spec_path = dir.join(file);
        fs::write(&spec_path, src).expect("write negative spec");
        let (code, _out, err) = run_r2r(&["check", spec_path.to_str().unwrap()]);
        assert_ne!(code, 0, "expected non-zero exit for {file}");
        assert!(
            err.contains(expected_code),
            "case {file}: expected {expected_code}, got stderr={err}"
        );
    }
}

#[test]
fn audio_compose_build_emit_only_uses_native_part_provider() {
    let dir = temp_dir("audio-compose-native");

    let dsp_src = r#"# frozen_string_literal: true
audio "guitar_dsp", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 44100
  set :channels, 1
  set :block_size, 256
  set :ring_capacity, 8192

  input :mic, backend: :cpal, match: "Default", channels: 1
  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512
  frame :analysis,  from: :harmony, stft: :transients, threshold: 0.15
end
"#;
    let cli_src = r#"# frozen_string_literal: true
cli "rig_cli", version: "0.1.0", about: "Audio rig CLI" do
  command :status, about: "Show rig status" do
    run do
      "ok"
    end
  end
end
"#;
    let compose_src = r#"# frozen_string_literal: true
compose :guitar_rig do
  part :dsp, dsl: :audio
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :dsp, over: :direct
  end
end
"#;

    fs::write(dir.join("dsp.rbst"), dsp_src).expect("write dsp.rbst");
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
    assert_eq!(code, 0, "compose build --emit-only failed: stdout={out} stderr={err}");

    for rel in [
        "Cargo.toml",
        "src/main.rs",
        "src/cli.rs",
        "src/dsp.rs",
        "src/dsp/frame.rs",
        "src/dsp/spectral.rs",
        "src/dsp/wav.rs",
        "src/dsp/runtime.rs",
        "src/dsp_direct.rs",
        "boundary.lock",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(rel).is_file(),
            "missing composed artifact {rel} under {}",
            out_dir.display()
        );
    }

    let dsp_mod = fs::read_to_string(out_dir.join("src/dsp.rs")).unwrap();
    assert!(dsp_mod.contains("pub mod frame;"), "dsp.rs={dsp_mod}");
    assert!(dsp_mod.contains("pub mod spectral;"), "dsp.rs={dsp_mod}");
    assert!(dsp_mod.contains("pub mod wav;"), "dsp.rs={dsp_mod}");
    assert!(!dsp_mod.contains("\n#![forbid(unsafe_code)]"), "unstripped crate attr in dsp.rs");

    let spectral_rs = fs::read_to_string(out_dir.join("src/dsp/spectral.rs")).unwrap();
    assert!(!spectral_rs.contains("crate::"), "submodule spectral.rs must use super:: imports");

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(cargo_toml.contains("cpal ="), "Cargo.toml missing cpal:\n{cargo_toml}");
    assert!(cargo_toml.contains("hound ="), "Cargo.toml missing hound:\n{cargo_toml}");

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).expect("valid manifest");
    assert_eq!(manifest["compiler"], "r2r-compose");

    let (vcode, _vout, verr) = run_r2r(&["verify", out_s]);
    assert_eq!(vcode, 0, "r2r verify on composed output failed: stderr={verr}");
}
