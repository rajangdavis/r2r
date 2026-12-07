use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use r2r_dsp::{compile, emit_files, DspDomain};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("r2r_dsp_test_{label}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn write_files(root: &std::path::Path, files: &BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create emitted parent dir");
        }
        fs::write(&full, content).expect("write emitted file");
    }
}

fn assert_err_code(spec: &str, expected_code: &str) {
    let err = compile("test.rbst", spec).expect_err(&format!("expected error {expected_code}"));
    let codes: Vec<&str> = err.diagnostics.iter().filter_map(|d| d.code.as_deref()).collect();
    assert!(
        codes.contains(&expected_code),
        "expected diagnostic {expected_code}, got {codes:?}\nfull error: {err}"
    );
}

const FULL_STEREO_SPEC: &str = r#"
dsp "warm_tape_box", version: "0.2.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :all
  set :plugin_format, [:vst3, :clap]
  set :ui, :baseview_wgpu
  set :denormal_flush, true

  param :drive,    type: :float, min: 0.0,  max: 24.0,    default: 6.0,    unit: :db,     curve: :linear, smooth_ms: 5.0
  param :cutoff,   type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz,     curve: :log,    smooth_ms: 8.0
  param :tone_exp, type: :float, min: 0.1,  max: 4.0,     default: 1.0,    unit: :linear, curve: :exp,    smooth_ms: 4.0
  param :time,     type: :float, min: 2.0,  max: 200.0,   default: 20.0,   unit: :ms,     curve: :linear, smooth_ms: 6.0
  param :fb,       type: :float, min: 0.0,  max: 0.7,     default: 0.25,   unit: :linear, curve: :linear, smooth_ms: 5.0
  param :mix,      type: :float, min: 0.0,  max: 1.0,     default: 1.0,    unit: :linear, curve: :linear, smooth_ms: 5.0
  param :bypass,   type: :bool,  default: false
  param :mode,     type: :enum,  values: [:warm, :bright, :dark], default: :warm

  node :sat,     :tanh_drive, drive: :drive
  node :lpf,     :lowpass,    cutoff: :cutoff, q: 0.707
  node :dly,     :delay,      max_ms: 250.0, delay_ms: :time, feedback: :fb, mix: 0.35
  node :lim,     :limiter,    threshold_db: -0.5, release_ms: 30.0
  node :blend,   :mix,        mix: :mix

  chain [:input, :sat, :lpf, :dly, :lim, :blend, :output]

  law :no_nan_output
  law :bounded_output, max_abs: 1.2
  law :param_clamp
  law :cross_rate_stable
  law :bypass_identity
end
"#;

const EMBEDDED_SPEC: &str = r#"
dsp "tiny_pedal", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 1
  set :block_size, 64
  set :target, :embedded
  set :denormal_flush, true

  param :drive,  type: :float, min: 1.0,  max: 12.0,    default: 3.0,    unit: :db,     curve: :linear, smooth_ms: 4.0
  param :cutoff, type: :float, min: 100.0, max: 12000.0, default: 4000.0, unit: :hz,     curve: :log,    smooth_ms: 5.0

  node :kern, :direct_kernel, symbol: :zero_preamp
  node :sat,  :tanh_drive,    drive: :drive
  node :dc,   :dc_block
  node :lpf,  :lowpass,       cutoff: :cutoff, q: 0.707
  node :lim,  :limiter,       threshold_db: -1.0

  chain [:input, :kern, :sat, :dc, :lpf, :lim, :output]

  law :no_nan_output
  law :dc_safe
end
"#;

#[test]
fn positive_compile_emit_targets_and_determinism() {
    let domain = DspDomain;
    assert_eq!(domain.root_keyword(), "dsp");
    assert_eq!(domain.domain(), "audio");
    assert_eq!(domain.name(), "r2r-dsp");

    let mut p1 = Profiler::new("warm.rbst", FULL_STEREO_SPEC.len());
    let (t1, f1) = domain.compile_emit("warm.rbst", FULL_STEREO_SPEC, &mut p1).expect("compile :all");
    let mut p2 = Profiler::new("warm.rbst", FULL_STEREO_SPEC.len());
    let (t2, f2) = domain.compile_emit("warm.rbst", FULL_STEREO_SPEC, &mut p2).expect("compile :all 2");

    assert_eq!(t1.schema_fp, t2.schema_fp);
    assert!(t1.schema_fp.starts_with("r2r1:"));
    assert_eq!(f1, f2);
    for expected in [
        "Cargo.toml", "src/lib.rs", "src/frame.rs", "src/graph.rs",
        "src/fundsp_bridge.rs", "src/standalone.rs", "src/main.rs", "src/plugin.rs",
    ] {
        assert!(f1.contains_key(expected), "missing emitted file {expected}");
    }
    assert!(f1["src/plugin.rs"].contains("pub mod ui"));
    assert!(f1["src/plugin.rs"].contains("nih_export_clap!"));
    assert!(f1["src/plugin.rs"].contains("nih_export_vst3!"));

    let emb_files = domain.emit("tiny.rbst", EMBEDDED_SPEC).expect("emit :embedded");
    assert!(emb_files["src/lib.rs"].contains("#![no_std]"));
    assert!(!emb_files.contains_key("src/standalone.rs"));
    assert!(!emb_files.contains_key("src/plugin.rs"));
    assert!(emb_files["src/graph.rs"].contains("pub trait DirectKernel"));

    let standalone_spec = FULL_STEREO_SPEC.replace("set :target, :all", "set :target, :standalone");
    let sf = domain.emit("s.rbst", &standalone_spec).expect("emit :standalone");
    assert!(sf.contains_key("src/standalone.rs"));
    assert!(!sf.contains_key("src/plugin.rs"));

    let plugin_spec = FULL_STEREO_SPEC.replace("set :target, :all", "set :target, :plugin");
    let pf = domain.emit("p.rbst", &plugin_spec).expect("emit :plugin");
    assert!(pf.contains_key("src/plugin.rs"));
    assert!(!pf.contains_key("src/standalone.rs"));
}

#[test]
fn reflection_effects_and_schema_fp_sensitivity() {
    let domain = DspDomain;
    let mut prof = Profiler::new("tiny.rbst", EMBEDDED_SPEC.len());
    let emb = domain.compile_check("tiny.rbst", EMBEDDED_SPEC, &mut prof).expect("reflect embedded");
    assert_eq!(emb.compiler, "r2r-dsp");
    assert_eq!(emb.domain, "audio");
    assert!(emb.pure_dsl);
    assert!(emb.entrypoints.iter().all(|e| e.effects == vec![Effect::Pure]));
    assert!(emb.types.iter().any(|t| t.name == "ParamBlock"));
    assert!(emb.types.iter().any(|t| t.name == "SignalGraph"));
    assert_eq!(emb.laws.len(), 2);

    let full = domain.compile_check("warm.rbst", FULL_STEREO_SPEC, &mut prof).expect("reflect all");
    assert!(full.entrypoints.iter().any(|e| e.effects.contains(&Effect::Io)));
    assert_ne!(emb.schema_fp, full.schema_fp);
}

#[test]
fn negative_diagnostics_all_nine_error_codes() {
    // 1. E-DSP-PARAM-RANGE
    assert_err_code(
        r#"dsp "p" do
            param :x, min: 10.0, max: 5.0, default: 7.0
            node :g, :gain, gain: :x
            chain [:input, :g, :output]
        end"#,
        "E-DSP-PARAM-RANGE",
    );
    assert_err_code(
        r#"dsp "p" do
            param :x, min: 0.0, max: 1.0, default: 2.0
            node :g, :gain, gain: :x
            chain [:input, :g, :output]
        end"#,
        "E-DSP-PARAM-RANGE",
    );
    assert_err_code(
        r#"dsp "p" do
            param :f, min: 0.0, max: 1000.0, default: 500.0, curve: :log
            node :lpf, :lowpass, cutoff: :f
            chain [:input, :lpf, :output]
        end"#,
        "E-DSP-PARAM-RANGE",
    );
    assert_err_code(
        r#"dsp "p" do
            param :x, min: 0.0, max: 1.0, default: 0.5, smooth_ms: -2.0
            node :g, :gain, gain: :x
            chain [:input, :g, :output]
        end"#,
        "E-DSP-PARAM-RANGE",
    );
    assert_err_code(
        r#"dsp "p" do
            param :m, type: :enum, values: [:a, :b], default: :z
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-PARAM-RANGE",
    );

    // 2. E-DSP-CHANNELS
    assert_err_code(
        r#"dsp "c" do
            set :channels, 0
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-CHANNELS",
    );
    assert_err_code(
        r#"dsp "c" do
            set :in_channels, 17
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-CHANNELS",
    );

    // 3. E-DSP-CYCLE (direct cycle + feedback on non-delay rejected; delay feedback allowed!)
    assert_err_code(
        r#"dsp "cyc" do
            node :a, :gain, gain: 0.5
            node :b, :lowpass, cutoff: 1000.0
            route :input, to: :a
            route :a, to: :b
            route :b, to: :a
            route :b, to: :output
        end"#,
        "E-DSP-CYCLE",
    );
    assert_err_code(
        r#"dsp "cyc_fb" do
            node :a, :gain, gain: 0.5
            node :b, :lowpass, cutoff: 1000.0
            route :input, to: :a
            route :a, to: :b
            route :b, to: :a, feedback: true
            route :b, to: :output
        end"#,
        "E-DSP-CYCLE",
    );
    let valid_delay_fb = r#"dsp "ok_fb" do
        node :sat, :tanh_drive, drive: 2.0
        node :dly, :delay, max_ms: 100.0, delay_ms: 25.0, feedback: 0.2
        route :input, to: :sat
        route :sat, to: :dly
        route :dly, to: :sat, feedback: true
        route :dly, to: :output
    end"#;
    compile("ok_fb.rbst", valid_delay_fb).expect("delay feedback edge must pass");

    // 4. E-DSP-BLOCK
    assert_err_code(
        r#"dsp "b" do
            set :block_size, 100
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-BLOCK",
    );
    assert_err_code(
        r#"dsp "b" do
            set :sample_rate, 1000
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-BLOCK",
    );
    assert_err_code(
        r#"dsp "b" do
            node :d, :delay, max_ms: 9999.0
            chain [:input, :d, :output]
        end"#,
        "E-DSP-BLOCK",
    );

    // 5. E-DSP-RT-ALLOC
    assert_err_code(
        r#"dsp "rt" do
            set :rust, :none
            rust "let v: Vec<f32> = Vec::new();"
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-RT-ALLOC",
    );
    assert_err_code(
        r#"dsp "rt2" do
            node :g, :gain, gain: 1.0, heap: true
            chain [:input, :g, :output]
        end"#,
        "E-DSP-RT-ALLOC",
    );

    // 6. E-DSP-NODE
    assert_err_code(
        r#"dsp "n" do
            node :x, :quantum_reverb
            chain [:input, :x, :output]
        end"#,
        "E-DSP-NODE",
    );
    assert_err_code(
        r#"dsp "n" do
            node :g, :gain, gain: :missing_param
            chain [:input, :g, :output]
        end"#,
        "E-DSP-NODE",
    );
    assert_err_code(
        r#"dsp "n" do
            node :g, :gain, gain: 1.0
            route :input, to: :ghost
            route :g, to: :output
        end"#,
        "E-DSP-NODE",
    );
    assert_err_code(
        r#"dsp "n" do
            node :g, :gain, gain: 1.0
            route :input, to: :g
        end"#,
        "E-DSP-NODE",
    );
    assert_err_code(
        r#"dsp "n" do
            node :k, :direct_kernel
            chain [:input, :k, :output]
        end"#,
        "E-DSP-NODE",
    );

    // 7. E-DSP-DUPLICATE
    assert_err_code(
        r#"dsp "d" do
            param :g, min: 0.0, max: 1.0, default: 0.5
            param :g, min: 0.0, max: 1.0, default: 0.5
            node :n, :gain, gain: :g
            chain [:input, :n, :output]
        end"#,
        "E-DSP-DUPLICATE",
    );
    assert_err_code(
        r#"dsp "d" do
            node :input, :gain, gain: 1.0
            chain [:input, :output]
        end"#,
        "E-DSP-DUPLICATE",
    );

    // 8. E-DSP-SYNTAX
    assert_err_code(r#"audio "wrong_root" do end"#, "E-DSP-SYNTAX");
    assert_err_code(
        r#"dsp "s" do
            set :bogus_option, 42
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-SYNTAX",
    );
    assert_err_code(
        r#"dsp "s" do
            set :target, :plugin
            set :plugin_format, []
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
        end"#,
        "E-DSP-SYNTAX",
    );

    // 9. E-DSP-LAW
    assert_err_code(
        r#"dsp "l" do
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
            law :nonexistent_law
        end"#,
        "E-DSP-LAW",
    );
    assert_err_code(
        r#"dsp "l" do
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
            law :bounded_output, max_abs: 0.0
        end"#,
        "E-DSP-LAW",
    );
    assert_err_code(
        r#"dsp "l" do
            node :g, :gain, gain: 1.0
            chain [:input, :g, :output]
            law :bypass_identity
        end"#,
        "E-DSP-LAW",
    );
}

#[test]
fn live_rustc_embedded_no_std_lib() {
    let ir = compile("tiny_pedal.rbst", EMBEDDED_SPEC).expect("compile embedded spec");
    let files = emit_files(&ir);
    let dir = temp_dir("embedded_no_std");
    write_files(&dir, &files);

    let out_rlib = dir.join("libtiny_pedal.rlib");
    let output = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("lib")
        .arg("-D")
        .arg("warnings")
        .arg(dir.join("src/lib.rs"))
        .arg("-o")
        .arg(&out_rlib)
        .output()
        .expect("invoke rustc for #![no_std] embedded lib");

    let stderr = String::from_utf8_lossy(&output.stderr);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "rustc failed on #![no_std] embedded crate:\n{stderr}"
    );
}

#[test]
fn live_rustc_dsp_cross_rate_nan_denormal_and_curves() {
    let ir = compile("warm_tape_box.rbst", FULL_STEREO_SPEC).expect("compile full stereo spec");
    let files = emit_files(&ir);
    let dir = temp_dir("live_dsp_behavior");
    write_files(&dir, &files);

    // 1. Compile emitted crate library with -D warnings (zero deps, no_std core!)
    let rlib = dir.join("libwarm_tape_box.rlib");
    let lib_out = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--crate-type")
        .arg("rlib")
        .arg("--crate-name")
        .arg("warm_tape_box")
        .arg("-D")
        .arg("warnings")
        .arg(dir.join("src/lib.rs"))
        .arg("-o")
        .arg(&rlib)
        .output()
        .expect("invoke rustc on emitted rlib");
    assert!(
        lib_out.status.success(),
        "rustc rlib failed:\n{}",
        String::from_utf8_lossy(&lib_out.stderr)
    );

    // 2. Write & run external behavioral test harness linked against emitted rlib
    let harness_src = r#"
use warm_tape_box::frame::{AudioBlock, ParamBlock, ParamSmoother, BLOCK_SIZE};
use warm_tape_box::graph::{DspEngine, IN_CH, OUT_CH};

fn measure_sine_rms(sr: f32, freq_hz: f32, cutoff_hz: f32) -> f32 {
    let mut eng = DspEngine::new(44_100.0);
    eng.set_sample_rate(sr);
    assert!((eng.sample_rate() - sr).abs() < 1.0e-3);
    let mut p = ParamBlock::default();
    p.drive = 0.0;
    p.cutoff = cutoff_hz;
    p.mix = 1.0;
    p.fb = 0.0;
    p.bypass = 0.0;

    let mut energy = 0.0_f32;
    let total = 2048usize;
    let warmup = 512usize;
    for i in 0..total {
        let s = (2.0 * std::f32::consts::PI * freq_hz * (i as f32) / sr).sin() * 0.4;
        let y = eng.process_sample([s, s], &p);
        assert!(y[0].is_finite() && y[1].is_finite());
        if i >= warmup {
            energy += y[0] * y[0];
        }
    }
    (energy / ((total - warmup) as f32)).sqrt()
}

#[test]
fn cross_rate_44100_vs_48000_propagation_and_lowpass() {
    for sr in [44_100.0_f32, 48_000.0_f32] {
        let low_rms = measure_sine_rms(sr, 200.0, 800.0);
        let high_rms = measure_sine_rms(sr, 6_000.0, 800.0);
        assert!(low_rms > 0.05, "sr={sr}: expected audible 200 Hz passband, got {low_rms}");
        assert!(
            low_rms > high_rms * 2.5,
            "sr={sr}: expected lowpass to attenuate 6 kHz ({high_rms}) well below 200 Hz ({low_rms})"
        );
    }
}

#[test]
fn hostile_nan_inf_subnormal_buffer_and_recovery() {
    let mut eng = DspEngine::new(48_000.0);
    let params = ParamBlock::default();
    let mut hostile = [[0.0_f32; BLOCK_SIZE]; IN_CH];
    for i in 0..BLOCK_SIZE {
        let v = match i % 5 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            3 => 1.0e-40_f32,
            _ => -1.0e-42_f32,
        };
        hostile[0][i] = v;
        hostile[1][i] = v;
    }
    let mut out = [[0.0_f32; BLOCK_SIZE]; OUT_CH];
    eng.process_block(&hostile, &mut out, BLOCK_SIZE, &params);
    for ch in 0..OUT_CH {
        for &y in &out[ch] {
            assert!(y.is_finite(), "hostile buffer produced non-finite output: {y}");
            assert!(y == 0.0 || y.abs() >= 1.0e-30_f32, "denormal leaked: {y:e}");
        }
    }

    // Immediate recovery on clean 440 Hz sine block (proves no poisoned integrators)
    let mut clean = [[0.0_f32; BLOCK_SIZE]; IN_CH];
    for i in 0..BLOCK_SIZE {
        let s = (2.0 * std::f32::consts::PI * 440.0 * (i as f32) / 48_000.0).sin() * 0.5;
        clean[0][i] = s;
        clean[1][i] = s;
    }
    eng.process_block(&clean, &mut out, BLOCK_SIZE, &params);
    let mut peak = 0.0_f32;
    for ch in 0..OUT_CH {
        for &y in &out[ch] {
            assert!(y.is_finite(), "post-hostile clean block non-finite: {y}");
            assert!(y == 0.0 || y.abs() >= 1.0e-30_f32, "post-hostile denormal: {y:e}");
            peak = peak.max(y.abs());
        }
    }
    assert!(peak > 0.05, "engine failed to recover clean sine output: peak={peak}");
    let blk = AudioBlock::<BLOCK_SIZE>::from_slice(1, 48_000, 2, &out[0]);
    assert!(blk.rms() > 0.01);
}

#[test]
fn param_clamping_curves_smoother_and_bypass_identity() {
    let mut bad = ParamBlock::default();
    bad.drive = f32::NAN;
    bad.cutoff = 1.0e9;
    bad.time = -999.0;
    bad.bypass = 5.0;
    bad.mode = 99.0;
    let c = bad.clamped();
    assert!((c.drive - 6.0).abs() < 1.0e-4);
    assert!((c.cutoff - 18_000.0).abs() < 1.0e-2);
    assert!((c.time - 2.0).abs() < 1.0e-4);
    assert_eq!(c.bypass, 1.0);
    assert_eq!(c.mode, 2.0);

    // Round-trip linear (0), log (1), exp (2), stepped enum (7)
    let mut pb = ParamBlock::default();
    for (idx, tol) in [(0usize, 1.0e-3_f32), (1, 2.0e-3), (2, 2.0e-3), (7, 1.0e-3)] {
        for &norm in &[0.0_f32, 0.5, 1.0] {
            pb.set_normalized(idx, norm);
            let got = pb.normalized(idx);
            assert!((got - norm).abs() < tol, "idx={idx} norm={norm} got={got}");
        }
    }

    // Smoother convergence & sample rate adaptation
    let mut sm = ParamSmoother::new(0.0, 5.0, 48_000.0);
    sm.set_sample_rate(44_100.0);
    sm.set_target(1.0);
    let mut prev = 0.0_f32;
    for _ in 0..2000 {
        let v = sm.next();
        assert!(v.is_finite() && v >= prev - 1.0e-6 && v <= 1.0001);
        prev = v;
    }
    assert!((prev - 1.0).abs() < 1.0e-3);

    // Bypass identity
    let mut eng = DspEngine::new(48_000.0);
    let mut bp = ParamBlock::default();
    bp.bypass = 1.0;
    let y = eng.process_sample([0.375, -0.625], &bp);
    assert_eq!(y, [0.375, -0.625]);
    let y_nan = eng.process_sample([f32::NAN, 1.0e-40_f32], &bp);
    assert_eq!(y_nan, [0.0, 0.0]);
}

#[test]
fn determinism_and_bounded_output_under_extreme_drive() {
    let mut p = ParamBlock::default();
    p.drive = 24.0;
    p.cutoff = 12_000.0;
    p.mix = 1.0;
    p.bypass = 0.0;

    let mut eng = DspEngine::new(48_000.0);
    let input = vec![2.0_f32, -2.0, 1.5, -1.5, 0.8, -0.8, 2.5, -2.5];
    let mut out1 = vec![0.0_f32; input.len()];
    let mut out2 = vec![0.0_f32; input.len()];
    eng.process_interleaved(&input, &mut out1, &p);
    eng.reset();
    eng.process_interleaved(&input, &mut out2, &p);

    assert_eq!(out1, out2, "reset() must produce bit-identical deterministic output");
    for &y in &out1 {
        assert!(y.is_finite() && y.abs() <= 1.0, "limiter failed to bound sample: {y}");
    }
}

#[test]
fn adversarial_core_math_boundaries() {
    use warm_tape_box::frame::{cos_f32, ln_f32, sin_f32};
    for &ang in &[f32::MAX, -f32::MAX, 1.0e10_f32, -1.0e10_f32, f32::NAN, f32::INFINITY] {
        let s = sin_f32(ang);
        let c = cos_f32(ang);
        assert!(s.is_finite() && s.abs() <= 1.0001, "sin_f32({ang}) = {s}");
        assert!(c.is_finite() && c.abs() <= 1.0001, "cos_f32({ang}) = {c}");
    }
    let sub = f32::MIN_POSITIVE / 16.0_f32;
    let got = ln_f32(sub);
    let expected = sub.ln();
    assert!(got.is_finite() && (got - expected).abs() < 0.01, "ln_f32({sub}) = {got}, expected {expected}");
}
"#;

    let harness_path = dir.join("harness.rs");
    let harness_bin = dir.join("harness_bin");
    fs::write(&harness_path, harness_src).expect("write harness.rs");

    let compile_out = Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("--test")
        .arg("-D")
        .arg("warnings")
        .arg("--extern")
        .arg(format!("warm_tape_box={}", rlib.display()))
        .arg(&harness_path)
        .arg("-o")
        .arg(&harness_bin)
        .output()
        .expect("compile behavioral harness");
    assert!(
        compile_out.status.success(),
        "rustc harness failed:\n{}",
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let run_out = Command::new(&harness_bin)
        .output()
        .expect("execute behavioral harness");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run_out.status.success(),
        "behavioral DSP harness failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn review_regression_keywords_collisions_escaping_and_feedback_output() {
    let kw_spec = r#"dsp "kw_test" do
  param :type, min: 0.0, max: 1.0, default: 0.5
  node :g, :gain, gain_db: 0.0
  chain [:input, :g, :output]
end
"#;
    let err = compile("kw.rbst", kw_spec).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-DSP-SYNTAX")), "{err}");

    let col_spec = r#"dsp "col_test" do
  node :Sat, :soft_clip, drive: 2.0
  node :sat, :hard_clip, drive: 2.0, ceiling: -0.5
  chain [:input, :Sat, :sat, :output]
end
"#;
    let err = compile("col.rbst", col_spec).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-DSP-DUPLICATE")), "{err}");

    let fb_out = r#"dsp "fb_out" do
  node :d, :delay, max_ms: 100.0, delay_ms: 20.0
  route :input, to: :d
  route :d, to: :output
  route :d, to: :output, feedback: true
end
"#;
    let err = compile("fb.rbst", fb_out).unwrap_err();
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-DSP-CYCLE")), "{err}");

    let meta_spec = r#"dsp "Warm \"Tape\" {1}", version: "0.1.0" do
  set :vendor, "Acme \"Audio\" {DSP}"
  set :target, :all
  param :drive, min: 0.0, max: 12.0, default: 3.0, unit: :db
  node :hc, :hard_clip, drive: :drive, ceiling: -0.8
  chain [:input, :hc, :output]
end
"#;
    let ir = compile("meta.rbst", meta_spec).expect("metadata spec compiles");
    let files = emit_files(&ir);
    assert!(files["src/plugin.rs"].contains(r#"const NAME: &'static str = "Warm \"Tape\" {1}";"#));
    assert!(files["src/main.rs"].contains(r#"println!("{} v{} (sr=48000 in=2 out=2 block=128)", "Warm \"Tape\" {1}", "0.1.0");"#));
    assert!(files["src/standalone.rs"].contains("pub fn start_standalone("));
    assert!(files["src/standalone.rs"].contains("let sr = config.sample_rate().0 as f32;"));
    assert!(files["src/graph.rs"].contains("let c_hc = abs_f32("));
    assert!(files["src/graph.rs"].contains("let drv_hc = db_to_lin("));
}
