use r2r_audio::{compile, emit_files, AudioDomain};
use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const FULL_SPEC: &str = r#"
audio "guitar_analyzer", version: "0.2.0" do
  set :rust, :none
  set :sample_rate, 44100
  set :channels, 1
  set :block_size, 256
  set :ring_capacity, 8192
  set :fips, :strict
  set :pqc, :strict

  input       :mic,     backend: :cpal, match: "USB Audio", channels: 1
  output      :monitor, backend: :cpal, match: "Monitors",  channels: 2
  file_input  :dry,     path: "take.wav", format: :wav
  file_output :out,     path: "out.wav"

  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512

  frame :analysis, from: :harmony, stft: :transients, threshold: 0.15

  law :a440_sine do
    assert_sine_pc freq_hz: 440.0, expected_pc: 9
  end

  law :c_major_triad do
    assert_triad_mask freqs_hz: [261.63, 329.63, 392.0], expected_mask: 0x0091
  end

  law :silence_and_chug do
    assert_silence_zero
    assert_chug_onset freq_hz: 110.0, min_onset: 0.05
  end

  law :wav_roundtrip do
    assert_wav_roundtrip freq_hz: 440.0
  end
end
"#;

fn assert_err_code(spec: &str, expected_code: &str, case_label: &str) {
    let err = compile("neg.rbst", spec)
        .expect_err(&format!("expected compile failure ({expected_code}) for case: {case_label}"));
    let codes: Vec<&str> = err
        .diagnostics
        .iter()
        .filter_map(|d| d.code.as_deref())
        .collect();
    assert!(
        codes.contains(&expected_code),
        "case `{case_label}`: expected code {expected_code}, got codes {codes:?} ({err})"
    );
}

#[test]
fn compiles_full_spec_and_reflects_deterministically() {
    let domain = AudioDomain;
    assert_eq!(domain.root_keyword(), "audio");
    assert_eq!(domain.domain(), "audio");
    assert_eq!(domain.name(), "r2r-audio");

    let mut p1 = Profiler::new("guitar.rbst", FULL_SPEC.len());
    let (t1, files) = domain.compile_emit("guitar.rbst", FULL_SPEC, &mut p1).unwrap();
    let mut p2 = Profiler::new("guitar.rbst", FULL_SPEC.len());
    let t2 = domain.compile_check("guitar.rbst", FULL_SPEC, &mut p2).unwrap();

    assert_eq!(t1.schema_fp, t2.schema_fp);
    assert!(t1.schema_fp.starts_with("r2r1:"));
    assert_eq!(t1.compiler, "r2r-audio");
    assert_eq!(t1.domain, "audio");
    assert_eq!(t1.root_keyword, "audio");
    assert!(t1.pure_dsl);
    assert!(t1.fips_strict);
    assert!(t1.pqc_strict);
    assert!(t1.types.iter().any(|t| t.name == "AudioAnalysisFrame"));
    assert!(t1.types.iter().any(|t| t.name == "AudioBlock"));
    assert_eq!(t1.laws.len(), 4);

    let mic_ep = t1.entrypoints.iter().find(|e| e.name == "source_mic").unwrap();
    assert_eq!(mic_ep.effects, vec![Effect::Io]);
    let cqt_ep = t1.entrypoints.iter().find(|e| e.name == "cqt_harmony").unwrap();
    assert_eq!(cqt_ep.effects, vec![Effect::Pure]);
    let frame_ep = t1.entrypoints.iter().find(|e| e.name == "frame_analysis").unwrap();
    assert_eq!(frame_ep.effects, vec![Effect::Pure]);

    for key in ["Cargo.toml", "src/lib.rs", "src/frame.rs", "src/wav.rs", "src/spectral.rs", "src/runtime.rs", "src/main.rs"] {
        assert!(files.contains_key(key), "missing emitted file {key}");
    }
    assert!(!files["src/spectral.rs"].contains("crate::"), "spectral.rs must use super:: imports");
    assert!(!files["src/runtime.rs"].contains("crate::"), "runtime.rs must use super:: imports");
}

#[test]
fn emitted_dsp_compiles_with_zero_warnings_and_passes_live_runtime_matrix() {
    let ir = compile("guitar.rbst", FULL_SPEC).unwrap();
    let files = emit_files(&ir);

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir: PathBuf = std::env::temp_dir().join(format!("r2r_audio_test_{}_{seq}", std::process::id()));
    let src_dir = dir.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    std::fs::write(src_dir.join("frame.rs"), &files["src/frame.rs"]).unwrap();
    std::fs::write(src_dir.join("wav.rs"), &files["src/wav.rs"]).unwrap();
    std::fs::write(src_dir.join("spectral.rs"), &files["src/spectral.rs"]).unwrap();

    let harness = r#"#![forbid(unsafe_code)]
pub mod frame;
pub mod spectral;
pub mod wav;

#[cfg(test)]
mod runtime_matrix {
    use crate::frame::{AudioAnalysisFrame, AudioBlock, bitmask_overlap, SAMPLE_RATE};
    use crate::spectral::AudioPipeline;
    use crate::wav::{decode_wav_mono_f32, encode_wav_i16, read_wav_mono_f32, synth_burst, synth_chord, synth_sine, write_wav_i16};

    #[test]
    fn sine_440_recovers_pc_9_and_bass_hz() {
        let mut pipe = AudioPipeline::from_spec();
        let sig = synth_sine(SAMPLE_RATE, 440.0, 8192, 0.8);
        let fr = pipe.process_block(&sig);
        let peak_pc = fr.chroma.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).unwrap().0;
        assert_eq!(peak_pc, 9);
        assert_ne!(fr.pitch_class_mask & (1u16 << 9), 0);
        let rel_err = (fr.bass_hz - 440.0).abs() / 440.0;
        assert!(rel_err < 0.03, "bass_hz {} outside 3% of 440 Hz", fr.bass_hz);
    }

    #[test]
    fn c_major_triad_and_dft_shift_invariance() {
        let mut pipe = AudioPipeline::from_spec();
        let sig = synth_chord(SAMPLE_RATE, &[261.63, 329.63, 392.0], 8192, 0.8);
        let fr = pipe.process_block(&sig);
        assert_eq!(fr.pitch_class_mask, 0x0091);
        assert_eq!(fr.active_count, 3);
        assert_eq!(bitmask_overlap(fr.pitch_class_mask, 0x0091), 3);

        let orig_mags = fr.dft_magnitudes();
        let mut rotated = [0.0f32; 12];
        for pc in 0..12 {
            rotated[(pc + 5) % 12] = fr.chroma[pc];
        }
        let mut rot_fr = AudioAnalysisFrame::default();
        rot_fr.chroma = rotated;
        for h in 0..6 {
            let k = (h + 1) as f32;
            let mut re = 0.0f32;
            let mut im = 0.0f32;
            for (pc, &w) in rotated.iter().enumerate() {
                let ang = std::f32::consts::TAU * k * (pc as f32) / 12.0;
                re += w * ang.cos();
                im -= w * ang.sin();
            }
            rot_fr.dft_re[h] = re;
            rot_fr.dft_im[h] = im;
        }
        let rot_mags = rot_fr.dft_magnitudes();
        for h in 0..6 {
            assert!((orig_mags[h] - rot_mags[h]).abs() < 1e-4, "harmonic {h} not shift-invariant");
        }
    }

    #[test]
    fn chug_burst_exceeds_silence_baseline() {
        let mut pipe = AudioPipeline::from_spec();
        let quiet = pipe.process_block(&vec![0.0f32; 2048]);
        let burst = synth_burst(SAMPLE_RATE, 110.0, 0, 2048, 0.85);
        let hit = pipe.process_block(&burst);
        assert!(hit.onset_strength > quiet.onset_strength + 0.05);
        assert!(hit.low_chug_energy > quiet.low_chug_energy + 0.05);
    }

    #[test]
    fn silence_and_empty_buffers_are_zero_and_finite() {
        let mut pipe = AudioPipeline::from_spec();
        for buf in [Vec::<f32>::new(), vec![0.0f32; 4096]] {
            let fr = pipe.process_block(&buf);
            assert_eq!(fr.rms, 0.0);
            assert_eq!(fr.pitch_class_mask, 0);
            assert_eq!(fr.active_count, 0);
            assert!(fr.onset_strength.is_finite());
            assert!(fr.low_chug_energy.is_finite());
            assert!(fr.bass_hz.is_finite());
            assert!(fr.chroma.iter().all(|v| v.is_finite()));
            assert!(fr.dft_re.iter().all(|v| v.is_finite()));
            assert!(fr.dft_im.iter().all(|v| v.is_finite()));
        }
        let blk = AudioBlock::<256>::from_slice(0, SAMPLE_RATE, 1, &[]);
        assert_eq!(blk.rms(), 0.0);
    }

    #[test]
    fn wav_disk_roundtrip_and_zero_sample_wav() {
        let tmp = std::env::temp_dir().join(format!("r2r_audio_rt_{}.wav", std::process::id()));
        let sig = synth_sine(SAMPLE_RATE, 440.0, 8192, 0.8);
        write_wav_i16(&tmp, SAMPLE_RATE, &sig).unwrap();
        let (sr, decoded) = read_wav_mono_f32(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(sr, SAMPLE_RATE);
        assert_eq!(decoded.len(), sig.len());
        let mut pipe = AudioPipeline::from_spec();
        let fr = pipe.process_block(&decoded);
        let peak_pc = fr.chroma.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).unwrap().0;
        assert_eq!(peak_pc, 9);

        let empty_wav = encode_wav_i16(SAMPLE_RATE, &[]);
        let (sr0, s0) = decode_wav_mono_f32(&empty_wav).unwrap();
        assert_eq!(sr0, SAMPLE_RATE);
        assert!(s0.is_empty());
    }

    #[test]
    fn cross_rate_48khz_wav_file_propagates_sample_rate_to_cqt() {
        let tmp = std::env::temp_dir().join(format!("r2r_audio_48k_{}.wav", std::process::id()));
        let sig48 = synth_sine(48_000, 440.0, 8192, 0.8);
        write_wav_i16(&tmp, 48_000, &sig48).unwrap();
        let mut pipe = AudioPipeline::from_spec();
        let fr = pipe.analyze_wav_file(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(fr.sample_rate, 48_000);
        let peak_pc = fr.chroma.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).unwrap().0;
        assert_eq!(peak_pc, 9, "48kHz A4 must stay PC 9, chroma={:?}", fr.chroma);
        assert!((fr.bass_hz - 440.0).abs() / 440.0 < 0.03, "bass_hz={}", fr.bass_hz);
    }

    #[test]
    fn corrupt_and_untrusted_wav_bytes_fail_closed_without_panicking() {
        // 1. Bad RIFF/WAVE magic
        assert!(decode_wav_mono_f32(b"NOT_A_WAV_FILE").is_err());
        // 2. Chunk size 0xFFFF_FFFF (overflow guard on 32-bit targets)
        let mut huge_chunk = Vec::new();
        huge_chunk.extend_from_slice(b"RIFF");
        huge_chunk.extend_from_slice(&36u32.to_le_bytes());
        huge_chunk.extend_from_slice(b"WAVEfmt ");
        huge_chunk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(decode_wav_mono_f32(&huge_chunk).is_err());
        // 3. Zero channels in fmt chunk
        let mut zero_ch = encode_wav_i16(44_100, &[0.0, 0.25]);
        zero_ch[22] = 0;
        zero_ch[23] = 0;
        assert!(decode_wav_mono_f32(&zero_ch).is_err());
        // 4. Odd-sized unknown chunk at EOF without trailing pad byte
        let mut odd_eof = encode_wav_i16(44_100, &[0.0, 0.25]);
        odd_eof.extend_from_slice(b"JUNK");
        odd_eof.extend_from_slice(&3u32.to_le_bytes());
        odd_eof.extend_from_slice(&[1, 2, 3]);
        assert!(decode_wav_mono_f32(&odd_eof).is_ok());
        // 5. Unsupported 24-bit PCM
        let mut pcm24 = encode_wav_i16(44_100, &[0.0, 0.25]);
        pcm24[34] = 24;
        pcm24[35] = 0;
        assert!(decode_wav_mono_f32(&pcm24).is_err());
    }
}
"#;
    let lib_path = src_dir.join("lib.rs");
    std::fs::write(&lib_path, harness).unwrap();
    let bin_path = dir.join("emitted_audio_test");

    let rustc_out = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "--crate-name", "emitted_audio_test"])
        .arg(&lib_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("failed to invoke rustc");
    assert!(
        rustc_out.status.success(),
        "rustc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rustc_out.stdout),
        String::from_utf8_lossy(&rustc_out.stderr)
    );

    let run_out = Command::new(&bin_path).output().expect("failed to execute test binary");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run_out.status.success(),
        "emitted test binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

#[test]
fn negative_matrix_fft_pow2_and_ring_boundaries() {
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, fft_size: 48, hop_size: 16 end"#,
        "E-AUDIO-FFT-POW2",
        "fft_size < 64",
    );
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, fft_size: 1000, hop_size: 256 end"#,
        "E-AUDIO-FFT-POW2",
        "fft_size non-pow2",
    );
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, fft_size: 65536, hop_size: 256 end"#,
        "E-AUDIO-FFT-POW2",
        "fft_size > 32768",
    );
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, fft_size: 1024, hop_size: 0 end"#,
        "E-AUDIO-FFT-POW2",
        "stft hop_size == 0",
    );
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, fft_size: 1024, hop_size: 2048 end"#,
        "E-AUDIO-FFT-POW2",
        "stft hop_size > fft_size",
    );
    assert_err_code(
        r#"audio "a" do set :block_size, 300 end"#,
        "E-AUDIO-FFT-POW2",
        "block_size non-pow2",
    );
    assert_err_code(
        r#"audio "a" do set :block_size, 256; set :ring_capacity, 256 end"#,
        "E-AUDIO-FFT-POW2",
        "ring_capacity < 2 * block_size",
    );
    assert_err_code(
        r#"audio "a" do set :ring_capacity, 1000 end"#,
        "E-AUDIO-FFT-POW2",
        "ring_capacity non-pow2",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, hop_size: 0 end"#,
        "E-AUDIO-FFT-POW2",
        "cqt hop_size == 0",
    );
}

#[test]
fn negative_matrix_nyquist_and_cqt_bins() {
    assert_err_code(
        r#"audio "a" do set :sample_rate, 44100; input :m; cqt :c, from: :m, min_hz: 32.7, max_hz: 22050.0 end"#,
        "E-AUDIO-NYQUIST",
        "cqt max_hz == nyquist",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, min_hz: 0.0, max_hz: 4000.0 end"#,
        "E-AUDIO-NYQUIST",
        "cqt min_hz <= 0",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, min_hz: 500.0, max_hz: 400.0 end"#,
        "E-AUDIO-NYQUIST",
        "cqt min_hz >= max_hz",
    );
    assert_err_code(
        r#"audio "a" do set :sample_rate, 44100; input :m; stft :s, from: :m, low_band_hz: 70..22050 end"#,
        "E-AUDIO-NYQUIST",
        "stft low_band_hz >= nyquist",
    );
    assert_err_code(
        r#"audio "a" do input :m; stft :s, from: :m, low_band_hz: 300..100 end"#,
        "E-AUDIO-NYQUIST",
        "stft low_band_hz inverted",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, bins_per_octave: 10 end"#,
        "E-AUDIO-CQT-BINS",
        "bpo non-multiple of 12",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, bins_per_octave: 84 end"#,
        "E-AUDIO-CQT-BINS",
        "bpo > 72",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m, bins_per_octave: 72, min_hz: 20.0, max_hz: 20000.0 end"#,
        "E-AUDIO-CQT-BINS",
        "cqt total bins > 512",
    );
}

#[test]
fn negative_matrix_sources_duplicates_rates_channels_syntax_and_laws() {
    assert_err_code(r#"audio "a" do set :sample_rate, 4000 end"#, "E-AUDIO-SAMPLE-RATE", "sample_rate < 8000");
    assert_err_code(r#"audio "a" do set :sample_rate, 500000 end"#, "E-AUDIO-SAMPLE-RATE", "sample_rate > 384000");
    assert_err_code(r#"audio "a" do set :channels, 0 end"#, "E-AUDIO-CHANNELS", "channels == 0");
    assert_err_code(r#"audio "a" do set :channels, 9 end"#, "E-AUDIO-CHANNELS", "channels > 8");
    assert_err_code(r#"audio "a" do input :m, channels: 12 end"#, "E-AUDIO-CHANNELS", "port channels > 8");

    assert_err_code(r#"audio "a" do stft :s, from: :missing end"#, "E-AUDIO-SOURCE", "stft unknown from");
    assert_err_code(r#"audio "a" do output :o; stft :s, from: :o end"#, "E-AUDIO-SOURCE", "stft from output");
    assert_err_code(r#"audio "a" do cqt :c, from: :missing end"#, "E-AUDIO-SOURCE", "cqt unknown from");
    assert_err_code(r#"audio "a" do frame :f, from: :missing end"#, "E-AUDIO-SOURCE", "frame unknown from");
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m; frame :f, from: :c, stft: :missing end"#,
        "E-AUDIO-SOURCE",
        "frame unknown stft",
    );
    assert_err_code(
        r#"audio "a" do input :m; cqt :c, from: :m; frame :f, from: :c, threshold: 1.5 end"#,
        "E-AUDIO-SOURCE",
        "frame threshold > 1.0",
    );

    assert_err_code(r#"audio "a" do input :m; input :m end"#, "E-AUDIO-DUPLICATE", "duplicate source");
    assert_err_code(
        r#"audio "a" do input :m; stft :x, from: :m; cqt :x, from: :m end"#,
        "E-AUDIO-DUPLICATE",
        "duplicate stage across stft/cqt",
    );
    assert_err_code(
        r#"audio "a" do law :l do assert_silence_zero end; law :l do assert_silence_zero end end"#,
        "E-AUDIO-DUPLICATE",
        "duplicate law",
    );

    assert_err_code(r#"midi "wrong" do end"#, "E-AUDIO-SYNTAX", "wrong root");
    assert_err_code(r#"audio "a" do set :rust, :inline end"#, "E-AUDIO-SYNTAX", "set rust inline");
    assert_err_code(r#"audio "a" do unknown_directive :x end"#, "E-AUDIO-SYNTAX", "unknown directive");
    assert_err_code(r#"audio "a" do input :m; stft :s, from: :m, window: :kaiser end"#, "E-AUDIO-SYNTAX", "unknown window");

    assert_err_code(r#"audio "a" do law :empty do end end"#, "E-AUDIO-LAW", "empty law");
    assert_err_code(r#"audio "a" do law :bad do assert_bogus freq_hz: 440.0 end end"#, "E-AUDIO-LAW", "unknown law assertion");
    assert_err_code(r#"audio "a" do law :pc do assert_sine_pc freq_hz: 440.0, expected_pc: 12 end end"#, "E-AUDIO-LAW", "expected_pc > 11");
    assert_err_code(r#"audio "a" do law :mask do assert_triad_mask freqs_hz: [440.0], expected_mask: 0x1FFF end end"#, "E-AUDIO-LAW", "mask > 0x0FFF");
    assert_err_code(r#"audio "a" do law :nyq do assert_sine_pc freq_hz: 25000.0, expected_pc: 0 end end"#, "E-AUDIO-LAW", "law freq >= nyquist");
    assert_err_code(r#"audio "a" do law :empty_arr do assert_triad_mask freqs_hz: [], expected_mask: 0 end end"#, "E-AUDIO-LAW", "empty freqs_hz");
}

fn audio_stubs() -> Vec<r2r_core::StubCrate> {
    let cpal = r2r_core::StubCrate::new(
        "cpal",
        r#"
use std::error::Error;
use std::fmt;
use std::time::Duration;

pub type ChannelCount = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SampleRate(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SampleFormat {
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
}

pub trait SizedSample: Copy + Send + 'static {}
impl SizedSample for i8 {}
impl SizedSample for i16 {}
impl SizedSample for i32 {}
impl SizedSample for i64 {}
impl SizedSample for u8 {}
impl SizedSample for u16 {}
impl SizedSample for u32 {}
impl SizedSample for u64 {}
impl SizedSample for f32 {}
impl SizedSample for f64 {}

#[derive(Debug, Clone)]
pub struct SupportedStreamConfig {
    channels: ChannelCount,
    sample_rate: SampleRate,
    sample_format: SampleFormat,
}

impl SupportedStreamConfig {
    pub fn channels(&self) -> ChannelCount {
        self.channels
    }
    pub fn sample_rate(&self) -> SampleRate {
        self.sample_rate
    }
    pub fn sample_format(&self) -> SampleFormat {
        self.sample_format
    }
}

#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub channels: ChannelCount,
    pub sample_rate: SampleRate,
}

impl From<SupportedStreamConfig> for StreamConfig {
    fn from(cfg: SupportedStreamConfig) -> Self {
        Self {
            channels: cfg.channels,
            sample_rate: cfg.sample_rate,
        }
    }
}

pub struct InputCallbackInfo;
pub struct Stream;

#[derive(Debug)]
pub struct DevicesError;
impl fmt::Display for DevicesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("devices error")
    }
}
impl Error for DevicesError {}

#[derive(Debug)]
pub struct DeviceNameError;
impl fmt::Display for DeviceNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("device name error")
    }
}
impl Error for DeviceNameError {}

#[derive(Debug)]
pub struct DefaultStreamConfigError;
impl fmt::Display for DefaultStreamConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("default stream config error")
    }
}
impl Error for DefaultStreamConfigError {}

#[derive(Debug)]
pub struct BuildStreamError;
impl fmt::Display for BuildStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("build stream error")
    }
}
impl Error for BuildStreamError {}

#[derive(Debug)]
pub struct PlayStreamError;
impl fmt::Display for PlayStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("play stream error")
    }
}
impl Error for PlayStreamError {}

#[derive(Debug)]
pub struct PauseStreamError;
impl fmt::Display for PauseStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("pause stream error")
    }
}
impl Error for PauseStreamError {}

#[derive(Debug)]
pub struct StreamError;
impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stream error")
    }
}
impl Error for StreamError {}

pub struct Device;
pub struct Host;

pub fn default_host() -> Host {
    Host
}

pub mod traits {
    use super::*;

    pub trait HostTrait {
        type Devices: Iterator<Item = Self::Device>;
        type Device: DeviceTrait;
        fn devices(&self) -> Result<Self::Devices, DevicesError>;
        fn default_input_device(&self) -> Option<Self::Device>;
        fn default_output_device(&self) -> Option<Self::Device>;
        fn input_devices(&self) -> Result<Self::Devices, DevicesError>;
        fn output_devices(&self) -> Result<Self::Devices, DevicesError>;
    }

    pub trait DeviceTrait {
        type Stream: StreamTrait;
        fn name(&self) -> Result<String, DeviceNameError>;
        fn default_input_config(&self) -> Result<SupportedStreamConfig, DefaultStreamConfigError>;
        fn build_input_stream<T, D, E>(
            &self,
            config: &StreamConfig,
            data_callback: D,
            error_callback: E,
            timeout: Option<Duration>,
        ) -> Result<Self::Stream, BuildStreamError>
        where
            T: SizedSample,
            D: FnMut(&[T], &InputCallbackInfo) + Send + 'static,
            E: FnMut(StreamError) + Send + 'static;
    }

    pub trait StreamTrait {
        fn play(&self) -> Result<(), PlayStreamError>;
        fn pause(&self) -> Result<(), PauseStreamError>;
    }
}

impl traits::HostTrait for Host {
    type Devices = std::vec::IntoIter<Device>;
    type Device = Device;
    fn devices(&self) -> Result<Self::Devices, DevicesError> {
        Ok(Vec::new().into_iter())
    }
    fn default_input_device(&self) -> Option<Self::Device> {
        None
    }
    fn default_output_device(&self) -> Option<Self::Device> {
        None
    }
    fn input_devices(&self) -> Result<Self::Devices, DevicesError> {
        Ok(Vec::new().into_iter())
    }
    fn output_devices(&self) -> Result<Self::Devices, DevicesError> {
        Ok(Vec::new().into_iter())
    }
}

impl traits::DeviceTrait for Device {
    type Stream = Stream;
    fn name(&self) -> Result<String, DeviceNameError> {
        Ok(String::new())
    }
    fn default_input_config(&self) -> Result<SupportedStreamConfig, DefaultStreamConfigError> {
        Ok(SupportedStreamConfig {
            channels: 1,
            sample_rate: SampleRate(44_100),
            sample_format: SampleFormat::F32,
        })
    }
    fn build_input_stream<T, D, E>(
        &self,
        _config: &StreamConfig,
        _data_callback: D,
        _error_callback: E,
        _timeout: Option<Duration>,
    ) -> Result<Self::Stream, BuildStreamError>
    where
        T: SizedSample,
        D: FnMut(&[T], &InputCallbackInfo) + Send + 'static,
        E: FnMut(StreamError) + Send + 'static,
    {
        Ok(Stream)
    }
}

impl traits::StreamTrait for Stream {
    fn play(&self) -> Result<(), PlayStreamError> {
        Ok(())
    }
    fn pause(&self) -> Result<(), PauseStreamError> {
        Ok(())
    }
}
"#,
    );

    let ringbuf = r2r_core::StubCrate::new(
        "ringbuf",
        r#"
use std::marker::PhantomData;

pub mod traits {
    pub trait Split {
        type Prod;
        type Cons;
        fn split(self) -> (Self::Prod, Self::Cons);
    }

    pub trait Producer {
        type Item;
        fn try_push(&mut self, elem: Self::Item) -> Result<(), Self::Item>;
    }

    pub trait Consumer {
        type Item;
        fn try_pop(&mut self) -> Option<Self::Item>;
    }
}

pub struct HeapRb<T>(PhantomData<T>);
pub struct HeapProd<T>(PhantomData<T>);
pub struct HeapCons<T>(PhantomData<T>);

impl<T> HeapRb<T> {
    pub fn new(_capacity: usize) -> Self {
        Self(PhantomData)
    }
}

impl<T> traits::Split for HeapRb<T> {
    type Prod = HeapProd<T>;
    type Cons = HeapCons<T>;
    fn split(self) -> (Self::Prod, Self::Cons) {
        (HeapProd(PhantomData), HeapCons(PhantomData))
    }
}

impl<T> traits::Producer for HeapProd<T> {
    type Item = T;
    fn try_push(&mut self, _elem: T) -> Result<(), T> {
        Ok(())
    }
}

impl<T> traits::Consumer for HeapCons<T> {
    type Item = T;
    fn try_pop(&mut self) -> Option<T> {
        None
    }
}
"#,
    );

    let hound = r2r_core::StubCrate::new(
        "hound",
        r#"
use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::marker::PhantomData;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleFormat {
    Float,
    Int,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WavSpec {
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
    pub sample_format: SampleFormat,
}

#[derive(Debug)]
pub struct WavError;
impl fmt::Display for WavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hound wav error")
    }
}
impl Error for WavError {}

pub type Result<T> = std::result::Result<T, WavError>;

pub trait Sample: Copy {}
impl Sample for i8 {}
impl Sample for i16 {}
impl Sample for i32 {}
impl Sample for f32 {}

pub struct WavReader<R>(PhantomData<R>);

impl WavReader<BufReader<File>> {
    pub fn open<P: AsRef<Path>>(_filename: P) -> Result<Self> {
        Err(WavError)
    }
}

impl<R> WavReader<R> {
    pub fn spec(&self) -> WavSpec {
        WavSpec {
            channels: 1,
            sample_rate: 44_100,
            bits_per_sample: 16,
            sample_format: SampleFormat::Int,
        }
    }

    pub fn samples<S: Sample>(&mut self) -> WavSamples<'_, R, S> {
        WavSamples(PhantomData)
    }
}

pub struct WavSamples<'wr, R, S>(PhantomData<(&'wr mut R, S)>);

impl<'wr, R, S: Sample> Iterator for WavSamples<'wr, R, S> {
    type Item = Result<S>;
    fn next(&mut self) -> Option<Self::Item> {
        None
    }
}
"#,
    );

    vec![cpal, ringbuf, hound]
}

fn inline_audio_lib_stub(
    crate_name: &str,
    files: &std::collections::BTreeMap<String, String>,
) -> r2r_core::StubCrate {
    let mut lib_rs = String::from("#![forbid(unsafe_code)]\n");
    for (mod_name, rel) in [
        ("frame", "src/frame.rs"),
        ("wav", "src/wav.rs"),
        ("spectral", "src/spectral.rs"),
        ("runtime", "src/runtime.rs"),
    ] {
        lib_rs.push_str(&format!("pub mod {mod_name} {{\n{}\n}}\n", files[rel]));
    }
    r2r_core::StubCrate::new(crate_name, lib_rs).with_deps(["cpal", "ringbuf", "hound"])
}

#[test]
fn emitted_full_crate_composed_and_bin_compile_with_audio_stubs() {
    let ir = compile("guitar.rbst", FULL_SPEC).expect("compile ok");
    let files = emit_files(&ir);
    let stubs = audio_stubs();

    r2r_core::check_crate_with_stubs(
        "audio_full_lib",
        &files,
        "src/lib.rs",
        "lib",
        &stubs,
    )
    .expect("full emitted audio crate (including runtime.rs) must compile with -D warnings");

    r2r_core::run_tests_with_stubs(
        "audio_full_tests",
        &files,
        "src/lib.rs",
        &stubs,
    )
    .expect("full emitted audio crate law tests must pass under -D warnings");

    r2r_core::check_composed_module_with_stubs(
        "audio_composed",
        "dsp",
        &files,
        &stubs,
    )
    .expect("composed `pub mod dsp` (including runtime.rs) must compile with -D warnings");

    let mut bin_stubs = stubs;
    bin_stubs.push(inline_audio_lib_stub("guitar_analyzer", &files));
    r2r_core::check_crate_with_stubs(
        "audio_full_bin",
        &files,
        "src/main.rs",
        "bin",
        &bin_stubs,
    )
    .expect("emitted src/main.rs must compile as bin under -D warnings");
}

#[test]
fn emitted_offline_file_only_audio_spec_compiles_with_audio_stubs() {
    const OFFLINE_ONLY: &str = r#"
audio "offline_wav_only", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  file_input :take, path: "take.wav", format: :wav
  stft :env, from: :take, fft_size: 512, hop_size: 128, window: :hamming
  frame :out, from: :env, threshold: 0.2
end
"#;
    let ir = compile("offline.rbst", OFFLINE_ONLY).expect("compile ok");
    let files = emit_files(&ir);
    let stubs = audio_stubs();

    r2r_core::check_crate_with_stubs(
        "audio_offline_lib",
        &files,
        "src/lib.rs",
        "lib",
        &stubs,
    )
    .expect("offline-only audio crate must compile with -D warnings");

    r2r_core::check_composed_module_with_stubs(
        "audio_offline_composed",
        "dsp",
        &files,
        &stubs,
    )
    .expect("offline-only composed `pub mod dsp` must compile with -D warnings");

    let mut bin_stubs = stubs;
    bin_stubs.push(inline_audio_lib_stub("offline_wav_only", &files));
    r2r_core::check_crate_with_stubs(
        "audio_offline_bin",
        &files,
        "src/main.rs",
        "bin",
        &bin_stubs,
    )
    .expect("offline-only src/main.rs must compile as bin under -D warnings");
}

