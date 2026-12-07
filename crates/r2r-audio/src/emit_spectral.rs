use crate::ir::{to_snake_ident, AudioIr, LawKind, WindowKind};
use std::fmt::Write as _;

/// Emit zero-dep, `#![forbid(unsafe_code)]` `src/spectral.rs` (FFT, STFT, CQT, pipeline, laws).
pub fn emit_spectral_rs(ir: &AudioIr) -> String {
    let mut s = String::from(SPECTRAL_BODY);
    emit_pipeline_defaults(&mut s, ir);
    if !ir.laws.is_empty() {
        emit_law_tests(&mut s, ir);
    }
    s
}

fn emit_pipeline_defaults(s: &mut String, ir: &AudioIr) {
    let primary_frame = ir.frames.first();
    let threshold = primary_frame.map(|f| f.threshold as f32).unwrap_or(0.15);

    let primary_stft = primary_frame
        .and_then(|f| f.stft.as_deref())
        .and_then(|name| ir.stfts.iter().find(|st| st.name == name))
        .or_else(|| {
            primary_frame
                .and_then(|f| ir.stfts.iter().find(|st| st.name == f.from))
        })
        .or_else(|| ir.stfts.first());

    let primary_cqt = primary_frame
        .and_then(|f| ir.cqts.iter().find(|c| c.name == f.from))
        .or_else(|| ir.cqts.first());

    let (fft_size, stft_hop, win_expr, lo_hz, hi_hz, hpss) = match primary_stft {
        Some(st) => (
            st.fft_size as usize,
            st.hop_size as usize,
            st.window.rust_expr(),
            st.low_band_hz.0 as f32,
            st.low_band_hz.1 as f32,
            st.hpss,
        ),
        None => (1024usize, 256usize, WindowKind::Hann.rust_expr(), 70.0f32, 250.0f32, false),
    };

    let (bpo, min_hz, max_hz, cqt_hop) = match primary_cqt {
        Some(c) => (c.bins_per_octave as usize, c.min_hz as f32, c.max_hz as f32, c.hop_size as usize),
        None => (36usize, 32.703_197f32, ((ir.sample_rate as f32) * 0.45).min(4186.009f32), 512usize),
    };

    let _ = writeln!(
        s,
        "\nimpl AudioPipeline {{\n    /// Construct the default pipeline configured by the audio specification.\n    pub fn from_spec() -> Self {{\n        let stft = StftAnalyzer::new(SAMPLE_RATE, {fft_size}, {stft_hop}, {win_expr}, ({lo_hz:.6}, {hi_hz:.6}), {hpss});\n        let cqt = CqtAnalyzer::new(SAMPLE_RATE, {bpo}, {min_hz:.6}, {max_hz:.6}, {cqt_hop});\n        Self::new(SAMPLE_RATE, Some(stft), Some(cqt), {threshold:.6})\n    }}\n}}"
    );
}

fn emit_law_tests(s: &mut String, ir: &AudioIr) {
    s.push_str("\n#[cfg(test)]\nmod law_tests {\n    use super::*;\n");
    for law in &ir.laws {
        let fn_name = format!("law_{}", to_snake_ident(&law.name));
        let _ = writeln!(s, "\n    #[test]\n    fn {fn_name}() {{");
        for a in &law.assertions {
            match &a.kind {
                LawKind::AssertSinePc { freq_hz, expected_pc } => {
                    let _ = writeln!(s, "        {{");
                    let _ = writeln!(s, "            let mut pipe = AudioPipeline::from_spec();");
                    let _ = writeln!(s, "            let sig = super::super::wav::synth_sine(SAMPLE_RATE, {:.6}f32, 8192, 0.8);", freq_hz);
                    let _ = writeln!(s, "            let fr = pipe.process_block(&sig);");
                    let _ = writeln!(s, "            let expected_pc = {}usize;", expected_pc);
                    let _ = writeln!(s, "            let peak_pc = fr.chroma.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).map(|(i, _)| i).unwrap_or(0);");
                    let _ = writeln!(s, "            assert_eq!(peak_pc, expected_pc, \"expected peak pc {{expected_pc}}, got {{peak_pc}} (chroma={{:?}})\", fr.chroma);");
                    let _ = writeln!(s, "            assert_ne!(fr.pitch_class_mask & (1u16 << expected_pc), 0, \"pc bit {{expected_pc}} not set in mask 0x{{:04X}}\", fr.pitch_class_mask);");
                    let _ = writeln!(s, "        }}");
                }
                LawKind::AssertTriadMask { freqs_hz, expected_mask } => {
                    let freqs_lit: Vec<String> = freqs_hz.iter().map(|f| format!("{f:.6}f32")).collect();
                    let _ = writeln!(s, "        {{");
                    let _ = writeln!(s, "            let mut pipe = AudioPipeline::from_spec();");
                    let _ = writeln!(s, "            let sig = super::super::wav::synth_chord(SAMPLE_RATE, &[{}], 8192, 0.8);", freqs_lit.join(", "));
                    let _ = writeln!(s, "            let fr = pipe.process_block(&sig);");
                    let _ = writeln!(s, "            assert_eq!(fr.pitch_class_mask, 0x{:04X}u16, \"expected mask 0x{:04X}, got 0x{{:04X}} (chroma={{:?}})\", fr.pitch_class_mask, fr.chroma);", expected_mask, expected_mask);
                    let _ = writeln!(s, "        }}");
                }
                LawKind::AssertSilenceZero => {
                    let _ = writeln!(s, "        {{");
                    let _ = writeln!(s, "            let mut pipe = AudioPipeline::from_spec();");
                    let _ = writeln!(s, "            let fr = pipe.process_block(&vec![0.0f32; 4096]);");
                    let _ = writeln!(s, "            assert_eq!(fr.rms, 0.0);");
                    let _ = writeln!(s, "            assert_eq!(fr.pitch_class_mask, 0);");
                    let _ = writeln!(s, "            assert_eq!(fr.active_count, 0);");
                    let _ = writeln!(s, "        }}");
                }
                LawKind::AssertChugOnset { freq_hz, min_onset } => {
                    let _ = writeln!(s, "        {{");
                    let _ = writeln!(s, "            let mut pipe = AudioPipeline::from_spec();");
                    let _ = writeln!(s, "            let quiet = pipe.process_block(&vec![0.0f32; 2048]);");
                    let _ = writeln!(s, "            let burst = super::super::wav::synth_burst(SAMPLE_RATE, {:.6}f32, 0, 2048, 0.85);", freq_hz);
                    let _ = writeln!(s, "            let hit = pipe.process_block(&burst);");
                    let _ = writeln!(s, "            assert!(hit.onset_strength >= {:.6}f32, \"onset {{}} < {:.6}\", hit.onset_strength);", min_onset, min_onset);
                    let _ = writeln!(s, "            assert!(hit.onset_strength > quiet.onset_strength);");
                    let _ = writeln!(s, "            assert!(hit.low_chug_energy > quiet.low_chug_energy);");
                    let _ = writeln!(s, "        }}");
                }
                LawKind::AssertWavRoundtrip { freq_hz } => {
                    let expected_pc = ((69.0 + 12.0 * (freq_hz / 440.0).log2()).round() as i32).rem_euclid(12) as usize;
                    let _ = writeln!(s, "        {{");
                    let _ = writeln!(s, "            let sig = super::super::wav::synth_sine(SAMPLE_RATE, {:.6}f32, 8192, 0.8);", freq_hz);
                    let _ = writeln!(s, "            let bytes = super::super::wav::encode_wav_i16(SAMPLE_RATE, &sig);");
                    let _ = writeln!(s, "            let (sr, decoded) = super::super::wav::decode_wav_mono_f32(&bytes).expect(\"wav roundtrip decode\");");
                    let _ = writeln!(s, "            assert_eq!(sr, SAMPLE_RATE);");
                    let _ = writeln!(s, "            let mut pipe = AudioPipeline::from_spec();");
                    let _ = writeln!(s, "            let fr = pipe.process_block(&decoded);");
                    let _ = writeln!(s, "            let peak_pc = fr.chroma.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).map(|(i, _)| i).unwrap_or(0);");
                    let _ = writeln!(s, "            assert_eq!(peak_pc, {expected_pc}usize, \"wav roundtrip peak pc mismatch: chroma={{:?}}\", fr.chroma);");
                    let _ = writeln!(s, "        }}");
                }
            }
        }
        s.push_str("    }\n");
    }
    s.push_str("}\n");
}

const SPECTRAL_BODY: &str = r#"use std::f32::consts::TAU;
use std::path::Path;
use super::frame::{AudioAnalysisFrame, SAMPLE_RATE};
use super::wav::read_wav_mono_f32;

/// Window function applied to STFT frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    Hann,
    Hamming,
    Blackman,
}

/// Generate a deterministic window vector of length `len`.
pub fn make_window(kind: WindowKind, len: usize) -> Vec<f32> {
    if len == 0 {
        return Vec::new();
    }
    if len == 1 {
        return vec![1.0];
    }
    let denom = (len - 1) as f32;
    (0..len)
        .map(|i| {
            let x = TAU * (i as f32) / denom;
            match kind {
                WindowKind::Hann => 0.5 - 0.5 * x.cos(),
                WindowKind::Hamming => 0.54 - 0.46 * x.cos(),
                WindowKind::Blackman => 0.42 - 0.5 * x.cos() + 0.08 * (2.0 * x).cos(),
            }
        })
        .collect()
}

/// In-place pure-Rust radix-2 Cooley-Tukey FFT (`re.len() == im.len()`, power of 2).
pub fn fft_radix2(re: &mut [f32], im: &mut [f32]) {
    let n = re.len();
    if n <= 1 || n != im.len() || !n.is_power_of_two() {
        return;
    }
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let half = len >> 1;
        let ang = -TAU / (len as f32);
        let wlen_re = ang.cos();
        let wlen_im = ang.sin();
        let mut i = 0usize;
        while i < n {
            let mut w_re = 1.0f32;
            let mut w_im = 0.0f32;
            for k in 0..half {
                let u_re = re[i + k];
                let u_im = im[i + k];
                let v_re = re[i + k + half] * w_re - im[i + k + half] * w_im;
                let v_im = re[i + k + half] * w_im + im[i + k + half] * w_re;
                re[i + k] = u_re + v_re;
                im[i + k] = u_im + v_im;
                re[i + k + half] = u_re - v_re;
                im[i + k + half] = u_im - v_im;
                let next_re = w_re * wlen_re - w_im * wlen_im;
                let next_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_re;
                w_im = next_im;
            }
            i += len;
        }
        len <<= 1;
    }
}

/// Output metrics of one STFT analysis frame.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct StftResult {
    pub rms: f32,
    pub onset_strength: f32,
    pub low_chug_energy: f32,
}

/// Short-Time Fourier Transform transient and low-band energy analyzer.
#[derive(Debug, Clone)]
pub struct StftAnalyzer {
    pub sample_rate: u32,
    pub fft_size: usize,
    pub hop_size: usize,
    pub low_band_hz: (f32, f32),
    pub hpss: bool,
    window: Vec<f32>,
    re: Vec<f32>,
    im: Vec<f32>,
    prev_mag: Vec<f32>,
}

impl StftAnalyzer {
    pub fn new(
        sample_rate: u32,
        fft_size: usize,
        hop_size: usize,
        window_kind: WindowKind,
        low_band_hz: (f32, f32),
        hpss: bool,
    ) -> Self {
        let n = fft_size.next_power_of_two().max(64);
        let half = n / 2 + 1;
        Self {
            sample_rate: sample_rate.max(1),
            fft_size: n,
            hop_size: hop_size.clamp(1, n),
            low_band_hz,
            hpss,
            window: make_window(window_kind, n),
            re: vec![0.0; n],
            im: vec![0.0; n],
            prev_mag: vec![0.0; half],
        }
    }

    pub fn analyze_frame(&mut self, samples: &[f32]) -> StftResult {
        if samples.is_empty() {
            return StftResult::default();
        }
        let energy: f32 = samples.iter().map(|&x| if x.is_finite() { x * x } else { 0.0 }).sum();
        let rms = (energy / samples.len() as f32).sqrt();
        let slice = if samples.len() > self.fft_size {
            &samples[samples.len() - self.fft_size..]
        } else {
            samples
        };
        self.re.fill(0.0);
        self.im.fill(0.0);
        for (i, &x) in slice.iter().enumerate() {
            let clean = if x.is_finite() { x } else { 0.0 };
            self.re[i] = clean * self.window[i];
        }
        fft_radix2(&mut self.re, &mut self.im);

        let half = self.fft_size / 2;
        let norm = 2.0 / (self.fft_size as f32);
        let hz_per_bin = (self.sample_rate as f32) / (self.fft_size as f32);
        let mut flux = 0.0f32;
        let mut low_sq = 0.0f32;

        for k in 0..=half {
            let mag = self.re[k].hypot(self.im[k]) * norm;
            let prev = self.prev_mag[k];
            if k >= 1 {
                let diff = mag - prev;
                if diff > 0.0 {
                    flux += diff;
                }
            }
            let freq = (k as f32) * hz_per_bin;
            if freq >= self.low_band_hz.0 && freq <= self.low_band_hz.1 {
                low_sq += mag * mag;
            }
            self.prev_mag[k] = if self.hpss { prev * 0.5 + mag * 0.5 } else { mag };
        }

        StftResult {
            rms,
            onset_strength: flux,
            low_chug_energy: low_sq.sqrt(),
        }
    }
}

/// Output metrics of one Constant-Q Transform harmonic analysis frame.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CqtResult {
    pub pitch_class_mask: u16,
    pub active_count: u16,
    pub bass_hz: f32,
    pub chroma: [f32; 12],
    pub dft_re: [f32; 6],
    pub dft_im: [f32; 6],
}

fn goertzel_complex(samples: &[f32], omega: f64) -> (f64, f64) {
    let cos_w = omega.cos();
    let sin_w = omega.sin();
    let coeff = 2.0 * cos_w;
    let mut s1 = 0.0f64;
    let mut s2 = 0.0f64;
    for &x in samples {
        let v = if x.is_finite() { x as f64 } else { 0.0 };
        let s0 = v + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    (s1 * cos_w - s2, s1 * sin_w)
}

fn hann_goertzel_mag(samples: &[f32], omega: f64) -> f32 {
    let n = samples.len();
    if n < 4 {
        return 0.0;
    }
    let delta = std::f64::consts::TAU / (n as f64);
    let (r0, i0) = goertzel_complex(samples, omega);
    let (rm, im) = goertzel_complex(samples, omega - delta);
    let (rp, ip) = goertzel_complex(samples, omega + delta);
    let re = 0.5 * r0 - 0.25 * (rm + rp);
    let im_v = 0.5 * i0 - 0.25 * (im + ip);
    ((re * re + im_v * im_v).sqrt() / (0.5 * n as f64)) as f32
}

/// Pure-Rust Constant-Q filterbank folding bins to 12-bin chroma and 6-harmonic Z/12Z DFT.
#[derive(Debug, Clone)]
pub struct CqtAnalyzer {
    pub sample_rate: u32,
    pub bins_per_octave: usize,
    pub hop_size: usize,
    q: f64,
    freqs: Vec<f32>,
    pitch_classes: Vec<usize>,
}

impl CqtAnalyzer {
    pub fn new(
        sample_rate: u32,
        bins_per_octave: usize,
        min_hz: f32,
        max_hz: f32,
        hop_size: usize,
    ) -> Self {
        let bpo = bins_per_octave.max(12);
        let q = 1.0 / (2.0f64.powf(1.0 / (bpo as f64)) - 1.0);
        let mut freqs = Vec::new();
        let mut pitch_classes = Vec::new();
        if min_hz.is_finite() && max_hz.is_finite() && min_hz > 0.0 && max_hz > min_hz {
            let total = (((bpo as f64) * ((max_hz as f64) / (min_hz as f64)).log2()).floor() as usize) + 1;
            let count = total.min(512);
            for k in 0..count {
                let f = (min_hz as f64) * 2.0f64.powf((k as f64) / (bpo as f64));
                let midi = 69.0 + 12.0 * (f / 440.0).log2();
                let pc = (midi.round() as i32).rem_euclid(12) as usize;
                freqs.push(f as f32);
                pitch_classes.push(pc);
            }
        }
        Self {
            sample_rate: sample_rate.max(1),
            bins_per_octave: bpo,
            hop_size: hop_size.max(1),
            q,
            freqs,
            pitch_classes,
        }
    }

    pub fn analyze(&self, samples: &[f32], threshold: f32) -> CqtResult {
        if samples.len() < 4 || self.freqs.is_empty() {
            return CqtResult::default();
        }
        let sr = self.sample_rate as f64;
        let mut mags = vec![0.0f32; self.freqs.len()];
        let mut chroma_sq = [0.0f32; 12];
        let mut max_bin = 0.0f32;

        for (idx, &f_hz) in self.freqs.iter().enumerate() {
            let ideal_len = (self.q * sr / (f_hz as f64)).round() as usize;
            let win_len = ideal_len.min(samples.len()).max(samples.len().min(64));
            let slice = &samples[samples.len() - win_len..];
            let omega = std::f64::consts::TAU * (f_hz as f64) / sr;
            let m = hann_goertzel_mag(slice, omega);
            mags[idx] = m;
            if m > max_bin {
                max_bin = m;
            }
            chroma_sq[self.pitch_classes[idx]] += m * m;
        }

        let mut chroma = [0.0f32; 12];
        let mut max_chroma = 0.0f32;
        for pc in 0..12 {
            chroma[pc] = chroma_sq[pc].sqrt();
            if chroma[pc] > max_chroma {
                max_chroma = chroma[pc];
            }
        }
        if max_chroma <= 1e-6 || max_bin <= 1e-6 {
            return CqtResult::default();
        }

        let mut mask = 0u16;
        let mut active = 0u16;
        for pc in 0..12 {
            chroma[pc] /= max_chroma;
            if chroma[pc] >= threshold {
                mask |= 1u16 << pc;
                active += 1;
            }
        }

        let bass_gate = max_bin * 0.25;
        let mut bass_hz = 0.0f32;
        for k in 0..mags.len() {
            let left_ok = k == 0 || mags[k] >= mags[k - 1];
            let right_ok = k + 1 == mags.len() || mags[k] >= mags[k + 1];
            if mags[k] >= bass_gate && left_ok && right_ok {
                bass_hz = self.freqs[k];
                break;
            }
        }
        if bass_hz == 0.0 {
            if let Some((best_k, _)) = mags.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)) {
                bass_hz = self.freqs[best_k];
            }
        }

        let mut dft_re = [0.0f32; 6];
        let mut dft_im = [0.0f32; 6];
        for h in 0..6 {
            let k = (h + 1) as f32;
            let mut re = 0.0f32;
            let mut im = 0.0f32;
            for (pc, &w) in chroma.iter().enumerate() {
                let angle = TAU * k * (pc as f32) / 12.0;
                re += w * angle.cos();
                im -= w * angle.sin();
            }
            dft_re[h] = re;
            dft_im[h] = im;
        }

        CqtResult {
            pitch_class_mask: mask,
            active_count: active,
            bass_hz,
            chroma,
            dft_re,
            dft_im,
        }
    }
}

/// Combined STFT + CQT pipeline emitting `AudioAnalysisFrame` snapshots.
#[derive(Debug, Clone)]
pub struct AudioPipeline {
    pub sample_rate: u32,
    pub threshold: f32,
    frame_index: u64,
    stft: Option<StftAnalyzer>,
    cqt: Option<CqtAnalyzer>,
}

impl AudioPipeline {
    pub fn new(
        sample_rate: u32,
        stft: Option<StftAnalyzer>,
        cqt: Option<CqtAnalyzer>,
        threshold: f32,
    ) -> Self {
        Self {
            sample_rate: sample_rate.max(1),
            threshold,
            frame_index: 0,
            stft,
            cqt,
        }
    }

    pub fn process_block(&mut self, samples: &[f32]) -> AudioAnalysisFrame {
        let idx = self.frame_index;
        self.frame_index = self.frame_index.saturating_add(1);
        let mut frame = AudioAnalysisFrame {
            frame_index: idx,
            sample_rate: self.sample_rate,
            ..AudioAnalysisFrame::default()
        };
        if samples.is_empty() {
            return frame;
        }
        if let Some(st) = &mut self.stft {
            let r = st.analyze_frame(samples);
            frame.rms = r.rms;
            frame.onset_strength = r.onset_strength;
            frame.low_chug_energy = r.low_chug_energy;
        } else {
            let energy: f32 = samples.iter().map(|&x| if x.is_finite() { x * x } else { 0.0 }).sum();
            frame.rms = (energy / samples.len() as f32).sqrt();
        }
        if let Some(cqt) = &self.cqt {
            let c = cqt.analyze(samples, self.threshold);
            frame.pitch_class_mask = c.pitch_class_mask;
            frame.active_count = c.active_count;
            frame.bass_hz = c.bass_hz;
            frame.chroma = c.chroma;
            frame.dft_re = c.dft_re;
            frame.dft_im = c.dft_im;
        }
        frame
    }

    /// Propagate a new sample rate across the pipeline and its STFT/CQT stages.
    pub fn set_sample_rate(&mut self, sample_rate: u32) {
        let sr = sample_rate.max(1);
        self.sample_rate = sr;
        if let Some(st) = &mut self.stft {
            st.sample_rate = sr;
        }
        if let Some(cqt) = &mut self.cqt {
            cqt.sample_rate = sr;
        }
    }

    pub fn analyze_wav_file(&mut self, path: &Path) -> Result<AudioAnalysisFrame, String> {
        let (sr, samples) = read_wav_mono_f32(path)?;
        self.set_sample_rate(sr);
        if samples.is_empty() {
            return Ok(self.process_block(&[]));
        }
        Ok(self.process_block(&samples))
    }
}
"#;
