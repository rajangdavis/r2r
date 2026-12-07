use crate::emit_runtime;
use crate::emit_spectral;
use crate::ir::{to_snake_ident, AudioIr};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit a complete, self-contained, `#![forbid(unsafe_code)]` Rust crate for `ir`.
pub fn files(ir: &AudioIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), emit_lib_rs());
    out.insert("src/frame.rs".to_string(), emit_frame_rs(ir));
    out.insert("src/wav.rs".to_string(), emit_wav_rs());
    out.insert("src/spectral.rs".to_string(), emit_spectral::emit_spectral_rs(ir));
    out.insert("src/runtime.rs".to_string(), emit_runtime::emit_runtime_rs(ir));
    out.insert("src/main.rs".to_string(), emit_runtime::emit_main_rs(ir));
    out
}

pub(crate) fn crate_ident(ir: &AudioIr) -> String {
    to_snake_ident(&ir.name)
}

fn emit_cargo_toml(ir: &AudioIr) -> String {
    let name = crate_ident(ir);
    format!(
        "[package]\nname = \"{name}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\ncpal = \"0.15\"\nringbuf = \"0.4\"\nhound = \"3.5\"\n",
        ir.version
    )
}

fn emit_lib_rs() -> String {
    String::from(
        "#![forbid(unsafe_code)]\n\npub mod frame;\npub mod runtime;\npub mod spectral;\npub mod wav;\n",
    )
}

fn emit_frame_rs(ir: &AudioIr) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "pub const SAMPLE_RATE: u32 = {};", ir.sample_rate as u32);
    let _ = writeln!(s, "pub const CHANNELS: u16 = {};", ir.channels as u16);
    let _ = writeln!(s, "pub const BLOCK_SIZE: usize = {};", ir.block_size as usize);
    let _ = writeln!(s, "pub const RING_CAPACITY: usize = {};\n", ir.ring_capacity as usize);
    s.push_str(FRAME_BODY);
    s
}

fn emit_wav_rs() -> String {
    String::from(WAV_BODY)
}

const FRAME_BODY: &str = r#"/// Fixed-capacity C-ABI audio sample block (zero heap allocation).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioBlock<const N: usize> {
    pub frame_index: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub len: u16,
    pub samples: [f32; N],
}

impl<const N: usize> AudioBlock<N> {
    pub const fn empty(frame_index: u64, sample_rate: u32, channels: u16) -> Self {
        Self {
            frame_index,
            sample_rate,
            channels,
            len: 0,
            samples: [0.0; N],
        }
    }

    pub fn from_slice(frame_index: u64, sample_rate: u32, channels: u16, src: &[f32]) -> Self {
        let mut blk = Self::empty(frame_index, sample_rate, channels);
        let count = src.len().min(N).min(u16::MAX as usize);
        blk.samples[..count].copy_from_slice(&src[..count]);
        blk.len = count as u16;
        blk
    }

    pub fn as_slice(&self) -> &[f32] {
        let count = (self.len as usize).min(N);
        &self.samples[..count]
    }

    pub fn rms(&self) -> f32 {
        let sl = self.as_slice();
        if sl.is_empty() {
            return 0.0;
        }
        let energy: f32 = sl.iter().map(|&x| x * x).sum();
        (energy / sl.len() as f32).sqrt()
    }
}

/// Zero-dependency, C-ABI harmonic + transient audio analysis frame.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AudioAnalysisFrame {
    pub frame_index: u64,
    pub sample_rate: u32,
    pub pitch_class_mask: u16,
    pub active_count: u16,
    pub rms: f32,
    pub onset_strength: f32,
    pub low_chug_energy: f32,
    pub bass_hz: f32,
    pub chroma: [f32; 12],
    pub dft_re: [f32; 6],
    pub dft_im: [f32; 6],
}

impl Default for AudioAnalysisFrame {
    fn default() -> Self {
        Self {
            frame_index: 0,
            sample_rate: SAMPLE_RATE,
            pitch_class_mask: 0,
            active_count: 0,
            rms: 0.0,
            onset_strength: 0.0,
            low_chug_energy: 0.0,
            bass_hz: 0.0,
            chroma: [0.0; 12],
            dft_re: [0.0; 6],
            dft_im: [0.0; 6],
        }
    }
}

impl AudioAnalysisFrame {
    /// Return the 6 harmonic magnitudes of the Z/12Z chroma DFT.
    pub fn dft_magnitudes(&self) -> [f32; 6] {
        let mut out = [0.0f32; 6];
        for i in 0..6 {
            out[i] = self.dft_re[i].hypot(self.dft_im[i]);
        }
        out
    }
}

/// Count shared active pitch classes between two 12-bit pitch-class masks.
pub fn bitmask_overlap(a: u16, b: u16) -> u32 {
    (a & b).count_ones()
}
"#;

const WAV_BODY: &str = r#"use std::f32::consts::TAU;
use std::path::Path;

/// Encode mono `f32` samples (`-1.0..=1.0`) into a RIFF PCM 16-bit WAV byte buffer.
pub fn encode_wav_i16(sample_rate: u32, samples: &[f32]) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36u32.saturating_add(data_bytes);
    let byte_rate = sample_rate.saturating_mul(2);
    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        let clamped = if s.is_finite() { s.clamp(-1.0, 1.0) } else { 0.0 };
        let q = (clamped * 32_767.0).round() as i16;
        out.extend_from_slice(&q.to_le_bytes());
    }
    out
}

/// Write mono `f32` samples as a 16-bit PCM WAV file.
pub fn write_wav_i16(path: &Path, sample_rate: u32, samples: &[f32]) -> Result<(), String> {
    let bytes = encode_wav_i16(sample_rate, samples);
    std::fs::write(path, bytes).map_err(|e| format!("failed to write WAV {}: {e}", path.display()))
}

/// Decode a RIFF WAVE byte buffer (PCM 16-bit or IEEE float 32-bit) into mono `f32` samples.
pub fn decode_wav_mono_f32(bytes: &[u8]) -> Result<(u32, Vec<f32>), String> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("invalid WAV header: expected RIFF/WAVE".to_string());
    }
    let mut pos = 12usize;
    let mut audio_format = 0u16;
    let mut channels = 0u16;
    let mut sample_rate = 0u32;
    let mut bits_per_sample = 0u16;
    let mut data_slice: Option<&[u8]> = None;

    while bytes.len().saturating_sub(pos) >= 8 {
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]]) as usize;
        pos += 8;
        let Some(end) = pos.checked_add(size) else {
            return Err("truncated WAV chunk".to_string());
        };
        if end > bytes.len() {
            return Err("truncated WAV chunk".to_string());
        }
        let chunk = &bytes[pos..end];
        if id == b"fmt " {
            if chunk.len() < 16 {
                return Err("WAV fmt chunk shorter than 16 bytes".to_string());
            }
            audio_format = u16::from_le_bytes([chunk[0], chunk[1]]);
            channels = u16::from_le_bytes([chunk[2], chunk[3]]);
            sample_rate = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            bits_per_sample = u16::from_le_bytes([chunk[14], chunk[15]]);
        } else if id == b"data" {
            data_slice = Some(chunk);
        }
        pos = end.saturating_add(size & 1);
    }

    if channels == 0 || sample_rate == 0 {
        return Err("missing or invalid WAV fmt chunk".to_string());
    }
    let data = data_slice.ok_or_else(|| "missing WAV data chunk".to_string())?;
    let ch = channels as usize;
    let mut mono = Vec::new();

    match (audio_format, bits_per_sample) {
        (1, 16) => {
            let frame_bytes = ch * 2;
            if frame_bytes == 0 {
                return Err("invalid WAV channel count".to_string());
            }
            mono.reserve(data.len() / frame_bytes);
            for frame in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0f32;
                for c in 0..ch {
                    let raw = i16::from_le_bytes([frame[c * 2], frame[c * 2 + 1]]);
                    sum += (raw as f32) / 32_768.0;
                }
                mono.push(sum / ch as f32);
            }
        }
        (3, 32) => {
            let frame_bytes = ch * 4;
            if frame_bytes == 0 {
                return Err("invalid WAV channel count".to_string());
            }
            mono.reserve(data.len() / frame_bytes);
            for frame in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0f32;
                for c in 0..ch {
                    let off = c * 4;
                    let v = f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
                    sum += if v.is_finite() { v } else { 0.0 };
                }
                mono.push(sum / ch as f32);
            }
        }
        _ => {
            return Err(format!(
                "unsupported WAV encoding format={audio_format} bits={bits_per_sample}"
            ));
        }
    }
    Ok((sample_rate, mono))
}

/// Read a WAV file from disk and decode it to mono `f32` samples.
pub fn read_wav_mono_f32(path: &Path) -> Result<(u32, Vec<f32>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read WAV {}: {e}", path.display()))?;
    decode_wav_mono_f32(&bytes)
}

/// Synthesize a deterministic sine wave.
pub fn synth_sine(sample_rate: u32, freq_hz: f32, num_samples: usize, amplitude: f32) -> Vec<f32> {
    let sr = sample_rate.max(1) as f32;
    (0..num_samples)
        .map(|n| amplitude * (TAU * freq_hz * (n as f32) / sr).sin())
        .collect()
}

/// Synthesize a deterministic multi-tone chord normalized by voice count.
pub fn synth_chord(sample_rate: u32, freqs_hz: &[f32], num_samples: usize, amplitude: f32) -> Vec<f32> {
    if freqs_hz.is_empty() {
        return vec![0.0; num_samples];
    }
    let sr = sample_rate.max(1) as f32;
    let scale = amplitude / (freqs_hz.len() as f32);
    (0..num_samples)
        .map(|n| {
            let t = (n as f32) / sr;
            let mut acc = 0.0f32;
            for &f in freqs_hz {
                acc += (TAU * f * t).sin();
            }
            acc * scale
        })
        .collect()
}

/// Synthesize silence followed by a deterministic percussive tone burst.
pub fn synth_burst(
    sample_rate: u32,
    freq_hz: f32,
    silence_samples: usize,
    burst_samples: usize,
    amplitude: f32,
) -> Vec<f32> {
    let mut out = vec![0.0f32; silence_samples + burst_samples];
    let sr = sample_rate.max(1) as f32;
    for n in 0..burst_samples {
        let env = 1.0 - (n as f32 / (burst_samples.max(1) as f32)) * 0.35;
        out[silence_samples + n] = amplitude * env * (TAU * freq_hz * (n as f32) / sr).sin();
    }
    out
}
"#;
