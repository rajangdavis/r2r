use crate::emit::crate_ident;
use crate::ir::{AudioIr, SourceKind};
use std::fmt::Write as _;

/// Emit `src/runtime.rs` with lock-free `cpal` + `ringbuf` RT input and offline file driver.
pub fn emit_runtime_rs(ir: &AudioIr) -> String {
    let mut s = String::new();
    s.push_str(RUNTIME_IMPORTS);
    s.push_str("\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum SourceKind { CpalInput, CpalOutput, FileInput, FileOutput }\n\n");
    s.push_str("#[derive(Debug, Clone, Copy)]\npub struct SourceSpec {\n");
    s.push_str("    pub name: &'static str,\n    pub kind: SourceKind,\n    pub device_match: Option<&'static str>,\n    pub path: Option<&'static str>,\n    pub channels: u16,\n}\n\n");
    s.push_str("pub const SOURCE_TABLE: &[SourceSpec] = &[\n");
    for src in &ir.sources {
        let kind = match src.kind {
            SourceKind::CpalInput => "SourceKind::CpalInput",
            SourceKind::CpalOutput => "SourceKind::CpalOutput",
            SourceKind::FileInput => "SourceKind::FileInput",
            SourceKind::FileOutput => "SourceKind::FileOutput",
        };
        let dm = match &src.device_match {
            Some(m) => format!("Some({m:?})"),
            None => "None".to_string(),
        };
        let path = match &src.path {
            Some(p) => format!("Some({p:?})"),
            None => "None".to_string(),
        };
        let ch = src.channels.unwrap_or(ir.channels) as u16;
        let _ = writeln!(
            s,
            "    SourceSpec {{ name: {:?}, kind: {kind}, device_match: {dm}, path: {path}, channels: {ch} }},",
            src.name
        );
    }
    s.push_str("];\n");
    s.push_str(RUNTIME_BODY);
    s
}

/// Emit minimal `src/main.rs` CLI entrypoint (`--list-devices`, `--wav <path>`).
pub fn emit_main_rs(ir: &AudioIr) -> String {
    let crate_id = crate_ident(ir);
    format!(
        r#"#![forbid(unsafe_code)]

use std::path::Path;
use {crate_id}::runtime::{{analyze_audio_file, list_audio_devices}};

fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--list-devices") {{
        match list_audio_devices() {{
            Ok((inputs, outputs)) => {{
                println!("Audio Inputs:");
                for name in inputs {{
                    println!("  - {{name}}");
                }}
                println!("Audio Outputs:");
                for name in outputs {{
                    println!("  - {{name}}");
                }}
            }}
            Err(e) => {{
                eprintln!("error: {{e}}");
                std::process::exit(1);
            }}
        }}
        return;
    }}

    if let Some(pos) = args.iter().position(|a| a == "--wav") {{
        let Some(path) = args.get(pos + 1) else {{
            eprintln!("usage: --wav <path>");
            std::process::exit(2);
        }};
        match analyze_audio_file(Path::new(path)) {{
            Ok(frame) => {{
                println!(
                    "frame={{}} sr={{}} rms={{:.4}} onset={{:.4}} chug={{:.4}} bass_hz={{:.2}} mask=0x{{:04X}} active={{}}",
                    frame.frame_index,
                    frame.sample_rate,
                    frame.rms,
                    frame.onset_strength,
                    frame.low_chug_energy,
                    frame.bass_hz,
                    frame.pitch_class_mask,
                    frame.active_count
                );
            }}
            Err(e) => {{
                eprintln!("error: {{e}}");
                std::process::exit(1);
            }}
        }}
        return;
    }}

    println!("usage: --list-devices | --wav <path>");
}}
"#
    )
}

const RUNTIME_IMPORTS: &str = r#"use std::path::Path;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use ringbuf::traits::{Producer, Split};
use ringbuf::{HeapCons, HeapRb};
use super::frame::{AudioAnalysisFrame, RING_CAPACITY};
use super::spectral::AudioPipeline;
use super::wav::read_wav_mono_f32;
"#;

const RUNTIME_BODY: &str = r#"
/// Enumerate available `cpal` input and output device names.
pub fn list_audio_devices() -> Result<(Vec<String>, Vec<String>), String> {
    let host = cpal::default_host();
    let inputs = host
        .input_devices()
        .map_err(|e| format!("failed to enumerate input devices: {e}"))?
        .filter_map(|d| d.name().ok())
        .collect();
    let outputs = host
        .output_devices()
        .map_err(|e| format!("failed to enumerate output devices: {e}"))?
        .filter_map(|d| d.name().ok())
        .collect();
    Ok((inputs, outputs))
}

/// Live `cpal` capture handle paired with its lock-free SPSC consumer.
pub struct LiveInputHandle {
    pub stream: cpal::Stream,
    pub consumer: HeapCons<f32>,
    pub sample_rate: u32,
}

/// Start a lock-free `cpal` input stream pushing mono samples into a pre-allocated SPSC ring buffer.
/// The real-time audio callback performs zero heap allocations.
pub fn start_cpal_input(device_match: Option<&str>) -> Result<LiveInputHandle, String> {
    let host = cpal::default_host();
    let device = match device_match {
        Some(needle) => host
            .input_devices()
            .map_err(|e| format!("input enumeration error: {e}"))?
            .find(|d| d.name().map(|n| n.contains(needle)).unwrap_or(false))
            .ok_or_else(|| format!("no input device matching `{needle}`"))?,
        None => host
            .default_input_device()
            .ok_or_else(|| "no default audio input device available".to_string())?,
    };
    let config = device
        .default_input_config()
        .map_err(|e| format!("default input config error: {e}"))?;
    let channels = config.channels().max(1) as usize;
    let sample_rate = config.sample_rate().0;

    let rb = HeapRb::<f32>::new(RING_CAPACITY);
    let (mut prod, cons) = rb.split();
    let err_fn = |err| eprintln!("cpal input stream error: {err}");

    let stream = match config.sample_format() {
        cpal::SampleFormat::F32 => device.build_input_stream(
            &config.into(),
            move |data: &[f32], _: &cpal::InputCallbackInfo| {
                for frame in data.chunks(channels) {
                    let mut sum = 0.0f32;
                    for &s in frame {
                        sum += s;
                    }
                    let _ = prod.try_push(sum / (frame.len().max(1) as f32));
                }
            },
            err_fn,
            None,
        ),
        cpal::SampleFormat::I16 => device.build_input_stream(
            &config.into(),
            move |data: &[i16], _: &cpal::InputCallbackInfo| {
                for frame in data.chunks(channels) {
                    let mut sum = 0.0f32;
                    for &s in frame {
                        sum += (s as f32) / 32_768.0;
                    }
                    let _ = prod.try_push(sum / (frame.len().max(1) as f32));
                }
            },
            err_fn,
            None,
        ),
        other => return Err(format!("unsupported cpal sample format: {other:?}")),
    }
    .map_err(|e| format!("failed to build input stream: {e}"))?;

    stream.play().map_err(|e| format!("failed to start input stream: {e}"))?;
    Ok(LiveInputHandle {
        stream,
        consumer: cons,
        sample_rate,
    })
}

/// Decode an offline audio file (WAV via `hound` / zero-dep decoder) and run `AudioPipeline`.
pub fn analyze_audio_file(path: &Path) -> Result<AudioAnalysisFrame, String> {
    let (sample_rate, samples) = match hound::WavReader::open(path) {
        Ok(mut reader) => {
            let spec = reader.spec();
            let ch = spec.channels.max(1) as usize;
            let raw: Vec<f32> = match spec.sample_format {
                hound::SampleFormat::Float => reader
                    .samples::<f32>()
                    .filter_map(Result::ok)
                    .collect(),
                hound::SampleFormat::Int => {
                    let scale = (1i64 << (spec.bits_per_sample.saturating_sub(1).min(31))) as f32;
                    reader
                        .samples::<i32>()
                        .filter_map(Result::ok)
                        .map(|v| (v as f32) / scale)
                        .collect()
                }
            };
            let mono: Vec<f32> = raw
                .chunks(ch)
                .map(|f| f.iter().copied().sum::<f32>() / (f.len().max(1) as f32))
                .collect();
            (spec.sample_rate, mono)
        }
        Err(_) => read_wav_mono_f32(path)?,
    };
    let mut pipe = AudioPipeline::from_spec();
    pipe.set_sample_rate(sample_rate);
    Ok(pipe.process_block(&samples))
}
"#;
