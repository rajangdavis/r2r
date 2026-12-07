use crate::ir::{to_pascal_ident, to_snake_ident, DspIr, ParamCurve, ParamKind, PluginFormat, UiMode};
use std::fmt::Write as _;

/// Emit src/fundsp_bridge.rs: no_std-compatible fundsp::audiounit::AudioUnit adapter.
pub fn emit_fundsp_bridge_rs(_ir: &DspIr) -> String {
    String::from(r#"use super::frame::{ParamBlock, SAMPLE_RATE};
use super::graph::{DspEngine, IN_CH, OUT_CH};
use fundsp::audiounit::AudioUnit;
use fundsp::buffer::{BufferMut, BufferRef};
use fundsp::signal::SignalFrame;

/// Zero-allocation fundsp::audiounit::AudioUnit wrapper around DspEngine.
#[derive(Debug, Clone)]
pub struct FundspDspUnit {
    pub engine: DspEngine,
    pub params: ParamBlock,
}

impl FundspDspUnit {
    pub fn new(sample_rate: f64) -> Self {
        Self { engine: DspEngine::new(sample_rate as f32), params: ParamBlock::default() }
    }
}

impl Default for FundspDspUnit {
    fn default() -> Self {
        Self::new(SAMPLE_RATE as f64)
    }
}

impl AudioUnit for FundspDspUnit {
    fn reset(&mut self) { self.engine.reset(); }
    fn set_sample_rate(&mut self, sample_rate: f64) { self.engine.set_sample_rate(sample_rate as f32); }
    fn tick(&mut self, input: &[f32], output: &mut [f32]) {
        let mut frame = [0.0_f32; IN_CH];
        for ch in 0..IN_CH { frame[ch] = input.get(ch).copied().unwrap_or(0.0); }
        let y = self.engine.process_sample(frame, &self.params);
        for ch in 0..OUT_CH { if let Some(slot) = output.get_mut(ch) { *slot = y[ch]; } }
    }
    fn process(&mut self, size: usize, input: &BufferRef, output: &mut BufferMut) {
        for i in 0..size {
            let mut frame = [0.0_f32; IN_CH];
            for ch in 0..IN_CH { frame[ch] = input.at_f32(ch, i); }
            let y = self.engine.process_sample(frame, &self.params);
            for ch in 0..OUT_CH { output.set_f32(ch, i, y[ch]); }
        }
    }
    fn inputs(&self) -> usize { IN_CH }
    fn outputs(&self) -> usize { OUT_CH }
    fn route(&mut self, _input: &SignalFrame, _frequency: f64) -> SignalFrame {
        SignalFrame::new(OUT_CH)
    }
    fn get_id(&self) -> u64 { 0x7232_7264_7370_0001 }
    fn footprint(&self) -> usize { core::mem::size_of::<Self>() }
}
"#)
}

/// Emit src/standalone.rs: lock-free cpal + ringbuf real-time driver.
pub fn emit_standalone_rs(ir: &DspIr) -> String {
    let mut s = String::new();
    s.push_str("use super::frame::{ParamBlock, BLOCK_SIZE, PARAM_COUNT};\n");
    s.push_str("use super::graph::{DspEngine, IN_CH, OUT_CH};\n");
    s.push_str("use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};\n");
    s.push_str("use ringbuf::traits::{Consumer, Producer, Split};\n");
    s.push_str("use ringbuf::HeapRb;\n");
    s.push_str("use std::sync::atomic::{AtomicU32, Ordering};\n");
    s.push_str("use std::sync::Arc;\n\n");
    s.push_str("/// Lock-free atomic parameter bank for RT audio callback handoff.\n");
    s.push_str("pub struct AtomicParams { slots: [AtomicU32; PARAM_COUNT] }\n\n");
    s.push_str("impl AtomicParams {\n");
    s.push_str("    pub fn from_block(b: &ParamBlock) -> Self {\n");
    s.push_str("        let slots = core::array::from_fn(|i| AtomicU32::new(b.get_by_index(i).to_bits()));\n");
    s.push_str("        Self { slots }\n    }\n");
    s.push_str("    pub fn store(&self, b: &ParamBlock) {\n");
    s.push_str("        for (i, slot) in self.slots.iter().enumerate() { slot.store(b.get_by_index(i).to_bits(), Ordering::Relaxed); }\n");
    s.push_str("    }\n");
    s.push_str("    pub fn load(&self) -> ParamBlock {\n");
    s.push_str("        let mut b = ParamBlock::default();\n");
    s.push_str("        for (i, slot) in self.slots.iter().enumerate() { b.set_by_index(i, f32::from_bits(slot.load(Ordering::Relaxed))); }\n");
    s.push_str("        b.clamped()\n    }\n}\n\n");
    s.push_str("pub fn list_devices() -> Vec<String> {\n");
    s.push_str("    let host = cpal::default_host();\n    let mut names = Vec::new();\n");
    s.push_str("    if let Ok(devs) = host.output_devices() {\n");
    s.push_str("        for d in devs { if let Ok(n) = d.name() { names.push(n); } }\n    }\n");
    s.push_str("    names\n}\n\n");
    let _ = writeln!(s, "/// Start a lock-free cpal output stream backed by ringbuf for {:?}.", ir.name);
    s.push_str("pub fn start_standalone(shared: Arc<AtomicParams>) -> Result<cpal::Stream, String> {\n");
    s.push_str("    let host = cpal::default_host();\n");
    s.push_str("    let device = host.default_output_device().ok_or_else(|| \"no default output device\".to_string())?;\n");
    s.push_str("    let config = device.default_output_config().map_err(|e| e.to_string())?;\n");
    s.push_str("    let sr = config.sample_rate().0 as f32;\n");
    s.push_str("    let ch_count = (config.channels() as usize).max(1);\n");
    s.push_str("    let rb = HeapRb::<f32>::new(BLOCK_SIZE * OUT_CH * 16);\n");
    s.push_str("    let (mut prod, mut cons) = rb.split();\n");
    s.push_str("    let mut engine = DspEngine::new(sr);\n");
    s.push_str("    let stream = device.build_output_stream(\n");
    s.push_str("        &config.into(),\n");
    s.push_str("        move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {\n");
    s.push_str("            let params = shared.load();\n");
    s.push_str("            for frame in data.chunks_mut(ch_count) {\n");
    s.push_str("                let mut inp = [0.0_f32; IN_CH];\n");
    s.push_str("                for c in 0..IN_CH { inp[c] = cons.try_pop().unwrap_or(0.0); }\n");
    s.push_str("                let y = engine.process_sample(inp, &params);\n");
    s.push_str("                for (c, sample) in frame.iter_mut().enumerate() { *sample = y[c % OUT_CH]; }\n");
    s.push_str("            }\n        },\n");
    s.push_str("        |err| eprintln!(\"cpal stream error: {err}\"),\n");
    s.push_str("        None,\n    ).map_err(|e| e.to_string())?;\n");
    s.push_str("    let _ = prod.try_push(0.0);\n");
    s.push_str("    stream.play().map_err(|e| e.to_string())?;\n");
    s.push_str("    Ok(stream)\n}\n\n");
    s.push_str("/// Start the standalone stream and park the current thread to keep playback active.\n");
    s.push_str("pub fn run_standalone(shared: Arc<AtomicParams>) -> Result<(), String> {\n");
    s.push_str("    let _stream = start_standalone(shared)?;\n");
    s.push_str("    loop { std::thread::park(); }\n}\n");
    s
}

/// Emit src/main.rs: minimal standalone CLI entrypoint.
pub fn emit_main_rs(ir: &DspIr) -> String {
    let crate_id = to_snake_ident(&ir.name);
    let mut s = String::from("#![forbid(unsafe_code)]\n\n");
    s.push_str("fn main() {\n");
    s.push_str("    let args: Vec<String> = std::env::args().collect();\n");
    s.push_str("    if args.iter().any(|a| a == \"--info\") {\n");
    let _ = writeln!(
        s,
        "        println!(\"{{}} v{{}} (sr={} in={} out={} block={})\", {:?}, {:?});",
        ir.sample_rate, ir.in_channels, ir.out_channels, ir.block_size, ir.name, ir.version
    );
    s.push_str("        return;\n    }\n");
    let _ = writeln!(s, "    let _ = {crate_id}::frame::ParamBlock::default();");
    s.push_str("    println!(\"DSP engine ready (pass --info for build configuration)\");\n}\n");
    s
}

/// Emit src/plugin.rs: nih-plug VST3/CLAP integration + optional baseview/wgpu UI scaffold.
pub fn emit_plugin_rs(ir: &DspIr) -> String {
    let pascal = to_pascal_ident(&ir.name);
    let mut s = String::new();
    s.push_str("use super::frame::{ParamBlock, SAMPLE_RATE};\n");
    s.push_str("use super::graph::{DspEngine, IN_CH, OUT_CH};\n");
    s.push_str("use nih_plug::prelude::*;\n");
    s.push_str("use std::sync::Arc;\n\n");

    for p in &ir.params {
        if p.kind == ParamKind::Enum {
            let ep = format!("{}Choice", to_pascal_ident(&p.name));
            let _ = writeln!(s, "#[derive(Enum, Debug, Clone, Copy, PartialEq, Eq)]");
            let _ = writeln!(s, "pub enum {ep} {{");
            for v in &p.enum_values {
                let _ = writeln!(s, "    {},", to_pascal_ident(v));
            }
            let _ = writeln!(s, "}}\n");
        }
    }

    let _ = writeln!(s, "#[derive(Params)]");
    let _ = writeln!(s, "pub struct {pascal}Params {{");
    for p in &ir.params {
        let f = to_snake_ident(&p.name);
        let _ = writeln!(s, "    #[id = \"{f}\"]");
        match p.kind {
            ParamKind::Float => { let _ = writeln!(s, "    pub {f}: FloatParam,"); }
            ParamKind::Bool => { let _ = writeln!(s, "    pub {f}: BoolParam,"); }
            ParamKind::Enum => {
                let ep = format!("{}Choice", to_pascal_ident(&p.name));
                let _ = writeln!(s, "    pub {f}: EnumParam<{ep}>,");
            }
        }
    }
    s.push_str("}\n\n");
    let _ = writeln!(s, "impl Default for {pascal}Params {{");
    s.push_str("    fn default() -> Self {\n        Self {\n");
    for p in &ir.params {
        let f = to_snake_ident(&p.name);
        let label = to_pascal_ident(&p.name);
        match p.kind {
            ParamKind::Float => {
                let range = match p.curve {
                    ParamCurve::Log => format!("FloatRange::Skewed {{ min: {:.6}_f32, max: {:.6}_f32, factor: FloatRange::skew_factor(-2.0) }}", p.min, p.max),
                    ParamCurve::Exp => format!("FloatRange::Skewed {{ min: {:.6}_f32, max: {:.6}_f32, factor: FloatRange::skew_factor(2.0) }}", p.min, p.max),
                    _ => format!("FloatRange::Linear {{ min: {:.6}_f32, max: {:.6}_f32 }}", p.min, p.max),
                };
                let smoother = if p.smooth_ms > 0.0 {
                    format!("SmoothingStyle::Linear({:.3}_f32)", p.smooth_ms)
                } else {
                    "SmoothingStyle::None".to_string()
                };
                let _ = writeln!(s, "            {f}: FloatParam::new(\"{label}\", {:.6}_f32, {range}).with_smoother({smoother}),", p.default_f64);
            }
            ParamKind::Bool => {
                let _ = writeln!(s, "            {f}: BoolParam::new(\"{label}\", {}),", p.default_bool);
            }
            ParamKind::Enum => {
                let ep = format!("{}Choice", to_pascal_ident(&p.name));
                let def_v = p.default_enum.as_deref().or_else(|| p.enum_values.first().map(|s| s.as_str())).unwrap_or("Default");
                let _ = writeln!(s, "            {f}: EnumParam::new(\"{label}\", {ep}::{}),", to_pascal_ident(def_v));
            }
        }
    }
    s.push_str("        }\n    }\n}\n\n");

    let _ = writeln!(s, "pub struct {pascal}Plugin {{");
    let _ = writeln!(s, "    params: Arc<{pascal}Params>,");
    s.push_str("    engine: DspEngine,\n}\n\n");
    let _ = writeln!(s, "impl Default for {pascal}Plugin {{");
    s.push_str("    fn default() -> Self {\n        Self {\n");
    let _ = writeln!(s, "            params: Arc::new({pascal}Params::default()),");
    s.push_str("            engine: DspEngine::new(SAMPLE_RATE as f32),\n        }\n    }\n}\n\n");

    let _ = writeln!(s, "impl Plugin for {pascal}Plugin {{");
    let _ = writeln!(s, "    const NAME: &'static str = {:?};", ir.name);
    let _ = writeln!(s, "    const VENDOR: &'static str = {:?};", ir.vendor);
    let _ = writeln!(s, "    const URL: &'static str = {:?};", ir.url);
    let _ = writeln!(s, "    const EMAIL: &'static str = {:?};", ir.email);
    s.push_str("    const VERSION: &'static str = env!(\"CARGO_PKG_VERSION\");\n");
    let _ = writeln!(s, "    const AUDIO_IO_LAYOUTS: &'static [AudioIOLayout] = &[AudioIOLayout {{");
    let _ = writeln!(s, "        main_input_channels: NonZeroU32::new({}),", ir.in_channels);
    let _ = writeln!(s, "        main_output_channels: NonZeroU32::new({}),", ir.out_channels);
    s.push_str("        ..AudioIOLayout::const_default()\n    }];\n");
    s.push_str("    type SysExMessage = ();\n    type BackgroundTask = ();\n");
    s.push_str("    fn params(&self) -> Arc<dyn Params> { self.params.clone() }\n");
    s.push_str("    fn initialize(&mut self, _layout: &AudioIOLayout, cfg: &BufferConfig, _ctx: &mut impl InitContext<Self>) -> bool {\n");
    s.push_str("        self.engine.set_sample_rate(cfg.sample_rate);\n        true\n    }\n");
    s.push_str("    fn reset(&mut self) { self.engine.reset(); }\n");
    s.push_str("    fn process(&mut self, buffer: &mut Buffer, _aux: &mut AuxiliaryBuffers, _ctx: &mut impl ProcessContext<Self>) -> ProcessStatus {\n");
    s.push_str("        for mut channel_samples in buffer.iter_samples() {\n");
    s.push_str("            let block = ParamBlock {\n");
    for p in &ir.params {
        let f = to_snake_ident(&p.name);
        match p.kind {
            ParamKind::Float => { let _ = writeln!(s, "                {f}: self.params.{f}.smoothed.next(),"); }
            ParamKind::Bool => { let _ = writeln!(s, "                {f}: if self.params.{f}.value() {{ 1.0 }} else {{ 0.0 }},"); }
            ParamKind::Enum => { let _ = writeln!(s, "                {f}: (self.params.{f}.value() as u32) as f32,"); }
        }
    }
    s.push_str("            };\n");
    s.push_str("            let mut inp = [0.0_f32; IN_CH];\n");
    s.push_str("            for (i, sample) in channel_samples.iter_mut().enumerate() {\n");
    s.push_str("                if i < IN_CH { inp[i] = *sample; }\n            }\n");
    s.push_str("            let y = self.engine.process_sample(inp, &block);\n");
    s.push_str("            for (i, sample) in channel_samples.iter_mut().enumerate() {\n");
    s.push_str("                *sample = y[i % OUT_CH];\n            }\n        }\n");
    s.push_str("        ProcessStatus::Normal\n    }\n}\n\n");

    if ir.plugin_formats.contains(&PluginFormat::Clap) {
        let _ = writeln!(s, "impl ClapPlugin for {pascal}Plugin {{");
        let _ = writeln!(s, "    const CLAP_ID: &'static str = {:?};", ir.plugin_id);
        let _ = writeln!(s, "    const CLAP_DESCRIPTION: Option<&'static str> = Some(\"r2r-dsp generated audio plugin\");");
        s.push_str("    const CLAP_MANUAL_URL: Option<&'static str> = Some(Self::URL);\n");
        s.push_str("    const CLAP_SUPPORT_URL: Option<&'static str> = None;\n");
        s.push_str("    const CLAP_FEATURES: &'static [ClapFeature] = &[ClapFeature::AudioEffect, ClapFeature::Stereo];\n}\n");
        let _ = writeln!(s, "nih_export_clap!({pascal}Plugin);\n");
    }
    if ir.plugin_formats.contains(&PluginFormat::Vst3) {
        let mut class_id = [0u8; 16];
        for (i, b) in ir.plugin_id.bytes().enumerate() {
            class_id[i % 16] ^= b.wrapping_add((i as u8).wrapping_mul(31));
        }
        let id_str = class_id.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", ");
        let _ = writeln!(s, "impl Vst3Plugin for {pascal}Plugin {{");
        let _ = writeln!(s, "    const VST3_CLASS_ID: [u8; 16] = [{id_str}];");
        s.push_str("    const VST3_SUBCATEGORIES: &'static [Vst3SubCategory] = &[Vst3SubCategory::Fx];\n}\n");
        let _ = writeln!(s, "nih_export_vst3!({pascal}Plugin);\n");
    }

    if ir.ui == UiMode::BaseviewWgpu {
        s.push_str("\n/// Optional baseview + wgpu GPU editor surface scaffold.\npub mod ui {\n");
        s.push_str("    use super::ParamBlock;\n");
        s.push_str("    pub const DEFAULT_WIDTH: u32 = 640;\n    pub const DEFAULT_HEIGHT: u32 = 360;\n");
        s.push_str("    #[derive(Debug, Clone, Copy, Default)]\n    pub struct UiState { pub params: ParamBlock }\n}\n");
    }
    s
}
