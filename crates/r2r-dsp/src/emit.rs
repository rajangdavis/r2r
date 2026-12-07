use crate::emit_graph;
use crate::emit_targets;
use crate::ir::{to_snake_ident, DspIr, DspTarget, ParamCurve, ParamKind, UiMode};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit a complete, self-contained, `#![forbid(unsafe_code)]` Rust crate for `ir`.
pub fn files(ir: &DspIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), emit_lib_rs(ir));
    out.insert("src/frame.rs".to_string(), emit_frame_rs(ir));
    out.insert("src/graph.rs".to_string(), emit_graph::emit_graph_rs(ir));
    out.insert("src/fundsp_bridge.rs".to_string(), emit_targets::emit_fundsp_bridge_rs(ir));
    if ir.target.includes_standalone() {
        out.insert("src/standalone.rs".to_string(), emit_targets::emit_standalone_rs(ir));
        out.insert("src/main.rs".to_string(), emit_targets::emit_main_rs(ir));
    }
    if ir.target.includes_plugin() {
        out.insert("src/plugin.rs".to_string(), emit_targets::emit_plugin_rs(ir));
    }
    out
}

pub(crate) fn crate_ident(ir: &DspIr) -> String {
    to_snake_ident(&ir.name)
}

fn emit_cargo_toml(ir: &DspIr) -> String {
    let name = crate_ident(ir);
    let mut s = String::new();
    let _ = writeln!(s, "[package]");
    let _ = writeln!(s, "name = \"{name}\"");
    let _ = writeln!(s, "version = \"{}\"", ir.version);
    let _ = writeln!(s, "edition = \"2021\"\n");
    if ir.target.includes_plugin() {
        let _ = writeln!(s, "[lib]");
        let _ = writeln!(s, "crate-type = [\"cdylib\", \"rlib\"]\n");
    }
    match ir.target {
        DspTarget::Embedded => {
            let _ = writeln!(s, "[features]");
            let _ = writeln!(s, "default = []");
            let _ = writeln!(s, "fundsp-adapter = [\"dep:fundsp\"]\n");
            let _ = writeln!(s, "[dependencies]");
            let _ = writeln!(s, "fundsp = {{ version = \"0.20\", default-features = false, optional = true }}");
        }
        DspTarget::Standalone => {
            let _ = writeln!(s, "[features]");
            let _ = writeln!(s, "default = []");
            let _ = writeln!(s, "fundsp-adapter = [\"dep:fundsp\"]\n");
            let _ = writeln!(s, "[dependencies]");
            let _ = writeln!(s, "cpal = \"0.15\"");
            let _ = writeln!(s, "ringbuf = \"0.4\"");
            let _ = writeln!(s, "fundsp = {{ version = \"0.20\", default-features = false, optional = true }}");
        }
        DspTarget::Plugin => {
            let _ = writeln!(s, "[features]");
            let _ = writeln!(s, "default = []");
            let _ = writeln!(s, "fundsp-adapter = [\"dep:fundsp\"]\n");
            let _ = writeln!(s, "[dependencies]");
            let _ = writeln!(s, "nih_plug = {{ git = \"https://github.com/robbert-vdh/nih-plug.git\" }}");
            let _ = writeln!(s, "fundsp = {{ version = \"0.20\", default-features = false, optional = true }}");
            if ir.ui == UiMode::BaseviewWgpu {
                let _ = writeln!(s, "wgpu = \"24\"");
            }
        }
        DspTarget::All => {
            let _ = writeln!(s, "[features]");
            let _ = writeln!(s, "default = [\"std\"]");
            let _ = writeln!(s, "std = []");
            let _ = writeln!(s, "standalone = [\"std\", \"dep:cpal\", \"dep:ringbuf\"]");
            if ir.ui == UiMode::BaseviewWgpu {
                let _ = writeln!(s, "plugin = [\"std\", \"dep:nih_plug\", \"dep:wgpu\"]");
            } else {
                let _ = writeln!(s, "plugin = [\"std\", \"dep:nih_plug\"]");
            }
            let _ = writeln!(s, "fundsp-adapter = [\"dep:fundsp\"]\n");
            let _ = writeln!(s, "[dependencies]");
            let _ = writeln!(s, "cpal = {{ version = \"0.15\", optional = true }}");
            let _ = writeln!(s, "ringbuf = {{ version = \"0.4\", optional = true }}");
            let _ = writeln!(s, "nih_plug = {{ git = \"https://github.com/robbert-vdh/nih-plug.git\", optional = true }}");
            let _ = writeln!(s, "fundsp = {{ version = \"0.20\", default-features = false, optional = true }}");
            if ir.ui == UiMode::BaseviewWgpu {
                let _ = writeln!(s, "wgpu = {{ version = \"24\", optional = true }}");
            }
        }
    }
    s
}

fn emit_lib_rs(ir: &DspIr) -> String {
    let mut s = String::new();
    match ir.target {
        DspTarget::Embedded => {
            s.push_str("#![forbid(unsafe_code)]\n#![no_std]\n");
        }
        DspTarget::Standalone => {
            s.push_str("#![forbid(unsafe_code)]\n");
        }
        DspTarget::All => {
            s.push_str("#![cfg_attr(not(feature = \"plugin\"), forbid(unsafe_code))]\n");
            s.push_str("#![cfg_attr(not(any(feature = \"std\", test)), no_std)]\n");
        }
        DspTarget::Plugin => {}
    }
    if matches!(ir.target, DspTarget::All | DspTarget::Plugin) {
        s.push_str("\n#[forbid(unsafe_code)]\npub mod frame;\n#[forbid(unsafe_code)]\npub mod graph;\n");
    } else {
        s.push_str("\npub mod frame;\npub mod graph;\n");
    }
    s.push_str("#[cfg(feature = \"fundsp-adapter\")]\npub mod fundsp_bridge;\n");
    match ir.target {
        DspTarget::All => {
            s.push_str("#[cfg(feature = \"standalone\")]\npub mod standalone;\n");
            s.push_str("#[cfg(feature = \"plugin\")]\n#[allow(semicolon_in_expressions_from_non_local_macros)]\npub mod plugin;\n");
        }
        DspTarget::Standalone => s.push_str("pub mod standalone;\n"),
        DspTarget::Plugin => s.push_str("#[allow(semicolon_in_expressions_from_non_local_macros)]\npub mod plugin;\n"),
        DspTarget::Embedded => {}
    }
    s
}

fn emit_frame_rs(ir: &DspIr) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "pub const SAMPLE_RATE: u32 = {};", ir.sample_rate as u32);
    let _ = writeln!(s, "pub const IN_CHANNELS: u16 = {};", ir.in_channels as u16);
    let _ = writeln!(s, "pub const OUT_CHANNELS: u16 = {};", ir.out_channels as u16);
    let _ = writeln!(s, "pub const BLOCK_SIZE: usize = {};", ir.block_size as usize);
    let _ = writeln!(s, "pub const PARAM_COUNT: usize = {};", ir.params.len());
    let _ = writeln!(s, "pub const DENORMAL_FLUSH: bool = {};\n", ir.denormal_flush);

    s.push_str(FRAME_CORE_MATH);
    emit_param_block(&mut s, ir);
    s.push_str(FRAME_SMOOTHER);
    s
}

fn curve_expr(c: ParamCurve) -> &'static str {
    match c {
        ParamCurve::Linear => "ParamCurveKind::Linear",
        ParamCurve::Log => "ParamCurveKind::Log",
        ParamCurve::Exp => "ParamCurveKind::Exp",
        ParamCurve::Stepped => "ParamCurveKind::Stepped",
    }
}

fn emit_param_block(s: &mut String, ir: &DspIr) {
    s.push_str("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum ParamCurveKind { Linear, Log, Exp, Stepped }\n\n");
    s.push_str("#[derive(Debug, Clone, Copy, PartialEq)]\npub struct ParamMeta {\n");
    s.push_str("    pub name: &'static str,\n    pub min: f32,\n    pub max: f32,\n");
    s.push_str("    pub default_val: f32,\n    pub smooth_ms: f32,\n    pub curve: ParamCurveKind,\n}\n\n");

    let _ = writeln!(s, "pub const PARAM_META: [ParamMeta; PARAM_COUNT] = [");
    for p in &ir.params {
        let _ = writeln!(
            s,
            "    ParamMeta {{ name: \"{}\", min: {:.6}_f32, max: {:.6}_f32, default_val: {:.6}_f32, smooth_ms: {:.6}_f32, curve: {} }},",
            p.name, p.min, p.max, p.default_f64, p.smooth_ms, curve_expr(p.curve)
        );
    }
    s.push_str("];\n\n");

    s.push_str("/// Fixed-layout real-time parameter snapshot block (zero heap allocation).\n");
    s.push_str("#[repr(C)]\n#[derive(Debug, Clone, Copy, PartialEq)]\npub struct ParamBlock {\n");
    for p in &ir.params {
        let _ = writeln!(s, "    pub {}: f32,", to_snake_ident(&p.name));
    }
    s.push_str("}\n\nimpl Default for ParamBlock {\n    fn default() -> Self {\n        Self {\n");
    for p in &ir.params {
        let _ = writeln!(s, "            {}: {:.6}_f32,", to_snake_ident(&p.name), p.default_f64);
    }
    s.push_str("        }\n    }\n}\n\nimpl ParamBlock {\n");
    s.push_str("    pub fn clamped(&self) -> Self {\n        Self {\n");
    for p in &ir.params {
        let f = to_snake_ident(&p.name);
        match p.kind {
            ParamKind::Float => {
                let _ = writeln!(
                    s,
                    "            {f}: clamp_param(self.{f}, {:.6}_f32, {:.6}_f32, {:.6}_f32),",
                    p.min, p.max, p.default_f64
                );
            }
            ParamKind::Bool => {
                let def = if p.default_bool { "1.0_f32" } else { "0.0_f32" };
                let _ = writeln!(
                    s,
                    "            {f}: if !self.{f}.is_finite() {{ {def} }} else if self.{f} >= 0.5_f32 {{ 1.0_f32 }} else {{ 0.0_f32 }},",
                );
            }
            ParamKind::Enum => {
                let _ = writeln!(
                    s,
                    "            {f}: floor_f32(clamp_param(self.{f}, 0.0_f32, {:.6}_f32, {:.6}_f32) + 0.5_f32),",
                    p.max, p.default_f64
                );
            }
        }
    }
    s.push_str("        }\n    }\n\n");

    s.push_str("    pub fn get_by_index(&self, idx: usize) -> f32 {\n        match idx {\n");
    for (i, p) in ir.params.iter().enumerate() {
        let _ = writeln!(s, "            {i} => self.{},", to_snake_ident(&p.name));
    }
    s.push_str("            _ => 0.0_f32,\n        }\n    }\n\n");

    if ir.params.is_empty() {
        s.push_str("    pub fn set_by_index(&mut self, _idx: usize, _val: f32) {}\n\n");
        s.push_str("    pub fn normalized(&self, _idx: usize) -> f32 { 0.0_f32 }\n\n");
        s.push_str("    pub fn set_normalized(&mut self, _idx: usize, _norm: f32) {}\n}\n\n");
    } else {
        s.push_str("    pub fn set_by_index(&mut self, idx: usize, val: f32) {\n        match idx {\n");
        for (i, p) in ir.params.iter().enumerate() {
            let _ = writeln!(s, "            {i} => self.{} = val,", to_snake_ident(&p.name));
        }
        s.push_str("            _ => {},\n        }\n    }\n\n");

        s.push_str("    pub fn normalized(&self, idx: usize) -> f32 {\n");
        s.push_str("        if idx >= PARAM_COUNT { return 0.0_f32; }\n");
        s.push_str("        let m = PARAM_META[idx];\n");
        s.push_str("        let v = clamp_param(self.get_by_index(idx), m.min, m.max, m.default_val);\n");
        s.push_str("        value_to_norm(v, m.min, m.max, m.curve)\n    }\n\n");

        s.push_str("    pub fn set_normalized(&mut self, idx: usize, norm: f32) {\n");
        s.push_str("        if idx >= PARAM_COUNT { return; }\n");
        s.push_str("        let m = PARAM_META[idx];\n");
        s.push_str("        let n = clamp_param(norm, 0.0_f32, 1.0_f32, 0.0_f32);\n");
        s.push_str("        let v = norm_to_value(n, m.min, m.max, m.curve);\n");
        s.push_str("        self.set_by_index(idx, v);\n    }\n}\n\n");
    }
}

const FRAME_CORE_MATH: &str = r#"/// Fixed-capacity C-ABI audio sample block (zero heap allocation, shared with r2r-audio).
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
        Self { frame_index, sample_rate, channels, len: 0, samples: [0.0; N] }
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
        let mut energy = 0.0_f32;
        for &x in sl {
            let s = sanitize_sample(x);
            energy += s * s;
        }
        sqrt_f32(energy / sl.len() as f32)
    }
}

#[inline]
pub fn abs_f32(x: f32) -> f32 {
    if x < 0.0 { -x } else { x }
}

#[inline]
pub fn clamp_f32(x: f32, lo: f32, hi: f32) -> f32 {
    if !x.is_finite() { return lo; }
    if x < lo { lo } else if x > hi { hi } else { x }
}

#[inline]
pub fn clamp_param(x: f32, lo: f32, hi: f32, default_val: f32) -> f32 {
    if !x.is_finite() { return default_val; }
    if x < lo { lo } else if x > hi { hi } else { x }
}

#[inline]
pub fn sanitize_sample(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    if DENORMAL_FLUSH && abs_f32(x) < 1.0e-30_f32 {
        return 0.0;
    }
    x
}

#[allow(dead_code)]
pub fn floor_f32(x: f32) -> f32 {
    if !x.is_finite() { return 0.0; }
    if x >= 8_388_608.0_f32 || x <= -8_388_608.0_f32 { return x; }
    let i = x as i32;
    let f = i as f32;
    if x < f { f - 1.0 } else { f }
}

#[allow(dead_code)]
pub fn sqrt_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 { return 0.0; }
    let mut g = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g = 0.5 * (g + x / g);
    g
}

#[allow(dead_code)]
pub fn sin_f32(x: f32) -> f32 {
    if !x.is_finite() { return 0.0; }
    let tau = core::f64::consts::TAU;
    let pi_d = core::f64::consts::PI;
    let mut td = (x as f64) % tau;
    if td > pi_d { td -= tau; } else if td < -pi_d { td += tau; }
    let pi = core::f32::consts::PI;
    let half_pi = core::f32::consts::FRAC_PI_2;
    let mut t = td as f32;
    if t > half_pi { t = pi - t; } else if t < -half_pi { t = -pi - t; }
    let t2 = t * t;
    t * (1.0 - t2 * (0.166_666_67 - t2 * (0.008_333_334 - t2 * (0.000_198_412_7 - t2 * 0.000_002_755_732))))
}

#[allow(dead_code)]
pub fn cos_f32(x: f32) -> f32 {
    sin_f32(x + core::f32::consts::FRAC_PI_2)
}

#[allow(dead_code)]
pub fn tan_f32(x: f32) -> f32 {
    let c = cos_f32(x);
    if abs_f32(c) < 1.0e-6_f32 { 0.0 } else { sin_f32(x) / c }
}

#[allow(dead_code)]
pub fn exp_f32(x: f32) -> f32 {
    if !x.is_finite() { return 1.0; }
    let xc = clamp_f32(x, -80.0, 80.0);
    let ln2 = core::f32::consts::LN_2;
    let kf = floor_f32(xc / ln2 + 0.5);
    let k = kf as i32;
    let r = xc - kf * ln2;
    let poly = 1.0 + r * (1.0 + r * (0.5 + r * (0.166_666_67 + r * (0.041_666_668 + r * (0.008_333_334 + r * 0.001_388_889)))));
    let pow2 = f32::from_bits(((k + 127).clamp(1, 254) as u32) << 23);
    poly * pow2
}

#[allow(dead_code)]
pub fn ln_f32(x: f32) -> f32 {
    if !x.is_finite() || x <= 0.0 { return -80.0; }
    let mut v = x;
    let mut exp_bias = 0_i32;
    if v < f32::MIN_POSITIVE {
        v *= 16_777_216.0_f32;
        exp_bias = -24;
    }
    let bits = v.to_bits();
    let mut e = ((bits >> 23) & 0xff) as i32 - 127 + exp_bias;
    let mut m = f32::from_bits((bits & 0x007f_ffff) | 0x3f80_0000);
    if m > core::f32::consts::SQRT_2 {
        m *= 0.5;
        e += 1;
    }
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let series = 2.0 * t * (1.0 + t2 * (0.333_333_34 + t2 * (0.2 + t2 * (0.142_857_15 + t2 * 0.111_111_11))));
    (e as f32) * core::f32::consts::LN_2 + series
}

#[allow(dead_code)]
pub fn pow_f32(base: f32, exp: f32) -> f32 {
    if !base.is_finite() || !exp.is_finite() || base <= 0.0 { return 0.0; }
    exp_f32(exp * ln_f32(base))
}

#[allow(dead_code)]
pub fn tanh_f32(x: f32) -> f32 {
    if !x.is_finite() { return 0.0; }
    if x > 10.0 { return 1.0; }
    if x < -10.0 { return -1.0; }
    let e2 = exp_f32(2.0 * x);
    (e2 - 1.0) / (e2 + 1.0)
}

#[allow(dead_code)]
pub fn db_to_lin(db: f32) -> f32 {
    exp_f32(clamp_f32(db, -120.0, 60.0) * 0.115_129_255_f32)
}

#[allow(dead_code)]
pub fn norm_to_value(norm: f32, min: f32, max: f32, curve: ParamCurveKind) -> f32 {
    let n = clamp_f32(norm, 0.0, 1.0);
    if max <= min { return min; }
    match curve {
        ParamCurveKind::Linear => min + n * (max - min),
        ParamCurveKind::Log => {
            if min <= 0.0 { min + n * (max - min) } else { min * pow_f32(max / min, n) }
        }
        ParamCurveKind::Exp => min + (max - min) * (n * n),
        ParamCurveKind::Stepped => {
            let steps = (max - min).max(1.0);
            clamp_f32(min + floor_f32(n * steps + 0.5), min, max)
        }
    }
}

#[allow(dead_code)]
pub fn value_to_norm(val: f32, min: f32, max: f32, curve: ParamCurveKind) -> f32 {
    if max <= min { return 0.0; }
    let v = clamp_f32(val, min, max);
    match curve {
        ParamCurveKind::Linear => (v - min) / (max - min),
        ParamCurveKind::Log => {
            if min <= 0.0 { (v - min) / (max - min) } else { clamp_f32(ln_f32(v / min) / ln_f32(max / min), 0.0, 1.0) }
        }
        ParamCurveKind::Exp => clamp_f32(sqrt_f32((v - min) / (max - min)), 0.0, 1.0),
        ParamCurveKind::Stepped => {
            let steps = (max - min).max(1.0);
            clamp_f32((v - min) / steps, 0.0, 1.0)
        }
    }
}

"#;

const FRAME_SMOOTHER: &str = r#"/// One-pole exponential parameter smoother (zero heap allocation, sample-rate adaptive).
#[derive(Debug, Clone, Copy)]
pub struct ParamSmoother {
    current: f32,
    target: f32,
    smooth_ms: f32,
    coeff: f32,
}

impl ParamSmoother {
    pub fn new(initial: f32, smooth_ms: f32, sample_rate: f32) -> Self {
        let init = sanitize_sample(initial);
        let mut s = Self { current: init, target: init, smooth_ms: smooth_ms.max(0.0), coeff: 0.0 };
        s.set_sample_rate(sample_rate);
        s
    }

    pub fn set_sample_rate(&mut self, sample_rate: f32) {
        let sr = clamp_f32(sample_rate, 8_000.0, 384_000.0);
        if self.smooth_ms <= 0.0 {
            self.coeff = 0.0;
        } else {
            self.coeff = exp_f32(-1.0 / (0.001_f32 * self.smooth_ms * sr));
        }
    }

    pub fn set_target(&mut self, target: f32) {
        self.target = sanitize_sample(target);
    }

    pub fn reset(&mut self, val: f32) {
        let v = sanitize_sample(val);
        self.current = v;
        self.target = v;
    }

    pub fn next(&mut self) -> f32 {
        if self.coeff <= 0.0 {
            self.current = self.target;
        } else {
            self.current = sanitize_sample(self.target + self.coeff * (self.current - self.target));
        }
        self.current
    }
}
"#;
