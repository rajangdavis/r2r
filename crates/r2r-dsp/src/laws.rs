#![forbid(unsafe_code)]
//! Fast native evaluator for the Tier-0 DSP laws declared by a dsp unit.
//!
//! Laws run against a deterministic pure-Rust signal interpreter over the
//! analyzed graph, so reports cannot pass vacuously: bounded_output fails on an
//! unbounded high-gain graph and dc_safe fails on a graph with no DC blocker.
use crate::ir::{DspIr, LawDecl, LawKind, NodeArg, NodeDecl, NodeKind, ParamDecl, ParamKind};
use serde::Serialize;
use std::collections::HashMap;

/// One evaluated DSP law outcome.
#[derive(Debug, Clone, Serialize)]
pub struct DspLawOutcome {
    pub name: String,
    pub kind: String,
    pub passed: bool,
    pub cases_tested: usize,
    pub detail: String,
}
/// Aggregate Tier-0 law report for one DSP unit.
#[derive(Debug, Clone, Serialize)]
pub struct DspLawReport {
    pub unit: String,
    pub sample_rate: i64,
    pub block_size: i64,
    pub seed_hex: String,
    pub passed: bool,
    pub laws: Vec<DspLawOutcome>,
}

fn outcome(name: &str, kind: &str, passed: bool, cases: usize, detail: String) -> DspLawOutcome {
    DspLawOutcome { name: name.to_string(), kind: kind.to_string(), passed, cases_tested: cases, detail }
}

/// SplitMix64: tiny deterministic PRNG (no external crates).
struct SplitMix64 { state: u64 }
impl SplitMix64 {
    fn new(seed: u64) -> Self { Self { state: seed } }
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_f32(&mut self) -> f32 { ((self.next_u64() >> 40) as f32 / 16_777_216.0) * 2.0 - 1.0 }
}
fn sanitize(x: f32, flush: bool) -> f32 {
    if flush && x != 0.0 && x.abs() < f32::MIN_POSITIVE { 0.0 } else { x }
}
fn db_to_lin(db: f32) -> f32 { 10.0f32.powf(db / 20.0) }

fn param_map(ir: &DspIr) -> HashMap<String, f32> {
    ir.params.iter().map(|p| {
        let v = match p.kind {
            ParamKind::Float | ParamKind::Enum => p.default_f64,
            ParamKind::Bool => if p.default_bool { 1.0 } else { 0.0 },
        };
        (p.name.clone(), v as f32)
    }).collect()
}
fn arg(node: &NodeDecl, key: &str, params: &HashMap<String, f32>, default: f32) -> f32 {
    match node.args.get(key) {
        Some(NodeArg::Float(f)) => *f as f32,
        Some(NodeArg::Int(i)) => *i as f32,
        Some(NodeArg::Bool(b)) => if *b { 1.0 } else { 0.0 },
        Some(NodeArg::ParamRef(p)) => *params.get(p).unwrap_or(&default),
        Some(NodeArg::Symbol(_)) | None => default,
    }
}
fn param_bounds(p: &ParamDecl) -> Option<(f64, f64)> {
    match p.kind {
        ParamKind::Bool => Some((0.0, 1.0)),
        ParamKind::Enum => {
            if p.enum_values.is_empty() || !p.min.is_finite() || !p.max.is_finite() || p.min > p.max {
                None
            } else {
                Some((p.min, p.max))
            }
        }
        ParamKind::Float => {
            if !p.min.is_finite() || !p.max.is_finite() || p.min > p.max {
                None
            } else {
                Some((p.min, p.max))
            }
        }
    }
}
fn clamp_param(p: &ParamDecl, raw: f64, lo: f64, hi: f64) -> f64 {
    match p.kind {
        ParamKind::Bool => if !raw.is_finite() || raw < 0.5 { 0.0 } else { 1.0 },
        _ => {
            let v = if !raw.is_finite() { p.default_f64.clamp(lo, hi) } else { raw };
            v.clamp(lo, hi)
        }
    }
}
fn delay_cap(ir: &DspIr, node: &NodeDecl) -> usize {
    let max_ms = match node.args.get("max_ms") {
        Some(NodeArg::Float(f)) => *f,
        Some(NodeArg::Int(i)) => *i as f64,
        _ => if matches!(node.kind, NodeKind::Chorus) { 50.0 } else { 500.0 },
    };
    let sr = ir.sample_rate.max(48_000) as f64;
    (((max_ms / 1000.0) * sr).ceil() as usize + 4).clamp(64, 65_536)
}

#[derive(Clone, Copy)]
struct Edge { src: Option<usize>, feedback: bool }
#[derive(Clone)]
struct NodeState { phase: f32, band: f32, low: f32, x1: f32, y1: f32, env: f32, delay: Vec<f32>, pos: usize }
impl NodeState {
    fn new() -> Self { Self { phase: 0.0, band: 0.0, low: 0.0, x1: 0.0, y1: 0.0, env: 0.0, delay: Vec::new(), pos: 0 } }
}

/// Deterministic scalar interpreter over the analyzed graph.
struct SimGraph<'a> {
    nodes: Vec<&'a NodeDecl>,
    incoming: Vec<Vec<Edge>>,
    to_output: Vec<Edge>,
    states: Vec<NodeState>,
    params: HashMap<String, f32>,
    prev: Vec<f32>,
    sample_rate: f32,
    flush: bool,
    bypass: bool,
}
impl<'a> SimGraph<'a> {
    fn new(ir: &'a DspIr, sample_rate: f32, params: HashMap<String, f32>) -> Self {
        let index: HashMap<&str, usize> = ir.topo_order.iter().enumerate().map(|(i, name)| (name.as_str(), i)).collect();
        let nodes: Vec<&NodeDecl> = ir.topo_order.iter().filter_map(|name| ir.nodes.iter().find(|n| &n.name == name)).collect();
        let mut states = Vec::with_capacity(nodes.len());
        for n in &nodes {
            let mut st = NodeState::new();
            if matches!(n.kind, NodeKind::Delay | NodeKind::Chorus) { st.delay = vec![0.0; delay_cap(ir, n)]; }
            states.push(st);
        }
        let edge = |r: &crate::ir::RouteDecl| Edge {
            src: if r.from == "input" { None } else { index.get(r.from.as_str()).copied() },
            feedback: r.feedback,
        };
        let incoming = nodes.iter().map(|n| ir.routes.iter().filter(|r| &r.to == &n.name).map(edge).collect()).collect();
        let to_output = ir.routes.iter().filter(|r| r.to == "output").map(edge).collect();
        let has_bypass = ir.params.iter().any(|p| p.name == "bypass" && p.kind == ParamKind::Bool);
        let bypass = has_bypass && params.get("bypass").copied().unwrap_or(0.0) >= 0.5;
        let prev = vec![0.0; nodes.len()];
        Self { nodes, incoming, to_output, states, params, prev, sample_rate, flush: ir.denormal_flush, bypass }
    }
    fn step(&mut self, input: f32) -> f32 {
        let input = sanitize(input, self.flush);
        if self.bypass { return input; }
        let mut out = vec![0.0f32; self.nodes.len()];
        let mut states = std::mem::take(&mut self.states);
        for i in 0..self.nodes.len() {
            let node = self.nodes[i];
            let vals: Vec<f32> = self.incoming[i].iter().map(|e| match e.src {
                None => input,
                Some(j) => if e.feedback { self.prev[j] } else { out[j] },
            }).collect();
            let y = if matches!(node.kind, NodeKind::Mix) {
                process_mix(node, &vals, input, &self.params)
            } else {
                let sig: f32 = vals.iter().copied().sum();
                process_node(node, &mut states[i], sig, &self.params, self.sample_rate)
            };
            out[i] = sanitize(y, self.flush);
        }
        self.states = states;
        let mut bus = 0.0f32;
        for e in &self.to_output {
            bus += match e.src { None => input, Some(j) => if e.feedback { self.prev[j] } else { out[j] } };
        }
        self.prev = out;
        sanitize(bus, self.flush)
    }
}

fn process_mix(node: &NodeDecl, vals: &[f32], dry_in: f32, params: &HashMap<String, f32>) -> f32 {
    let m = arg(node, "mix", params, 0.5).clamp(0.0, 1.0);
    if vals.len() >= 2 {
        let wet: f32 = vals[1..].iter().sum();
        vals[0] * (1.0 - m) + wet * m
    } else if let Some(first) = vals.first() {
        dry_in * (1.0 - m) + first * m
    } else { 0.0 }
}

fn process_node(node: &NodeDecl, st: &mut NodeState, sig: f32, params: &HashMap<String, f32>, sr: f32) -> f32 {
    let sr = sr.max(1.0);
    match &node.kind {
        NodeKind::Sine | NodeKind::Saw | NodeKind::Square | NodeKind::Triangle | NodeKind::Noise => {
            let freq = arg(node, "freq_hz", params, 440.0).clamp(0.0, sr * 0.5);
            let amp = arg(node, "gain", params, 0.5);
            let v = match &node.kind {
                NodeKind::Sine => (std::f32::consts::TAU * st.phase).sin(),
                NodeKind::Saw => 2.0 * st.phase - 1.0,
                NodeKind::Square => if st.phase < 0.5 { 1.0 } else { -1.0 },
                NodeKind::Triangle => 4.0 * (st.phase - 0.5).abs() - 1.0,
                _ => ((st.phase * 12.9898).sin() * 43_758.547).fract(),
            };
            st.phase = (st.phase + freq / sr).fract();
            sig + v * amp
        }
        NodeKind::Lfo => {
            let rate = arg(node, "rate_hz", params, 2.0).clamp(0.0, sr * 0.5);
            let depth = arg(node, "depth", params, 0.5);
            let v = (std::f32::consts::TAU * st.phase).sin();
            st.phase = (st.phase + rate / sr).fract();
            sig + v * depth
        }
        NodeKind::Lowpass | NodeKind::Highpass | NodeKind::Bandpass | NodeKind::Notch | NodeKind::Svf | NodeKind::Biquad => {
            let cutoff = arg(node, "cutoff", params, 4_000.0).clamp(10.0, sr * 0.49);
            let q = arg(node, "q", params, 0.707).clamp(0.05, 20.0);
            let f = (2.0 * (std::f32::consts::PI * cutoff / sr).sin()).clamp(1.0e-4, 0.5);
            let damp = 1.0 / q;
            st.low += f * st.band;
            let high = sig - st.low - damp * st.band;
            st.band += f * high;
            match &node.kind {
                NodeKind::Highpass => high,
                NodeKind::Bandpass => st.band,
                NodeKind::Notch => sig - damp * st.band,
                _ => st.low,
            }
        }
        NodeKind::DcBlock => { let y = sig - st.x1 + 0.995 * st.y1; st.x1 = sig; st.y1 = y; y }
        NodeKind::Gain => {
            let g = if node.args.contains_key("gain_db") { db_to_lin(arg(node, "gain_db", params, 0.0)) } else { arg(node, "gain", params, 1.0) };
            sig * g
        }
        NodeKind::TanhDrive => { let d = arg(node, "drive", params, 1.0).clamp(0.01, 64.0); (sig * d).tanh() }
        NodeKind::SoftClip => { let d = arg(node, "drive", params, 1.0).clamp(0.01, 64.0); let v = sig * d; v / (1.0 + v.abs()) }
        NodeKind::HardClip => { let d = arg(node, "drive", params, 1.0).clamp(0.01, 64.0); let c = arg(node, "ceiling", params, 1.0).abs().max(1.0e-6); (sig * d).clamp(-c, c) }
        NodeKind::Limiter => {
            let thr = db_to_lin(arg(node, "threshold_db", params, -0.5)).clamp(1.0e-6, 1.0);
            let rel = arg(node, "release_ms", params, 50.0).max(0.1);
            let coeff = (-1.0 / (rel * 0.001 * sr)).exp();
            st.env = (st.env * coeff).max(sig.abs());
            let g = if st.env > thr { thr / st.env } else { 1.0 };
            (sig * g).clamp(-1.0, 1.0)
        }
        NodeKind::Compressor => {
            let thr = db_to_lin(arg(node, "threshold_db", params, -12.0)).clamp(1.0e-6, 4.0);
            let ratio = arg(node, "ratio", params, 4.0).clamp(1.0, 20.0);
            let rel = arg(node, "release_ms", params, 80.0).max(0.1);
            let coeff = (-1.0 / (rel * 0.001 * sr)).exp();
            st.env = (st.env * coeff).max(sig.abs());
            if st.env > thr { sig / (st.env / thr).powf(1.0 - 1.0 / ratio) } else { sig }
        }
        NodeKind::Delay => {
            if st.delay.is_empty() { return sig; }
            let cap = st.delay.len();
            let dms = arg(node, "delay_ms", params, 100.0).max(0.0);
            let dsamp = ((dms * 0.001 * sr).round() as usize).clamp(1, cap - 1);
            let read = (st.pos + cap - dsamp) % cap;
            let delayed = st.delay[read];
            let fb = arg(node, "feedback", params, 0.0).clamp(0.0, 0.95);
            st.delay[st.pos] = sig + delayed * fb;
            st.pos = (st.pos + 1) % cap;
            let m = arg(node, "mix", params, 0.5).clamp(0.0, 1.0);
            sig * (1.0 - m) + delayed * m
        }
        NodeKind::Chorus => {
            if st.delay.is_empty() { return sig; }
            let cap = st.delay.len();
            let rate = arg(node, "rate_hz", params, 1.2).clamp(0.0, 8.0);
            let depth = arg(node, "depth_ms", params, 4.0).clamp(0.1, 15.0);
            let mod_ms = 10.0 + (std::f32::consts::TAU * st.phase).sin() * depth;
            st.phase = (st.phase + rate / sr).fract();
            let dsamp = ((mod_ms * 0.001 * sr).round() as usize).clamp(1, cap - 1);
            let read = (st.pos + cap - dsamp) % cap;
            let delayed = st.delay[read];
            st.delay[st.pos] = sig;
            st.pos = (st.pos + 1) % cap;
            let m = arg(node, "mix", params, 0.5).clamp(0.0, 1.0);
            sig * (1.0 - m) + delayed * m
        }
        NodeKind::Envelope => {
            let atk = arg(node, "attack_ms", params, 5.0).max(0.1);
            let rel = arg(node, "release_ms", params, 50.0).max(0.1);
            let mag = sig.abs();
            let ms = if mag > st.env { atk } else { rel };
            let coeff = (-1.0 / (ms * 0.001 * sr)).exp();
            st.env = mag + (st.env - mag) * coeff;
            sig * st.env
        }
        NodeKind::DirectKernel { .. } => sig,
        NodeKind::Mix => sig,
    }
}

fn input_probe(i: usize, rng: &mut SplitMix64) -> f32 {
    match (i / 16) % 4 {
        0 => if i == 0 { 1.0 } else { rng.next_f32() * 4.0 },
        1 => (i as f32 * 0.05).sin(),
        2 => if i % 32 < 16 { 1.0 } else { -1.0 },
        _ => 0.0,
    }
}
fn law_no_nan(law: &LawDecl, ir: &DspIr, seed: u64, cases: usize) -> DspLawOutcome {
    let mut rng = SplitMix64::new(seed);
    let mut g = SimGraph::new(ir, ir.sample_rate as f32, param_map(ir));
    let n = cases.saturating_mul(4).max(4);
    let mut bad = 0usize;
    for i in 0..n {
        let y = g.step(input_probe(i, &mut rng));
        let subnormal = ir.denormal_flush && y != 0.0 && y.abs() < f32::MIN_POSITIVE;
        if !y.is_finite() || subnormal { bad += 1; }
    }
    outcome(&law.name, law.kind.as_str(), bad == 0, cases, format!("{n} samples; non_finite_or_subnormal={bad}"))
}
fn law_bounded(law: &LawDecl, ir: &DspIr, seed: u64, cases: usize) -> DspLawOutcome {
    let max_abs = law.max_abs.unwrap_or(1.0) as f32;
    let mut rng = SplitMix64::new(seed);
    let mut g = SimGraph::new(ir, ir.sample_rate as f32, param_map(ir));
    let n = cases.saturating_mul(4).max(4);
    let mut peak = 0.0f32;
    let mut over = 0usize;
    let mut non_finite = 0usize;
    for i in 0..n {
        let drive = if (i / 8) % 2 == 0 { 1.0 } else { 2.0 };
        let base = match (i / 4) % 4 { 0 => 1.0, 1 => -1.0, _ => rng.next_f32() };
        let y = g.step(base * drive);
        if !y.is_finite() {
            non_finite += 1;
            over += 1;
        } else {
            peak = peak.max(y.abs());
            if y.abs() > max_abs + 1.0e-6 { over += 1; }
        }
    }
    outcome(&law.name, law.kind.as_str(), over == 0 && non_finite == 0 && peak.is_finite(), cases, format!("peak_abs={peak:.6} max_abs={max_abs:.6} overshoot_samples={over} non_finite={non_finite}"))
}
fn law_param_clamp(law: &LawDecl, ir: &DspIr, seed: u64) -> DspLawOutcome {
    let mut bad = 0usize;
    let mut tested = 0usize;
    let mut lo_params = HashMap::new();
    let mut hi_params = HashMap::new();
    for p in &ir.params {
        let Some((lo, hi)) = param_bounds(p) else {
            bad += 1;
            tested += 1;
            continue;
        };
        if p.kind != ParamKind::Bool && (!p.default_f64.is_finite() || p.default_f64 < lo - 1.0e-9 || p.default_f64 > hi + 1.0e-9) {
            bad += 1;
        }
        let probes = [lo - 100.0, hi + 100.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, p.default_f64, lo, hi];
        for &raw in &probes {
            let v = clamp_param(p, raw, lo, hi);
            tested += 1;
            if !v.is_finite() || v < lo - 1.0e-9 || v > hi + 1.0e-9 { bad += 1; }
        }
        lo_params.insert(p.name.clone(), lo as f32);
        hi_params.insert(p.name.clone(), hi as f32);
    }
    for corner in [lo_params, hi_params] {
        let mut rng = SplitMix64::new(seed);
        let mut g = SimGraph::new(ir, ir.sample_rate as f32, corner);
        for i in 0..16 {
            let y = g.step(input_probe(i, &mut rng));
            tested += 1;
            if !y.is_finite() { bad += 1; }
        }
    }
    outcome(&law.name, law.kind.as_str(), bad == 0, tested.max(1), format!("{} params; out_of_range={bad}", ir.params.len()))
}
fn law_dc_safe(law: &LawDecl, ir: &DspIr, cases: usize) -> DspLawOutcome {
    let mut g = SimGraph::new(ir, ir.sample_rate as f32, param_map(ir));
    let n = 16_384usize.max(cases.saturating_mul(8));
    let mut tail = 0.0f64;
    let mut tail_n = 0usize;
    for i in 0..n {
        let y = g.step(0.5);
        if i >= n - 256 { tail += y as f64; tail_n += 1; }
    }
    let mean = if tail_n == 0 { 0.0 } else { tail / tail_n as f64 };
    let has_block = ir.nodes.iter().any(|n| matches!(n.kind, NodeKind::DcBlock | NodeKind::Highpass));
    outcome(&law.name, law.kind.as_str(), mean.is_finite() && mean.abs() < 0.05, cases, format!("tail_dc_mean={mean:.6} dc_blocking_stage={has_block}"))
}
fn law_cross_rate(law: &LawDecl, ir: &DspIr, seed: u64, cases: usize) -> DspLawOutcome {
    let mut bad = 0usize;
    let mut worst = 0.0f32;
    for &rate in &[44_100.0f32, 48_000.0, 96_000.0] {
        let mut rng = SplitMix64::new(seed ^ rate.to_bits() as u64);
        let mut g = SimGraph::new(ir, rate, param_map(ir));
        let n = cases.saturating_mul(4).max(4);
        for i in 0..n {
            let y = g.step(input_probe(i, &mut rng));
            if !y.is_finite() || y.abs() > 1.0e6 {
                bad += 1;
            } else {
                worst = worst.max(y.abs());
            }
        }
    }
    outcome(&law.name, law.kind.as_str(), bad == 0, cases.saturating_mul(3).max(1), format!("rates=44100/48000/96000 peak_abs={worst:.6} unstable={bad}"))
}
fn law_bypass(law: &LawDecl, ir: &DspIr, seed: u64, cases: usize) -> DspLawOutcome {
    let has_bypass = ir.params.iter().any(|p| p.name == "bypass" && p.kind == ParamKind::Bool);
    if !has_bypass {
        return outcome(&law.name, law.kind.as_str(), false, cases, "missing param :bypass, type: :bool".to_string());
    }
    let mut params = param_map(ir);
    params.insert("bypass".to_string(), 1.0);
    let mut rng = SplitMix64::new(seed);
    let mut g = SimGraph::new(ir, ir.sample_rate as f32, params);
    let n = cases.saturating_mul(4).max(4);
    let mut mismatched = 0usize;
    let mut worst = 0.0f32;
    for i in 0..n {
        let x = input_probe(i, &mut rng);
        let y = g.step(x);
        let d = (y - sanitize(x, ir.denormal_flush)).abs();
        if !d.is_finite() || d > 1.0e-6 {
            mismatched += 1;
        } else if d > worst {
            worst = d;
        }
    }
    outcome(&law.name, law.kind.as_str(), mismatched == 0, cases, format!("max_abs_diff={worst:.3e} mismatched_samples={mismatched}"))
}
fn config_invariants(ir: &DspIr) -> DspLawOutcome {
    let sr_ok = (8_000..=384_000).contains(&ir.sample_rate);
    let block_ok = ir.block_size >= 16 && ir.block_size <= 8_192 && (ir.block_size & (ir.block_size - 1)) == 0;
    let ch_ok = (1..=16).contains(&ir.in_channels) && (1..=16).contains(&ir.out_channels);
    let mut delay_ok = true;
    let mut caps = Vec::new();
    for n in &ir.nodes {
        if matches!(n.kind, NodeKind::Delay | NodeKind::Chorus) {
            let c = delay_cap(ir, n);
            caps.push(c);
            if c < 64 || c > 65_536 { delay_ok = false; }
        }
    }
    let passed = sr_ok && block_ok && ch_ok && delay_ok;
    outcome("config_invariants", "config_bounds", passed, 1, format!("sample_rate={} block_size={} channels={}/{} delay_caps={:?}", ir.sample_rate, ir.block_size, ir.in_channels, ir.out_channels, caps))
}

/// Evaluate every declared Tier-0 DSP law for an analyzed unit.
pub fn eval_dsp_laws(ir: &DspIr, seed: u64, cases_override: Option<usize>) -> DspLawReport {
    let cases = cases_override.unwrap_or(64).max(1);
    let laws: Vec<DspLawOutcome> = if ir.laws.is_empty() {
        vec![config_invariants(ir)]
    } else {
        ir.laws.iter().enumerate().map(|(i, law)| {
            let s = seed ^ 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(i as u64 + 1);
            match law.kind {
                LawKind::NoNanOutput => law_no_nan(law, ir, s, cases),
                LawKind::BoundedOutput => law_bounded(law, ir, s, cases),
                LawKind::ParamClamp => law_param_clamp(law, ir, s),
                LawKind::DcSafe => law_dc_safe(law, ir, cases),
                LawKind::CrossRateStable => law_cross_rate(law, ir, s, cases),
                LawKind::BypassIdentity => law_bypass(law, ir, s, cases),
            }
        }).collect()
    };
    let passed = laws.iter().all(|l| l.passed);
    DspLawReport { unit: ir.name.clone(), sample_rate: ir.sample_rate, block_size: ir.block_size, seed_hex: format!("{seed:016x}"), passed, laws }
}

/// Render a DSP law report as human-readable text or pretty JSON.
pub fn format_dsp_law_report(file: &str, report: &DspLawReport, format: &str) -> Result<String, String> {
    if format == "json" {
        return serde_json::to_string_pretty(report).map_err(|e| format!("failed to serialize DSP law JSON: {e}"));
    }
    let status = if report.passed { "PASS" } else { "FAIL" };
    let mut out = String::new();
    out.push_str(&format!("dsp law  {}  [{status}]\n  file:        {file}\n  sample_rate: {}\n  block_size:  {}\n  seed:        0x{}\n", report.unit, report.sample_rate, report.block_size, report.seed_hex));
    let passed = report.laws.iter().filter(|l| l.passed).count();
    out.push_str(&format!("laws ({passed}/{}):\n", report.laws.len()));
    for law in &report.laws {
        let tag = if law.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{tag}] {} ({}): {}\n", law.name, law.kind, law.detail));
    }
    Ok(out.trim_end().to_string())
}
