use crate::ir::{to_snake_ident, DspIr, NodeArg, NodeDecl, NodeKind, ParamKind, ParamUnit};
use std::collections::HashMap;
use std::fmt::Write as _;

fn has_fb_route(ir: &DspIr, node_name: &str) -> bool {
    ir.routes.iter().any(|r| r.feedback && r.from == node_name)
}

fn work_channels(ir: &DspIr) -> usize {
    (ir.in_channels.max(ir.out_channels) as usize).max(1)
}

fn delay_cap(ir: &DspIr, node: &NodeDecl) -> usize {
    let max_ms = match node.args.get("max_ms") {
        Some(NodeArg::Float(f)) => *f,
        Some(NodeArg::Int(i)) => *i as f64,
        _ => if matches!(node.kind, NodeKind::Chorus) { 50.0 } else { 500.0 },
    };
    let sr = (ir.sample_rate.max(48_000)) as f64;
    let raw = ((max_ms / 1000.0) * sr).ceil() as usize + 4;
    raw.clamp(64, 65_536)
}

fn arg_f32(node: &NodeDecl, key: &str, default_val: f32) -> String {
    match node.args.get(key) {
        Some(NodeArg::Float(f)) => format!("{f:.6}_f32"),
        Some(NodeArg::Int(i)) => format!("{}.0_f32", i),
        Some(NodeArg::ParamRef(p)) => format!("p_{}", to_snake_ident(p)),
        Some(NodeArg::Bool(b)) => if *b { "1.0_f32".to_string() } else { "0.0_f32".to_string() },
        Some(NodeArg::Symbol(_)) | None => format!("{default_val:.6}_f32"),
    }
}

fn arg_is_db_param(node: &NodeDecl, key: &str, units: &HashMap<String, ParamUnit>) -> bool {
    match node.args.get(key) {
        Some(NodeArg::ParamRef(p)) => units.get(p) == Some(&ParamUnit::Db),
        _ => false,
    }
}

fn arg_sym<'a>(node: &'a NodeDecl, key: &str, default_val: &'a str) -> &'a str {
    match node.args.get(key) {
        Some(NodeArg::Symbol(s)) => s.as_str(),
        _ => default_val,
    }
}

/// Emit src/graph.rs: 100% no_std, zero-allocation, deterministic RT DSP graph engine.
pub fn emit_graph_rs(ir: &DspIr) -> String {
    let work_ch = work_channels(ir);
    let in_ch = ir.in_channels as usize;
    let out_ch = ir.out_channels as usize;
    let has_bypass = ir.params.iter().any(|p| p.name == "bypass" && p.kind == ParamKind::Bool);
    let param_units: HashMap<String, ParamUnit> = ir.params.iter().map(|p| (p.name.clone(), p.unit)).collect();
    let node_by_name: HashMap<&str, &NodeDecl> = ir.nodes.iter().map(|n| (n.name.as_str(), n)).collect();
    let has_direct_kernel = ir.nodes.iter().any(|n| matches!(n.kind, NodeKind::DirectKernel { .. }));

    let mut s = String::new();
    s.push_str("#[allow(unused_imports)]\nuse super::frame::{\n");
    s.push_str("    abs_f32, clamp_f32, db_to_lin, exp_f32, floor_f32, sanitize_sample, sin_f32, tan_f32,\n");
    s.push_str("    ParamBlock, ParamSmoother, BLOCK_SIZE,\n");
    s.push_str("};\n\n");
    let _ = writeln!(s, "pub const IN_CH: usize = {in_ch};");
    let _ = writeln!(s, "pub const OUT_CH: usize = {out_ch};");
    let _ = writeln!(s, "pub const WORK_CH: usize = {work_ch};\n");

    s.push_str(NODE_PRIMITIVES);

    if has_direct_kernel {
        s.push_str("/// Zero-allocation direct kernel trait compatible with r2r-zero-dsl (over: :direct).\n");
        s.push_str("pub trait DirectKernel {\n    fn process(&mut self, x: f32, sample_rate: f32) -> f32;\n}\n\n");
        s.push_str("#[derive(Debug, Clone, Copy, Default)]\npub struct IdentityDirectKernel;\n");
        s.push_str("impl DirectKernel for IdentityDirectKernel {\n    fn process(&mut self, x: f32, _sr: f32) -> f32 { sanitize_sample(x) }\n}\n\n");
    }

    s.push_str("/// Real-time audio DSP graph processor (zero heap allocation, no_std safe).\n");
    s.push_str("#[derive(Debug, Clone)]\npub struct DspEngine {\n");
    s.push_str("    sample_rate: f32,\n");
    for p in &ir.params {
        let _ = writeln!(s, "    sm_{}: ParamSmoother,", to_snake_ident(&p.name));
    }
    for name in &ir.topo_order {
        let n = node_by_name[name.as_str()];
        let ident = to_snake_ident(&n.name);
        match &n.kind {
            NodeKind::Sine | NodeKind::Saw | NodeKind::Square | NodeKind::Triangle | NodeKind::Noise | NodeKind::Lfo => {
                let _ = writeln!(s, "    st_{ident}: OscState,");
            }
            NodeKind::Lowpass | NodeKind::Highpass | NodeKind::Bandpass | NodeKind::Notch | NodeKind::Svf | NodeKind::Biquad => {
                let _ = writeln!(s, "    st_{ident}: SvfState,");
            }
            NodeKind::DcBlock => { let _ = writeln!(s, "    st_{ident}: DcBlockState,"); }
            NodeKind::Limiter => { let _ = writeln!(s, "    st_{ident}: LimiterState,"); }
            NodeKind::Compressor => { let _ = writeln!(s, "    st_{ident}: CompressorState,"); }
            NodeKind::Envelope => { let _ = writeln!(s, "    st_{ident}: EnvelopeState,"); }
            NodeKind::Delay => {
                let cap = delay_cap(ir, n);
                let _ = writeln!(s, "    st_{ident}: DelayLine<{cap}>,");
                if has_fb_route(ir, &n.name) {
                    let _ = writeln!(s, "    fb_{ident}: [f32; WORK_CH],");
                }
            }
            NodeKind::Chorus => {
                let cap = delay_cap(ir, n);
                let _ = writeln!(s, "    st_{ident}: DelayLine<{cap}>,");
                let _ = writeln!(s, "    lfo_{ident}: OscState,");
            }
            NodeKind::Gain | NodeKind::TanhDrive | NodeKind::SoftClip | NodeKind::HardClip | NodeKind::Mix | NodeKind::DirectKernel { .. } => {}
        }
    }
    s.push_str("}\n\nimpl DspEngine {\n");
    s.push_str("    pub fn new(sample_rate: f32) -> Self {\n");
    s.push_str("        let sr = clamp_f32(sample_rate, 8_000.0, 384_000.0);\n        Self {\n");
    s.push_str("            sample_rate: sr,\n");
    for p in &ir.params {
        let _ = writeln!(
            s,
            "            sm_{}: ParamSmoother::new({:.6}_f32, {:.6}_f32, sr),",
            to_snake_ident(&p.name), p.default_f64, p.smooth_ms
        );
    }
    for name in &ir.topo_order {
        let n = node_by_name[name.as_str()];
        let ident = to_snake_ident(&n.name);
        match &n.kind {
            NodeKind::Sine | NodeKind::Saw | NodeKind::Square | NodeKind::Triangle | NodeKind::Noise | NodeKind::Lfo => {
                let _ = writeln!(s, "            st_{ident}: OscState::new(),");
            }
            NodeKind::Lowpass | NodeKind::Highpass | NodeKind::Bandpass | NodeKind::Notch | NodeKind::Svf | NodeKind::Biquad => {
                let _ = writeln!(s, "            st_{ident}: SvfState::new(),");
            }
            NodeKind::DcBlock => { let _ = writeln!(s, "            st_{ident}: DcBlockState::new(),"); }
            NodeKind::Limiter => { let _ = writeln!(s, "            st_{ident}: LimiterState::new(),"); }
            NodeKind::Compressor => { let _ = writeln!(s, "            st_{ident}: CompressorState::new(),"); }
            NodeKind::Envelope => { let _ = writeln!(s, "            st_{ident}: EnvelopeState::new(),"); }
            NodeKind::Delay => {
                let _ = writeln!(s, "            st_{ident}: DelayLine::new(),");
                if has_fb_route(ir, &n.name) {
                    let _ = writeln!(s, "            fb_{ident}: [0.0; WORK_CH],");
                }
            }
            NodeKind::Chorus => {
                let _ = writeln!(s, "            st_{ident}: DelayLine::new(),");
                let _ = writeln!(s, "            lfo_{ident}: OscState::new(),");
            }
            NodeKind::Gain | NodeKind::TanhDrive | NodeKind::SoftClip | NodeKind::HardClip | NodeKind::Mix | NodeKind::DirectKernel { .. } => {}
        }
    }
    s.push_str("        }\n    }\n\n");

    s.push_str("    pub fn sample_rate(&self) -> f32 { self.sample_rate }\n\n");
    s.push_str("    pub fn set_sample_rate(&mut self, sample_rate: f32) {\n");
    s.push_str("        self.sample_rate = clamp_f32(sample_rate, 8_000.0, 384_000.0);\n");
    for p in &ir.params {
        let _ = writeln!(s, "        self.sm_{}.set_sample_rate(self.sample_rate);", to_snake_ident(&p.name));
    }
    s.push_str("    }\n\n");

    s.push_str("    pub fn reset(&mut self) {\n");
    for p in &ir.params {
        let _ = writeln!(s, "        self.sm_{}.reset({:.6}_f32);", to_snake_ident(&p.name), p.default_f64);
    }
    for name in &ir.topo_order {
        let n = node_by_name[name.as_str()];
        let ident = to_snake_ident(&n.name);
        match &n.kind {
            NodeKind::Sine | NodeKind::Saw | NodeKind::Square | NodeKind::Triangle | NodeKind::Noise | NodeKind::Lfo
            | NodeKind::Lowpass | NodeKind::Highpass | NodeKind::Bandpass | NodeKind::Notch | NodeKind::Svf | NodeKind::Biquad
            | NodeKind::DcBlock | NodeKind::Limiter | NodeKind::Compressor | NodeKind::Envelope => {
                let _ = writeln!(s, "        self.st_{ident}.reset();");
            }
            NodeKind::Delay => {
                let _ = writeln!(s, "        self.st_{ident}.reset();");
                if has_fb_route(ir, &n.name) {
                    let _ = writeln!(s, "        self.fb_{ident} = [0.0; WORK_CH];");
                }
            }
            NodeKind::Chorus => {
                let _ = writeln!(s, "        self.st_{ident}.reset();");
                let _ = writeln!(s, "        self.lfo_{ident}.reset();");
            }
            NodeKind::Gain | NodeKind::TanhDrive | NodeKind::SoftClip | NodeKind::HardClip | NodeKind::Mix | NodeKind::DirectKernel { .. } => {}
        }
    }
    s.push_str("    }\n\n");

    s.push_str("    #[allow(unused_variables, unused_mut)]\n");
    s.push_str("    pub fn process_sample(&mut self, input: [f32; IN_CH], params: &ParamBlock) -> [f32; OUT_CH] {\n");
    s.push_str("        let sr = self.sample_rate;\n");
    s.push_str("        let clamped = params.clamped();\n");
    for p in &ir.params {
        let f = to_snake_ident(&p.name);
        let _ = writeln!(s, "        self.sm_{f}.set_target(clamped.{f});");
        let _ = writeln!(s, "        let p_{f} = self.sm_{f}.next();");
    }
    s.push_str("        let mut dry_in = [0.0_f32; WORK_CH];\n");
    s.push_str("        for ch in 0..WORK_CH { dry_in[ch] = sanitize_sample(input[ch % IN_CH]); }\n");
    if has_bypass {
        s.push_str("        if clamped.bypass >= 0.5_f32 {\n");
        s.push_str("            let mut out = [0.0_f32; OUT_CH];\n");
        s.push_str("            for ch in 0..OUT_CH { out[ch] = dry_in[ch % WORK_CH]; }\n");
        s.push_str("            return out;\n        }\n");
    }

    for name in &ir.topo_order {
        let n = node_by_name[name.as_str()];
        emit_node_step(&mut s, ir, n, &param_units);
    }

    s.push_str("        let mut final_bus = [0.0_f32; WORK_CH];\n");
    for r in &ir.routes {
        if r.to == "output" {
            let src_expr = if r.from == "input" {
                "dry_in".to_string()
            } else {
                format!("node_{}", to_snake_ident(&r.from))
            };
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ final_bus[ch] = sanitize_sample(final_bus[ch] + {src_expr}[ch]); }}");
        }
    }
    s.push_str("        let mut out = [0.0_f32; OUT_CH];\n");
    s.push_str("        for ch in 0..OUT_CH { out[ch] = sanitize_sample(final_bus[ch % WORK_CH]); }\n");
    s.push_str("        out\n    }\n\n");

    s.push_str("    pub fn process_block(\n        &mut self,\n");
    s.push_str("        input: &[[f32; BLOCK_SIZE]; IN_CH],\n        output: &mut [[f32; BLOCK_SIZE]; OUT_CH],\n");
    s.push_str("        len: usize,\n        params: &ParamBlock,\n    ) {\n");
    s.push_str("        let n = len.min(BLOCK_SIZE);\n        for i in 0..n {\n");
    s.push_str("            let mut frame = [0.0_f32; IN_CH];\n            for ch in 0..IN_CH { frame[ch] = input[ch][i]; }\n");
    s.push_str("            let y = self.process_sample(frame, params);\n");
    s.push_str("            for ch in 0..OUT_CH { output[ch][i] = y[ch]; }\n        }\n    }\n\n");

    s.push_str("    pub fn process_interleaved(&mut self, input: &[f32], output: &mut [f32], params: &ParamBlock) {\n");
    s.push_str("        let frames = (input.len() / IN_CH).min(output.len() / OUT_CH);\n        for f in 0..frames {\n");
    s.push_str("            let mut frame = [0.0_f32; IN_CH];\n");
    s.push_str("            for ch in 0..IN_CH { frame[ch] = input[f * IN_CH + ch]; }\n");
    s.push_str("            let y = self.process_sample(frame, params);\n");
    s.push_str("            for ch in 0..OUT_CH { output[f * OUT_CH + ch] = y[ch]; }\n        }\n    }\n}\n");
    s
}

fn emit_node_step(s: &mut String, ir: &DspIr, n: &NodeDecl, units: &HashMap<String, ParamUnit>) {
    let ident = to_snake_ident(&n.name);
    let incoming: Vec<&crate::ir::RouteDecl> = ir.routes.iter().filter(|r| r.to == n.name).collect();
    let _ = writeln!(s, "        let mut sig_{ident} = [0.0_f32; WORK_CH];");
    if matches!(n.kind, NodeKind::Mix) {
        let mix_e = arg_f32(n, "mix", 0.5);
        let _ = writeln!(s, "        let mut node_{ident} = [0.0_f32; WORK_CH];");
        let _ = writeln!(s, "        let m_{ident} = clamp_f32({mix_e}, 0.0, 1.0);");
        if incoming.len() >= 2 {
            let dry_e = edge_expr(incoming[0]);
            let _ = writeln!(s, "        let mut wet_{ident} = [0.0_f32; WORK_CH];");
            for r in &incoming[1..] {
                let we = edge_expr(r);
                let _ = writeln!(s, "        for ch in 0..WORK_CH {{ wet_{ident}[ch] = sanitize_sample(wet_{ident}[ch] + {we}[ch]); }}");
            }
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample({dry_e}[ch] * (1.0 - m_{ident}) + wet_{ident}[ch] * m_{ident}); }}");
        } else if let Some(first) = incoming.first() {
            let we = edge_expr(first);
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(dry_in[ch] * (1.0 - m_{ident}) + {we}[ch] * m_{ident}); }}");
        }
        return;
    }

    for r in &incoming {
        let src_e = edge_expr(r);
        let _ = writeln!(s, "        for ch in 0..WORK_CH {{ sig_{ident}[ch] = sanitize_sample(sig_{ident}[ch] + {src_e}[ch]); }}");
    }
    let _ = writeln!(s, "        let mut node_{ident} = [0.0_f32; WORK_CH];");
    match &n.kind {
        NodeKind::Sine | NodeKind::Saw | NodeKind::Square | NodeKind::Triangle | NodeKind::Noise => {
            let freq = arg_f32(n, "freq_hz", 440.0);
            let amp = arg_f32(n, "gain", 0.5);
            let method = match n.kind {
                NodeKind::Sine => "next_sine", NodeKind::Saw => "next_saw",
                NodeKind::Square => "next_square", NodeKind::Triangle => "next_triangle",
                _ => "next_noise",
            };
            let _ = writeln!(s, "        let osc_{ident} = self.st_{ident}.{method}({freq}, sr) * {amp};");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(sig_{ident}[ch] + osc_{ident}); }}");
        }
        NodeKind::Lfo => {
            let rate = arg_f32(n, "rate_hz", 2.0);
            let depth = arg_f32(n, "depth", 0.5);
            let _ = writeln!(s, "        let lfo_{ident} = self.st_{ident}.next_sine({rate}, sr) * {depth};");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(sig_{ident}[ch] + lfo_{ident}); }}");
        }
        NodeKind::Lowpass | NodeKind::Highpass | NodeKind::Bandpass | NodeKind::Notch | NodeKind::Svf | NodeKind::Biquad => {
            let cutoff = arg_f32(n, "cutoff", 4_000.0);
            let q = arg_f32(n, "q", 0.707);
            let mode = match n.kind {
                NodeKind::Lowpass => 0, NodeKind::Highpass => 1, NodeKind::Bandpass => 2, NodeKind::Notch => 3,
                _ => match arg_sym(n, "mode", "lowpass") {
                    "highpass" => 1, "bandpass" => 2, "notch" => 3, _ => 0,
                },
            };
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = self.st_{ident}.process(ch, sig_{ident}[ch], {cutoff}, {q}, sr, {mode}); }}");
        }
        NodeKind::DcBlock => {
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = self.st_{ident}.process(ch, sig_{ident}[ch], sr); }}");
        }
        NodeKind::Gain => {
            let expr = if n.args.contains_key("gain_db") {
                format!("db_to_lin({})", arg_f32(n, "gain_db", 0.0))
            } else if arg_is_db_param(n, "gain", units) {
                format!("db_to_lin({})", arg_f32(n, "gain", 0.0))
            } else {
                arg_f32(n, "gain", 1.0)
            };
            let _ = writeln!(s, "        let g_{ident} = {expr};");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(sig_{ident}[ch] * g_{ident}); }}");
        }
        NodeKind::TanhDrive => {
            let drv = arg_f32(n, "drive", 1.0);
            let scale = if arg_is_db_param(n, "drive", units) { format!("db_to_lin({drv})") } else { format!("clamp_f32({drv}, 0.01, 64.0)") };
            let _ = writeln!(s, "        let drv_{ident} = {scale};");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(super::frame::tanh_f32(sig_{ident}[ch] * drv_{ident})); }}");
        }
        NodeKind::SoftClip => {
            let drv = arg_f32(n, "drive", 1.0);
            let scale = if arg_is_db_param(n, "drive", units) { format!("db_to_lin({drv})") } else { format!("clamp_f32({drv}, 0.01, 64.0)") };
            let _ = writeln!(s, "        let drv_{ident} = {scale};");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ let v = sig_{ident}[ch] * drv_{ident}; node_{ident}[ch] = sanitize_sample(v / (1.0 + abs_f32(v))); }}");
        }
        NodeKind::HardClip => {
            let drv = arg_f32(n, "drive", 1.0);
            let scale = if arg_is_db_param(n, "drive", units) { format!("db_to_lin({drv})") } else { format!("clamp_f32({drv}, 0.01, 64.0)") };
            let ceil = arg_f32(n, "ceiling", 1.0);
            let _ = writeln!(s, "        let drv_{ident} = {scale};");
            let _ = writeln!(s, "        let c_{ident} = abs_f32({ceil});");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(clamp_f32(sig_{ident}[ch] * drv_{ident}, -c_{ident}, c_{ident})); }}");
        }
        NodeKind::Limiter => {
            let thr = arg_f32(n, "threshold_db", -0.5);
            let rel = arg_f32(n, "release_ms", 50.0);
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = self.st_{ident}.process(ch, sig_{ident}[ch], {thr}, {rel}, sr); }}");
        }
        NodeKind::Compressor => {
            let thr = arg_f32(n, "threshold_db", -12.0);
            let ratio = arg_f32(n, "ratio", 4.0);
            let atk = arg_f32(n, "attack_ms", 10.0);
            let rel = arg_f32(n, "release_ms", 80.0);
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = self.st_{ident}.process(ch, sig_{ident}[ch], {thr}, {ratio}, {atk}, {rel}, sr); }}");
        }
        NodeKind::Delay => {
            let dms = arg_f32(n, "delay_ms", 100.0);
            let fb = arg_f32(n, "feedback", 0.0);
            let wet = arg_f32(n, "mix", 0.5);
            let store_fb = if has_fb_route(ir, &n.name) { format!("self.fb_{ident}[ch] = d; ") } else { String::new() };
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ let d = self.st_{ident}.process(ch, sig_{ident}[ch], {dms}, {fb}, sr); {store_fb}let m = clamp_f32({wet}, 0.0, 1.0); node_{ident}[ch] = sanitize_sample(sig_{ident}[ch] * (1.0 - m) + d * m); }}");
        }
        NodeKind::Chorus => {
            let rate = arg_f32(n, "rate_hz", 1.2);
            let depth = arg_f32(n, "depth_ms", 4.0);
            let wet = arg_f32(n, "mix", 0.5);
            let _ = writeln!(s, "        let mod_{ident} = 10.0 + self.lfo_{ident}.next_sine({rate}, sr) * clamp_f32({depth}, 0.1, 15.0);");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ let d = self.st_{ident}.process(ch, sig_{ident}[ch], mod_{ident}, 0.0, sr); let m = clamp_f32({wet}, 0.0, 1.0); node_{ident}[ch] = sanitize_sample(sig_{ident}[ch] * (1.0 - m) + d * m); }}");
        }
        NodeKind::Envelope => {
            let atk = arg_f32(n, "attack_ms", 5.0);
            let rel = arg_f32(n, "release_ms", 50.0);
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = self.st_{ident}.process(ch, sig_{ident}[ch], {atk}, {rel}, sr); }}");
        }
        NodeKind::DirectKernel { .. } => {
            let _ = writeln!(s, "        let mut k_{ident} = IdentityDirectKernel;");
            let _ = writeln!(s, "        for ch in 0..WORK_CH {{ node_{ident}[ch] = sanitize_sample(k_{ident}.process(sig_{ident}[ch], sr)); }}");
        }
        NodeKind::Mix => unreachable!(),
    }
}

fn edge_expr(r: &crate::ir::RouteDecl) -> String {
    if r.from == "input" {
        "dry_in".to_string()
    } else if r.feedback {
        format!("self.fb_{}", to_snake_ident(&r.from))
    } else {
        format!("node_{}", to_snake_ident(&r.from))
    }
}

const NODE_PRIMITIVES: &str = r#"#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct OscState { phase: f32, rng: u32 }

#[allow(dead_code)]
impl OscState {
    fn new() -> Self { Self { phase: 0.0, rng: 0x1234_5678 } }
    fn reset(&mut self) { self.phase = 0.0; self.rng = 0x1234_5678; }
    fn step(&mut self, freq_hz: f32, sr: f32) -> f32 {
        let f = clamp_f32(freq_hz, 0.01, 0.45 * sr);
        let p = self.phase;
        self.phase += f / sr;
        if self.phase >= 1.0 { self.phase -= floor_f32(self.phase); }
        p
    }
    fn next_sine(&mut self, freq_hz: f32, sr: f32) -> f32 { sin_f32(self.step(freq_hz, sr) * core::f32::consts::TAU) }
    fn next_saw(&mut self, freq_hz: f32, sr: f32) -> f32 { 2.0 * self.step(freq_hz, sr) - 1.0 }
    fn next_square(&mut self, freq_hz: f32, sr: f32) -> f32 { if self.step(freq_hz, sr) < 0.5 { 1.0 } else { -1.0 } }
    fn next_triangle(&mut self, freq_hz: f32, sr: f32) -> f32 { 4.0 * abs_f32(self.step(freq_hz, sr) - 0.5) - 1.0 }
    fn next_noise(&mut self, _freq_hz: f32, _sr: f32) -> f32 {
        let mut x = self.rng;
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        self.rng = x;
        ((x as f32) / (u32::MAX as f32)) * 2.0 - 1.0
    }
}

/// Cytomic TPT state-variable filter (unconditionally stable across rate & cutoff modulation).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct SvfState { ic1eq: [f32; WORK_CH], ic2eq: [f32; WORK_CH] }

#[allow(dead_code)]
impl SvfState {
    fn new() -> Self { Self { ic1eq: [0.0; WORK_CH], ic2eq: [0.0; WORK_CH] } }
    fn reset(&mut self) { self.ic1eq = [0.0; WORK_CH]; self.ic2eq = [0.0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, cutoff_hz: f32, q: f32, sr: f32, mode: u8) -> f32 {
        let x = sanitize_sample(x_in);
        let fc = clamp_f32(cutoff_hz, 10.0, 0.45 * sr);
        let qc = clamp_f32(q, 0.1, 20.0);
        let g = tan_f32(core::f32::consts::PI * fc / sr);
        let k = 1.0 / qc;
        let a1 = 1.0 / (1.0 + g * (g + k));
        let a2 = g * a1;
        let a3 = g * a2;
        let v3 = x - self.ic2eq[ch];
        let v1 = a1 * self.ic1eq[ch] + a2 * v3;
        let v2 = self.ic2eq[ch] + a2 * self.ic1eq[ch] + a3 * v3;
        self.ic1eq[ch] = sanitize_sample(2.0 * v1 - self.ic1eq[ch]);
        self.ic2eq[ch] = sanitize_sample(2.0 * v2 - self.ic2eq[ch]);
        let y = match mode { 1 => x - k * v1 - v2, 2 => v1, 3 => x - k * v1, _ => v2 };
        sanitize_sample(y)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct DcBlockState { x1: [f32; WORK_CH], y1: [f32; WORK_CH] }

#[allow(dead_code)]
impl DcBlockState {
    fn new() -> Self { Self { x1: [0.0; WORK_CH], y1: [0.0; WORK_CH] } }
    fn reset(&mut self) { self.x1 = [0.0; WORK_CH]; self.y1 = [0.0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, sr: f32) -> f32 {
        let x = sanitize_sample(x_in);
        let r = clamp_f32(1.0 - (core::f32::consts::TAU * 5.0 / sr), 0.9, 0.9999);
        let y = sanitize_sample(x - self.x1[ch] + r * self.y1[ch]);
        self.x1[ch] = x;
        self.y1[ch] = y;
        y
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct DelayLine<const CAP: usize> { buf: [[f32; CAP]; WORK_CH], write_idx: [usize; WORK_CH] }

#[allow(dead_code)]
impl<const CAP: usize> DelayLine<CAP> {
    fn new() -> Self { Self { buf: [[0.0; CAP]; WORK_CH], write_idx: [0; WORK_CH] } }
    fn reset(&mut self) { self.buf = [[0.0; CAP]; WORK_CH]; self.write_idx = [0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, delay_ms: f32, feedback: f32, sr: f32) -> f32 {
        let x = sanitize_sample(x_in);
        let max_samp = (CAP.saturating_sub(2)) as f32;
        let delay_s = clamp_f32(delay_ms * 0.001_f32 * sr, 1.0, max_samp);
        let d_int = floor_f32(delay_s) as usize;
        let frac = delay_s - (d_int as f32);
        let w = self.write_idx[ch];
        let r0 = (w + CAP - (d_int % CAP)) % CAP;
        let r1 = (w + CAP - ((d_int + 1) % CAP)) % CAP;
        let delayed = sanitize_sample(self.buf[ch][r0] * (1.0 - frac) + self.buf[ch][r1] * frac);
        let fb = clamp_f32(feedback, -0.95, 0.95);
        self.buf[ch][w] = sanitize_sample(x + delayed * fb);
        self.write_idx[ch] = (w + 1) % CAP;
        delayed
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct LimiterState { env: [f32; WORK_CH] }

#[allow(dead_code)]
impl LimiterState {
    fn new() -> Self { Self { env: [0.0; WORK_CH] } }
    fn reset(&mut self) { self.env = [0.0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, threshold_db: f32, release_ms: f32, sr: f32) -> f32 {
        let x = sanitize_sample(x_in);
        let ceil = db_to_lin(clamp_f32(threshold_db, -48.0, 0.0));
        let rel = exp_f32(-1.0 / (0.001_f32 * clamp_f32(release_ms, 1.0, 2000.0) * sr));
        let peak = abs_f32(x);
        let e = if peak > self.env[ch] { peak } else { peak + rel * (self.env[ch] - peak) };
        self.env[ch] = sanitize_sample(e);
        let gain = if self.env[ch] > ceil && self.env[ch] > 1.0e-12_f32 { ceil / self.env[ch] } else { 1.0 };
        sanitize_sample(clamp_f32(x * gain, -ceil, ceil))
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct CompressorState { env: [f32; WORK_CH] }

#[allow(dead_code)]
impl CompressorState {
    fn new() -> Self { Self { env: [0.0; WORK_CH] } }
    fn reset(&mut self) { self.env = [0.0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, threshold_db: f32, ratio: f32, atk_ms: f32, rel_ms: f32, sr: f32) -> f32 {
        let x = sanitize_sample(x_in);
        let thr = db_to_lin(clamp_f32(threshold_db, -60.0, 0.0));
        let rat = clamp_f32(ratio, 1.0, 20.0);
        let ac = exp_f32(-1.0 / (0.001_f32 * clamp_f32(atk_ms, 0.5, 500.0) * sr));
        let rc = exp_f32(-1.0 / (0.001_f32 * clamp_f32(rel_ms, 1.0, 2000.0) * sr));
        let level = abs_f32(x);
        let coeff = if level > self.env[ch] { ac } else { rc };
        self.env[ch] = sanitize_sample(level + coeff * (self.env[ch] - level));
        let gain = if self.env[ch] > thr && self.env[ch] > 1.0e-12_f32 {
            let over = self.env[ch] / thr;
            let target = thr * (1.0 + (over - 1.0) / rat);
            target / self.env[ch]
        } else { 1.0 };
        sanitize_sample(x * gain)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct EnvelopeState { env: [f32; WORK_CH] }

#[allow(dead_code)]
impl EnvelopeState {
    fn new() -> Self { Self { env: [0.0; WORK_CH] } }
    fn reset(&mut self) { self.env = [0.0; WORK_CH]; }
    fn process(&mut self, ch: usize, x_in: f32, atk_ms: f32, rel_ms: f32, sr: f32) -> f32 {
        let x = abs_f32(sanitize_sample(x_in));
        let ac = exp_f32(-1.0 / (0.001_f32 * clamp_f32(atk_ms, 0.5, 500.0) * sr));
        let rc = exp_f32(-1.0 / (0.001_f32 * clamp_f32(rel_ms, 1.0, 2000.0) * sr));
        let coeff = if x > self.env[ch] { ac } else { rc };
        self.env[ch] = sanitize_sample(x + coeff * (self.env[ch] - x));
        self.env[ch]
    }
}

"#;
