use crate::ir::{
    is_valid_ident, is_valid_semver_str, to_pascal_ident, to_snake_ident, DspIr, LawKind, NodeArg,
    NodeKind, ParamCurve, ParamKind,
};
use r2r_core::diagnostic::Span;
use r2r_core::{CompileError, Diagnostic};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn push_err(diags: &mut Vec<Diagnostic>, source: &str, span: Span, code: &str, msg: impl Into<String>) {
    diags.push(Diagnostic::at(source, span, code, msg));
}

fn is_pow2(v: i64) -> bool {
    v > 0 && (v & (v - 1)) == 0
}

fn check_unique(
    diags: &mut Vec<Diagnostic>, source: &str, seen: &mut HashSet<String>,
    name: &str, kind: &str, span: Span,
) {
    if !seen.insert(name.to_string()) {
        push_err(diags, source, span, "E-DSP-DUPLICATE", format!("duplicate {kind} declaration `{name}`"));
    }
}

/// Semantically validate a [`DspIr`], check all invariants, and compute deterministic `topo_order`.
pub fn analyze(ir: &mut DspIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let src = ir.source.clone();

    validate_settings(ir, &src, &mut diags);
    validate_rt_violations(ir, &src, &mut diags);
    let param_kinds = validate_params(ir, &src, &mut diags);
    let node_map = validate_nodes(ir, &src, &param_kinds, &mut diags);
    validate_routes_and_topo(ir, &src, &node_map, &mut diags);
    validate_laws(ir, &src, &param_kinds, &mut diags);

    if diags.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostics(diags))
    }
}

fn validate_settings(ir: &DspIr, src: &str, diags: &mut Vec<Diagnostic>) {
    if ir.name.trim().is_empty() {
        push_err(diags, src, ir.span, "E-DSP-SYNTAX", "dsp specification name cannot be empty");
    }
    if !is_valid_semver_str(&ir.version) {
        push_err(diags, src, ir.span, "E-DSP-SYNTAX", format!("invalid version `{}`", ir.version));
    }
    if ir.target.includes_plugin() && ir.plugin_formats.is_empty() {
        push_err(diags, src, ir.plugin_formats_span, "E-DSP-SYNTAX", "plugin target requires at least one `plugin_format`");
    }
    if !(8_000..=384_000).contains(&ir.sample_rate) {
        push_err(diags, src, ir.sample_rate_span, "E-DSP-BLOCK", format!("sample_rate {} is out of range (expected 8000..=384000)", ir.sample_rate));
    }
    if !(1..=16).contains(&ir.in_channels) {
        push_err(diags, src, ir.in_channels_span, "E-DSP-CHANNELS", format!("in_channels {} is out of range (expected 1..=16)", ir.in_channels));
    }
    if !(1..=16).contains(&ir.out_channels) {
        push_err(diags, src, ir.out_channels_span, "E-DSP-CHANNELS", format!("out_channels {} is out of range (expected 1..=16)", ir.out_channels));
    }
    if !(16..=8_192).contains(&ir.block_size) || !is_pow2(ir.block_size) {
        push_err(diags, src, ir.block_size_span, "E-DSP-BLOCK", format!("block_size {} must be a power of two in 16..=8192", ir.block_size));
    }
}

fn validate_rt_violations(ir: &DspIr, src: &str, diags: &mut Vec<Diagnostic>) {
    for v in &ir.rt_violations {
        push_err(diags, src, v.span, "E-DSP-RT-ALLOC", v.message.clone());
    }
}

fn validate_params(ir: &DspIr, src: &str, diags: &mut Vec<Diagnostic>) -> HashMap<String, ParamKind> {
    let mut seen_params = HashSet::new();
    let mut seen_idents = HashSet::new();
    let mut param_kinds = HashMap::new();

    for p in &ir.params {
        if !is_valid_ident(&p.name) {
            push_err(diags, src, p.span, "E-DSP-SYNTAX", format!("invalid parameter identifier `{}`", p.name));
        }
        let fresh = seen_params.insert(p.name.clone());
        if !fresh {
            push_err(diags, src, p.span, "E-DSP-DUPLICATE", format!("duplicate param declaration `{}`", p.name));
        } else {
            let ident = to_snake_ident(&p.name);
            if !seen_idents.insert(ident.clone()) {
                push_err(diags, src, p.span, "E-DSP-DUPLICATE", format!("parameter `{}` collides on Rust identifier `{ident}`", p.name));
            }
        }
        param_kinds.insert(p.name.clone(), p.kind);

        if !p.smooth_ms.is_finite() || p.smooth_ms < 0.0 || p.smooth_ms > 10_000.0 {
            push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("param `{}` smooth_ms {} must be finite in 0.0..=10000.0", p.name, p.smooth_ms));
        }

        match p.kind {
            ParamKind::Float => {
                if !p.min.is_finite() || !p.max.is_finite() || !p.default_f64.is_finite() {
                    push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("param `{}` bounds and default must be finite", p.name));
                } else {
                    if p.min >= p.max {
                        push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("param `{}` requires min ({}) < max ({})", p.name, p.min, p.max));
                    }
                    if p.default_f64 < p.min || p.default_f64 > p.max {
                        push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("param `{}` default ({}) must lie within {}..={}", p.name, p.default_f64, p.min, p.max));
                    }
                    if p.curve == ParamCurve::Log && p.min <= 0.0 {
                        push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("param `{}` with `:log` curve requires min > 0.0 (got {})", p.name, p.min));
                    }
                }
            }
            ParamKind::Bool => {}
            ParamKind::Enum => {
                if p.enum_values.is_empty() {
                    push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("enum param `{}` requires non-empty `values: [...]`", p.name));
                }
                let mut ev_seen = HashSet::new();
                let mut ev_pascal = HashSet::new();
                for v in &p.enum_values {
                    if !is_valid_ident(v) {
                        push_err(diags, src, p.span, "E-DSP-SYNTAX", format!("enum param `{}` has invalid variant identifier `{v}`", p.name));
                    }
                    if !ev_seen.insert(v.clone()) || !ev_pascal.insert(to_pascal_ident(v)) {
                        push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("enum param `{}` has duplicate or colliding value `{v}`", p.name));
                    }
                }
                if let Some(def) = &p.default_enum {
                    if !p.enum_values.iter().any(|v| v == def) {
                        push_err(diags, src, p.span, "E-DSP-PARAM-RANGE", format!("enum param `{}` default `{def}` is not in `values:`", p.name));
                    }
                }
            }
        }
    }
    param_kinds
}

fn validate_nodes(
    ir: &DspIr, src: &str, param_kinds: &HashMap<String, ParamKind>, diags: &mut Vec<Diagnostic>,
) -> HashMap<String, NodeKind> {
    let mut seen_nodes = HashSet::new();
    let mut seen_node_idents = HashSet::new();
    let mut node_map = HashMap::new();

    for n in &ir.nodes {
        if matches!(n.name.as_str(), "input" | "output") {
            push_err(diags, src, n.span, "E-DSP-DUPLICATE", format!("node name `{}` is reserved for graph I/O", n.name));
            continue;
        }
        if !is_valid_ident(&n.name) {
            push_err(diags, src, n.span, "E-DSP-SYNTAX", format!("invalid node identifier `{}`", n.name));
        }
        check_unique(diags, src, &mut seen_nodes, &n.name, "node", n.span);
        let ident = to_snake_ident(&n.name);
        if !seen_node_idents.insert(ident) {
            push_err(diags, src, n.span, "E-DSP-DUPLICATE", format!("node `{}` collides with another node's Rust identifier", n.name));
        }
        node_map.insert(n.name.clone(), n.kind.clone());

        if let Some(ch) = n.channels {
            if !(1..=16).contains(&ch) {
                push_err(diags, src, n.span, "E-DSP-CHANNELS", format!("node `{}` channels {} is out of range (expected 1..=16)", n.name, ch));
            }
        }

        if let NodeKind::DirectKernel { symbol } = &n.kind {
            match symbol {
                Some(sym) if is_valid_ident(sym) => {}
                Some(sym) => push_err(diags, src, n.span, "E-DSP-NODE", format!("direct_kernel `{}` has invalid symbol `{sym}`", n.name)),
                None => push_err(diags, src, n.span, "E-DSP-NODE", format!("direct_kernel `{}` requires `symbol: :fn_name`", n.name)),
            }
        }

        if matches!(n.kind, NodeKind::Delay | NodeKind::Chorus) {
            if let Some(arg) = n.args.get("max_ms") {
                let val = match arg {
                    NodeArg::Float(f) => Some(*f),
                    NodeArg::Int(i) => Some(*i as f64),
                    _ => None,
                };
                match val {
                    Some(ms) if ms.is_finite() && (0.5..=5_000.0).contains(&ms) => {}
                    Some(ms) => push_err(diags, src, n.span, "E-DSP-BLOCK", format!("node `{}` max_ms {ms} must be finite in 0.5..=5000.0 for static bounded allocation", n.name)),
                    None => push_err(diags, src, n.span, "E-DSP-BLOCK", format!("node `{}` max_ms must be a compile-time numeric constant", n.name)),
                }
            }
        }

        for (arg_key, arg_val) in &n.args {
            match arg_val {
                NodeArg::ParamRef(p_name) => {
                    if !param_kinds.contains_key(p_name) {
                        push_err(diags, src, n.span, "E-DSP-NODE", format!("node `{}` argument `{arg_key}:` references undeclared param `{p_name}`", n.name));
                    }
                }
                NodeArg::Float(f) if !f.is_finite() => {
                    push_err(diags, src, n.span, "E-DSP-NODE", format!("node `{}` argument `{arg_key}:` must be a finite float (got {f})", n.name));
                }
                _ => {}
            }
        }
    }
    node_map
}

fn validate_routes_and_topo(
    ir: &mut DspIr, src: &str, node_map: &HashMap<String, NodeKind>, diags: &mut Vec<Diagnostic>,
) {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for n in &ir.nodes {
        if !matches!(n.name.as_str(), "input" | "output") {
            adj.entry(n.name.clone()).or_default();
            indegree.entry(n.name.clone()).or_insert(0);
        }
    }

    let mut reaches_output = false;
    for r in &ir.routes {
        if r.from == "output" {
            push_err(diags, src, r.span, "E-DSP-NODE", "route cannot source from `:output`");
            continue;
        }
        if r.to == "input" {
            push_err(diags, src, r.span, "E-DSP-NODE", "route cannot target `:input`");
            continue;
        }
        let from_ok = r.from == "input" || node_map.contains_key(&r.from);
        let to_ok = r.to == "output" || node_map.contains_key(&r.to);
        if !from_ok {
            push_err(diags, src, r.span, "E-DSP-NODE", format!("route references unknown source endpoint `{}`", r.from));
        }
        if !to_ok {
            push_err(diags, src, r.span, "E-DSP-NODE", format!("route references unknown target endpoint `{}`", r.to));
        }
        if !from_ok || !to_ok {
            continue;
        }
        if r.to == "output" {
            reaches_output = true;
        }
        if r.feedback {
            if r.to == "output" {
                push_err(diags, src, r.span, "E-DSP-CYCLE", format!("feedback route from `{}` cannot target `:output`", r.from));
                continue;
            }
            let is_delay = node_map.get(&r.from).is_some_and(|k| k.is_delay());
            if !is_delay {
                push_err(diags, src, r.span, "E-DSP-CYCLE", format!("feedback route from `{}` requires a `:delay` source node to break zero-delay cycles", r.from));
            }
            continue;
        }
        if r.from != "input" && r.to != "output" {
            if adj.entry(r.from.clone()).or_default().insert(r.to.clone()) {
                *indegree.entry(r.to.clone()).or_insert(0) += 1;
            }
        }
    }

    if !reaches_output {
        push_err(diags, src, ir.span, "E-DSP-NODE", "DSP graph must have at least one route reaching `:output`");
    }

    // Deterministic Kahn topological sort via BTreeSet
    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
        .collect();
    let mut topo = Vec::with_capacity(indegree.len());
    while let Some(curr) = ready.pop_first() {
        topo.push(curr.clone());
        if let Some(neighbors) = adj.get(&curr) {
            for nxt in neighbors {
                if let Some(deg) = indegree.get_mut(nxt) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(nxt.clone());
                    }
                }
            }
        }
    }

    if topo.len() < indegree.len() {
        let cyclic: Vec<String> = indegree
            .iter()
            .filter_map(|(k, &deg)| if deg > 0 { Some(k.clone()) } else { None })
            .collect();
        push_err(diags, src, ir.span, "E-DSP-CYCLE", format!("zero-delay feedback cycle detected involving node(s): {}", cyclic.join(", ")));
    } else {
        ir.topo_order = topo;
    }
}

fn validate_laws(
    ir: &DspIr, src: &str, param_kinds: &HashMap<String, ParamKind>, diags: &mut Vec<Diagnostic>,
) {
    let mut seen_laws = HashSet::new();
    for law in &ir.laws {
        check_unique(diags, src, &mut seen_laws, &law.name, "law", law.span);
        match law.kind {
            LawKind::BoundedOutput => {
                if let Some(m) = law.max_abs {
                    if !m.is_finite() || m <= 0.0 {
                        push_err(diags, src, law.span, "E-DSP-LAW", format!("law `:bounded_output` requires finite `max_abs > 0.0` (got {m})"));
                    }
                }
            }
            LawKind::BypassIdentity => {
                if param_kinds.get("bypass") != Some(&ParamKind::Bool) {
                    push_err(diags, src, law.span, "E-DSP-LAW", "law `:bypass_identity` requires a declared `param :bypass, type: :bool`");
                }
            }
            LawKind::NoNanOutput | LawKind::ParamClamp | LawKind::DcSafe | LawKind::CrossRateStable => {}
        }
    }
}
