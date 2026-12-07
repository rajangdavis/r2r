use crate::ir::{
    is_valid_semver_str, DspFipsMode, DspIr, DspPqcMode, DspTarget, LawDecl, LawKind, NodeArg,
    NodeDecl, NodeKind, ParamCurve, ParamDecl, ParamKind, ParamUnit, PluginFormat, RouteDecl,
    RtViolation, UiMode,
};
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_string_array, as_symbol_or_string, block_children,
    loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};
use std::collections::BTreeMap;

const TOP_DIRECTIVES: &[&str] = &["set", "param", "node", "route", "chain", "law"];
const SET_KEYS: &[&str] = &[
    "rust", "sample_rate", "channels", "in_channels", "out_channels", "block_size", "target",
    "plugin_format", "ui", "denormal_flush", "vendor", "url", "email", "plugin_id", "fips", "pqc",
];
const PARAM_KEYS: &[&str] = &["type", "min", "max", "default", "unit", "curve", "smooth_ms", "values"];
const NODE_KINDS: &[&str] = &[
    "sine", "saw", "square", "triangle", "noise", "lowpass", "highpass", "bandpass", "notch",
    "svf", "biquad", "dc_block", "gain", "tanh_drive", "soft_clip", "hard_clip", "limiter",
    "compressor", "mix", "delay", "chorus", "lfo", "envelope", "direct_kernel",
];
const LAW_KINDS: &[&str] = &[
    "no_nan_output", "bounded_output", "param_clamp", "dc_safe", "cross_rate_stable", "bypass_identity",
];
const RT_FORBIDDEN_CALLS: &[&str] = &["rust", "alloc", "rt_alloc", "vec", "box", "println", "mutex"];
const RT_FORBIDDEN_TOKENS: &[&str] = &["Vec", "String", "Box", "println", "Mutex", "alloc", "HashMap"];
const SYMBOL_META_KEYS: &[&str] = &["mode", "shape", "waveform", "symbol"];

fn bad(p: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn bad_suggest(
    p: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str,
    msg: impl Into<String>, word: &str, cands: &[&str],
) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, Some(word), cands.iter().copied())
}

fn allow_kw(p: &ParsedFile<'_>, c: &DslCall<'_>, code: &str, allowed: &[&str]) -> Result<(), CompileError> {
    for (k, loc, _) in &c.kw {
        if !allowed.contains(&k.as_str()) {
            return Err(bad_suggest(p, loc, code, format!("unknown keyword `{k}:` on `{}`", c.name), k, allowed));
        }
    }
    Ok(())
}

fn no_block(p: &ParsedFile<'_>, c: &DslCall<'_>, code: &str) -> Result<(), CompileError> {
    if let Some(blk) = &c.block {
        return Err(bad(p, &blk.location(), code, format!("`{}` does not accept a block", c.name)));
    }
    Ok(())
}

fn as_num_f64(node: &ruby_prism::Node<'_>) -> Option<f64> {
    as_f64(node).or_else(|| as_i64(node).map(|v| v as f64))
}

fn pos_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, idx: usize, what: &str) -> Result<String, CompileError> {
    let node = c.pos.get(idx).ok_or_else(|| bad(p, &c.loc, "E-DSP-SYNTAX", format!("`{}` requires {what}", c.name)))?;
    as_symbol_or_string(node).ok_or_else(|| bad(p, &node.location(), "E-DSP-SYNTAX", format!("{what} must be a symbol or string")))
}

fn opt_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<String>, CompileError> {
    c.kw_get(key)
        .map(|n| as_symbol_or_string(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be a symbol or string"))))
        .transpose()
}

fn opt_f64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<f64>, CompileError> {
    c.kw_get(key)
        .map(|n| as_num_f64(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be a number"))))
        .transpose()
}

fn opt_bool(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<bool>, CompileError> {
    c.kw_get(key)
        .map(|n| as_bool(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be a boolean"))))
        .transpose()
}

/// Parse a `.rbst` real-time DSP specification (`dsp "name" do ... end`) into [`DspIr`].
pub fn read(path: &str, source: &str) -> Result<DspIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let calls = parsed.top_level_calls()?;
    if calls.len() != 1 || calls[0].name != "dsp" {
        let loc = calls.first().map(|c| &c.loc);
        let msg = "file must contain a single top-level `dsp \"name\" do ... end` block";
        return Err(match loc {
            Some(l) => bad(&parsed, l, "E-DSP-SYNTAX", msg),
            None => Diagnostic::bad(path, source, 0, source.len().min(1), "E-DSP-SYNTAX", msg, None, std::iter::empty::<&str>()),
        });
    }
    let root = &calls[0];
    allow_kw(&parsed, root, "E-DSP-SYNTAX", &["version"])?;
    if root.pos.len() != 1 {
        return Err(bad(&parsed, &root.loc, "E-DSP-SYNTAX", "`dsp` expects a single string name"));
    }
    let name = as_string(&root.pos[0])
        .ok_or_else(|| bad(&parsed, &root.pos[0].location(), "E-DSP-SYNTAX", "`dsp` name must be a string"))?;
    let mut ir = DspIr::new(name, path);
    ir.span = parsed.span(&root.loc);
    if let Some(vn) = root.kw_get("version") {
        let ver = as_string(vn).ok_or_else(|| bad(&parsed, &vn.location(), "E-DSP-SYNTAX", "`version:` must be a string"))?;
        if !is_valid_semver_str(&ver) {
            return Err(bad(&parsed, &vn.location(), "E-DSP-SYNTAX", format!("invalid semver `{ver}`")));
        }
        ir.version = ver;
    }
    let blk = root.block.as_ref()
        .ok_or_else(|| bad(&parsed, &root.loc, "E-DSP-SYNTAX", "`dsp` requires a `do ... end` block"))?;

    for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
        parse_directive(&parsed, &child, &mut ir)?;
    }
    Ok(ir)
}

fn parse_directive(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    if RT_FORBIDDEN_CALLS.contains(&c.name.as_str()) {
        let (s, e) = loc_byte_range(p.source, &c.loc);
        let raw = &p.source[s..e];
        let hint = RT_FORBIDDEN_TOKENS.iter().copied().find(|t| raw.contains(t));
        let msg = match hint {
            Some(tok) => format!("real-time unsafe call `{}` referencing forbidden allocation/blocking primitive `{tok}`", c.name),
            None => format!("real-time unsafe `{}` escape is forbidden in `r2r-dsp` real-time graph", c.name),
        };
        ir.rt_violations.push(RtViolation { message: msg, span: p.span(&c.loc) });
        return Ok(());
    }
    match c.name.as_str() {
        "set" => parse_set(p, c, ir),
        "param" => parse_param(p, c, ir),
        "node" => parse_node(p, c, ir),
        "route" => parse_route(p, c, ir),
        "chain" => parse_chain(p, c, ir),
        "law" => parse_law(p, c, ir),
        other => Err(bad_suggest(p, &c.loc, "E-DSP-SYNTAX", format!("unknown dsp directive `{other}`"), other, TOP_DIRECTIVES)),
    }
}

fn parse_set(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    if !c.kw.is_empty() || c.pos.len() != 2 {
        return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`set` requires exactly two positional arguments: `set :key, value`"));
    }
    let key = pos_sym(p, c, 0, "setting key")?;
    let val = &c.pos[1];
    let vspan = p.span(&val.location());
    match key.as_str() {
        "rust" => {
            let mode = as_symbol_or_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`set :rust` expects `:none`"))?;
            if mode != "none" {
                return Err(bad(p, &val.location(), "E-DSP-SYNTAX", "only `set :rust, :none` is supported in `r2r-dsp`"));
            }
            ir.rust_none = true;
        }
        "sample_rate" => {
            ir.sample_rate = as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-BLOCK", "`sample_rate` must be an integer"))?;
            ir.sample_rate_span = vspan;
        }
        "channels" => {
            let ch = as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-CHANNELS", "`channels` must be an integer"))?;
            ir.in_channels = ch;
            ir.out_channels = ch;
            ir.in_channels_span = vspan;
            ir.out_channels_span = vspan;
        }
        "in_channels" => {
            ir.in_channels = as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-CHANNELS", "`in_channels` must be an integer"))?;
            ir.in_channels_span = vspan;
        }
        "out_channels" => {
            ir.out_channels = as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-CHANNELS", "`out_channels` must be an integer"))?;
            ir.out_channels_span = vspan;
        }
        "block_size" => {
            ir.block_size = as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-BLOCK", "`block_size` must be an integer"))?;
            ir.block_size_span = vspan;
        }
        "target" => {
            let raw = as_symbol_or_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`target` must be a symbol"))?;
            ir.target = DspTarget::from_name(&raw).ok_or_else(|| {
                bad_suggest(p, &val.location(), "E-DSP-SYNTAX", format!("unknown target `{raw}`"), &raw, &["all", "standalone", "plugin", "embedded"])
            })?;
        }
        "plugin_format" => {
            let items = if let Some(arr) = as_string_array(val) {
                arr
            } else if let Some(one) = as_symbol_or_string(val) {
                vec![one]
            } else {
                return Err(bad(p, &val.location(), "E-DSP-SYNTAX", "`plugin_format` must be an array of format symbols like `[:vst3, :clap]`"));
            };
            let mut formats = Vec::with_capacity(items.len());
            for item in items {
                let fmt = PluginFormat::from_name(&item).ok_or_else(|| {
                    bad_suggest(p, &val.location(), "E-DSP-SYNTAX", format!("unknown plugin format `{item}`"), &item, &["vst3", "clap", "au"])
                })?;
                if !formats.contains(&fmt) { formats.push(fmt); }
            }
            ir.plugin_formats = formats;
            ir.plugin_formats_span = vspan;
        }
        "ui" => {
            let raw = as_symbol_or_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`ui` must be a symbol"))?;
            ir.ui = UiMode::from_name(&raw).ok_or_else(|| {
                bad_suggest(p, &val.location(), "E-DSP-SYNTAX", format!("unknown ui mode `{raw}`"), &raw, &["none", "baseview_wgpu"])
            })?;
        }
        "denormal_flush" => {
            ir.denormal_flush = as_bool(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`denormal_flush` must be a boolean"))?;
        }
        "vendor" => ir.vendor = as_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`vendor` must be a string"))?,
        "url" => ir.url = as_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`url` must be a string"))?,
        "email" => ir.email = as_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`email` must be a string"))?,
        "plugin_id" => ir.plugin_id = as_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`plugin_id` must be a string"))?,
        "fips" => {
            let raw = as_symbol_or_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`fips` expects `:off` or `:strict`"))?;
            ir.fips = match raw.as_str() {
                "off" => DspFipsMode::Off,
                "strict" => DspFipsMode::Strict,
                _ => return Err(bad_suggest(p, &val.location(), "E-DSP-SYNTAX", format!("unknown fips mode `{raw}`"), &raw, &["off", "strict"])),
            };
        }
        "pqc" => {
            let raw = as_symbol_or_string(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-SYNTAX", "`pqc` expects `:off` or `:strict`"))?;
            ir.pqc = match raw.as_str() {
                "off" => DspPqcMode::Off,
                "strict" => DspPqcMode::Strict,
                _ => return Err(bad_suggest(p, &val.location(), "E-DSP-SYNTAX", format!("unknown pqc mode `{raw}`"), &raw, &["off", "strict"])),
            };
        }
        other => return Err(bad_suggest(p, &c.pos[0].location(), "E-DSP-SYNTAX", format!("unknown `set` key `{other}`"), other, SET_KEYS)),
    }
    Ok(())
}

fn parse_param(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    allow_kw(p, c, "E-DSP-SYNTAX", PARAM_KEYS)?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`param` requires a single name argument"));
    }
    let name = pos_sym(p, c, 0, "parameter name")?;
    let kind = match opt_sym(p, c, "type", "E-DSP-SYNTAX")? {
        Some(t) => ParamKind::from_name(&t).ok_or_else(|| {
            bad_suggest(p, &c.loc, "E-DSP-SYNTAX", format!("unknown param type `{t}`"), &t, &["float", "bool", "enum"])
        })?,
        None => ParamKind::Float,
    };
    let unit = match opt_sym(p, c, "unit", "E-DSP-SYNTAX")? {
        Some(u) => ParamUnit::from_name(&u).ok_or_else(|| {
            bad_suggest(p, &c.loc, "E-DSP-SYNTAX", format!("unknown param unit `{u}`"), &u, &["linear", "db", "hz", "ms", "percent"])
        })?,
        None => ParamUnit::Linear,
    };
    let default_curve = match kind {
        ParamKind::Float => ParamCurve::Linear,
        ParamKind::Bool | ParamKind::Enum => ParamCurve::Stepped,
    };
    let curve = match opt_sym(p, c, "curve", "E-DSP-SYNTAX")? {
        Some(cv) => ParamCurve::from_name(&cv).ok_or_else(|| {
            bad_suggest(p, &c.loc, "E-DSP-SYNTAX", format!("unknown param curve `{cv}`"), &cv, &["linear", "log", "exp", "stepped"])
        })?,
        None => default_curve,
    };
    let smooth_ms = opt_f64(p, c, "smooth_ms", "E-DSP-PARAM-RANGE")?
        .unwrap_or(if kind == ParamKind::Float { 5.0 } else { 0.0 });

    let (mut min, mut max, mut default_f64, mut default_bool) = (0.0, 1.0, 0.0, false);
    let mut enum_values = Vec::new();
    let mut default_enum = None;

    match kind {
        ParamKind::Float => {
            min = opt_f64(p, c, "min", "E-DSP-PARAM-RANGE")?.unwrap_or(0.0);
            max = opt_f64(p, c, "max", "E-DSP-PARAM-RANGE")?.unwrap_or(1.0);
            default_f64 = opt_f64(p, c, "default", "E-DSP-PARAM-RANGE")?.unwrap_or(min);
        }
        ParamKind::Bool => {
            default_bool = opt_bool(p, c, "default", "E-DSP-PARAM-RANGE")?.unwrap_or(false);
            default_f64 = if default_bool { 1.0 } else { 0.0 };
        }
        ParamKind::Enum => {
            if let Some(vn) = c.kw_get("values") {
                enum_values = as_string_array(vn)
                    .ok_or_else(|| bad(p, &vn.location(), "E-DSP-PARAM-RANGE", "`values:` must be an array of symbols or strings"))?;
            }
            default_enum = opt_sym(p, c, "default", "E-DSP-PARAM-RANGE")?
                .or_else(|| enum_values.first().cloned());
            max = enum_values.len().saturating_sub(1) as f64;
            if let Some(def) = &default_enum {
                if let Some(idx) = enum_values.iter().position(|v| v == def) {
                    default_f64 = idx as f64;
                }
            }
        }
    }

    ir.params.push(ParamDecl {
        name, kind, min, max, default_f64, default_bool, enum_values, default_enum,
        unit, curve, smooth_ms, span: p.span(&c.loc),
    });
    Ok(())
}

fn parse_node(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    if c.pos.is_empty() || c.pos.len() > 2 {
        return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`node` requires `node :name, :kind, ...` or `node :name, kind: :kind, ...`"));
    }
    let name = pos_sym(p, c, 0, "node name")?;
    let kw_kind = opt_sym(p, c, "kind", "E-DSP-NODE")?;
    let (kind_raw, kind_loc) = if c.pos.len() == 2 {
        if kw_kind.is_some() {
            return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`node` cannot specify both positional kind and `kind:` keyword"));
        }
        (pos_sym(p, c, 1, "node kind")?, c.pos[1].location())
    } else if let Some(k) = kw_kind {
        let loc = c.kw_get("kind").map(|n| n.location()).unwrap_or_else(|| c.pos[0].location());
        (k, loc)
    } else {
        return Err(bad(p, &c.loc, "E-DSP-NODE", "`node` requires a kind (e.g. `:lowpass`, `:tanh_drive`)"));
    };

    let symbol = opt_sym(p, c, "symbol", "E-DSP-NODE")?;
    let kind = NodeKind::from_name(&kind_raw, symbol).ok_or_else(|| {
        bad_suggest(p, &kind_loc, "E-DSP-NODE", format!("unknown DSP node kind `{kind_raw}`"), &kind_raw, NODE_KINDS)
    })?;

    let mut channels = None;
    let mut args = BTreeMap::new();
    for (k, kloc, val) in &c.kw {
        match k.as_str() {
            "kind" | "symbol" => {}
            "channels" => {
                channels = Some(as_i64(val).ok_or_else(|| bad(p, &val.location(), "E-DSP-CHANNELS", "`channels:` must be an integer"))?);
            }
            "alloc" | "heap" => {
                if as_bool(val).unwrap_or(true) {
                    ir.rt_violations.push(RtViolation {
                        message: format!("node `{name}` requests forbidden real-time allocation via `{k}:`"),
                        span: p.span(kloc),
                    });
                }
            }
            _ => {
                let parsed_arg = parse_node_arg(p, k, val)?;
                args.insert(k.clone(), parsed_arg);
            }
        }
    }

    ir.nodes.push(NodeDecl { name, kind, channels, args, span: p.span(&c.loc) });
    Ok(())
}

fn parse_node_arg(p: &ParsedFile<'_>, key: &str, val: &ruby_prism::Node<'_>) -> Result<NodeArg, CompileError> {
    if let Some(b) = as_bool(val) {
        return Ok(NodeArg::Bool(b));
    }
    if let Some(i) = as_i64(val) {
        return Ok(NodeArg::Int(i));
    }
    if let Some(f) = as_f64(val) {
        return Ok(NodeArg::Float(f));
    }
    if let Some(sym) = as_symbol_or_string(val) {
        if SYMBOL_META_KEYS.contains(&key) {
            return Ok(NodeArg::Symbol(sym));
        }
        return Ok(NodeArg::ParamRef(sym));
    }
    Err(bad(p, &val.location(), "E-DSP-SYNTAX", format!("unsupported value for node argument `{key}:`")))
}

fn parse_route(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    allow_kw(p, c, "E-DSP-SYNTAX", &["to", "feedback"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`route` requires `route :src, to: :dst`"));
    }
    let from = pos_sym(p, c, 0, "route source")?;
    let to = opt_sym(p, c, "to", "E-DSP-SYNTAX")?
        .ok_or_else(|| bad(p, &c.loc, "E-DSP-SYNTAX", "`route` requires `to: :dst`"))?;
    let feedback = opt_bool(p, c, "feedback", "E-DSP-SYNTAX")?.unwrap_or(false);
    ir.routes.push(RouteDecl { from, to, feedback, span: p.span(&c.loc) });
    Ok(())
}

fn parse_chain(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    if !c.kw.is_empty() || c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-DSP-SYNTAX", "`chain` expects a single array of endpoints like `chain [:input, :sat, :output]`"));
    }
    let items = as_string_array(&c.pos[0])
        .ok_or_else(|| bad(p, &c.pos[0].location(), "E-DSP-SYNTAX", "`chain` argument must be an array of symbols"))?;
    if items.len() < 2 {
        return Err(bad(p, &c.pos[0].location(), "E-DSP-SYNTAX", "`chain` requires at least 2 endpoints"));
    }
    let span = p.span(&c.loc);
    for pair in items.windows(2) {
        ir.routes.push(RouteDecl { from: pair[0].clone(), to: pair[1].clone(), feedback: false, span });
    }
    Ok(())
}

fn parse_law(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut DspIr) -> Result<(), CompileError> {
    no_block(p, c, "E-DSP-SYNTAX")?;
    allow_kw(p, c, "E-DSP-LAW", &["max_abs"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-DSP-LAW", "`law` requires a single law name symbol"));
    }
    let raw = pos_sym(p, c, 0, "law name")?;
    let kind = LawKind::from_name(&raw).ok_or_else(|| {
        bad_suggest(p, &c.pos[0].location(), "E-DSP-LAW", format!("unknown DSP law `{raw}`"), &raw, LAW_KINDS)
    })?;
    let max_abs = opt_f64(p, c, "max_abs", "E-DSP-LAW")?;
    ir.laws.push(LawDecl { name: raw, kind, max_abs, span: p.span(&c.loc) });
    Ok(())
}
