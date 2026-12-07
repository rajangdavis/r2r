use crate::ir::{
    is_valid_semver_str, AudioFipsMode, AudioIr, AudioPqcMode, CqtDecl, FileFormat, FrameDecl,
    LawAssertion, LawDecl, LawKind, SourceDecl, SourceKind, StftDecl, WindowKind,
};
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol_or_string, block_children, loc_byte_range,
    DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};

const TOP_DIRECTIVES: &[&str] = &[
    "set", "input", "output", "file_input", "file_output", "stft", "cqt", "frame", "law",
];
const SET_KEYS: &[&str] = &[
    "rust", "sample_rate", "channels", "block_size", "ring_capacity", "fips", "pqc",
];
const LAW_ASSERTIONS: &[&str] = &[
    "assert_sine_pc", "assert_triad_mask", "assert_silence_zero",
    "assert_chug_onset", "assert_wav_roundtrip",
];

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

fn req_block<'a>(p: &ParsedFile<'_>, c: &'a DslCall<'a>, code: &str) -> Result<&'a ruby_prism::BlockNode<'a>, CompileError> {
    c.block.as_ref().ok_or_else(|| bad(p, &c.loc, code, format!("`{}` requires a `do ... end` block", c.name)))
}

fn as_num_f64(node: &ruby_prism::Node<'_>) -> Option<f64> {
    as_f64(node).or_else(|| as_i64(node).map(|v| v as f64))
}

fn pos_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, idx: usize, what: &str) -> Result<String, CompileError> {
    let node = c.pos.get(idx).ok_or_else(|| bad(p, &c.loc, "E-AUDIO-SYNTAX", format!("`{}` requires {what}", c.name)))?;
    as_symbol_or_string(node).ok_or_else(|| bad(p, &node.location(), "E-AUDIO-SYNTAX", format!("{what} must be a symbol or string")))
}

fn kw_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<String, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, code, format!("`{}` requires `{key}:`", c.name)))?;
    as_symbol_or_string(node).ok_or_else(|| bad(p, &node.location(), code, format!("`{key}:` must be a symbol or string")))
}

fn opt_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<String>, CompileError> {
    c.kw_get(key).map(|n| as_symbol_or_string(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be a symbol or string")))).transpose()
}

fn kw_str(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<String, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, "E-AUDIO-SYNTAX", format!("`{}` requires `{key}:`", c.name)))?;
    as_string(node).ok_or_else(|| bad(p, &node.location(), "E-AUDIO-SYNTAX", format!("`{key}:` must be a string")))
}

fn opt_str(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<Option<String>, CompileError> {
    c.kw_get(key).map(|n| as_string(n).ok_or_else(|| bad(p, &n.location(), "E-AUDIO-SYNTAX", format!("`{key}:` must be a string")))).transpose()
}

fn kw_i64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<i64, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, code, format!("`{}` requires integer `{key}:`", c.name)))?;
    as_i64(node).ok_or_else(|| bad(p, &node.location(), code, format!("`{key}:` must be an integer")))
}

fn opt_i64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<i64>, CompileError> {
    c.kw_get(key).map(|n| as_i64(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be an integer")))).transpose()
}

fn kw_f64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<f64, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, code, format!("`{}` requires numeric `{key}:`", c.name)))?;
    as_num_f64(node).ok_or_else(|| bad(p, &node.location(), code, format!("`{key}:` must be a number")))
}

fn opt_f64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str, code: &str) -> Result<Option<f64>, CompileError> {
    c.kw_get(key).map(|n| as_num_f64(n).ok_or_else(|| bad(p, &n.location(), code, format!("`{key}:` must be a number")))).transpose()
}

fn opt_bool(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<Option<bool>, CompileError> {
    c.kw_get(key).map(|n| as_bool(n).ok_or_else(|| bad(p, &n.location(), "E-AUDIO-SYNTAX", format!("`{key}:` must be a boolean")))).transpose()
}

fn parse_f64_range(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<(f64, f64), CompileError> {
    let range = node.as_range_node().ok_or_else(|| bad(p, &node.location(), "E-AUDIO-SYNTAX", "`low_band_hz:` must be a range like `70..250`"))?;
    let (Some(left), Some(right)) = (range.left(), range.right()) else {
        return Err(bad(p, &node.location(), "E-AUDIO-SYNTAX", "`low_band_hz:` must have both start and end bounds"));
    };
    let (Some(lo), Some(hi)) = (as_num_f64(&left), as_num_f64(&right)) else {
        return Err(bad(p, &node.location(), "E-AUDIO-SYNTAX", "`low_band_hz:` bounds must be numeric literals"));
    };
    Ok((lo, hi))
}

fn parse_f64_array(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<Vec<f64>, CompileError> {
    let arr = node.as_array_node().ok_or_else(|| bad(p, &node.location(), "E-AUDIO-LAW", "`freqs_hz:` must be an array of numeric frequencies"))?;
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let val = as_num_f64(&elem).ok_or_else(|| bad(p, &elem.location(), "E-AUDIO-LAW", "each `freqs_hz:` element must be numeric"))?;
        out.push(val);
    }
    Ok(out)
}

/// Parse an `audio "name" do ... end` specification into an [`AudioIr`].
pub fn read(path: &str, source: &str) -> Result<AudioIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 || top[0].name != "audio" {
        return match top.first() {
            Some(c) => Err(bad(&parsed, &c.loc, "E-AUDIO-SYNTAX", "expected a single top-level `audio \"name\" do ... end` declaration")),
            None => Err(Diagnostic::bad(path, source, 0, 0, "E-AUDIO-SYNTAX", "expected a single top-level `audio \"name\" do ... end` declaration", None, std::iter::empty::<&str>())),
        };
    }

    let root = &top[0];
    allow_kw(&parsed, root, "E-AUDIO-SYNTAX", &["version"])?;
    let name = root.pos.first().and_then(as_symbol_or_string)
        .ok_or_else(|| bad(&parsed, &root.loc, "E-AUDIO-SYNTAX", "`audio` requires a unit name string"))?;
    if root.pos.len() > 1 {
        return Err(bad(&parsed, &root.pos[1].location(), "E-AUDIO-SYNTAX", "`audio` accepts only one positional argument"));
    }

    let version = match opt_str(&parsed, root, "version")? {
        Some(ver) => {
            if !is_valid_semver_str(&ver) {
                return Err(bad(&parsed, &root.kw_get("version").unwrap().location(), "E-AUDIO-SYNTAX", format!("invalid `version:` string `{ver}`")));
            }
            ver
        }
        None => "0.1.0".to_string(),
    };
    let root_block = req_block(&parsed, root, "E-AUDIO-SYNTAX")?;

    let mut ir = AudioIr::new(name, path);
    ir.version = version;
    ir.span = parsed.span(&root.loc);
    ir.sample_rate_span = ir.span;
    ir.channels_span = ir.span;
    ir.block_size_span = ir.span;
    ir.ring_capacity_span = ir.span;

    for call in block_children(root_block, &parsed.index, &parsed.path, parsed.source)? {
        match call.name.as_str() {
            "set" => parse_set(&parsed, &call, &mut ir)?,
            "input" => ir.sources.push(parse_cpal_source(&parsed, &call, SourceKind::CpalInput)?),
            "output" => ir.sources.push(parse_cpal_source(&parsed, &call, SourceKind::CpalOutput)?),
            "file_input" => ir.sources.push(parse_file_source(&parsed, &call, SourceKind::FileInput)?),
            "file_output" => ir.sources.push(parse_file_source(&parsed, &call, SourceKind::FileOutput)?),
            "stft" => ir.stfts.push(parse_stft(&parsed, &call)?),
            "cqt" => ir.cqts.push(parse_cqt(&parsed, &call)?),
            "frame" => ir.frames.push(parse_frame(&parsed, &call)?),
            "law" => ir.laws.push(parse_law(&parsed, &call)?),
            other => return Err(bad_suggest(&parsed, &call.loc, "E-AUDIO-SYNTAX", format!("unknown directive `{other}` inside `audio`"), other, TOP_DIRECTIVES)),
        }
    }
    Ok(ir)
}

fn parse_set(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut AudioIr) -> Result<(), CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &[])?;
    if c.pos.len() != 2 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", "`set` requires two arguments: `set :key, value`"));
    }
    let key = pos_sym(p, c, 0, "setting key")?;
    let val_node = &c.pos[1];
    let val_span = p.span(&val_node.location());
    match key.as_str() {
        "rust" => {
            let val = pos_sym(p, c, 1, "rust mode")?;
            if val != "none" {
                return Err(bad(p, &val_node.location(), "E-AUDIO-SYNTAX", format!("unsupported `set :rust, :{val}`; expected `:none`")));
            }
            ir.pure_dsl = true;
        }
        "sample_rate" => {
            ir.sample_rate = as_i64(val_node).ok_or_else(|| bad(p, &val_node.location(), "E-AUDIO-SYNTAX", "`set :sample_rate` requires an integer"))?;
            ir.sample_rate_span = val_span;
        }
        "channels" => {
            ir.channels = as_i64(val_node).ok_or_else(|| bad(p, &val_node.location(), "E-AUDIO-SYNTAX", "`set :channels` requires an integer"))?;
            ir.channels_span = val_span;
        }
        "block_size" => {
            ir.block_size = as_i64(val_node).ok_or_else(|| bad(p, &val_node.location(), "E-AUDIO-SYNTAX", "`set :block_size` requires an integer"))?;
            ir.block_size_span = val_span;
        }
        "ring_capacity" => {
            ir.ring_capacity = as_i64(val_node).ok_or_else(|| bad(p, &val_node.location(), "E-AUDIO-SYNTAX", "`set :ring_capacity` requires an integer"))?;
            ir.ring_capacity_span = val_span;
        }
        "fips" => {
            let val = pos_sym(p, c, 1, "fips mode")?;
            ir.fips = match val.as_str() {
                "off" => AudioFipsMode::Off,
                "strict" => AudioFipsMode::Strict,
                _ => return Err(bad(p, &val_node.location(), "E-AUDIO-SYNTAX", format!("unsupported `set :fips, :{val}`; expected `:off` or `:strict`"))),
            };
        }
        "pqc" => {
            let val = pos_sym(p, c, 1, "pqc mode")?;
            ir.pqc = match val.as_str() {
                "off" => AudioPqcMode::Off,
                "strict" => AudioPqcMode::Strict,
                _ => return Err(bad(p, &val_node.location(), "E-AUDIO-SYNTAX", format!("unsupported `set :pqc, :{val}`; expected `:off` or `:strict`"))),
            };
        }
        other => return Err(bad_suggest(p, &c.pos[0].location(), "E-AUDIO-SYNTAX", format!("unknown `set` option `{other}`"), other, SET_KEYS)),
    }
    Ok(())
}

fn parse_cpal_source(p: &ParsedFile<'_>, c: &DslCall<'_>, kind: SourceKind) -> Result<SourceDecl, CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &["backend", "match", "channels"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", format!("`{}` requires a single source name", c.name)));
    }
    let name = pos_sym(p, c, 0, "source name")?;
    if let Some(backend) = opt_sym(p, c, "backend", "E-AUDIO-SYNTAX")? {
        if backend != "cpal" {
            return Err(bad(p, &c.kw_get("backend").unwrap().location(), "E-AUDIO-SYNTAX", format!("unsupported audio backend `:{backend}`; expected `:cpal`")));
        }
    }
    Ok(SourceDecl {
        name, kind,
        device_match: opt_str(p, c, "match")?,
        path: None,
        format: FileFormat::Auto,
        channels: opt_i64(p, c, "channels", "E-AUDIO-SYNTAX")?,
        span: p.span(&c.loc),
    })
}

fn parse_file_source(p: &ParsedFile<'_>, c: &DslCall<'_>, kind: SourceKind) -> Result<SourceDecl, CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &["path", "format", "channels"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", format!("`{}` requires a single source name", c.name)));
    }
    let name = pos_sym(p, c, 0, "file source name")?;
    let path = kw_str(p, c, "path")?;
    let format = match opt_sym(p, c, "format", "E-AUDIO-SYNTAX")? {
        Some(raw) => FileFormat::from_name(&raw).ok_or_else(|| {
            bad(p, &c.kw_get("format").unwrap().location(), "E-AUDIO-SYNTAX", format!("unsupported file format `:{raw}`; expected `:wav` or `:auto`"))
        })?,
        None => if matches!(kind, SourceKind::FileOutput) { FileFormat::Wav } else { FileFormat::Auto },
    };
    Ok(SourceDecl {
        name, kind, device_match: None, path: Some(path), format,
        channels: opt_i64(p, c, "channels", "E-AUDIO-SYNTAX")?,
        span: p.span(&c.loc),
    })
}

fn parse_stft(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<StftDecl, CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &["from", "fft_size", "hop_size", "window", "hpss", "low_band_hz"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", "`stft` requires a single stage name"));
    }
    let window = match opt_sym(p, c, "window", "E-AUDIO-SYNTAX")? {
        Some(raw) => WindowKind::from_name(&raw).ok_or_else(|| {
            bad(p, &c.kw_get("window").unwrap().location(), "E-AUDIO-SYNTAX", format!("unsupported `window: :{raw}`; expected `:hann`, `:hamming`, or `:blackman`"))
        })?,
        None => WindowKind::Hann,
    };
    let low_band_hz = match c.kw_get("low_band_hz") {
        Some(node) => parse_f64_range(p, node)?,
        None => (70.0, 250.0),
    };
    Ok(StftDecl {
        name: pos_sym(p, c, 0, "stft stage name")?,
        from: kw_sym(p, c, "from", "E-AUDIO-SYNTAX")?,
        fft_size: opt_i64(p, c, "fft_size", "E-AUDIO-SYNTAX")?.unwrap_or(1024),
        hop_size: opt_i64(p, c, "hop_size", "E-AUDIO-SYNTAX")?.unwrap_or(256),
        window,
        hpss: opt_bool(p, c, "hpss")?.unwrap_or(false),
        low_band_hz,
        span: p.span(&c.loc),
    })
}

fn parse_cqt(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<CqtDecl, CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &["from", "bins_per_octave", "min_hz", "max_hz", "hop_size"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", "`cqt` requires a single stage name"));
    }
    Ok(CqtDecl {
        name: pos_sym(p, c, 0, "cqt stage name")?,
        from: kw_sym(p, c, "from", "E-AUDIO-SYNTAX")?,
        bins_per_octave: opt_i64(p, c, "bins_per_octave", "E-AUDIO-SYNTAX")?.unwrap_or(36),
        min_hz: opt_f64(p, c, "min_hz", "E-AUDIO-SYNTAX")?.unwrap_or(32.703_195_662_574_83),
        max_hz: opt_f64(p, c, "max_hz", "E-AUDIO-SYNTAX")?.unwrap_or(4186.009_044_809_578),
        hop_size: opt_i64(p, c, "hop_size", "E-AUDIO-SYNTAX")?.unwrap_or(512),
        span: p.span(&c.loc),
    })
}

fn parse_frame(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<FrameDecl, CompileError> {
    no_block(p, c, "E-AUDIO-SYNTAX")?;
    allow_kw(p, c, "E-AUDIO-SYNTAX", &["from", "stft", "threshold"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-SYNTAX", "`frame` requires a single frame name"));
    }
    Ok(FrameDecl {
        name: pos_sym(p, c, 0, "frame name")?,
        from: kw_sym(p, c, "from", "E-AUDIO-SYNTAX")?,
        stft: opt_sym(p, c, "stft", "E-AUDIO-SYNTAX")?,
        threshold: opt_f64(p, c, "threshold", "E-AUDIO-SYNTAX")?.unwrap_or(0.15),
        span: p.span(&c.loc),
    })
}

fn parse_law(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<LawDecl, CompileError> {
    allow_kw(p, c, "E-AUDIO-LAW", &[])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-AUDIO-LAW", "`law` requires a single law name"));
    }
    let name = pos_sym(p, c, 0, "law name")?;
    let blk = req_block(p, c, "E-AUDIO-LAW")?;
    let mut assertions = Vec::new();
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        no_block(p, &child, "E-AUDIO-LAW")?;
        if !child.pos.is_empty() {
            return Err(bad(p, &child.pos[0].location(), "E-AUDIO-LAW", format!("`{}` accepts keyword arguments only", child.name)));
        }
        let kind = match child.name.as_str() {
            "assert_sine_pc" => {
                allow_kw(p, &child, "E-AUDIO-LAW", &["freq_hz", "expected_pc"])?;
                LawKind::AssertSinePc {
                    freq_hz: kw_f64(p, &child, "freq_hz", "E-AUDIO-LAW")?,
                    expected_pc: kw_i64(p, &child, "expected_pc", "E-AUDIO-LAW")?,
                }
            }
            "assert_triad_mask" => {
                allow_kw(p, &child, "E-AUDIO-LAW", &["freqs_hz", "expected_mask"])?;
                let freqs_node = child.kw_get("freqs_hz").ok_or_else(|| bad(p, &child.loc, "E-AUDIO-LAW", "`assert_triad_mask` requires `freqs_hz:`"))?;
                LawKind::AssertTriadMask {
                    freqs_hz: parse_f64_array(p, freqs_node)?,
                    expected_mask: kw_i64(p, &child, "expected_mask", "E-AUDIO-LAW")?,
                }
            }
            "assert_silence_zero" => {
                allow_kw(p, &child, "E-AUDIO-LAW", &[])?;
                LawKind::AssertSilenceZero
            }
            "assert_chug_onset" => {
                allow_kw(p, &child, "E-AUDIO-LAW", &["freq_hz", "min_onset"])?;
                LawKind::AssertChugOnset {
                    freq_hz: kw_f64(p, &child, "freq_hz", "E-AUDIO-LAW")?,
                    min_onset: opt_f64(p, &child, "min_onset", "E-AUDIO-LAW")?.unwrap_or(0.01),
                }
            }
            "assert_wav_roundtrip" => {
                allow_kw(p, &child, "E-AUDIO-LAW", &["freq_hz"])?;
                LawKind::AssertWavRoundtrip {
                    freq_hz: opt_f64(p, &child, "freq_hz", "E-AUDIO-LAW")?.unwrap_or(440.0),
                }
            }
            other => return Err(bad_suggest(p, &child.loc, "E-AUDIO-LAW", format!("unknown assertion `{other}` inside `law :{name}`"), other, LAW_ASSERTIONS)),
        };
        assertions.push(LawAssertion { kind, span: p.span(&child.loc) });
    }
    Ok(LawDecl { name, assertions, span: p.span(&c.loc) })
}
