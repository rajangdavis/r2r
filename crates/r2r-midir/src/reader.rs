use crate::ir::{
    is_valid_semver_str, AnalysisDecl, AnalysisMode, CcDecl, DeviceDecl, EventKind, IgnoreMode,
    LawAssertion, LawAssertionKind, LawDecl, MidiIr, PcDecl, PortDecl, PortDir, RouteAction,
    RouteDecl, SysexDecl,
};
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol_or_string, block_children, loc_byte_range, DslCall,
    ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};

const TOP_DIRECTIVES: &[&str] = &["set", "input", "output", "device", "on", "analyze", "law"];
const SET_KEYS: &[&str] = &["rust", "fips", "pqc", "ignore"];
const DEVICE_DIRECTIVES: &[&str] = &["cc", "pc", "sysex"];
const ROUTE_ACTIONS: &[&str] = &["send_cc", "send_pc", "send_sysex", "forward", "log"];
const LAW_ASSERTIONS: &[&str] = &["assert_cc", "assert_pc", "assert_sysex"];

fn bad(p: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn bad_suggest(
    p: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    cands: &[&str],
) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, Some(word), cands.iter().copied())
}

fn allow_kw(p: &ParsedFile<'_>, c: &DslCall<'_>, allowed: &[&str]) -> Result<(), CompileError> {
    for (k, loc, _) in &c.kw {
        if !allowed.contains(&k.as_str()) {
            return Err(bad_suggest(p, loc, "E-MIDI-SYNTAX", format!("unknown keyword `{k}:` on `{}`", c.name), k, allowed));
        }
    }
    Ok(())
}

fn no_block(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<(), CompileError> {
    if let Some(blk) = &c.block {
        return Err(bad(p, &blk.location(), "E-MIDI-SYNTAX", format!("`{}` does not accept a block", c.name)));
    }
    Ok(())
}

fn req_block<'a>(p: &ParsedFile<'_>, c: &'a DslCall<'a>, code: &str) -> Result<&'a ruby_prism::BlockNode<'a>, CompileError> {
    c.block.as_ref().ok_or_else(|| bad(p, &c.loc, code, format!("`{}` requires a `do ... end` block", c.name)))
}

fn pos_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, idx: usize, what: &str) -> Result<String, CompileError> {
    let node = c.pos.get(idx).ok_or_else(|| bad(p, &c.loc, "E-MIDI-SYNTAX", format!("`{}` requires {what}", c.name)))?;
    as_symbol_or_string(node).ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", format!("{what} must be a symbol or string")))
}

fn kw_sym(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<String, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, "E-MIDI-SYNTAX", format!("`{}` requires `{key}:`", c.name)))?;
    as_symbol_or_string(node).ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", format!("`{key}:` must be a symbol or string")))
}

fn kw_str(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<String, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, "E-MIDI-SYNTAX", format!("`{}` requires `{key}:`", c.name)))?;
    as_string(node).ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", format!("`{key}:` must be a string")))
}

fn opt_str(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<Option<String>, CompileError> {
    c.kw_get(key).map(|n| as_string(n).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", format!("`{key}:` must be a string")))).transpose()
}

fn kw_i64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<i64, CompileError> {
    let node = c.kw_get(key).ok_or_else(|| bad(p, &c.loc, "E-MIDI-SYNTAX", format!("`{}` requires integer `{key}:`", c.name)))?;
    as_i64(node).ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", format!("`{key}:` must be an integer")))
}

fn opt_i64(p: &ParsedFile<'_>, c: &DslCall<'_>, key: &str) -> Result<Option<i64>, CompileError> {
    c.kw_get(key).map(|n| as_i64(n).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", format!("`{key}:` must be an integer")))).transpose()
}

fn parse_range(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<(i64, i64), CompileError> {
    let range = node.as_range_node().ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", "`range:` must be an integer range like `0..127` or `0...128`"))?;
    let (Some(left), Some(right)) = (range.left(), range.right()) else {
        return Err(bad(p, &node.location(), "E-MIDI-SYNTAX", "`range:` must have both start and end bounds"));
    };
    let (Some(min), Some(raw_max)) = (as_i64(&left), as_i64(&right)) else {
        return Err(bad(p, &node.location(), "E-MIDI-SYNTAX", "`range:` bounds must be integer literals"));
    };
    let max = if range.operator_loc().as_slice() == b"..." {
        raw_max.checked_sub(1).ok_or_else(|| bad(p, &node.location(), "E-MIDI-RANGE", "exclusive range end underflowed"))?
    } else {
        raw_max
    };
    Ok((min, max))
}

/// Parse a `midi "name" do ... end` specification into a [`MidiIr`].
pub fn read(path: &str, source: &str) -> Result<MidiIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 || top[0].name != "midi" {
        return match top.first() {
            Some(c) => Err(bad(&parsed, &c.loc, "E-MIDI-ROOT", "expected a single top-level `midi \"name\" do ... end` declaration")),
            None => Err(Diagnostic::bad(path, source, 0, 0, "E-MIDI-ROOT", "expected a single top-level `midi \"name\" do ... end` declaration", None, std::iter::empty::<&str>())),
        };
    }

    let root = &top[0];
    allow_kw(&parsed, root, &["version"])?;
    let name = root.pos.first().and_then(as_symbol_or_string)
        .ok_or_else(|| bad(&parsed, &root.loc, "E-MIDI-ROOT", "`midi` requires a unit name string"))?;
    if root.pos.len() > 1 {
        return Err(bad(&parsed, &root.pos[1].location(), "E-MIDI-SYNTAX", "`midi` accepts only one positional argument"));
    }

    let version = match opt_str(&parsed, root, "version")? {
        Some(ver) => {
            if !is_valid_semver_str(&ver) {
                return Err(bad(&parsed, &root.kw_get("version").unwrap().location(), "E-MIDI-SYNTAX", format!("invalid `version:` string `{ver}`")));
            }
            ver
        }
        None => "0.1.0".to_string(),
    };
    let root_block = req_block(&parsed, root, "E-MIDI-ROOT")?;

    let mut ir = MidiIr::new(name, path);
    ir.version = version;
    ir.span = parsed.span(&root.loc);

    for call in block_children(root_block, &parsed.index, &parsed.path, parsed.source)? {
        match call.name.as_str() {
            "set" => parse_set(&parsed, &call, &mut ir)?,
            "input" => ir.ports.push(parse_port(&parsed, &call, PortDir::Input)?),
            "output" => ir.ports.push(parse_port(&parsed, &call, PortDir::Output)?),
            "device" => ir.devices.push(parse_device(&parsed, &call)?),
            "on" => ir.routes.push(parse_route(&parsed, &call)?),
            "analyze" => ir.analyses.push(parse_analysis(&parsed, &call)?),
            "law" => ir.laws.push(parse_law(&parsed, &call)?),
            other => return Err(bad_suggest(&parsed, &call.loc, "E-MIDI-SYNTAX", format!("unknown directive `{other}` inside `midi`"), other, TOP_DIRECTIVES)),
        }
    }
    Ok(ir)
}

fn parse_set(p: &ParsedFile<'_>, c: &DslCall<'_>, ir: &mut MidiIr) -> Result<(), CompileError> {
    no_block(p, c)?;
    allow_kw(p, c, &[])?;
    if c.pos.len() != 2 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", "`set` requires two arguments: `set :key, :value`"));
    }
    let key = pos_sym(p, c, 0, "setting key")?;
    let val = pos_sym(p, c, 1, "setting value")?;
    match key.as_str() {
        "rust" if val == "none" => ir.pure_dsl = true,
        "rust" => return Err(bad(p, &c.pos[1].location(), "E-MIDI-SYNTAX", format!("unsupported `set :rust, :{val}`; expected `:none`"))),
        "fips" if val == "strict" => ir.fips_strict = true,
        "fips" if val == "off" => ir.fips_strict = false,
        "fips" => return Err(bad(p, &c.pos[1].location(), "E-MIDI-SYNTAX", format!("unsupported `set :fips, :{val}`; expected `:strict` or `:off`"))),
        "pqc" if val == "strict" => ir.pqc_strict = true,
        "pqc" if val == "off" => ir.pqc_strict = false,
        "pqc" => return Err(bad(p, &c.pos[1].location(), "E-MIDI-SYNTAX", format!("unsupported `set :pqc, :{val}`; expected `:strict` or `:off`"))),
        "ignore" => {
            ir.ignore = IgnoreMode::from_name(&val).ok_or_else(|| {
                bad(p, &c.pos[1].location(), "E-MIDI-SYNTAX", format!("unknown `ignore` mode `{val}`"))
            })?;
        }
        other => return Err(bad_suggest(p, &c.pos[0].location(), "E-MIDI-SYNTAX", format!("unknown `set` option `{other}`"), other, SET_KEYS)),
    }
    Ok(())
}

fn parse_port(p: &ParsedFile<'_>, c: &DslCall<'_>, dir: PortDir) -> Result<PortDecl, CompileError> {
    no_block(p, c)?;
    allow_kw(p, c, &["match", "virtual", "name"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", format!("`{}` requires a single port name", dir.as_str())));
    }
    let name = pos_sym(p, c, 0, "port name")?;
    let port_match = opt_str(p, c, "match")?;
    let is_virtual = match c.kw_get("virtual") {
        Some(n) => as_bool(n).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", "`virtual:` must be a boolean"))?,
        None => false,
    };
    let virtual_name = opt_str(p, c, "name")?;
    Ok(PortDecl { name, dir, port_match, is_virtual, virtual_name, span: p.span(&c.loc) })
}

fn parse_device(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<DeviceDecl, CompileError> {
    allow_kw(p, c, &["port", "channel"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", "`device` requires a single device name"));
    }
    let name = pos_sym(p, c, 0, "device name")?;
    let port = kw_sym(p, c, "port")?;
    let channel = kw_i64(p, c, "channel")?;
    let blk = req_block(p, c, "E-MIDI-SYNTAX")?;

    let (mut ccs, mut pcs, mut sysexes) = (Vec::new(), Vec::new(), Vec::new());
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        no_block(p, &child)?;
        match child.name.as_str() {
            "cc" => {
                allow_kw(p, &child, &["number", "range"])?;
                let cname = pos_sym(p, &child, 0, "CC name")?;
                let number = kw_i64(p, &child, "number")?;
                let (min, max) = match child.kw_get("range") {
                    Some(n) => parse_range(p, n)?,
                    None => (0, 127),
                };
                ccs.push(CcDecl { name: cname, number, min, max, span: p.span(&child.loc) });
            }
            "pc" => {
                allow_kw(p, &child, &["range"])?;
                let pname = pos_sym(p, &child, 0, "PC name")?;
                let (min, max) = match child.kw_get("range") {
                    Some(n) => parse_range(p, n)?,
                    None => (0, 127),
                };
                pcs.push(PcDecl { name: pname, min, max, span: p.span(&child.loc) });
            }
            "sysex" => {
                allow_kw(p, &child, &["hex"])?;
                let sname = pos_sym(p, &child, 0, "SysEx name")?;
                let hex = kw_str(p, &child, "hex")?;
                sysexes.push(SysexDecl { name: sname, hex, bytes: Vec::new(), span: p.span(&child.loc) });
            }
            other => return Err(bad_suggest(p, &child.loc, "E-MIDI-SYNTAX", format!("unknown directive `{other}` inside `device`"), other, DEVICE_DIRECTIVES)),
        }
    }
    Ok(DeviceDecl { name, port, channel, ccs, pcs, sysexes, span: p.span(&c.loc) })
}

fn parse_route(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<RouteDecl, CompileError> {
    allow_kw(p, c, &["from", "channel", "cc"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", "`on` requires a single event kind symbol"));
    }
    let ev_name = pos_sym(p, c, 0, "event kind")?;
    let event = EventKind::from_name(&ev_name).ok_or_else(|| {
        bad(p, &c.pos[0].location(), "E-MIDI-SYNTAX", format!("unknown event kind `{ev_name}`"))
    })?;
    let from = kw_sym(p, c, "from")?;
    let channel = opt_i64(p, c, "channel")?;
    let cc = opt_i64(p, c, "cc")?;
    let blk = req_block(p, c, "E-MIDI-SYNTAX")?;

    let mut actions = Vec::new();
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        no_block(p, &child)?;
        match child.name.as_str() {
            "send_cc" => {
                allow_kw(p, &child, &["channel", "cc", "value"])?;
                actions.push(RouteAction::SendCc {
                    port: pos_sym(p, &child, 0, "target port")?,
                    channel: opt_i64(p, &child, "channel")?,
                    cc: opt_i64(p, &child, "cc")?,
                    value: opt_i64(p, &child, "value")?,
                });
            }
            "send_pc" => {
                allow_kw(p, &child, &["channel", "program"])?;
                actions.push(RouteAction::SendPc {
                    port: pos_sym(p, &child, 0, "target port")?,
                    channel: opt_i64(p, &child, "channel")?,
                    program: opt_i64(p, &child, "program")?,
                });
            }
            "send_sysex" => {
                allow_kw(p, &child, &["hex", "preset", "ref"])?;
                let sysex_ref = child.kw_get("preset").or_else(|| child.kw_get("ref"))
                    .map(|n| as_symbol_or_string(n).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", "`preset:` must be a symbol or string")))
                    .transpose()?;
                actions.push(RouteAction::SendSysex {
                    port: pos_sym(p, &child, 0, "target port")?,
                    sysex_ref,
                    hex: opt_str(p, &child, "hex")?,
                });
            }
            "forward" => {
                allow_kw(p, &child, &[])?;
                actions.push(RouteAction::Forward { port: pos_sym(p, &child, 0, "target port")? });
            }
            "log" => {
                allow_kw(p, &child, &[])?;
                let node = child.pos.first().ok_or_else(|| bad(p, &child.loc, "E-MIDI-SYNTAX", "`log` requires a string message"))?;
                let prefix = as_string(node).ok_or_else(|| bad(p, &node.location(), "E-MIDI-SYNTAX", "`log` message must be a string"))?;
                actions.push(RouteAction::Log { prefix });
            }
            other => return Err(bad_suggest(p, &child.loc, "E-MIDI-SYNTAX", format!("unknown route action `{other}` inside `on`"), other, ROUTE_ACTIONS)),
        }
    }
    Ok(RouteDecl { event, from, channel, cc, actions, span: p.span(&c.loc) })
}

fn parse_analysis(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<AnalysisDecl, CompileError> {
    no_block(p, c)?;
    allow_kw(p, c, &["from", "mode", "decay_ms"])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", "`analyze` requires a single analysis name"));
    }
    let name = pos_sym(p, c, 0, "analysis name")?;
    let from = kw_sym(p, c, "from")?;
    let mode = match c.kw_get("mode") {
        Some(n) => {
            let m = as_symbol_or_string(n).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", "`mode:` must be `:bitmask` or `:chroma_dft`"))?;
            AnalysisMode::from_name(&m).ok_or_else(|| bad(p, &n.location(), "E-MIDI-SYNTAX", format!("unknown analysis mode `{m}`")))?
        }
        None => AnalysisMode::Bitmask,
    };
    let decay_ms = opt_i64(p, c, "decay_ms")?;
    Ok(AnalysisDecl { name, from, mode, decay_ms, span: p.span(&c.loc) })
}

fn parse_law(p: &ParsedFile<'_>, c: &DslCall<'_>) -> Result<LawDecl, CompileError> {
    allow_kw(p, c, &[])?;
    if c.pos.len() != 1 {
        return Err(bad(p, &c.loc, "E-MIDI-SYNTAX", "`law` requires a single law name"));
    }
    let name = pos_sym(p, c, 0, "law name")?;
    let blk = req_block(p, c, "E-MIDI-SYNTAX")?;
    let raw_body = blk.body().map(|b| String::from_utf8_lossy(b.location().as_slice()).into_owned());

    let mut assertions = Vec::new();
    for child in block_children(blk, &p.index, &p.path, p.source)? {
        no_block(p, &child)?;
        match child.name.as_str() {
            "assert_cc" => {
                allow_kw(p, &child, &["value", "bytes"])?;
                if child.pos.len() != 2 {
                    return Err(bad(p, &child.loc, "E-MIDI-SYNTAX", "`assert_cc` requires device and CC name"));
                }
                assertions.push(LawAssertion {
                    kind: LawAssertionKind::Cc {
                        device: pos_sym(p, &child, 0, "device")?,
                        cc: pos_sym(p, &child, 1, "CC name")?,
                        value: kw_i64(p, &child, "value")?,
                    },
                    expect_hex: kw_str(p, &child, "bytes")?,
                    expect_bytes: Vec::new(),
                    span: p.span(&child.loc),
                });
            }
            "assert_pc" => {
                allow_kw(p, &child, &["value", "bytes"])?;
                if child.pos.len() != 2 {
                    return Err(bad(p, &child.loc, "E-MIDI-SYNTAX", "`assert_pc` requires device and PC name"));
                }
                assertions.push(LawAssertion {
                    kind: LawAssertionKind::Pc {
                        device: pos_sym(p, &child, 0, "device")?,
                        pc: pos_sym(p, &child, 1, "PC name")?,
                        value: kw_i64(p, &child, "value")?,
                    },
                    expect_hex: kw_str(p, &child, "bytes")?,
                    expect_bytes: Vec::new(),
                    span: p.span(&child.loc),
                });
            }
            "assert_sysex" => {
                allow_kw(p, &child, &["bytes"])?;
                if child.pos.len() != 2 {
                    return Err(bad(p, &child.loc, "E-MIDI-SYNTAX", "`assert_sysex` requires device and SysEx name"));
                }
                assertions.push(LawAssertion {
                    kind: LawAssertionKind::Sysex {
                        device: pos_sym(p, &child, 0, "device")?,
                        sysex: pos_sym(p, &child, 1, "SysEx name")?,
                    },
                    expect_hex: kw_str(p, &child, "bytes")?,
                    expect_bytes: Vec::new(),
                    span: p.span(&child.loc),
                });
            }
            other => return Err(bad_suggest(p, &child.loc, "E-MIDI-SYNTAX", format!("unknown assertion `{other}` inside `law`"), other, LAW_ASSERTIONS)),
        }
    }

    let (expect_device, expect_cc, input_val) = match assertions.first().map(|a| &a.kind) {
        Some(LawAssertionKind::Cc { device, cc, value }) => (Some(device.clone()), Some(cc.clone()), Some(*value)),
        Some(LawAssertionKind::Pc { device, value, .. }) => (Some(device.clone()), None, Some(*value)),
        Some(LawAssertionKind::Sysex { device, .. }) => (Some(device.clone()), None, None),
        None => (None, None, None),
    };

    Ok(LawDecl {
        name,
        expect_device,
        expect_cc,
        input_val,
        expect_bytes: Vec::new(),
        raw_body,
        assertions,
        span: p.span(&c.loc),
    })
}
