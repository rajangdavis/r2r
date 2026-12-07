use crate::ir::{
    ActionParamSpec, ActionSpec, InitSpec, KeyBindingSpec, RecordFieldSpec, RecordSpec,
    SetOptions, StateDeriveSpec, StateFieldSpec, StateListSpec, StateSpec,
};
use crate::reader::access::scan_state_access;
use crate::reader::app_decls::{parse_opt_bool, validate_keystroke};
use crate::reader::{bad_with_word, err_at, loc_line, loc_slice, parse_dsl_type};
use r2r_core::diagnostic::CompileError;
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{
    as_bool, as_string, as_symbol_or_string, block_children, loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::parse_effects_value;

pub fn parse_set(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    opts: &mut SetOptions,
) -> Result<(), CompileError> {
    if call.pos.len() != 2 {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-SET",
            "`set` requires two arguments, e.g. `set :rust, :none` or `set :fips, :strict`",
        ));
    }
    let Some(key) = as_symbol_or_string(&call.pos[0]) else {
        return Err(err_at(parsed, &call.pos[0].location(), "E-SET", "`set` key must be a symbol"));
    };
    let Some(val) = as_symbol_or_string(&call.pos[1]) else {
        return Err(err_at(
            parsed,
            &call.pos[1].location(),
            "E-SET",
            "`set` value must be a symbol",
        ));
    };
    match (key.as_str(), val.as_str()) {
        ("rust", "none") => opts.pure_dsl = true,
        ("rust", "allow") => opts.pure_dsl = false,
        ("fips", "strict") => opts.fips_strict = true,
        ("fips", "off") => opts.fips_strict = false,
        ("pqc", "strict") => opts.pqc_strict = true,
        ("pqc", "off") => opts.pqc_strict = false,
        _ => {
            return Err(bad_with_word(
                parsed,
                &call.loc,
                "E-SET",
                format!("unsupported setting `set :{key}, :{val}`"),
                Some(&key),
                ["rust", "fips", "pqc"],
            ));
        }
    }
    Ok(())
}

pub fn parse_record(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<RecordSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-RECORD",
            "`record` requires a CamelCase name (e.g. `record :Item, key: :id do ... end`)",
        ));
    };
    let Some(name) = as_symbol_or_string(name_node) else {
        return Err(err_at(
            parsed,
            &name_node.location(),
            "E-RECORD",
            "`record` name must be a symbol or string",
        ));
    };
    let explicit_key = match call.kw_get("key") {
        Some(kn) => Some(as_symbol_or_string(kn).ok_or_else(|| {
            err_at(parsed, &kn.location(), "E-RECORD", "`key:` must be a symbol")
        })?),
        None => None,
    };
    let Some(block) = call.block.as_ref() else {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-RECORD",
            "`record` requires a `do ... end` block declaring fields",
        ));
    };
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    let mut fields = Vec::new();
    for ch in &children {
        if ch.name != "field" {
            return Err(err_at(
                parsed,
                &ch.loc,
                "E-RECORD",
                format!("expected `field` inside `record :{name}`, found `{}`", ch.name),
            ));
        }
        if ch.pos.len() < 2 {
            return Err(err_at(
                parsed,
                &ch.loc,
                "E-RECORD",
                "`field` requires a name and a type (e.g. `field :id, :i64`)",
            ));
        }
        let fname = as_symbol_or_string(&ch.pos[0]).ok_or_else(|| {
            err_at(parsed, &ch.pos[0].location(), "E-RECORD", "field name must be a symbol")
        })?;
        let ty = parse_dsl_type(parsed, &ch.pos[1], "E-RECORD")?;
        let (byte_start, byte_end) = loc_byte_range(parsed.source, &ch.loc);
        fields.push(RecordFieldSpec {
            name: fname,
            ty,
            line: loc_line(parsed, &ch.loc),
            byte_start,
            byte_end,
            file_idx,
        });
    }
    let key = explicit_key.unwrap_or_else(|| {
        if fields.iter().any(|f| f.name == "id") {
            "id".to_string()
        } else {
            fields.first().map(|f| f.name.clone()).unwrap_or_default()
        }
    });
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(RecordSpec {
        name,
        key,
        fields,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_state(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
    state: &mut StateSpec,
) -> Result<(), CompileError> {
    let Some(block) = call.block.as_ref() else {
        return Err(err_at(parsed, &call.loc, "E-STATE", "`state` requires a `do ... end` block"));
    };
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    for ch in &children {
        let (byte_start, byte_end) = loc_byte_range(parsed.source, &ch.loc);
        let line = loc_line(parsed, &ch.loc);
        match ch.name.as_str() {
            "field" => {
                if ch.pos.len() < 2 {
                    return Err(err_at(
                        parsed,
                        &ch.loc,
                        "E-STATE",
                        "`field` requires a name and type (e.g. `field :count, :i64, default: 0`)",
                    ));
                }
                let name = as_symbol_or_string(&ch.pos[0]).ok_or_else(|| {
                    err_at(parsed, &ch.pos[0].location(), "E-STATE", "field name must be a symbol")
                })?;
                let ty = parse_dsl_type(parsed, &ch.pos[1], "E-STATE")?;
                let default_expr = ch
                    .kw_get("default")
                    .map(|n| loc_slice(parsed.source, &n.location()).to_string());
                let stored = parse_opt_bool(parsed, ch.kw_get("stored"), "E-STATE", "stored")?;
                state.fields.push(StateFieldSpec {
                    name,
                    ty,
                    default_expr,
                    stored,
                    is_theme_token: false,
                    bit: 0,
                    line,
                    byte_start,
                    byte_end,
                    file_idx,
                });
            }
            "list" => {
                let Some(name_node) = ch.pos.first() else {
                    return Err(err_at(parsed, &ch.loc, "E-STATE", "`list` requires a name and `of: :Record`"));
                };
                let name = as_symbol_or_string(name_node).ok_or_else(|| {
                    err_at(parsed, &name_node.location(), "E-STATE", "list name must be a symbol")
                })?;
                let Some(of_node) = ch.kw_get("of") else {
                    return Err(err_at(parsed, &ch.loc, "E-STATE", "`list` requires `of: :RecordName`"));
                };
                let of = as_symbol_or_string(of_node).ok_or_else(|| {
                    err_at(parsed, &of_node.location(), "E-STATE", "`of:` must be a record symbol")
                })?;
                let (of_byte_start, of_byte_end) = loc_byte_range(parsed.source, &of_node.location());
                state.lists.push(StateListSpec {
                    name,
                    of,
                    bit: 0,
                    line,
                    byte_start,
                    byte_end,
                    of_byte_start,
                    of_byte_end,
                    file_idx,
                });
            }
            "derive" => {
                if ch.pos.len() < 2 {
                    return Err(err_at(parsed, &ch.loc, "E-STATE", "`derive` requires a name, type, and block"));
                }
                let name = as_symbol_or_string(&ch.pos[0]).ok_or_else(|| {
                    err_at(parsed, &ch.pos[0].location(), "E-STATE", "derive name must be a symbol")
                })?;
                let ty = parse_dsl_type(parsed, &ch.pos[1], "E-STATE")?;
                let (body_src, reads) = if let Some(b) = ch.block.as_ref().and_then(|blk| blk.body()) {
                    let access = scan_state_access(&b);
                    (
                        loc_slice(parsed.source, &b.location()).to_string(),
                        access.reads.into_iter().collect(),
                    )
                } else {
                    (String::new(), Vec::new())
                };
                state.derives.push(StateDeriveSpec {
                    name,
                    ty,
                    body_src,
                    reads,
                    bit: 0,
                    line,
                    byte_start,
                    byte_end,
                    file_idx,
                });
            }
            other => {
                return Err(bad_with_word(
                    parsed,
                    &ch.loc,
                    "E-STATE",
                    format!("unknown declaration `{other}` inside `state`"),
                    Some(other),
                    ["field", "list", "derive"],
                ));
            }
        }
    }
    Ok(())
}

pub fn parse_init(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<InitSpec, CompileError> {
    let Some(block) = call.block.as_ref() else {
        return Err(err_at(parsed, &call.loc, "E-INIT", "`init` requires a `do ... end` block"));
    };
    let (body_src, reads, writes) = if let Some(body) = block.body() {
        let access = scan_state_access(&body);
        (
            loc_slice(parsed.source, &body.location()).to_string(),
            access.reads.into_iter().collect(),
            access.writes.into_iter().collect(),
        )
    } else {
        (String::new(), Vec::new(), Vec::new())
    };
    Ok(InitSpec {
        body_src,
        reads,
        writes,
        line: loc_line(parsed, &call.loc),
    })
}

pub fn parse_action(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<ActionSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-ACTION",
            "`action` requires a symbol name (e.g. `action :increment do ... end`)",
        ));
    };
    let name = as_symbol_or_string(name_node).ok_or_else(|| {
        err_at(parsed, &name_node.location(), "E-ACTION", "action name must be a symbol")
    })?;
    let mut params = Vec::new();
    let mut declared_effects: Option<Vec<Effect>> = None;
    let mut command: Option<String> = None;
    let mut cmd_loc = None;
    for (k, kloc, v) in &call.kw {
        if k == "effects" {
            declared_effects = Some(parse_effects_value(&parsed.path, parsed.source, v)?);
        } else if k == "command" {
            cmd_loc = Some(v.location());
            if let Some(b) = as_bool(v) {
                if b {
                    let mut label = name.replace('_', " ");
                    if let Some(first) = label.get_mut(0..1) { first.make_ascii_uppercase(); }
                    command = Some(label);
                }
            } else if let Some(s) = as_string(v) {
                command = Some(s);
            } else {
                return Err(err_at(parsed, &v.location(), "E-ACTION", "`command:` takes true, false, or a string label"));
            }
        } else {
            let ty = parse_dsl_type(parsed, v, "E-ACTION")?;
            params.push(ActionParamSpec {
                name: k.clone(),
                ty,
                line: loc_line(parsed, kloc),
            });
        }
    }
    if command.is_some() && !params.is_empty() {
        let loc = cmd_loc.as_ref().unwrap_or(&call.loc);
        return Err(err_at(parsed, loc, "E-ACTION", "`command:` applies only to a no-argument action"));
    }
    let (body_src, reads, writes, has_io) = if let Some(body) =
        call.block.as_ref().and_then(|b| b.body())
    {
        let access = scan_state_access(&body);
        (
            loc_slice(parsed.source, &body.location()).to_string(),
            access.reads.into_iter().collect(),
            access.writes.into_iter().collect(),
            access.has_io,
        )
    } else {
        (String::new(), Vec::new(), Vec::new(), false)
    };
    let mut effs = Vec::new();
    if has_io {
        effs.push(Effect::Io);
    }
    if let Some(decl) = &declared_effects {
        effs.extend(decl.iter().copied());
    }
    let inferred_effects = normalize_effects(effs);
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(ActionSpec {
        name,
        params,
        command,
        body_src,
        declared_effects,
        inferred_effects,
        reads,
        writes,
        dirty_mask: 0,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_key(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<KeyBindingSpec, CompileError> {
    let Some(ks_node) = call.pos.first() else {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-KEY",
            "`key` requires a keystroke string and action symbol (e.g. `key \"cmd-s\", :save`)",
        ));
    };
    let keystroke = as_string(ks_node).ok_or_else(|| {
        err_at(parsed, &ks_node.location(), "E-KEY", "keystroke must be a string")
    })?;
    validate_keystroke(parsed, &ks_node.location(), &keystroke)?;
    let action_node = call
        .pos
        .get(1)
        .or_else(|| call.kw_get("action"))
        .ok_or_else(|| err_at(parsed, &call.loc, "E-KEY", "`key` requires a target action symbol"))?;
    let action = as_symbol_or_string(action_node).ok_or_else(|| {
        err_at(parsed, &action_node.location(), "E-KEY", "key action must be a symbol")
    })?;
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &action_node.location());
    Ok(KeyBindingSpec {
        keystroke,
        action,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}
