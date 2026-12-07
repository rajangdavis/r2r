use crate::ir::{
    BenchSpec, BindingSpec, CrateSpec, ExternFnSpec, HelperSpec, LawSpec, ThemeSpec,
    ThemeTokenKind, ThemeTokenSpec, WindowSpec,
};
use crate::bindings::{check_binding_collisions, load_binding};
use crate::reader::access::scan_state_access;
use crate::reader::app_decls::parse_opt_bool;
use crate::reader::{
    bad_with_word, err_at, loc_line, loc_slice, parse_block_param_names, parse_dsl_type,
    parse_positive_u32,
};
use r2r_core::diagnostic::CompileError;
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_string_array, as_symbol_or_string, block_children,
    loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::parse_effects_value;
use r2r_core::types::Type;

pub fn parse_theme(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<ThemeSpec, CompileError> {
    let name = match call.pos.first() {
        Some(n) => as_symbol_or_string(n).ok_or_else(|| {
            err_at(parsed, &n.location(), "E-THEME", "theme name must be a symbol or string")
        })?,
        None => "default".to_string(),
    };
    let stored = parse_opt_bool(parsed, call.kw_get("stored"), "E-THEME", "stored")?;
    let Some(block) = call.block.as_ref() else {
        return Err(err_at(parsed, &call.loc, "E-THEME", "`theme` requires a `do ... end` block"));
    };
    let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
    let mut tokens = Vec::new();
    for ch in &children {
        let kind = match ch.name.as_str() {
            "color" | "palette" => ThemeTokenKind::Color,
            "font" => ThemeTokenKind::Font,
            "size" | "radius" | "spacing" => ThemeTokenKind::Size,
            "token" => ThemeTokenKind::Token,
            other => {
                return Err(bad_with_word(
                    parsed,
                    &ch.loc,
                    "E-THEME",
                    format!("unknown token declaration `{other}` inside `theme`"),
                    Some(other),
                    ["color", "font", "size", "token", "palette"],
                ));
            }
        };
        if ch.pos.len() < 2 {
            return Err(err_at(
                parsed,
                &ch.loc,
                "E-THEME",
                format!("`{}` requires a token name and value", ch.name),
            ));
        }
        let tname = as_symbol_or_string(&ch.pos[0]).ok_or_else(|| {
            err_at(parsed, &ch.pos[0].location(), "E-THEME", "token name must be a symbol")
        })?;
        let val_node = &ch.pos[1];
        let (byte_start, byte_end) = loc_byte_range(parsed.source, &val_node.location());
        let (value, hex_rgb) = if let Some(s) = as_string(val_node) {
            let parsed_rgb = (kind == ThemeTokenKind::Color)
                .then(|| crate::analyzer::parse_hex_color(&s))
                .flatten();
            (s, parsed_rgb)
        } else if let Some(i) = as_i64(val_node) {
            if kind == ThemeTokenKind::Color {
                if (0..=0xFFFF_FFFF).contains(&i) {
                    (format!("#{:06x}", i & 0x00FF_FFFF), Some(i as u32))
                } else {
                    (i.to_string(), None)
                }
            } else {
                (i.to_string(), None)
            }
        } else {
            (loc_slice(parsed.source, &val_node.location()).to_string(), None)
        };
        tokens.push(ThemeTokenSpec {
            name: tname,
            kind,
            value,
            hex_rgb,
            line: loc_line(parsed, &ch.loc),
            byte_start,
            byte_end,
            file_idx,
        });
    }
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(ThemeSpec {
        name,
        stored,
        tokens,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_window(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<WindowSpec, CompileError> {
    let view = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err_at(parsed, &call.loc, "E-WINDOW", "`window` requires a view name"))?;
    let title = call.kw_get("title").and_then(as_string);
    let width = match call.kw_get("width") {
        Some(n) => Some(parse_positive_u32(parsed, n, "width")?),
        None => None,
    };
    let height = match call.kw_get("height") {
        Some(n) => Some(parse_positive_u32(parsed, n, "height")?),
        None => None,
    };
    let maximized = parse_opt_bool(parsed, call.kw_get("maximized"), "E-WINDOW", "maximized")?;
    Ok(WindowSpec {
        view,
        title,
        width,
        height,
        maximized,
        line: loc_line(parsed, &call.loc),
    })
}

pub fn parse_helper(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<HelperSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(parsed, &call.loc, "E-HELPER", "`helper` requires a name"));
    };
    let name = as_symbol_or_string(name_node).ok_or_else(|| {
        err_at(parsed, &name_node.location(), "E-HELPER", "helper name must be a symbol")
    })?;
    let block_params = call
        .block
        .as_ref()
        .map(parse_block_param_names)
        .unwrap_or_default();
    let mut params = Vec::new();
    if let Some(args_node) = call.kw_get("args") {
        if let Some(arr) = as_string_array(args_node) {
            for (idx, ty_name) in arr.iter().enumerate() {
                let pname = block_params
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("arg{idx}"));
                let ty = Type::from_dsl(ty_name).unwrap_or_else(|| Type::Struct(ty_name.clone()));
                params.push((pname, ty));
            }
        } else if let Some(hash) = args_node.as_hash_node() {
            for elem in hash.elements().iter() {
                if let Some(assoc) = elem.as_assoc_node() {
                    if let Some(pname) = as_symbol_or_string(&assoc.key()) {
                        let ty = parse_dsl_type(parsed, &assoc.value(), "E-HELPER")?;
                        params.push((pname, ty));
                    }
                }
            }
        }
    }
    let return_type = match call.kw_get("returns") {
        Some(rn) => parse_dsl_type(parsed, rn, "E-HELPER")?,
        None => Type::Unit,
    };
    let declared_effects = match call.kw_get("effects") {
        Some(en) => Some(parse_effects_value(&parsed.path, parsed.source, en)?),
        None => None,
    };
    let (body_src, has_io) = if let Some(body) = call.block.as_ref().and_then(|b| b.body()) {
        let access = scan_state_access(&body);
        (loc_slice(parsed.source, &body.location()).to_string(), access.has_io)
    } else {
        (String::new(), false)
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
    Ok(HelperSpec {
        name,
        params,
        return_type,
        declared_effects,
        inferred_effects,
        body_src,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_rust_fn(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<ExternFnSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(parsed, &call.loc, "E-EXTERN", "`rust_fn` requires a name"));
    };
    let name = as_symbol_or_string(name_node).ok_or_else(|| {
        err_at(parsed, &name_node.location(), "E-EXTERN", "`rust_fn` name must be a symbol")
    })?;
    let mut params = Vec::new();
    if let Some(args_node) = call.kw_get("args") {
        if let Some(arr) = as_string_array(args_node) {
            for (idx, ty_name) in arr.iter().enumerate() {
                let ty = Type::from_dsl(ty_name).unwrap_or_else(|| Type::Struct(ty_name.clone()));
                params.push((format!("arg{idx}"), ty));
            }
        }
    }
    let return_type = match call.kw_get("returns") {
        Some(rn) => parse_dsl_type(parsed, rn, "E-EXTERN")?,
        None => Type::Unit,
    };
    let fallible = call.kw_get("fallible").and_then(as_bool).unwrap_or(false);
    let mut effects = match call.kw_get("effects") {
        Some(en) => parse_effects_value(&parsed.path, parsed.source, en)?,
        None => vec![Effect::Extern],
    };
    if !effects.contains(&Effect::Extern) {
        effects.push(Effect::Extern);
    }
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(ExternFnSpec {
        name,
        params,
        return_type,
        fallible,
        effects: normalize_effects(effects),
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_rust_item(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
) -> Result<(String, usize, usize), CompileError> {
    let code = call
        .pos
        .first()
        .and_then(as_string)
        .unwrap_or_else(|| loc_slice(parsed.source, &call.loc).to_string());
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok((code, byte_start, byte_end))
}

pub fn parse_rust_crate(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<CrateSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(parsed, &call.loc, "E-CRATE", "`rust_crate` requires a crate name"));
    };
    let name = as_symbol_or_string(name_node).ok_or_else(|| {
        err_at(parsed, &name_node.location(), "E-CRATE", "crate name must be a string")
    })?;
    let version = call
        .pos
        .get(1)
        .or_else(|| call.kw_get("version"))
        .and_then(as_string)
        .unwrap_or_else(|| "*".to_string());
    let features = call
        .kw_get("features")
        .and_then(as_string_array)
        .unwrap_or_default();
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(CrateSpec {
        name,
        version,
        features,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_binding(
    parsed: &ParsedFile<'_>,
    root_path: &str,
    existing: &[BindingSpec],
    call: &DslCall<'_>,
) -> Result<BindingSpec, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
        return Err(err_at(parsed, &call.loc, "E-GPUI-BINDING", "`use_bindings :name` takes one binding symbol"));
    }
    let name_node = &call.pos[0];
    let name = as_symbol_or_string(name_node)
        .ok_or_else(|| err_at(parsed, &name_node.location(), "E-GPUI-BINDING", "binding name must be a symbol"))?;
    let line = loc_line(parsed, &call.loc);
    if call.name == "binding" {
        let spec = match load_binding(&name, &parsed.path, root_path, parsed, &name_node.location(), line) {
            Ok(s) => s,
            Err(_) => BindingSpec::placeholder(name, line),
        };
        check_binding_collisions(existing, &spec, parsed, &name_node.location())?;
        return Ok(spec);
    }
    let spec = load_binding(&name, &parsed.path, root_path, parsed, &name_node.location(), line)?;
    check_binding_collisions(existing, &spec, parsed, &name_node.location())?;
    Ok(spec)
}

pub fn parse_law(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<LawSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err_at(parsed, &call.loc, "E-LAW", "`law` requires a symbol name"))?;
    let forall = call.kw_get("forall").and_then(as_symbol_or_string);
    let cases = match call.kw_get("cases") {
        Some(n) => parse_positive_u32(parsed, n, "cases")?,
        None => {
            if forall.is_some() {
                64
            } else {
                1
            }
        }
    };
    let window = call.kw_get("window").and_then(as_bool).unwrap_or(false);
    let body_src = call
        .block
        .as_ref()
        .and_then(|b| b.body())
        .map(|b| loc_slice(parsed.source, &b.location()).to_string())
        .unwrap_or_default();
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    let params = call.block.as_ref().map(parse_block_param_names).unwrap_or_default();
    Ok(LawSpec {
        name,
        forall,
        cases,
        window,
        params,
        body_src,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub fn parse_bench(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<BenchSpec, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err_at(parsed, &call.loc, "E-BENCH", "`bench` requires a symbol name"))?;
    let times = match call.kw_get("times") {
        Some(n) => parse_positive_u32(parsed, n, "times")?,
        None => 1,
    };
    let body_src = call
        .block
        .as_ref()
        .and_then(|b| b.body())
        .map(|b| loc_slice(parsed.source, &b.location()).to_string())
        .unwrap_or_default();
    Ok(BenchSpec {
        name,
        times,
        body_src,
        line: loc_line(parsed, &call.loc),
    })
}
