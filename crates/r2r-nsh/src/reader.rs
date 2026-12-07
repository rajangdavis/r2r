use crate::ir::{
    to_snake_ident, ActionOp, ActionSpec, Appearance, DeriveSpec, FieldSpec, LawSpec, LawStep,
    LinuxGtkMode, LiteralVal, NshFipsMode, NshIr, NshPqcMode, NshSettings, NshTarget, RecordSpec,
    StateField, ThemeToken,
};
use crate::reader_view::{
    bad, node_expr_string, node_f64_or_nonfinite, node_ident, node_reactive, parse_type_hash,
    parse_type_node, parse_view,
};
use r2r_core::prism_dsl::block_calls;
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol_or_string, normalize_nsh_when, DslCall, ParsedFile,
};
use r2r_core::CompileError;
use std::collections::BTreeMap;

/// Parse an `.rbst` source string into an unchecked [`NshIr`].
pub fn read(path: &str, source: &str) -> Result<NshIr, CompileError> {
    let normalized = normalize_nsh_when(source);
    let parsed = ParsedFile::parse(path, &normalized)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 {
        return Err(bad(
            &parsed, &parsed.result().node().location(), "E-NSH-ROOT",
            "expected a single top-level `ui \"<name>\", crate: :nsh do ... end` or `nsh \"<name>\" do ... end` block",
        ));
    }
    let root = &top[0];
    match root.name.as_str() {
        "nsh" => {
            if let Some(crate_node) = root.kw_get("crate") {
                let crate_kw = as_symbol_or_string(crate_node);
                if crate_kw.as_deref() != Some("nsh") {
                    return Err(bad(
                        &parsed, &crate_node.location(), "E-NSH-ROOT",
                        "root `nsh` block cannot specify a non-`:nsh` `crate:`",
                    ));
                }
            }
        }
        "ui" => {
            let crate_kw = root.kw_get("crate").and_then(as_symbol_or_string);
            if crate_kw.as_deref() != Some("nsh") {
                return Err(bad(
                    &parsed, &root.loc, "E-NSH-ROOT",
                    "root `ui` specification for `r2r-nsh` requires `crate: :nsh` (or use shorthand `nsh \"<name>\" do ... end`)",
                ));
            }
        }
        other => {
            return Err(bad(
                &parsed, &root.loc, "E-NSH-ROOT",
                format!("unexpected root `{other}`; expected `ui \"<name>\", crate: :nsh` or `nsh \"<name>\"`"),
            ));
        }
    }
    let Some(name_node) = root.pos.first() else {
        return Err(bad(&parsed, &root.loc, "E-NSH-ROOT", "root block requires an application name string"));
    };
    let Some(name) = as_symbol_or_string(name_node) else {
        return Err(bad(&parsed, &name_node.location(), "E-NSH-ROOT", "application name must be a string or symbol"));
    };
    for (k, _, v) in &root.kw {
        if !matches!(k.as_str(), "crate" | "version" | "title" | "id" | "appearance" | "root") {
            return Err(bad(&parsed, &v.location(), "E-NSH-SYNTAX", format!("unknown root option `{k}`")));
        }
    }
    let version = root.kw_get("version").and_then(as_string).unwrap_or_else(|| "0.1.0".to_string());
    let title = root.kw_get("title").and_then(as_string).unwrap_or_else(|| name.clone());
    let app_id = root.kw_get("id").and_then(as_string).unwrap_or_else(|| format!("com.r2r.{}", to_snake_ident(&name)));
    let appearance = match root.kw_get("appearance") { Some(n) => parse_appearance(&parsed, n)?, None => Appearance::System };
    let root_view = root.kw_get("root").and_then(|n| node_ident(&parsed, n));

    let mut ir = NshIr {
        name, version, title, app_id, appearance, root_view,
        source: path.to_string(), span: parsed.span(&root.loc),
        settings: NshSettings::default(),
        records: Vec::new(), states: Vec::new(), derives: Vec::new(),
        actions: Vec::new(), theme: Vec::new(), views: Vec::new(), laws: Vec::new(),
    };
    for call in block_calls(root, &parsed.path, parsed.source)? {
        match call.name.as_str() {
            "set" => parse_set(&parsed, &call, &mut ir.settings)?,
            "record" => ir.records.push(parse_record(&parsed, &call)?),
            "state" => ir.states.push(parse_state(&parsed, &call)?),
            "derive" => ir.derives.push(parse_derive(&parsed, &call)?),
            "action" => ir.actions.push(parse_action(&parsed, &call)?),
            "theme" => parse_theme(&parsed, &call, &mut ir.theme)?,
            "view" => ir.views.push(parse_view(&parsed, &call)?),
            "law" => ir.laws.push(parse_law(&parsed, &call)?),
            other => return Err(bad(&parsed, &call.loc, "E-NSH-SYNTAX", format!("unknown top-level directive `{other}`"))),
        }
    }
    Ok(ir)
}

fn parse_appearance(p: &ParsedFile<'_>, n: &ruby_prism::Node<'_>) -> Result<Appearance, CompileError> {
    match as_symbol_or_string(n).as_deref() {
        Some("system") => Ok(Appearance::System),
        Some("light") => Ok(Appearance::Light),
        Some("dark") => Ok(Appearance::Dark),
        _ => Err(bad(p, &n.location(), "E-NSH-SYNTAX", "appearance must be `:system`, `:light`, or `:dark`")),
    }
}

fn parse_on_off(p: &ParsedFile<'_>, n: &ruby_prism::Node<'_>) -> Result<bool, CompileError> {
    if let Some(b) = as_bool(n) { return Ok(b); }
    match as_symbol_or_string(n).as_deref() {
        Some("on") => Ok(true),
        Some("off") => Ok(false),
        _ => Err(bad(p, &n.location(), "E-NSH-SYNTAX", "expected `:on` or `:off`")),
    }
}

fn parse_set(p: &ParsedFile<'_>, call: &DslCall<'_>, s: &mut NshSettings) -> Result<(), CompileError> {
    if call.pos.len() != 2 { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`set` expects `set :key, value`")); }
    let Some(key) = as_symbol_or_string(&call.pos[0]) else { return Err(bad(p, &call.pos[0].location(), "E-NSH-SYNTAX", "`set` key must be a symbol")); };
    let val = &call.pos[1];
    match key.as_str() {
        "fips" => s.fips = match as_symbol_or_string(val).as_deref() {
            Some("strict") => NshFipsMode::Strict, Some("off") => NshFipsMode::Off,
            _ => return Err(bad(p, &val.location(), "E-NSH-SYNTAX", "`set :fips` must be `:strict` or `:off`")),
        },
        "pqc" => s.pqc = match as_symbol_or_string(val).as_deref() {
            Some("strict") => NshPqcMode::Strict, Some("off") => NshPqcMode::Off,
            _ => return Err(bad(p, &val.location(), "E-NSH-SYNTAX", "`set :pqc` must be `:strict` or `:off`")),
        },
        "rust" => match as_symbol_or_string(val).as_deref() {
            Some("none") => s.rust_none = true,
            _ => return Err(bad(p, &val.location(), "E-NSH-SYNTAX", "`set :rust` only supports `:none` in `r2r-nsh`")),
        },
        "net" => s.net = parse_on_off(p, val)?,
        "websocket" => s.websocket = parse_on_off(p, val)?,
        "target" => s.target = match as_symbol_or_string(val).as_deref() {
            Some("all") => NshTarget::All, Some("desktop") => NshTarget::Desktop, Some("mobile") => NshTarget::Mobile,
            Some("web") => NshTarget::Web, Some("tui") => NshTarget::Tui,
            _ => return Err(bad(p, &val.location(), "E-NSH-SYNTAX", "`set :target` must be `:all`, `:desktop`, `:mobile`, `:web`, or `:tui`")),
        },
        "linux_gtk" => s.linux_gtk = match as_symbol_or_string(val).as_deref() {
            Some("opt_in") => LinuxGtkMode::OptIn, Some("off") => LinuxGtkMode::Off,
            _ => return Err(bad(p, &val.location(), "E-NSH-SYNTAX", "`set :linux_gtk` must be `:opt_in` or `:off`")),
        },
        other => return Err(bad(p, &call.pos[0].location(), "E-NSH-SYNTAX", format!("unknown `set` key `{other}`"))),
    }
    Ok(())
}

fn parse_record(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<RecordSpec, CompileError> {
    let Some(name) = call.pos.first().and_then(|n| node_ident(p, n)) else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`record` requires a name")); };
    let key = call.kw_get("key").and_then(as_symbol_or_string);
    let mut fields = Vec::new();
    for child in block_calls(call, &p.path, p.source)? {
        if child.name != "field" || child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-SYNTAX", "expected `field :name, :type` inside `record`")); }
        let Some(fname) = as_symbol_or_string(&child.pos[0]) else { return Err(bad(p, &child.pos[0].location(), "E-NSH-SYNTAX", "field name must be a symbol")); };
        let ty = parse_type_node(p, &child.pos[1])?;
        fields.push(FieldSpec { name: fname, ty, span: p.span(&child.loc) });
    }
    Ok(RecordSpec { name, key, fields, span: p.span(&call.loc) })
}

fn parse_literal(p: &ParsedFile<'_>, n: &ruby_prism::Node<'_>) -> Result<LiteralVal, CompileError> {
    if let Some(b) = as_bool(n) { return Ok(LiteralVal::Bool(b)); }
    if let Some(i) = as_i64(n) { return Ok(LiteralVal::Int(i)); }
    if let Some(f) = node_f64_or_nonfinite(p, n) { return Ok(LiteralVal::Float(f)); }
    if let Some(s) = as_string(n) { return Ok(LiteralVal::Str(s)); }
    if let Some(arr) = n.as_array_node() { if arr.elements().is_empty() { return Ok(LiteralVal::EmptyArray); } }
    Err(bad(p, &n.location(), "E-NSH-SYNTAX", "unsupported `state` default literal"))
}

fn parse_state(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<StateField, CompileError> {
    if call.pos.len() < 2 { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`state` expects `state :name, :type [, default: ...]`")); }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else { return Err(bad(p, &call.pos[0].location(), "E-NSH-SYNTAX", "state name must be a symbol")); };
    let ty = parse_type_node(p, &call.pos[1])?;
    let default = match call.kw_get("default") { Some(n) => Some(parse_literal(p, n)?), None => None };
    Ok(StateField { name, ty, default, span: p.span(&call.loc) })
}

fn parse_derive(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<DeriveSpec, CompileError> {
    if call.pos.len() < 2 { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`derive` expects `derive :name, :type, expr: \"...\"`")); }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else { return Err(bad(p, &call.pos[0].location(), "E-NSH-SYNTAX", "derive name must be a symbol")); };
    let ty = parse_type_node(p, &call.pos[1])?;
    let expr = if let Some(en) = call.kw_get("expr") { node_reactive(p, en) }
        else if let Some(bn) = call.pos.get(2) { node_reactive(p, bn) }
        else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`derive` requires `expr:`")); };
    Ok(DeriveSpec { name, ty, expr, span: p.span(&call.loc) })
}

fn parse_action(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<ActionSpec, CompileError> {
    let Some(name) = call.pos.first().and_then(as_symbol_or_string) else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`action` requires a name symbol")); };
    let params = match call.kw_get("params") {
        Some(n) => parse_type_hash(p, n)?.into_iter().map(|pr| FieldSpec { name: pr.name, ty: pr.ty, span: pr.span }).collect(),
        None => Vec::new(),
    };
    let body = call.kw_get("body").and_then(as_string);
    let mut ops = Vec::new();
    for child in block_calls(call, &p.path, p.source)? {
        let sp = p.span(&child.loc);
        match child.name.as_str() {
            "set" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-SYNTAX", "`set` op expects `set :field, expr`")); }
                let field = as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-SYNTAX", "expected state field symbol"))?;
                ops.push(ActionOp::Set { field, expr: node_expr_string(p, &child.pos[1]).0, span: sp });
            }
            "inc" | "dec" => {
                let field = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-SYNTAX", "expected state field symbol"))?;
                let by = child.pos.get(1).and_then(as_i64).unwrap_or(1);
                ops.push(if child.name == "inc" { ActionOp::Inc { field, by, span: sp } } else { ActionOp::Dec { field, by, span: sp } });
            }
            "toggle" => {
                let field = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-SYNTAX", "`toggle` expects state field symbol"))?;
                ops.push(ActionOp::Toggle { field, span: sp });
            }
            "clear" => {
                let field = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-SYNTAX", "`clear` expects state field symbol"))?;
                ops.push(ActionOp::Clear { field, span: sp });
            }
            "toggle_field" => {
                if child.pos.len() != 3 { return Err(bad(p, &child.loc, "E-NSH-SYNTAX", "`toggle_field` expects `toggle_field :list, :key_param, :bool_field`")); }
                let list_field = as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-SYNTAX", "expected list field symbol"))?;
                let key_param = as_symbol_or_string(&child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-SYNTAX", "expected key param symbol"))?;
                let target_field = as_symbol_or_string(&child.pos[2]).ok_or_else(|| bad(p, &child.pos[2].location(), "E-NSH-SYNTAX", "expected target bool field symbol"))?;
                ops.push(ActionOp::ToggleField { list_field, key_param, target_field, span: sp });
            }
            "push" => {
                let field = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-SYNTAX", "`push` expects target list state symbol"))?;
                let mut fields = BTreeMap::new();
                for (k, _, v) in &child.kw { fields.insert(k.clone(), node_expr_string(p, v).0); }
                ops.push(ActionOp::Push { field, fields, span: sp });
            }
            other => return Err(bad(p, &child.loc, "E-NSH-SYNTAX", format!("unknown action operation `{other}`"))),
        }
    }
    Ok(ActionSpec { name, params, ops, body, span: p.span(&call.loc) })
}

fn parse_theme(p: &ParsedFile<'_>, call: &DslCall<'_>, out: &mut Vec<ThemeToken>) -> Result<(), CompileError> {
    for child in block_calls(call, &p.path, p.source)? {
        let sp = p.span(&child.loc);
        match child.name.as_str() {
            "color" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-SYNTAX", "`color` expects `color :name, \"#hex\"`")); }
                let name = as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-SYNTAX", "color name must be a symbol"))?;
                let value = as_string(&child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-SYNTAX", "color value must be a string"))?;
                out.push(ThemeToken::Color { name, value, span: sp });
            }
            "size" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-SYNTAX", "`size` expects `size :name, number`")); }
                let name = as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-SYNTAX", "size name must be a symbol"))?;
                let value = node_f64_or_nonfinite(p, &child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-SYNTAX", "size value must be a number"))?;
                out.push(ThemeToken::Size { name, value, span: sp });
            }
            "control" => {
                let name = child.pos.first().and_then(as_symbol_or_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-SYNTAX", "`control` requires a control token name"))?;
                out.push(ThemeToken::Control {
                    name, style: child.kw_get("style").and_then(as_string),
                    track: child.kw_get("track").and_then(as_string), thumb: child.kw_get("thumb").and_then(as_string), span: sp,
                });
            }
            other => return Err(bad(p, &child.loc, "E-NSH-SYNTAX", format!("unknown theme directive `{other}`"))),
        }
    }
    Ok(())
}

fn parse_law(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<LawSpec, CompileError> {
    let Some(name) = call.pos.first().and_then(as_symbol_or_string) else { return Err(bad(p, &call.loc, "E-NSH-LAW", "`law` requires a name symbol")); };
    let mut law = LawSpec {
        name, steps: Vec::new(), max_recomputes: None, viewport: None, color_scheme: None,
        fixtures: Vec::new(), span: p.span(&call.loc),
    };
    for child in block_calls(call, &p.path, p.source)? {
        let sp = p.span(&child.loc);
        match child.name.as_str() {
            "press" => {
                let label = child.pos.first().and_then(as_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-LAW", "`press` requires a label string"))?;
                law.steps.push(LawStep::Press { label, span: sp });
            }
            "type_text" => {
                let (target, text) = match child.pos.len() {
                    1 => ("input".to_string(), as_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-LAW", "`type_text` text must be a string"))?),
                    2 => (
                        as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-LAW", "`type_text` target must be a string or symbol"))?,
                        as_string(&child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-LAW", "`type_text` text must be a string"))?,
                    ),
                    _ => return Err(bad(p, &child.loc, "E-NSH-LAW", "`type_text` expects `type_text [target,] \"text\"`")),
                };
                law.steps.push(LawStep::TypeText { target, text, span: sp });
            }
            "submit" => {
                let target = child.pos.first().and_then(as_symbol_or_string).unwrap_or_else(|| "input".to_string());
                law.steps.push(LawStep::Submit { target, span: sp });
            }
            "scroll" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-LAW", "`scroll` expects `scroll \"target\", offset`")); }
                let target = as_symbol_or_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-LAW", "`scroll` target must be a string"))?;
                let offset = node_f64_or_nonfinite(p, &child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-LAW", "`scroll` offset must be numeric"))?;
                law.steps.push(LawStep::Scroll { target, offset, span: sp });
            }
            "wait_for" => {
                let text = child.pos.first().and_then(as_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-LAW", "`wait_for` requires a text string"))?;
                law.steps.push(LawStep::WaitFor { text, span: sp });
            }
            "assert_text" => {
                let text = child.pos.first().and_then(as_string).ok_or_else(|| bad(p, &child.loc, "E-NSH-LAW", "`assert_text` requires a text string"))?;
                law.steps.push(LawStep::AssertText { text, span: sp });
            }
            "back" => law.steps.push(LawStep::Back { span: sp }),
            "viewport" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-LAW", "`viewport` expects `viewport width, height`")); }
                let w = as_i64(&child.pos[0]).filter(|&n| n > 0).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-LAW", "viewport width must be a positive integer"))?;
                let h = as_i64(&child.pos[1]).filter(|&n| n > 0).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-LAW", "viewport height must be a positive integer"))?;
                law.viewport = Some((w as u32, h as u32));
            }
            "color_scheme" => {
                let Some(arg) = child.pos.first() else { return Err(bad(p, &child.loc, "E-NSH-LAW", "`color_scheme` requires `:system`, `:light`, or `:dark`")); };
                law.color_scheme = Some(parse_appearance(p, arg)?);
            }
            "max_recomputes" => {
                let n = child.pos.first().and_then(as_i64).filter(|&v| v >= 0).ok_or_else(|| bad(p, &child.loc, "E-NSH-LAW", "`max_recomputes` requires a non-negative integer"))?;
                law.max_recomputes = Some(n as usize);
            }
            "fixture" => {
                if child.pos.len() != 2 { return Err(bad(p, &child.loc, "E-NSH-LAW", "`fixture` expects `fixture \"url\", \"body\"`")); }
                let url = as_string(&child.pos[0]).ok_or_else(|| bad(p, &child.pos[0].location(), "E-NSH-LAW", "fixture URL must be a string"))?;
                let body = as_string(&child.pos[1]).ok_or_else(|| bad(p, &child.pos[1].location(), "E-NSH-LAW", "fixture body must be a string"))?;
                law.fixtures.push((url, body));
            }
            other => return Err(bad(p, &child.loc, "E-NSH-LAW", format!("unknown law directive `{other}`"))),
        }
    }
    Ok(law)
}
