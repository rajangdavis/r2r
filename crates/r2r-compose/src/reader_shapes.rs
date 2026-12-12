use crate::analyzer::{ExposedOp, PartAnalysis};
use crate::ir::{
    is_valid_ident, is_valid_shape_name, ContractOp, ContractType, ShapeField, ShapeSpec,
};
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol_or_string, block_children, loc_byte_range, parse_source,
    top_level_calls, DslCall,
};
use r2r_core::{CompileError, Diagnostic, Effect, LineIndex};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(crate) fn diag_err(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (start, end) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, start, end, code, msg, None, std::iter::empty::<&str>())
}

pub(crate) fn diag_at_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    let l = line.max(1);
    let span = r2r_core::Span { line: l, col: 1, end_line: l, end_col: 1 };
    CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
}

pub(crate) fn loc_line(index: &LineIndex, source: &str, loc: &ruby_prism::Location<'_>) -> usize {
    let (start, _) = loc_byte_range(source, loc);
    index.line_col(source, start).0
}

pub(crate) fn parse_compose_prism<'a>(
    path: &str,
    source: &'a str,
) -> Result<(ruby_prism::ParseResult<'a>, LineIndex), CompileError> {
    parse_source(path, source).map_err(|mut err| {
        for d in &mut err.diagnostics {
            if d.code.as_deref() == Some("E-SYNTAX") {
                d.code = Some("E-COMPOSE-SYNTAX".to_string());
            }
        }
        err
    })
}

pub(crate) fn resolve_relative(base_file: &str, rel: &str) -> PathBuf {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return rel_path.to_path_buf();
    }
    match Path::new(base_file).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(rel_path),
        _ => rel_path.to_path_buf(),
    }
}

pub(crate) fn parse_field_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<ShapeField, CompileError> {
    if call.block.is_some() || call.pos.len() != 2 {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-FIELD-USAGE", "expected field :name, :type [, optional: true]"));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "field name must be a symbol or string"));
    };
    if !is_valid_ident(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-NAME-FORMAT", format!("field name '{name}' must match [a-z][a-z0-9_]*")));
    }
    let Some(ty_raw) = as_symbol_or_string(&call.pos[1]) else {
        return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-FIELD-TYPE", "field type must be a symbol or string"));
    };
    let Some(ty) = ContractType::from_strict_dsl(&ty_raw) else {
        return Err(diag_err(
            path, source, &call.pos[1].location(), "E-COMPOSE-FIELD-TYPE",
            format!("unsupported contract field type '{ty_raw}'; expected one of: {}", ContractType::ALL_NAMES.join(", ")),
        ));
    };
    let mut optional = false;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "optional" => optional = as_bool(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-FIELD-USAGE", "optional: must be true or false"))?,
            "description" | "about" => {
                if as_string(v).is_none() {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-FIELD-USAGE", format!("{k}: must be a string")));
                }
            }
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-FIELD-USAGE", format!("unknown field option '{k}:'"))),
        }
    }
    Ok(ShapeField { name, ty, optional, line: loc_line(index, source, &call.loc) })
}

pub(crate) fn parse_shape_fields(
    path: &str,
    source: &str,
    index: &LineIndex,
    block: &ruby_prism::BlockNode<'_>,
) -> Result<Vec<ShapeField>, CompileError> {
    let (mut fields, mut seen) = (Vec::new(), HashSet::new());
    for child in block_children(block, index, path, source)? {
        if child.name != "field" {
            return Err(diag_err(path, source, &child.loc, "E-COMPOSE-FIELD-STATEMENT", format!("unexpected statement '{}' inside field block; expected field", child.name)));
        }
        let field = parse_field_call(path, source, index, &child)?;
        if !seen.insert(field.name.clone()) {
            return Err(diag_err(path, source, &child.loc, "E-COMPOSE-FIELD-DUPLICATE", format!("duplicate field '{}'", field.name)));
        }
        fields.push(field);
    }
    Ok(fields)
}

pub(crate) fn parse_shape_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<ShapeSpec, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-SHAPE-USAGE", "expected shape :name do field ... end"));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "shape name must be a symbol or string"));
    };
    if !is_valid_shape_name(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-NAME-FORMAT", format!("invalid shape name '{name}'")));
    }
    let Some(block) = &call.block else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-SHAPE-USAGE", format!("shape '{name}' requires a do ... end block")));
    };
    let fields = parse_shape_fields(path, source, index, block)?;
    Ok(ShapeSpec { name, fields, source: path.to_string(), line: loc_line(index, source, &call.loc) })
}

pub(crate) fn parse_shapes_file(
    compose_path: &str,
    compose_source: &str,
    call: &DslCall<'_>,
    shapes: &mut BTreeMap<String, ShapeSpec>,
) -> Result<(), CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_err(compose_path, compose_source, &call.loc, "E-COMPOSE-SHAPES-USAGE", r#"expected shapes "file.rbst""#));
    }
    let Some(rel) = as_string(&call.pos[0]) else {
        return Err(diag_err(compose_path, compose_source, &call.pos[0].location(), "E-COMPOSE-SHAPES-USAGE", "shapes path must be a string literal"));
    };
    let full = resolve_relative(compose_path, &rel);
    let full_str = full.to_string_lossy().into_owned();
    let file_src = std::fs::read_to_string(&full).map_err(|_| {
        diag_err(compose_path, compose_source, &call.pos[0].location(), "E-COMPOSE-SHAPES-NO-FILE", format!("shapes file '{rel}' not found at '{full_str}'"))
    })?;
    let (parsed, idx) = parse_compose_prism(&full_str, &file_src)?;
    let top = top_level_calls(&parsed, &idx, &full_str, &file_src)?;
    if top.len() != 1 || top[0].name != "shapes" || top[0].block.is_none() || !top[0].pos.is_empty() {
        return Err(diag_at_line(&full_str, 1, "E-COMPOSE-SHAPES-ROOT", "shapes file must contain a single top-level shapes do ... end block"));
    }
    for child in block_children(top[0].block.as_ref().unwrap(), &idx, &full_str, &file_src)? {
        if child.name != "shape" {
            return Err(diag_err(&full_str, &file_src, &child.loc, "E-COMPOSE-SHAPES-STATEMENT", format!("unexpected statement '{}' inside shapes file; expected shape", child.name)));
        }
        let shape = parse_shape_call(&full_str, &file_src, &idx, &child)?;
        if shapes.contains_key(&shape.name) {
            return Err(diag_err(&full_str, &file_src, &child.loc, "E-COMPOSE-SHAPE-DUPLICATE", format!("duplicate shape '{}'", shape.name)));
        }
        shapes.insert(shape.name.clone(), shape);
    }
    Ok(())
}

pub(crate) fn parse_contract_ops(
    path: &str,
    source: &str,
    index: &LineIndex,
    block: &ruby_prism::BlockNode<'_>,
    part_name: &str,
) -> Result<Vec<ContractOp>, CompileError> {
    let children = block_children(block, index, path, source)?;
    if children.is_empty() {
        return Err(diag_err(path, source, &block.location(), "E-COMPOSE-PART-EMPTY", format!("external contract part '{part_name}' declares no operations")));
    }
    let (mut ops, mut seen) = (Vec::new(), HashSet::new());
    for child in children {
        if child.name != "operation" {
            return Err(diag_err(path, source, &child.loc, "E-COMPOSE-CONTRACT-STATEMENT", format!("unexpected statement '{}' in contract part; expected operation", child.name)));
        }
        if child.pos.len() != 1 {
            return Err(diag_err(path, source, &child.loc, "E-COMPOSE-OPERATION-USAGE", "expected operation :name [, takes: :shape] [, gives: :type] [, effects: [...]] [do field ... end]"));
        }
        let Some(op_name) = as_symbol_or_string(&child.pos[0]) else {
            return Err(diag_err(path, source, &child.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "operation name must be a symbol or string"));
        };
        if !is_valid_ident(&op_name) {
            return Err(diag_err(path, source, &child.pos[0].location(), "E-COMPOSE-NAME-FORMAT", format!("operation name '{op_name}' must match [a-z][a-z0-9_]*")));
        }
        if !seen.insert(op_name.clone()) {
            return Err(diag_err(path, source, &child.pos[0].location(), "E-COMPOSE-OPERATION-DUPLICATE", format!("duplicate operation '{op_name}' in contract part '{part_name}'")));
        }
        let (mut about, mut takes_shape, mut output, mut effects) = (None, None, None, vec![Effect::Pure]);
        for (k, kloc, v) in &child.kw {
            match k.as_str() {
                "about" | "description" => about = Some(as_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-OPERATION-USAGE", "about: must be a string"))?),
                "takes" => takes_shape = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-OPERATION-USAGE", "takes: must be a shape name"))?),
                "gives" | "returns" => output = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-OPERATION-USAGE", "gives: must be a type or shape name"))?),
                "effects" => effects = parse_effects_node(path, source, v, "E-COMPOSE-OPERATION-USAGE")?,
                _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-OPERATION-USAGE", format!("unknown operation option '{k}:'"))),
            }
        }
        if takes_shape.is_some() && child.block.is_some() {
            return Err(diag_err(path, source, &child.loc, "E-COMPOSE-OPERATION-USAGE", format!("operation '{op_name}' cannot specify both takes: and inline field block")));
        }
        let input = match &child.block {
            Some(blk) => parse_shape_fields(path, source, index, blk)?,
            None => Vec::new(),
        };
        ops.push(ContractOp { name: op_name, about, input, takes_shape, output, effects, source: path.to_string(), line: loc_line(index, source, &child.loc) });
    }
    Ok(ops)
}

pub(crate) fn parse_effects_node(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    code: &str,
) -> Result<Vec<Effect>, CompileError> {
    let mut raw_list = Vec::new();
    if let Some(arr) = node.as_array_node() {
        for elem in arr.elements().iter() {
            let Some(s) = as_symbol_or_string(&elem) else {
                return Err(diag_err(path, source, &elem.location(), code, "effect entries must be symbols or strings"));
            };
            raw_list.push((s, elem.location()));
        }
    } else if let Some(s) = as_symbol_or_string(node) {
        raw_list.push((s, node.location()));
    } else {
        return Err(diag_err(path, source, &node.location(), code, "effects: must be a symbol or array of effect symbols (e.g. [:pure])"));
    }
    let mut parsed = Vec::with_capacity(raw_list.len());
    for (s, loc) in raw_list {
        let Some(eff) = Effect::from_dsl(&s) else {
            return Err(diag_err(path, source, &loc, code, format!("unknown effect '{s}'")));
        };
        parsed.push(eff);
    }
    if parsed.contains(&Effect::Pure) && parsed.iter().any(|e| *e != Effect::Pure) {
        return Err(diag_err(path, source, &node.location(), code, "effects: cannot combine :pure with non-pure effects"));
    }
    Ok(r2r_core::normalize_effects(parsed))
}

/// Lightweight Prism structural extractor for domain part files.
pub(crate) fn extract_part_structure(
    path: &str,
    source: &str,
    index: &LineIndex,
    dsl: &str,
    root: &DslCall<'_>,
    info: &mut PartAnalysis,
) -> Result<(), CompileError> {
    let mut visited = HashSet::new();
    let norm = std::fs::canonicalize(path).unwrap_or_else(|_| std::path::PathBuf::from(path));
    visited.insert(norm);
    extract_part_structure_inner(path, source, index, dsl, root, info, &mut visited)
}

fn extract_part_structure_inner(
    path: &str,
    source: &str,
    index: &LineIndex,
    dsl: &str,
    root: &DslCall<'_>,
    info: &mut PartAnalysis,
    visited: &mut HashSet<std::path::PathBuf>,
) -> Result<(), CompileError> {
    if let Some(t) = root.kw_get("transport").and_then(as_symbol_or_string) {
        info.transport = Some(t);
    }
    if let Some(er) = root.kw_get("events_route").and_then(as_string) {
        info.events_route = Some(er.to_string());
    }
    if let Some(p) = root.kw_get("port").and_then(as_i64).and_then(|v| u16::try_from(v).ok()) {
        info.port = Some(p);
    }
    let Some(block) = &root.block else { return Ok(()) };
    let mut children = Vec::new();
    if let Some(body) = block.body() {
        let Some(stmts) = body.as_statements_node() else {
            return Err(diag_err(path, source, &body.location(), "E-SYNTAX", "expected a list of DSL calls inside block"));
        };
        for stmt in stmts.body().iter() {
            if stmt.as_module_node().is_some() { continue; }
            let Some(call) = stmt.as_call_node() else {
                return Err(diag_err(path, source, &stmt.location(), "E-SYNTAX", "expected a DSL call inside block"));
            };
            children.push(DslCall::from_call(&call, index, path, source)?);
        }
    }
    let mut param_structs: HashMap<String, (Vec<ShapeField>, Option<(String, String)>)> = HashMap::new();

    for child in &children {
        if matches!(child.name.as_str(), "params" | "state") {
            if let (Some(pname), Some(pblk)) = (child.pos.first().and_then(as_symbol_or_string), &child.block) {
                param_structs.insert(pname, extract_fields_lenient(path, source, index, pblk));
            }
        }
    }

    for child in &children {
        match child.name.as_str() {
            "transport" => {
                if let Some(t) = child.pos.first().and_then(as_symbol_or_string) { info.transport = Some(t); }
                if let Some(er) = child.kw_get("events_route").and_then(as_string) { info.events_route = Some(er.to_string()); }
            }
            "event_stream" => {
                if let Some(er) = child.pos.first().and_then(as_string) { info.events_route = Some(er.to_string()); }
            }
            "port" => if let Some(p) = child.pos.first().and_then(as_i64).and_then(|v| u16::try_from(v).ok()) { info.port = Some(p); },
            "setting" if child.pos.first().and_then(as_symbol_or_string).as_deref() == Some("port") => {
                if let Some(p) = child.kw_get("default").and_then(as_i64).and_then(|v| u16::try_from(v).ok()) {
                    info.port.get_or_insert(p);
                }
            }
            "tool" if dsl == "mcp" => {
                if let Some(tname) = child.pos.first().and_then(as_symbol_or_string) {
                    let (mut fields, mut untaken) = child
                        .kw_get("params")
                        .and_then(as_symbol_or_string)
                        .and_then(|pn| param_structs.get(&pn).cloned())
                        .unwrap_or_default();
                    if let Some(tblk) = &child.block {
                        let (inline_f, inline_u) = extract_fields_lenient(path, source, index, tblk);
                        if !inline_f.is_empty() || inline_u.is_some() {
                            fields = inline_f;
                            untaken = inline_u;
                        }
                    }
                    let effects = match child.kw_get("effects") {
                        Some(n) => parse_effects_node(path, source, n, "E-COMPOSE-OPERATION-USAGE")?,
                        None => vec![Effect::Pure],
                    };
                    let output = child.kw_get("gives").or_else(|| child.kw_get("returns")).and_then(as_symbol_or_string);
                    info.operations.push(ExposedOp { name: tname, input: fields, output, effects, untaken_field: untaken });
                }
            }
            "command" if dsl == "cli" => {
                if let Some(cname) = child.pos.first().and_then(as_symbol_or_string) {
                    info.commands.push(cname.clone());
                    let (fields, untaken) = child.block.as_ref().map(|b| extract_fields_lenient(path, source, index, b)).unwrap_or_default();
                    let effects = match child.kw_get("effects") {
                        Some(n) => parse_effects_node(path, source, n, "E-COMPOSE-OPERATION-USAGE")?,
                        None => vec![Effect::Pure],
                    };
                    let output = child.kw_get("gives").or_else(|| child.kw_get("returns")).and_then(as_symbol_or_string);
                    info.operations.push(ExposedOp { name: cname, input: fields, output, effects, untaken_field: untaken });
                }
            }
            "step" | "fn" | "rule" | "operation" | "entry" => {
                if let Some(oname) = child.pos.first().and_then(as_symbol_or_string) {
                    let (mut fields, untaken) = child.block.as_ref().map(|b| extract_fields_lenient(path, source, index, b)).unwrap_or_default();
                    if fields.is_empty() && untaken.is_none() {
                        if let Some(ty) = child.kw_get("takes").and_then(as_symbol_or_string).and_then(|t| ContractType::from_dsl(&t)) {
                            fields.push(ShapeField::new("req", ty));
                        }
                    }
                    let effects = match child.kw_get("effects") {
                        Some(n) => parse_effects_node(path, source, n, "E-COMPOSE-OPERATION-USAGE")?,
                        None => vec![Effect::Pure],
                    };
                    let output = child.kw_get("gives").or_else(|| child.kw_get("returns")).and_then(as_symbol_or_string);
                    info.operations.push(ExposedOp { name: oname, input: fields, output, effects, untaken_field: untaken });
                }
            }
            "use_dsl" | "fragment" => {
                if let Some(rel) = child.pos.first().and_then(as_string) {
                    let frag_path = resolve_relative(path, &rel);
                    let norm = std::fs::canonicalize(&frag_path).unwrap_or_else(|_| frag_path.clone());
                    if visited.insert(norm) {
                        if let Ok(frag_src) = std::fs::read_to_string(&frag_path) {
                            let frag_str = frag_path.to_string_lossy().into_owned();
                            if let Ok((fp, fi)) = parse_source(&frag_str, &frag_src) {
                                if let Ok(ftop) = top_level_calls(&fp, &fi, &frag_str, &frag_src) {
                                    for fc in &ftop {
                                        extract_part_structure_inner(&frag_str, &frag_src, &fi, dsl, fc, info, visited)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if dsl == "mcp" && info.transport.is_none() {
        info.transport = Some(if info.port.is_some() { "http" } else { "stdio" }.to_string());
    }
    if dsl == "web" && info.transport.is_none() {
        info.transport = Some("http".to_string());
        info.port.get_or_insert(3000);
    }
    if dsl == "slm" && !info.operations.iter().any(|o| o.name == "infer_direct") {
        info.operations.push(ExposedOp {
            name: "infer_direct".to_string(),
            input: vec![
                ShapeField::new("model_path", ContractType::String),
                ShapeField::new("engram_path", ContractType::String),
                ShapeField::new("prompt", ContractType::String),
                ShapeField::new("max_tokens", ContractType::I64),
            ],
            output: Some("string".to_string()),
            effects: vec![Effect::Pure, Effect::Fallible],
            untaken_field: None,
        });
    }
    Ok(())
}

fn extract_fields_lenient(
    path: &str,
    source: &str,
    index: &LineIndex,
    block: &ruby_prism::BlockNode<'_>,
) -> (Vec<ShapeField>, Option<(String, String)>) {
    let (mut fields, mut untaken) = (Vec::new(), None);
    let Ok(children) = block_children(block, index, path, source) else { return (fields, untaken) };
    for child in children {
        if !matches!(child.name.as_str(), "field" | "param" | "arg" | "option") {
            continue;
        }
        let Some(fname) = child.pos.first().and_then(as_symbol_or_string) else { continue };
        let Some(ty_raw) = child
            .pos
            .get(1)
            .and_then(as_symbol_or_string)
            .or_else(|| child.kw_get("type").and_then(as_symbol_or_string))
        else {
            continue;
        };
        let optional = child.kw_get("optional").and_then(as_bool).unwrap_or(false) || child.kw_get("default").is_some();
        if let Some(ty) = ContractType::from_dsl(&ty_raw) {
            fields.push(ShapeField { name: fname, ty, optional, line: 1 });
        } else if untaken.is_none() {
            untaken = Some((fname, ty_raw));
        }
    }
    (fields, untaken)
}

pub(crate) fn verify_shape_satisfies(
    path: &str,
    line: usize,
    code: &str,
    op_name: &str,
    shape: &ShapeSpec,
    op_fields: &[ShapeField],
) -> Result<(), CompileError> {
    let shape_map: HashMap<&str, &ShapeField> = shape.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let op_map: HashMap<&str, &ShapeField> = op_fields.iter().map(|f| (f.name.as_str(), f)).collect();
    for of in op_fields {
        match shape_map.get(of.name.as_str()) {
            None if !of.optional => return Err(diag_at_line(path, line, code, format!("shape '{}' is missing required field '{}' for operation '{op_name}'", shape.name, of.name))),
            Some(sf) if sf.optional && !of.optional => return Err(diag_at_line(path, line, code, format!("shape '{}' field '{}' is optional, but operation '{op_name}' requires it", shape.name, of.name))),
            Some(sf) if sf.ty != of.ty => return Err(diag_at_line(path, line, code, format!("shape '{}' field '{}' has type '{}', expected '{}' for operation '{op_name}'", shape.name, of.name, sf.ty.as_dsl(), of.ty.as_dsl()))),
            _ => {}
        }
    }
    for sf in &shape.fields {
        if let Some(of) = op_map.get(sf.name.as_str()) {
            if sf.ty != of.ty {
                return Err(diag_at_line(path, line, code, format!("shape '{}' field '{}' type mismatch for operation '{op_name}'", shape.name, sf.name)));
            }
        } else if !op_fields.is_empty() {
            return Err(diag_at_line(path, line, code, format!("shape '{}' declares unexpected field '{}' not accepted by operation '{op_name}'", shape.name, sf.name)));
        }
    }
    Ok(())
}

pub(crate) fn verify_primitive_takes(
    path: &str,
    line: usize,
    code: &str,
    op_name: &str,
    expected: ContractType,
    op_fields: &[ShapeField],
) -> Result<(), CompileError> {
    if op_fields.is_empty() {
        return Ok(());
    }
    if op_fields.len() != 1 {
        return Err(diag_at_line(
            path,
            line,
            code,
            format!(
                "primitive takes: '{}' requires a single parameter, but operation '{op_name}' accepts {} parameters",
                expected.as_dsl(),
                op_fields.len()
            ),
        ));
    }
    if op_fields[0].ty != expected {
        return Err(diag_at_line(
            path,
            line,
            code,
            format!(
                "operation '{op_name}' parameter '{}' has type '{}', expected '{}'",
                op_fields[0].name,
                op_fields[0].ty.as_dsl(),
                expected.as_dsl()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn verify_gives_matches(
    path: &str,
    line: usize,
    op_name: &str,
    expected: &str,
    actual: Option<&str>,
) -> Result<(), CompileError> {
    let Some(act) = actual else {
        return Err(diag_at_line(path, line, "E-CAP-SHAPE", format!("operation '{op_name}' does not declare a return type matching gives: '{expected}'")));
    };
    let eq = act == expected || matches!((ContractType::from_dsl(act), ContractType::from_dsl(expected)), (Some(a), Some(b)) if a == b);
    if !eq {
        return Err(diag_at_line(path, line, "E-CAP-SHAPE", format!("operation '{op_name}' returns '{act}', which does not match gives: '{expected}'")));
    }
    Ok(())
}
