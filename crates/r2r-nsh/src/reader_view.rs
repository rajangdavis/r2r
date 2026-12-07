use crate::ir::{
    analyze_reactive_expr, ActionCall, NshType, PropSpec, ReactiveExpr, ViewNode, ViewSpec,
};
use r2r_core::prism_dsl::block_calls;
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol_or_string, loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};
use std::collections::BTreeMap;

pub(crate) fn bad(
    p: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = loc_byte_range(p.source, loc);
    Diagnostic::bad(&p.path, p.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

pub(crate) fn node_ident(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = as_symbol_or_string(node) { return Some(s); }
    if let Some(c) = node.as_constant_read_node() {
        let (s, e) = loc_byte_range(p.source, &c.location());
        return Some(p.source[s..e].trim().to_string());
    }
    None
}

pub(crate) fn node_f64_or_nonfinite(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Option<f64> {
    if let Some(v) = as_f64(node) { return Some(v); }
    if let Some(n) = as_i64(node) { return Some(n as f64); }
    let (s, e) = loc_byte_range(p.source, &node.location());
    match p.source[s..e].trim() {
        "Float::NAN" | "NAN" | "NaN" => Some(f64::NAN),
        "Float::INFINITY" | "INFINITY" | "Inf" => Some(f64::INFINITY),
        "-Float::INFINITY" | "-INFINITY" | "-Inf" => Some(f64::NEG_INFINITY),
        _ => None,
    }
}

pub(crate) fn node_expr_string(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> (String, bool) {
    if let Some(s) = as_string(node) { return (s, false); }
    if let Some(interp) = node.as_interpolated_string_node() {
        let mut out = String::new();
        for part in interp.parts().iter() {
            if let Some(lit) = as_string(&part) {
                out.push_str(&lit);
            } else if let Some(emb) = part.as_embedded_statements_node() {
                let (s, e) = loc_byte_range(p.source, &emb.location());
                let raw = p.source[s..e].trim();
                let inner = raw.strip_prefix("#{").and_then(|r| r.strip_suffix('}')).unwrap_or(raw).trim();
                out.push_str("#{");
                out.push_str(inner);
                out.push('}');
            } else {
                let (s, e) = loc_byte_range(p.source, &part.location());
                out.push_str(p.source[s..e].trim());
            }
        }
        return (out, false);
    }
    if let Some(b) = as_bool(node) { return (b.to_string(), true); }
    if let Some(n) = as_i64(node) { return (n.to_string(), true); }
    if let Some(f) = as_f64(node) { return (f.to_string(), true); }
    let (s, e) = loc_byte_range(p.source, &node.location());
    (p.source[s..e].trim().to_string(), false)
}

pub(crate) fn node_reactive(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> ReactiveExpr {
    let (raw, explicit_static) = node_expr_string(p, node);
    analyze_reactive_expr(&raw, p.span(&node.location()), explicit_static)
}

pub(crate) fn parse_type_node(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<NshType, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() != 1 {
            return Err(bad(p, &node.location(), "E-NSH-SYNTAX", "array type expects one element type, e.g. `[:Task]`"));
        }
        return Ok(NshType::Array(Box::new(parse_type_node(p, &elems[0])?)));
    }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).to_string();
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if matches!(name.as_str(), "array" | "list") && args.len() == 1 {
            return Ok(NshType::Array(Box::new(parse_type_node(p, &args[0])?)));
        }
        if matches!(name.as_str(), "action" | "Action") {
            let mut params = Vec::new();
            for arg in args { params.push(parse_type_node(p, &arg)?); }
            return Ok(NshType::Action(params));
        }
    }
    let Some(raw) = node_ident(p, node) else {
        return Err(bad(p, &node.location(), "E-NSH-SYNTAX", "expected type symbol or record name"));
    };
    Ok(match raw.as_str() {
        "i64" | "int" => NshType::I64,
        "u64" | "uint" => NshType::U64,
        "f64" | "float" => NshType::F64,
        "bool" => NshType::Bool,
        "string" | "str" => NshType::String,
        other => NshType::Record(other.to_string()),
    })
}

pub(crate) fn parse_type_hash(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<Vec<PropSpec>, CompileError> {
    let elements: Vec<_> = if let Some(h) = node.as_hash_node() {
        h.elements().iter().collect()
    } else if let Some(kh) = node.as_keyword_hash_node() {
        kh.elements().iter().collect()
    } else {
        return Err(bad(p, &node.location(), "E-NSH-SYNTAX", "expected hash `{ name: :type, ... }`"));
    };
    let mut out = Vec::new();
    for elem in elements {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(bad(p, &elem.location(), "E-NSH-SYNTAX", "expected `key: type` entry"));
        };
        let Some(name) = as_symbol_or_string(&assoc.key()) else {
            return Err(bad(p, &assoc.key().location(), "E-NSH-SYNTAX", "expected symbol or string key"));
        };
        let ty = parse_type_node(p, &assoc.value())?;
        out.push(PropSpec { name, ty, span: p.span(&assoc.location()) });
    }
    Ok(out)
}

fn opt_attr_str(p: &ParsedFile<'_>, call: &DslCall<'_>, key: &str) -> Option<String> {
    call.kw_get(key).map(|n| if let Some(s) = as_symbol_or_string(n) { s } else { node_expr_string(p, n).0 })
}

fn parse_action_call(p: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<ActionCall, CompileError> {
    if let Some(name) = as_symbol_or_string(node) {
        return Ok(ActionCall { name, args: Vec::new(), span: p.span(&node.location()) });
    }
    let (raw, _) = node_expr_string(p, node);
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("->").map(str::trim) {
        let body = rest.trim_start_matches('{').trim_end_matches('}').trim();
        let name = body.strip_prefix("props.").unwrap_or(body).split(&['.', '('][..]).next().unwrap_or(body).trim().to_string();
        return Ok(ActionCall { name, args: Vec::new(), span: p.span(&node.location()) });
    }
    if let Some(idx) = trimmed.find('(') {
        let name = trimmed[..idx].trim().trim_start_matches(':').to_string();
        let args_str = trimmed[idx + 1..].trim_end_matches(')').trim();
        let args = if args_str.is_empty() { Vec::new() } else { args_str.split(',').map(|a| a.trim().to_string()).collect() };
        return Ok(ActionCall { name, args, span: p.span(&node.location()) });
    }
    Ok(ActionCall { name: trimmed.to_string(), args: Vec::new(), span: p.span(&node.location()) })
}

pub(crate) fn parse_view(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<ViewSpec, CompileError> {
    let Some(first) = call.pos.first() else {
        return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`view` requires a view name, e.g. `view :App do ... end`"));
    };
    let Some(name) = node_ident(p, first) else {
        return Err(bad(p, &first.location(), "E-NSH-SYNTAX", "`view` name must be a symbol, string, or constant"));
    };
    for (k, _, v) in &call.kw {
        if k != "props" { return Err(bad(p, &v.location(), "E-NSH-SYNTAX", format!("unknown `view` option `{k}`"))); }
    }
    let props = match call.kw_get("props") { Some(n) => parse_type_hash(p, n)?, None => Vec::new() };
    let children = block_calls(call, &p.path, p.source)?;
    let nodes = parse_view_nodes(p, &children)?;
    Ok(ViewSpec { name, props, nodes, span: p.span(&call.loc) })
}

fn parse_view_nodes(p: &ParsedFile<'_>, calls: &[DslCall<'_>]) -> Result<Vec<ViewNode>, CompileError> {
    let mut out = Vec::new();
    for call in calls { out.push(parse_view_node(p, call)?); }
    Ok(out)
}

fn parse_view_node(p: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<ViewNode, CompileError> {
    let span = p.span(&call.loc);
    match call.name.as_str() {
        "vstack" | "hstack" => {
            let children = parse_view_nodes(p, &block_calls(call, &p.path, p.source)?)?;
            let (gap, padding, style, bg) = (opt_attr_str(p, call, "gap"), opt_attr_str(p, call, "padding"), opt_attr_str(p, call, "style"), opt_attr_str(p, call, "bg"));
            Ok(if call.name == "vstack" { ViewNode::VStack { gap, padding, style, bg, children, span } } else { ViewNode::HStack { gap, padding, style, bg, children, span } })
        }
        "box" => {
            let children = parse_view_nodes(p, &block_calls(call, &p.path, p.source)?)?;
            Ok(ViewNode::Box {
                padding: opt_attr_str(p, call, "padding"),
                style: opt_attr_str(p, call, "style"),
                bg: opt_attr_str(p, call, "bg"),
                border: opt_attr_str(p, call, "border"),
                children, span,
            })
        }
        "text" => {
            let Some(arg) = call.pos.first() else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`text` requires a content expression")); };
            Ok(ViewNode::Text { value: node_reactive(p, arg), color: opt_attr_str(p, call, "color"), style: opt_attr_str(p, call, "style"), span })
        }
        "button" => {
            let Some(arg) = call.pos.first() else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`button` requires a label expression")); };
            let on_press = match call.kw_get("on_press") { Some(n) => Some(parse_action_call(p, n)?), None => None };
            Ok(ViewNode::Button {
                label: node_reactive(p, arg), on_press,
                style: opt_attr_str(p, call, "style"), color: opt_attr_str(p, call, "color"), bg: opt_attr_str(p, call, "bg"), span,
            })
        }
        "switch" => {
            let Some(cn) = call.kw_get("checked").or_else(|| call.pos.first()) else {
                return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`switch` requires `checked:` expression"));
            };
            let on_change = match call.kw_get("on_change") { Some(n) => Some(parse_action_call(p, n)?), None => None };
            Ok(ViewNode::Switch {
                checked: node_reactive(p, cn), on_change,
                style: opt_attr_str(p, call, "style"), track_style: opt_attr_str(p, call, "track_style"),
                thumb_style: opt_attr_str(p, call, "thumb_style"), color: opt_attr_str(p, call, "color"), span,
            })
        }
        "input" => {
            let Some(vn) = call.kw_get("value").or_else(|| call.pos.first()) else {
                return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`input` requires `value:` expression"));
            };
            let on_change = match call.kw_get("on_change") { Some(n) => Some(parse_action_call(p, n)?), None => None };
            let on_submit = match call.kw_get("on_submit") { Some(n) => Some(parse_action_call(p, n)?), None => None };
            Ok(ViewNode::Input {
                value: node_reactive(p, vn), placeholder: call.kw_get("placeholder").and_then(as_string),
                on_change, on_submit, style: opt_attr_str(p, call, "style"), color: opt_attr_str(p, call, "color"), span,
            })
        }
        "when" | "whn_" | "show_when" => {
            let Some(cn) = call.pos.first() else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`when` requires a condition expression")); };
            let snapshot = call.kw_get("snapshot").and_then(as_bool).unwrap_or(false);
            let children = parse_view_nodes(p, &block_calls(call, &p.path, p.source)?)?;
            Ok(ViewNode::When { cond: node_reactive(p, cn), snapshot, children, span })
        }
        "list" => {
            let Some(sn) = call.pos.first() else { return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`list` requires a state collection expression")); };
            let item_var = call.kw_get("as").and_then(as_symbol_or_string).unwrap_or_else(|| "item".to_string());
            let id = call.kw_get("id").and_then(as_symbol_or_string);
            let children = parse_view_nodes(p, &block_calls(call, &p.path, p.source)?)?;
            Ok(ViewNode::List { source: node_reactive(p, sn), item_var, id, children, span })
        }
        "render" => {
            let Some(target) = call.pos.first().and_then(|n| node_ident(p, n)) else {
                return Err(bad(p, &call.loc, "E-NSH-SYNTAX", "`render` requires a target view name"));
            };
            let mut props = BTreeMap::new();
            for (k, _, v) in &call.kw { props.insert(k.clone(), node_expr_string(p, v).0); }
            Ok(ViewNode::Render { view: target, props, span })
        }
        "state" | "signal" => {
            let name = call.pos.first().and_then(|n| node_ident(p, n)).unwrap_or_else(|| "local".to_string());
            let init_node = call.kw_get("default").or_else(|| call.kw_get("from")).or_else(|| call.kw_get("init")).or_else(|| call.pos.get(1));
            let init_expr = init_node.map(|n| node_expr_string(p, n).0);
            let from_prop = init_expr.as_deref().map(|s| s.contains("props.") || s.contains("prop.")).unwrap_or(false);
            Ok(ViewNode::LocalSignal { name, init_expr, from_prop, span })
        }
        other => Err(bad(p, &call.loc, "E-NSH-SYNTAX", format!("unknown view node `{other}`"))),
    }
}
