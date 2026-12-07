use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{is_rust_kw, is_snake, HelperType, Type};
use r2r_html::{
    collect_referenced_vars, parse_template, LayoutChoice, LayoutSpec, LocalSpec, PartialSpec,
    ViewSpec,
};
use std::collections::BTreeSet;

fn parse_local_type_node(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
) -> Result<Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        if elems.len() != 1 {
            return Err(bad_loc(
                path, source, &node.location(), "E-HTML-LOCALS",
                "array local type must have one element type",
            ));
        }
        return Ok(Type::list(parse_local_type_node(path, source, &elems[0])?));
    }
    let raw = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        bad_loc(path, source, &node.location(), "E-HTML-LOCALS", "expected a local type symbol")
    })?;
    HelperType::from_dsl(&raw)
        .or_else(|| Type::from_dsl(&raw))
        .ok_or_else(|| {
            bad_loc(
                path, source, &node.location(), "E-HTML-LOCALS",
                format!("unsupported local type `{raw}`"),
            )
        })
}

fn parse_locals_node(
    path: &str,
    source: &str,
    index: &LineIndex,
    node: &ruby_prism::Node<'_>,
) -> Result<Vec<LocalSpec>, CompileError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(arr) = node.as_array_node() {
        for elem in arr.elements().iter() {
            let name = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
                bad_loc(path, source, &elem.location(), "E-HTML-LOCALS", "local name must be a symbol")
            })?;
            if !is_snake(&name) || is_rust_kw(&name) || !seen.insert(name.clone()) {
                return Err(bad_loc(
                    path, source, &elem.location(), "E-HTML-LOCALS",
                    format!("invalid or duplicate local `{name}`"),
                ));
            }
            let line = prism_util::node_span(index, source, &elem.location()).line;
            out.push(LocalSpec { name, ty: Type::string(), explicit_type: false, line });
        }
        return Ok(out);
    }
    if let Some(hash) = node.as_hash_node() {
        for elem in hash.elements().iter() {
            let Some(assoc) = elem.as_assoc_node() else {
                return Err(bad_loc(
                    path, source, &elem.location(), "E-HTML-LOCALS",
                    "splats are not supported in `locals:`",
                ));
            };
            let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                bad_loc(path, source, &assoc.key().location(), "E-HTML-LOCALS", "local name must be a symbol")
            })?;
            if !is_snake(&name) || is_rust_kw(&name) || !seen.insert(name.clone()) {
                return Err(bad_loc(
                    path, source, &assoc.key().location(), "E-HTML-LOCALS",
                    format!("invalid or duplicate local `{name}`"),
                ));
            }
            let ty = parse_local_type_node(path, source, &assoc.value())?;
            let line = prism_util::node_span(index, source, &assoc.key().location()).line;
            out.push(LocalSpec { name, ty, explicit_type: true, line });
        }
        return Ok(out);
    }
    Err(bad_loc(path, source, &node.location(), "E-HTML-LOCALS", "`locals:` must be an array or hash"))
}

pub fn parse_html_layout_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<LayoutSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-LAYOUT", "`layout` requires a name symbol")
    })?;
    let tpl = call.kw_get("template").and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-LAYOUT", format!("`layout :{name}` requires `template:`"))
    })?;
    let nodes = parse_template(path, &name, &tpl)?;
    let referenced_vars = collect_referenced_vars(&nodes);
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(LayoutSpec { name, template: tpl, nodes, referenced_vars, line })
}

pub fn parse_html_partial_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<PartialSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-PARTIAL", "`partial` requires a name symbol")
    })?;
    let tpl = call.kw_get("template").and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-PARTIAL", format!("`partial :{name}` requires `template:`"))
    })?;
    let locals = match call.kw_get("locals") {
        Some(n) => parse_locals_node(path, source, index, n)?,
        None => Vec::new(),
    };
    let nodes = parse_template(path, &name, &tpl)?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(PartialSpec { name, locals, template: tpl, nodes, line })
}

pub fn parse_html_view_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ViewSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-VIEW", "`view` requires a name symbol")
    })?;
    let tpl = call.kw_get("template").and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-HTML-VIEW", format!("`view :{name}` requires `template:`"))
    })?;
    let locals = match call.kw_get("locals") {
        Some(n) => parse_locals_node(path, source, index, n)?,
        None => Vec::new(),
    };
    let layout = match call.kw_get("layout") {
        None => LayoutChoice::Inherit,
        Some(n) if prism_util::as_bool(n) == Some(false) => LayoutChoice::None,
        Some(n) => {
            let lname = prism_util::as_symbol_or_string(n).ok_or_else(|| {
                bad_loc(path, source, &n.location(), "E-HTML-VIEW", "`layout:` expects a layout name or `false`")
            })?;
            LayoutChoice::Named(lname)
        }
    };
    let nodes = parse_template(path, &name, &tpl)?;
    let line = prism_util::node_span(index, source, &call.loc).line;
    Ok(ViewSpec { name, layout, locals, template: tpl, nodes, line })
}
