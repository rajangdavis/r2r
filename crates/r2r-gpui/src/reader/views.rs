use crate::ir::{ActionRef, ComponentComputedSpec, ComponentHandlerSpec, ComponentPropSpec, ComponentSpec, ViewKind, ViewNode, ViewSpec};
use crate::reader::access::scan_state_access;
use crate::reader::{err_at, loc_line, loc_slice, parse_block_param_names, parse_dsl_type};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol, as_symbol_or_string, loc_byte_range, DslCall, ParsedFile,
};
use std::collections::BTreeMap;

pub fn parse_component(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<ComponentSpec, CompileError> {
    let Some(name_node) = call.pos.first() else {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-COMPONENT",
            "`component` requires a CamelCase name (e.g. `component :Badge do ... end`)",
        ));
    };
    let name = as_symbol_or_string(name_node).ok_or_else(|| {
        err_at(parsed, &name_node.location(), "E-COMPONENT", "component name must be a symbol")
    })?;
    let mut props = Vec::new();
    for (k, kloc, v) in &call.kw {
        let ty = parse_dsl_type(parsed, v, "E-COMPONENT")?;
        props.push(ComponentPropSpec {
            name: k.clone(),
            ty,
            default_expr: None,
            line: loc_line(parsed, kloc),
        });
    }
    let mut states = Vec::new();
    let mut emits = None;
    let mut role = None;
    let mut computed = Vec::new();
    let mut handlers = Vec::new();
    let mut nodes = Vec::new();

    if let Some(body) = call.block.as_ref().and_then(|b| b.body()) {
        let stmt_list: Vec<ruby_prism::Node<'_>> = if let Some(st) = body.as_statements_node() {
            st.body().iter().collect()
        } else {
            vec![body]
        };
        for stmt in stmt_list {
            if let Some(c) = stmt.as_call_node() {
                if c.receiver().is_none() {
                    let cname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
                    match cname.as_str() {
                        "prop" | "state" => {
                            let dsl = DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)?;
                            if dsl.pos.len() >= 2 {
                                let pname = as_symbol_or_string(&dsl.pos[0]).ok_or_else(|| {
                                    err_at(parsed, &dsl.pos[0].location(), "E-COMPONENT", "prop name must be a symbol")
                                })?;
                                let ty = parse_prop_type(parsed, &dsl.pos[1])?;
                                let default_expr = dsl
                                    .kw_get("default")
                                    .map(|n| loc_slice(parsed.source, &n.location()).to_string());
                                let spec = ComponentPropSpec {
                                    name: pname,
                                    ty,
                                    default_expr,
                                    line: loc_line(parsed, &dsl.loc),
                                };
                                if cname == "prop" {
                                    props.push(spec);
                                } else {
                                    states.push(spec);
                                }
                            }
                            continue;
                        }
                        "emits" => {
                            let dsl = DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)?;
                            if let Some(t) = dsl.pos.first() {
                                emits = Some(parse_dsl_type(parsed, t, "E-COMPONENT")?);
                            }
                            continue;
                        }
                        "role" => {
                            let dsl = DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)?;
                            role = dsl.pos.first().and_then(as_symbol_or_string);
                            continue;
                        }
                        "computed" => {
                            let dsl = DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)?;
                            if dsl.pos.len() >= 2 {
                                let cn = as_symbol_or_string(&dsl.pos[0]).ok_or_else(|| err_at(parsed, &dsl.pos[0].location(), "E-COMPONENT", "computed name must be a symbol"))?;
                                let ty = parse_dsl_type(parsed, &dsl.pos[1], "E-COMPONENT")?;
                                let body_src = dsl.block.as_ref().and_then(|b| b.body()).map(|b| loc_slice(parsed.source, &b.location()).to_string()).unwrap_or_default();
                                computed.push(ComponentComputedSpec { name: cn, ty, body_src, line: loc_line(parsed, &dsl.loc) });
                            }
                            continue;
                        }
                        "on" | "on_mouse_down" | "on_mouse_move" | "on_mouse_up" | "on_drag" => {
                            let dsl = DslCall::from_call(&c, &parsed.index, &parsed.path, parsed.source)?;
                            let hname = if cname == "on" {
                                dsl.pos.first().and_then(as_symbol_or_string).unwrap_or_else(|| "on".to_string())
                            } else {
                                cname
                            };
                            let hparams = dsl.block.as_ref().map(parse_block_param_names).unwrap_or_default();
                            let body_src = dsl.block.as_ref().and_then(|b| b.body()).map(|b| loc_slice(parsed.source, &b.location()).to_string()).unwrap_or_default();
                            handlers.push(ComponentHandlerSpec { name: hname, params: hparams, body_src, line: loc_line(parsed, &dsl.loc) });
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(vn) = lower_view_node(parsed, file_idx, &stmt)? {
                nodes.push(vn);
            }
        }
    }

    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(ComponentSpec {
        name,
        props,
        states,
        emits,
        role,
        computed,
        handlers,
        nodes,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

fn parse_prop_type(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<r2r_core::types::Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let mut parts = Vec::new();
        for el in arr.elements().iter() {
            let ty = parse_dsl_type(parsed, &el, "E-COMPONENT")?;
            parts.push(ty.rust_type());
        }
        if parts.is_empty() {
            return Err(err_at(parsed, &node.location(), "E-COMPONENT", "tuple list prop requires at least one element type"));
        }
        return Ok(r2r_core::types::Type::List(Box::new(r2r_core::types::Type::Opaque(format!("({})", parts.join(", "))))));
    }
    parse_dsl_type(parsed, node, "E-COMPONENT")
}

pub fn parse_view(parsed: &ParsedFile<'_>, file_idx: usize, call: &DslCall<'_>) -> Result<ViewSpec, CompileError> {
    let name = match call.pos.first() {
        Some(n) => as_symbol_or_string(n).ok_or_else(|| {
            err_at(parsed, &n.location(), "E-VIEW", "view name must be a symbol or string")
        })?,
        None => "Root".to_string(),
    };
    let mut kind = ViewKind::Plain;
    let mut props = Vec::new();
    let mut row_list = None;
    let mut item_var = None;

    if let Some(pnode) = call.kw_get("props") {
        kind = ViewKind::Props;
        if let Some(hash) = pnode.as_hash_node() {
            for elem in hash.elements().iter() {
                if let Some(assoc) = elem.as_assoc_node() {
                    if let Some(pname) = as_symbol_or_string(&assoc.key()) {
                        let ty = parse_dsl_type(parsed, &assoc.value(), "E-VIEW")?;
                        props.push(ComponentPropSpec {
                            name: pname,
                            ty,
                            default_expr: None,
                            line: loc_line(parsed, &assoc.location()),
                        });
                    }
                }
            }
        }
    }
    if let Some(rnode) = call.kw_get("row") {
        kind = ViewKind::Row;
        row_list = Some(as_symbol_or_string(rnode).ok_or_else(|| {
            err_at(parsed, &rnode.location(), "E-VIEW", "`row:` must be a state list symbol")
        })?);
        if let Some(blk) = call.block.as_ref() {
            item_var = parse_block_param_names(blk).into_iter().next();
        }
    }
    for (k, kloc, v) in &call.kw {
        if k != "props" && k != "row" {
            kind = ViewKind::Props;
            let ty = parse_dsl_type(parsed, v, "E-VIEW")?;
            props.push(ComponentPropSpec {
                name: k.clone(),
                ty,
                default_expr: None,
                line: loc_line(parsed, kloc),
            });
        }
    }

    let Some(block) = call.block.as_ref() else {
        return Err(err_at(parsed, &call.loc, "E-VIEW", "`view` requires a `do ... end` block"));
    };
    let (nodes, reads) = if let Some(body) = block.body() {
        let access = scan_state_access(&body);
        let lowered = lower_body_nodes(parsed, file_idx, &body)?;
        (lowered, access.reads.into_iter().collect())
    } else {
        (Vec::new(), Vec::new())
    };
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(ViewSpec {
        name,
        kind,
        props,
        row_list,
        item_var,
        nodes,
        reads,
        dirty_mask: 0,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

pub(crate) fn lower_body_nodes(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    node: &ruby_prism::Node<'_>,
) -> Result<Vec<ViewNode>, CompileError> {
    let mut out = Vec::new();
    if let Some(st) = node.as_statements_node() {
        for s in st.body().iter() {
            if let Some(vn) = lower_view_node(parsed, file_idx, &s)? {
                out.push(vn);
            }
        }
    } else if let Some(vn) = lower_view_node(parsed, file_idx, node)? {
        out.push(vn);
    }
    Ok(out)
}

fn lower_view_node(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    node: &ruby_prism::Node<'_>,
) -> Result<Option<ViewNode>, CompileError> {
    let line = loc_line(parsed, &node.location());
    if let Some(ifn) = node.as_if_node() {
        let cond_expr = loc_slice(parsed.source, &ifn.predicate().location()).to_string();
        let mut then_nodes = Vec::new();
        if let Some(st) = ifn.statements() {
            for s in st.body().iter() {
                if let Some(n) = lower_view_node(parsed, file_idx, &s)? { then_nodes.push(n); }
            }
        }
        let mut else_nodes = Vec::new();
        if let Some(sub) = ifn.subsequent() {
            if let Some(els) = sub.as_else_node() {
                if let Some(st) = els.statements() {
                    for s in st.body().iter() {
                        if let Some(n) = lower_view_node(parsed, file_idx, &s)? { else_nodes.push(n); }
                    }
                }
            } else if let Some(vn) = lower_view_node(parsed, file_idx, &sub)? {
                else_nodes.push(vn);
            }
        }
        return Ok(Some(ViewNode::If { cond_expr, then_nodes, else_nodes, line }));
    }
    if let Some(un) = node.as_unless_node() {
        let cond_expr = format!("!({})", loc_slice(parsed.source, &un.predicate().location()));
        let mut then_nodes = Vec::new();
        if let Some(st) = un.statements() {
            for s in st.body().iter() {
                if let Some(n) = lower_view_node(parsed, file_idx, &s)? { then_nodes.push(n); }
            }
        }
        let mut else_nodes = Vec::new();
        if let Some(els) = un.else_clause() {
            if let Some(st) = els.statements() {
                for s in st.body().iter() {
                    if let Some(n) = lower_view_node(parsed, file_idx, &s)? { else_nodes.push(n); }
                }
            }
        }
        return Ok(Some(ViewNode::If { cond_expr, then_nodes, else_nodes, line }));
    }

    let Some(call) = node.as_call_node() else {
        return Ok(None);
    };
    let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();

    if let Some(recv) = call.receiver() {
        if cname == "each" || cname == "times" {
            let source_expr = if cname == "times" {
                format!("{}.times", loc_slice(parsed.source, &recv.location()))
            } else {
                loc_slice(parsed.source, &recv.location()).to_string()
            };
            let (virtualized, item_height, mut attrs) = extract_call_attrs(parsed, &call);
            if cname == "times" { attrs.insert("loop".to_string(), "times".to_string()); }
            let (item_var, children) = extract_block_iter(parsed, file_idx, call.block())?;
            return Ok(Some(ViewNode::List {
                source_expr, item_var, virtualized, item_height, attrs, children, line,
            }));
        }
        return Ok(None);
    }

    let dsl = DslCall::from_call(&call, &parsed.index, &parsed.path, parsed.source)?;
    let mut attrs = BTreeMap::new();
    let mut on_click = None;
    let mut on_submit = None;
    let mut on_change = None;
    let mut on_click_char = None;
    let mut on_secondary_click_char = None;
    let mut virtualized = cname == "virtual_list";
    let mut item_height: Option<u32> = None;
    let mut scroll = if cname == "scroll" { Some("y".to_string()) } else { None };

    for (k, _, v) in &dsl.kw {
        match k.as_str() {
            "on_click" => {
                on_click = parse_action_ref(parsed, file_idx, v);
                if on_click.is_none() {
                    attrs.insert(k.clone(), loc_slice(parsed.source, &v.location()).to_string());
                }
            }
            "on_submit" => {
                on_submit = parse_action_ref(parsed, file_idx, v);
                if on_submit.is_none() {
                    attrs.insert(k.clone(), loc_slice(parsed.source, &v.location()).to_string());
                }
            }
            "on_change" => {
                on_change = parse_action_ref(parsed, file_idx, v);
                if on_change.is_none() {
                    attrs.insert(k.clone(), loc_slice(parsed.source, &v.location()).to_string());
                }
            }
            "on_click_char" => on_click_char = parse_action_ref(parsed, file_idx, v),
            "on_secondary_click_char" => on_secondary_click_char = parse_action_ref(parsed, file_idx, v),
            "virtual" => virtualized = as_bool(v).unwrap_or(true),
            "item_height" | "row_height" => {
                item_height = as_i64(v).and_then(|n| u32::try_from(n).ok());
            }
            "scroll" => scroll = as_symbol_or_string(v).or_else(|| Some("y".to_string())),
            _ => {
                attrs.insert(k.clone(), loc_slice(parsed.source, &v.location()).to_string());
            }
        }
    }

    let children = match dsl.block.as_ref().and_then(|b| b.body()) {
        Some(body) => lower_body_nodes(parsed, file_idx, &body)?,
        None => Vec::new(),
    };

    let vn = match cname.as_str() {
        "row" | "column" | "div" | "stack" | "scroll" | "box" | "panel" | "card" | "header"
        | "footer" | "section" | "dialog" => ViewNode::Container {
            tag: cname,
            styles: dsl.pos.iter().filter_map(as_symbol).collect(),
            attrs,
            scroll,
            on_click,
            children,
            line,
        },
        "text" | "label" | "heading" => {
            for sym in dsl.pos.iter().skip(1).filter_map(as_symbol) {
                attrs.entry(sym).or_insert_with(|| "true".to_string());
            }
            ViewNode::Text {
                expr: dsl.pos.first().map(|n| loc_slice(parsed.source, &n.location()).to_string()).unwrap_or_default(),
                attrs,
                on_click_char,
                on_secondary_click_char,
                line,
            }
        }
        "button" => {
            for sym in dsl.pos.iter().skip(1).filter_map(as_symbol) {
                attrs.entry(sym).or_insert_with(|| "true".to_string());
            }
            ViewNode::Button {
                label: dsl
                    .pos
                    .first()
                    .map(|n| {
                        as_string(n)
                            .unwrap_or_else(|| loc_slice(parsed.source, &n.location()).to_string())
                    })
                    .unwrap_or_default(),
                on_click,
                attrs,
                line,
            }
        }
        "text_input" | "text_area" | "input" | "select" | "slider" | "checkbox" | "toggle" | "textarea" | "color_picker" => {
            for sym in dsl.pos.iter().filter_map(as_symbol) {
                attrs.entry(sym).or_insert_with(|| "true".to_string());
            }
            ViewNode::Input {
                kind: cname,
                bind: dsl.kw_get("bind").and_then(as_symbol_or_string),
                placeholder: dsl.kw_get("placeholder").and_then(as_string),
                on_submit,
                on_change,
                attrs,
                line,
            }
        }
        "list" | "virtual_list" => ViewNode::List {
            source_expr: dsl
                .pos
                .first()
                .map(|n| loc_slice(parsed.source, &n.location()).to_string())
                .unwrap_or_default(),
            item_var: dsl
                .block
                .as_ref()
                .and_then(|b| parse_block_param_names(b).into_iter().next())
                .unwrap_or_else(|| "item".to_string()),
            virtualized,
            item_height,
            attrs,
            children,
            line,
        },
        "paint" | "canvas" => {
            for sym in dsl.pos.iter().filter_map(as_symbol) {
                attrs.entry(sym).or_insert_with(|| "true".to_string());
            }
            if let Some(blk) = dsl.block.as_ref() {
                let params = parse_block_param_names(blk);
                if !params.is_empty() {
                    attrs.insert("__params".to_string(), params.join(","));
                }
            }
            ViewNode::Paint {
                attrs,
                body_src: dsl
                    .block
                    .as_ref()
                    .and_then(|b| b.body())
                    .map(|b| loc_slice(parsed.source, &b.location()).to_string())
                    .unwrap_or_default(),
                line,
            }
        },
        _ => ViewNode::ComponentCall {
            name: cname,
            args: dsl
                .pos
                .iter()
                .map(|n| loc_slice(parsed.source, &n.location()).to_string())
                .collect(),
            attrs,
            on_click,
            on_change,
            children,
            line,
        },
    };
    Ok(Some(vn))
}

fn extract_call_attrs(
    parsed: &ParsedFile<'_>,
    call: &ruby_prism::CallNode<'_>,
) -> (bool, Option<u32>, BTreeMap<String, String>) {
    let mut virtualized = false;
    let mut item_height = None;
    let mut attrs = BTreeMap::new();
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kh) = arg.as_keyword_hash_node() {
                for elem in kh.elements().iter() {
                    if let Some(assoc) = elem.as_assoc_node() {
                        if let Some(k) = as_symbol_or_string(&assoc.key()) {
                            match k.as_str() {
                                "virtual" => virtualized = as_bool(&assoc.value()).unwrap_or(true),
                                "item_height" | "row_height" => {
                                    item_height =
                                        as_i64(&assoc.value()).and_then(|n| u32::try_from(n).ok());
                                }
                                _ => {
                                    attrs.insert(
                                        k,
                                        loc_slice(parsed.source, &assoc.value().location())
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (virtualized, item_height, attrs)
}

fn extract_block_iter(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    block: Option<ruby_prism::Node<'_>>,
) -> Result<(String, Vec<ViewNode>), CompileError> {
    let Some(blk) = block.and_then(|b| b.as_block_node()) else {
        return Ok(("item".to_string(), Vec::new()));
    };
    let item_var = parse_block_param_names(&blk).into_iter().next().unwrap_or_else(|| "item".to_string());
    let children = match blk.body() {
        Some(body) => lower_body_nodes(parsed, file_idx, &body)?,
        None => Vec::new(),
    };
    Ok((item_var, children))
}

fn parse_action_ref(parsed: &ParsedFile<'_>, file_idx: usize, node: &ruby_prism::Node<'_>) -> Option<ActionRef> {
    if let Some(sym) = as_symbol_or_string(node) {
        let (byte_start, byte_end) = loc_byte_range(parsed.source, &node.location());
        return Some(ActionRef { name: sym, args: Vec::new(), line: loc_line(parsed, &node.location()), byte_start, byte_end, file_idx });
    }
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        let first = elems.first()?;
        let name = as_symbol_or_string(first)?;
        let args = elems[1..].iter().map(|e| loc_slice(parsed.source, &e.location()).to_string()).collect();
        let (byte_start, byte_end) = loc_byte_range(parsed.source, &first.location());
        return Some(ActionRef { name, args, line: loc_line(parsed, &first.location()), byte_start, byte_end, file_idx });
    }
    None
}
