use crate::emit_helpers::html_escape_static;
use crate::ir::{
    AttrSegment, BlockTagAttr, HtmlIr, SignedHelperKind, TagAttr, TagAttrValue, TemplateNode,
};
use crate::locales::resolve_translation_key;
use crate::template::{is_literal_arg, split_parent_prefix, unquote_literal};
use std::collections::{BTreeMap, BTreeSet};

/// Returns `true` if `nodes` or any transitively called partial contains `TemplateNode::ContentFor`.
pub(crate) fn nodes_have_content_for(ir: &HtmlIr, nodes: &[TemplateNode]) -> bool {
    let mut visited = BTreeSet::new();
    nodes_have_content_for_rec(ir, nodes, &mut visited)
}

/// Returns `true` if the named partial or any transitively called partial contains `ContentFor`.
pub(crate) fn partial_has_content_for(ir: &HtmlIr, name: &str) -> bool {
    let Some(partial) = ir.find_partial(name) else { return false; };
    let mut visited = BTreeSet::new();
    visited.insert(partial.name.clone());
    nodes_have_content_for_rec(ir, &partial.nodes, &mut visited)
}

/// Returns `true` if `nodes` reaches any `PartialCall` whose target transitively contains `ContentFor`.
pub(crate) fn nodes_have_partial_content_for(ir: &HtmlIr, nodes: &[TemplateNode]) -> bool {
    nodes.iter().any(|node| match node {
        TemplateNode::PartialCall { name, .. } => partial_has_content_for(ir, name),
        TemplateNode::If { then_branch, else_branch, .. }
        | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. }
        | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
            nodes_have_partial_content_for(ir, then_branch)
                || nodes_have_partial_content_for(ir, else_branch)
        }
        TemplateNode::For { body, .. }
        | TemplateNode::ContentFor { body, .. }
        | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => nodes_have_partial_content_for(ir, body),
        _ => false,
    })
}

fn nodes_have_content_for_rec(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    visited: &mut BTreeSet<String>,
) -> bool {
    for node in nodes {
        match node {
            TemplateNode::ContentFor { .. } => return true,
            TemplateNode::PartialCall { name, .. } => {
                if let Some(partial) = ir.find_partial(name) {
                    if visited.insert(partial.name.clone()) {
                        let found = nodes_have_content_for_rec(ir, &partial.nodes, visited);
                        visited.remove(&partial.name);
                        if found {
                            return true;
                        }
                    }
                }
            }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                if nodes_have_content_for_rec(ir, then_branch, visited)
                    || nodes_have_content_for_rec(ir, else_branch, visited)
                {
                    return true;
                }
            }
            TemplateNode::For { body, .. } | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => {
                if nodes_have_content_for_rec(ir, body, visited) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Counts distinct `{% content_for :slot %}` names reachable from `nodes` or called partials.
pub(crate) fn count_content_for_slots(ir: &HtmlIr, nodes: &[TemplateNode]) -> usize {
    fn collect(
        ir: &HtmlIr,
        nodes: &[TemplateNode],
        seen: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) {
        for node in nodes {
            match node {
                TemplateNode::ContentFor { slot, body, .. } => {
                    seen.insert(slot.clone());
                    collect(ir, body, seen, visited);
                }
                TemplateNode::PartialCall { name, .. } => {
                    if let Some(partial) = ir.find_partial(name) {
                        if visited.insert(partial.name.clone()) {
                            collect(ir, &partial.nodes, seen, visited);
                            visited.remove(&partial.name);
                        }
                    }
                }
                TemplateNode::If { then_branch, else_branch, .. }
                | TemplateNode::IfEq { then_branch, else_branch, .. }
                | TemplateNode::IfSound { then_branch, else_branch, .. }
                | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                    collect(ir, then_branch, seen, visited);
                    collect(ir, else_branch, seen, visited);
                }
                TemplateNode::For { body, .. }
                | TemplateNode::BlockTag { body, .. }
                | TemplateNode::TurboFrameTag { body, .. }
                | TemplateNode::CacheBlock { body, .. } => {
                    collect(ir, body, seen, visited);
                }
                _ => {}
            }
        }
    }
    let (mut seen, mut visited) = (BTreeSet::new(), BTreeSet::new());
    collect(ir, nodes, &mut seen, &mut visited);
    seen.len()
}

/// Emits a single-line insert-or-append statement for a `Vec<(&'static str, String)>` slot list.
pub(crate) fn emit_slot_insert_lines(
    map_expr: &str,
    slot: &str,
    buf_expr: &str,
    pad: &str,
    lines: &mut Vec<String>,
) {
    lines.push(format!(
        "{pad}if let Some((_, _prev)) = {map_expr}.iter_mut().find(|(k, _)| *k == {slot:?}) {{ _prev.push_str(&{buf_expr}); }} else {{ {map_expr}.push(({slot:?}, {buf_expr})); }}"
    ));
}

#[derive(Clone, Debug)]
enum ArgSubst {
    Literal(String),
    Var(String),
}

fn parse_literal_arg(raw: &str) -> String {
    match unquote_literal(raw) {
        Some(u) => u,
        None => {
            let t = raw.trim();
            if t == "false" { String::new() } else { t.to_string() }
        }
    }
}

fn resolve_var(name: &str, subst: &BTreeMap<String, ArgSubst>, loops: &[String]) -> Option<ArgSubst> {
    if name.starts_with("loop.") {
        return None;
    }
    let (climb, rest) = split_parent_prefix(name);
    if climb > 0 || rest.is_empty() {
        return None;
    }
    let root = rest.split('.').next().unwrap_or(rest);
    if loops.iter().any(|l| l == root) {
        return None;
    }
    if let Some(s) = subst.get(rest) {
        return Some(s.clone());
    }
    if let Some((r, tail)) = rest.split_once('.') {
        if let Some(ArgSubst::Var(v)) = subst.get(r) {
            return Some(ArgSubst::Var(format!("{v}.{tail}")));
        }
    }
    None
}

fn rewrite_var_name(name: &str, subst: &BTreeMap<String, ArgSubst>, loops: &[String]) -> String {
    match resolve_var(name, subst, loops) {
        Some(ArgSubst::Var(v)) => v,
        _ => name.to_string(),
    }
}

fn rewrite_raw_arg(raw: &str, subst: &BTreeMap<String, ArgSubst>, loops: &[String]) -> String {
    if is_literal_arg(raw) {
        return raw.to_string();
    }
    match resolve_var(raw, subst, loops) {
        Some(ArgSubst::Literal(s)) => format!("{s:?}"),
        Some(ArgSubst::Var(v)) => v,
        None => raw.to_string(),
    }
}

fn rewrite_signed(kind: &SignedHelperKind, subst: &BTreeMap<String, ArgSubst>, loops: &[String]) -> SignedHelperKind {
    match kind {
        SignedHelperKind::RailsSignedId { var, purpose, secret } => SignedHelperKind::RailsSignedId {
            var: rewrite_var_name(var, subst, loops), purpose: purpose.clone(), secret: secret.clone(),
        },
        SignedHelperKind::RailsSignedGlobalId { model, var, app, purpose, secret } => SignedHelperKind::RailsSignedGlobalId {
            model: model.clone(), var: rewrite_var_name(var, subst, loops), app: app.clone(), purpose: purpose.clone(), secret: secret.clone(),
        },
        SignedHelperKind::ActiveStorageBlobId { var, secret } => SignedHelperKind::ActiveStorageBlobId {
            var: rewrite_var_name(var, subst, loops), secret: secret.clone(),
        },
        SignedHelperKind::ActiveStorageVariation { var, width, height, secret } => SignedHelperKind::ActiveStorageVariation {
            var: rewrite_var_name(var, subst, loops), width: *width, height: *height, secret: secret.clone(),
        },
    }
}

fn subst_attr_segments(
    segs: &[AttrSegment],
    subst: &BTreeMap<String, ArgSubst>,
    loops: &[String],
    scope: Option<(&str, &str)>,
) -> Vec<AttrSegment> {
    segs.iter().map(|seg| match seg {
        AttrSegment::Lit(s) => AttrSegment::Lit(s.clone()),
        AttrSegment::Expr(node) => {
            let mut rewritten = subst_nodes(std::slice::from_ref(node.as_ref()), subst, loops, scope);
            match rewritten.pop() {
                Some(TemplateNode::Literal(s)) => AttrSegment::Lit(s),
                Some(other) => AttrSegment::Expr(Box::new(other)),
                None => AttrSegment::Lit(String::new()),
            }
        }
    }).collect()
}

fn subst_nodes(
    nodes: &[TemplateNode],
    subst: &BTreeMap<String, ArgSubst>,
    loops: &[String],
    scope: Option<(&str, &str)>,
) -> Vec<TemplateNode> {
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        match node {
            TemplateNode::EscapedVar { name, line } => match resolve_var(name, subst, loops) {
                Some(ArgSubst::Literal(s)) => out.push(TemplateNode::Literal(html_escape_static(&s))),
                Some(ArgSubst::Var(v)) => out.push(TemplateNode::EscapedVar { name: v, line: *line }),
                None => out.push(node.clone()),
            },
            TemplateNode::RawVar { name, line } => match resolve_var(name, subst, loops) {
                Some(ArgSubst::Literal(s)) => out.push(TemplateNode::Literal(s)),
                Some(ArgSubst::Var(v)) => out.push(TemplateNode::RawVar { name: v, line: *line }),
                None => out.push(node.clone()),
            },
            TemplateNode::SanitizedVar { name, line } => out.push(TemplateNode::SanitizedVar {
                name: rewrite_var_name(name, subst, loops), line: *line,
            }),
            TemplateNode::SanitizedProfileVar { name, profile, host_var, mentions_var, line } => {
                out.push(TemplateNode::SanitizedProfileVar {
                    name: rewrite_var_name(name, subst, loops),
                    profile: profile.clone(),
                    host_var: host_var.as_deref().map(|h| rewrite_var_name(h, subst, loops)),
                    mentions_var: mentions_var.as_deref().map(|m| rewrite_var_name(m, subst, loops)),
                    line: *line,
                });
            }
            TemplateNode::EditableProfileVar { name, profile, host_var, mentions_var, line } => {
                out.push(TemplateNode::EditableProfileVar {
                    name: rewrite_var_name(name, subst, loops),
                    profile: profile.clone(),
                    host_var: host_var.as_deref().map(|h| rewrite_var_name(h, subst, loops)),
                    mentions_var: mentions_var.as_deref().map(|m| rewrite_var_name(m, subst, loops)),
                    line: *line,
                });
            }
            TemplateNode::ImageTag { logical, attrs, line } => {
                let new_attrs = attrs.iter().map(|a| TagAttr {
                    name: a.name.clone(),
                    value: match &a.value {
                        TagAttrValue::Var(v) => match resolve_var(v, subst, loops) {
                            Some(ArgSubst::Literal(s)) => TagAttrValue::Static(s),
                            Some(ArgSubst::Var(nv)) => TagAttrValue::Var(nv),
                            None => TagAttrValue::Var(v.clone()),
                        },
                        other => other.clone(),
                    },
                }).collect();
                out.push(TemplateNode::ImageTag { logical: logical.clone(), attrs: new_attrs, line: *line });
            }
            TemplateNode::SignedHelper { kind, line } => {
                out.push(TemplateNode::SignedHelper { kind: rewrite_signed(kind, subst, loops), line: *line });
            }
            TemplateNode::Translate { key, args, line } => {
                let resolved_key = match scope {
                    Some((kind, sname)) => resolve_translation_key(kind, sname, key),
                    None => key.clone(),
                };
                let new_args = args.iter().map(|(k, v)| (k.clone(), rewrite_raw_arg(v, subst, loops))).collect();
                out.push(TemplateNode::Translate { key: resolved_key, args: new_args, line: *line });
            }
            TemplateNode::PartialCall { name, args, line } => {
                let new_args = args.iter().map(|(k, v)| (k.clone(), rewrite_raw_arg(v, subst, loops))).collect();
                out.push(TemplateNode::PartialCall { name: name.clone(), args: new_args, line: *line });
            }
            TemplateNode::If { cond, empty_check, then_branch, else_branch, line } => {
                if let Some(ArgSubst::Literal(lit)) = resolve_var(cond, subst, loops) {
                    let take_then = if *empty_check { lit.is_empty() } else { !lit.is_empty() && lit != "false" };
                    let chosen = if take_then { then_branch } else { else_branch };
                    out.extend(subst_nodes(chosen, subst, loops, scope));
                } else {
                    out.push(TemplateNode::If {
                        cond: rewrite_var_name(cond, subst, loops),
                        empty_check: *empty_check,
                        then_branch: subst_nodes(then_branch, subst, loops, scope),
                        else_branch: subst_nodes(else_branch, subst, loops, scope),
                        line: *line,
                    });
                }
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, line } => {
                let lhs_lit = match resolve_var(var, subst, loops) { Some(ArgSubst::Literal(s)) => Some(s), _ => None };
                let rhs_lit = if *rhs_is_var {
                    match resolve_var(literal, subst, loops) { Some(ArgSubst::Literal(s)) => Some(s), _ => None }
                } else {
                    Some(literal.clone())
                };
                if let (Some(l), Some(r)) = (&lhs_lit, &rhs_lit) {
                    let take_then = if *negated { l != r } else { l == r };
                    let chosen = if take_then { then_branch } else { else_branch };
                    out.extend(subst_nodes(chosen, subst, loops, scope));
                } else {
                    let (new_var, new_lit, new_rhs_is_var) = if let Some(l) = lhs_lit {
                        (rewrite_var_name(literal, subst, loops), l, false)
                    } else {
                        let (nl, nrv) = if *rhs_is_var {
                            match resolve_var(literal, subst, loops) {
                                Some(ArgSubst::Literal(s)) => (s, false),
                                Some(ArgSubst::Var(v)) => (v, true),
                                None => (literal.clone(), true),
                            }
                        } else {
                            (literal.clone(), false)
                        };
                        (rewrite_var_name(var, subst, loops), nl, nrv)
                    };
                    out.push(TemplateNode::IfEq {
                        var: new_var,
                        literal: new_lit,
                        negated: *negated,
                        rhs_is_var: new_rhs_is_var,
                        then_branch: subst_nodes(then_branch, subst, loops, scope),
                        else_branch: subst_nodes(else_branch, subst, loops, scope),
                        line: *line,
                    });
                }
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, line } => {
                out.push(TemplateNode::IfSound {
                    var: rewrite_var_name(var, subst, loops),
                    profile: profile.clone(),
                    then_branch: subst_nodes(then_branch, subst, loops, scope),
                    else_branch: subst_nodes(else_branch, subst, loops, scope),
                    line: *line,
                });
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, line } => {
                out.push(TemplateNode::IfAllEmoji {
                    var: rewrite_var_name(var, subst, loops),
                    then_branch: subst_nodes(then_branch, subst, loops, scope),
                    else_branch: subst_nodes(else_branch, subst, loops, scope),
                    line: *line,
                });
            }
            TemplateNode::For { item, list, body, line } => {
                let mut inner = loops.to_vec();
                inner.push(item.clone());
                out.push(TemplateNode::For {
                    item: item.clone(),
                    list: rewrite_var_name(list, subst, loops),
                    body: subst_nodes(body, subst, &inner, scope),
                    line: *line,
                });
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, form_ctx, body, line } => {
                let new_attrs = attrs.iter().map(|a| match a {
                    BlockTagAttr::Static { name, segments } => BlockTagAttr::Static {
                        name: name.clone(),
                        segments: subst_attr_segments(segments, subst, loops, scope),
                    },
                    BlockTagAttr::Bool { name, value } => BlockTagAttr::Bool { name: name.clone(), value: *value },
                }).collect();
                out.push(TemplateNode::BlockTag {
                    kind: *kind,
                    path: subst_attr_segments(path, subst, loops, scope),
                    attrs: new_attrs,
                    method: method.clone(),
                    multipart: *multipart,
                    accept_charset: accept_charset.clone(),
                    form_ctx: form_ctx.clone(),
                    body: subst_nodes(body, subst, loops, scope),
                    line: *line,
                });
            }
            TemplateNode::ContentFor { .. } | TemplateNode::Args { .. } => {}
            other => out.push(other.clone()),
        }
    }
    out
}

/// Collects all `{% content_for :slot %}` bodies reachable from `nodes`, including through
/// transitively called partials, substituting partial arguments and preserving branch guards.
pub(crate) fn collect_slots_ast(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    slots: &mut BTreeMap<String, Vec<TemplateNode>>,
) {
    let empty_subst = BTreeMap::new();
    let mut visited = BTreeSet::new();
    collect_slots_rec(ir, nodes, &empty_subst, &[], None, &mut visited, slots);
}

fn merge_branch_slots(
    then_slots: BTreeMap<String, Vec<TemplateNode>>,
    else_slots: BTreeMap<String, Vec<TemplateNode>>,
    wrap: impl Fn(Vec<TemplateNode>, Vec<TemplateNode>) -> TemplateNode,
    slots: &mut BTreeMap<String, Vec<TemplateNode>>,
) {
    let mut keys: BTreeSet<String> = then_slots.keys().cloned().collect();
    keys.extend(else_slots.keys().cloned());
    for key in keys {
        let tb = then_slots.get(&key).cloned().unwrap_or_default();
        let eb = else_slots.get(&key).cloned().unwrap_or_default();
        slots.entry(key).or_default().push(wrap(tb, eb));
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_slots_rec(
    ir: &HtmlIr,
    nodes: &[TemplateNode],
    subst: &BTreeMap<String, ArgSubst>,
    loops: &[String],
    scope: Option<(&str, &str)>,
    visited: &mut BTreeSet<String>,
    slots: &mut BTreeMap<String, Vec<TemplateNode>>,
) {
    for node in nodes {
        match node {
            TemplateNode::ContentFor { slot, body, .. } => {
                collect_slots_rec(ir, body, subst, loops, scope, visited, slots);
                let rewritten = subst_nodes(body, subst, loops, scope);
                slots.entry(slot.clone()).or_default().extend(rewritten);
            }
            TemplateNode::PartialCall { name, args, .. } => {
                let Some(partial) = ir.find_partial(name) else { continue; };
                if !visited.insert(partial.name.clone()) {
                    continue;
                }
                let mut child_subst = BTreeMap::new();
                for (k, raw_v) in args {
                    let mapped = if is_literal_arg(raw_v) {
                        ArgSubst::Literal(parse_literal_arg(raw_v))
                    } else {
                        resolve_var(raw_v, subst, loops).unwrap_or_else(|| ArgSubst::Var(raw_v.clone()))
                    };
                    child_subst.insert(k.clone(), mapped);
                }
                for local in &partial.locals {
                    child_subst.entry(local.name.clone()).or_insert_with(|| ArgSubst::Literal(String::new()));
                }
                collect_slots_rec(ir, &partial.nodes, &child_subst, &[], Some(("partial", &partial.name)), visited, slots);
                visited.remove(&partial.name);
            }
            TemplateNode::If { cond, empty_check, then_branch, else_branch, line } => {
                if let Some(ArgSubst::Literal(lit)) = resolve_var(cond, subst, loops) {
                    let take_then = if *empty_check { lit.is_empty() } else { !lit.is_empty() && lit != "false" };
                    let chosen = if take_then { then_branch } else { else_branch };
                    collect_slots_rec(ir, chosen, subst, loops, scope, visited, slots);
                } else {
                    let (mut ts, mut es) = (BTreeMap::new(), BTreeMap::new());
                    collect_slots_rec(ir, then_branch, subst, loops, scope, visited, &mut ts);
                    collect_slots_rec(ir, else_branch, subst, loops, scope, visited, &mut es);
                    let rcond = rewrite_var_name(cond, subst, loops);
                    let ec = *empty_check;
                    let ln = *line;
                    merge_branch_slots(ts, es, |tb, eb| TemplateNode::If {
                        cond: rcond.clone(), empty_check: ec, then_branch: tb, else_branch: eb, line: ln,
                    }, slots);
                }
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, line } => {
                let lhs_lit = match resolve_var(var, subst, loops) { Some(ArgSubst::Literal(s)) => Some(s), _ => None };
                let rhs_lit = if *rhs_is_var {
                    match resolve_var(literal, subst, loops) { Some(ArgSubst::Literal(s)) => Some(s), _ => None }
                } else {
                    Some(literal.clone())
                };
                if let (Some(l), Some(r)) = (&lhs_lit, &rhs_lit) {
                    let take_then = if *negated { l != r } else { l == r };
                    let chosen = if take_then { then_branch } else { else_branch };
                    collect_slots_rec(ir, chosen, subst, loops, scope, visited, slots);
                } else {
                    let (mut ts, mut es) = (BTreeMap::new(), BTreeMap::new());
                    collect_slots_rec(ir, then_branch, subst, loops, scope, visited, &mut ts);
                    collect_slots_rec(ir, else_branch, subst, loops, scope, visited, &mut es);
                    let (rvar, new_lit, new_rhs_is_var) = if let Some(l) = lhs_lit {
                        (rewrite_var_name(literal, subst, loops), l, false)
                    } else {
                        let (nl, nrv) = if *rhs_is_var {
                            match resolve_var(literal, subst, loops) {
                                Some(ArgSubst::Literal(s)) => (s, false),
                                Some(ArgSubst::Var(v)) => (v, true),
                                None => (literal.clone(), true),
                            }
                        } else {
                            (literal.clone(), false)
                        };
                        (rewrite_var_name(var, subst, loops), nl, nrv)
                    };
                    let neg = *negated;
                    let ln = *line;
                    merge_branch_slots(ts, es, |tb, eb| TemplateNode::IfEq {
                        var: rvar.clone(), literal: new_lit.clone(), negated: neg, rhs_is_var: new_rhs_is_var, then_branch: tb, else_branch: eb, line: ln,
                    }, slots);
                }
            }
            TemplateNode::IfSound { var, profile, then_branch, else_branch, line } => {
                let (mut ts, mut es) = (BTreeMap::new(), BTreeMap::new());
                collect_slots_rec(ir, then_branch, subst, loops, scope, visited, &mut ts);
                collect_slots_rec(ir, else_branch, subst, loops, scope, visited, &mut es);
                let rvar = rewrite_var_name(var, subst, loops);
                let prof = profile.clone();
                let ln = *line;
                merge_branch_slots(ts, es, |tb, eb| TemplateNode::IfSound {
                    var: rvar.clone(), profile: prof.clone(), then_branch: tb, else_branch: eb, line: ln,
                }, slots);
            }
            TemplateNode::IfAllEmoji { var, then_branch, else_branch, line } => {
                let (mut ts, mut es) = (BTreeMap::new(), BTreeMap::new());
                collect_slots_rec(ir, then_branch, subst, loops, scope, visited, &mut ts);
                collect_slots_rec(ir, else_branch, subst, loops, scope, visited, &mut es);
                let rvar = rewrite_var_name(var, subst, loops);
                let ln = *line;
                merge_branch_slots(ts, es, |tb, eb| TemplateNode::IfAllEmoji {
                    var: rvar.clone(), then_branch: tb, else_branch: eb, line: ln,
                }, slots);
            }
            TemplateNode::For { item, list, body, line } => {
                let mut inner = loops.to_vec();
                inner.push(item.clone());
                let mut bs = BTreeMap::new();
                collect_slots_rec(ir, body, subst, &inner, scope, visited, &mut bs);
                let rlist = rewrite_var_name(list, subst, loops);
                for (slot, sb) in bs {
                    slots.entry(slot).or_default().push(TemplateNode::For {
                        item: item.clone(), list: rlist.clone(), body: sb, line: *line,
                    });
                }
            }
            TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => {
                collect_slots_rec(ir, body, subst, loops, scope, visited, slots);
            }
            _ => {}
        }
    }
}
