//! Wave R2a reader helpers: recursive `includes` trees, `find_each`/`in_batches` chains,
//! and compile-time `strict_loading` N+1 validation (`E-STRICT-LOADING`).

use crate::reader::model::{
    hash_pairs, kw_remove, parse_where_link, split_args, unique_param, ParsedExprArg,
    ParsedFilter, ParsedModelChain,
};
use crate::reader::model_ext::{apply_dynamic_link, constant_path_name, find_model};
use crate::reader::model_parse::parse_model_chain;
use r2r_core::diagnostic::{Diagnostic, Span};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{
    model_primary_key, model_table, schema_col_to_scalar, AssocKind, FilterOp, IncludeNode,
    ModelQueryKind, ModelSpec, SqlIr, WhereFilter,
};
use std::collections::{BTreeMap, BTreeSet};

fn merge_include_node(out: &mut Vec<IncludeNode>, node: IncludeNode) {
    if let Some(existing) = out.iter_mut().find(|n| n.assoc == node.assoc) {
        for child in node.children {
            merge_include_node(&mut existing.children, child);
        }
    } else {
        out.push(node);
    }
}

fn parse_include_spec(
    node: &ruby_prism::Node<'_>,
    model_spec: &ModelSpec,
    sql: &SqlIr,
    out: &mut Vec<IncludeNode>,
) -> Result<(), String> {
    let mname = model_spec.name.as_str();
    if let Some(aname) = prism_util::as_symbol_or_string(node) {
        if model_spec.find_assoc(&aname).is_none() {
            return Err(format!("model `{mname}` has no association `{aname}`"));
        }
        merge_include_node(out, IncludeNode { assoc: aname, children: Vec::new() });
        return Ok(());
    }
    if let Some(arr) = node.as_array_node() {
        if arr.elements().is_empty() {
            return Err(format!("`{mname}.includes` array cannot be empty"));
        }
        for elem in arr.elements().iter() {
            parse_include_spec(&elem, model_spec, sql, out)?;
        }
        return Ok(());
    }
    if let Some(hash) = node.as_hash_node() {
        for (k, v) in hash_pairs(&hash)? {
            parse_include_kv(&k, &v, model_spec, sql, out)?;
        }
        return Ok(());
    }
    Err(format!("`{mname}.includes` expects association symbols, arrays, or nested hashes"))
}

fn parse_include_kv(
    aname: &str,
    val: &ruby_prism::Node<'_>,
    model_spec: &ModelSpec,
    sql: &SqlIr,
    out: &mut Vec<IncludeNode>,
) -> Result<(), String> {
    let mname = model_spec.name.as_str();
    let assoc = model_spec
        .find_assoc(aname)
        .ok_or_else(|| format!("model `{mname}` has no association `{aname}`"))?;
    let target_model = sql
        .models
        .iter()
        .find(|m| m.name == assoc.target_model)
        .ok_or_else(|| format!("unknown target model `{}` for `{mname}.{aname}`", assoc.target_model))?;
    let mut children = Vec::new();
    parse_include_spec(val, target_model, sql, &mut children)?;
    merge_include_node(out, IncludeNode { assoc: aname.to_string(), children });
    Ok(())
}

/// Parse `.includes(...)` positional and keyword arguments into a validated recursive `IncludeNode` tree.
pub(crate) fn parse_includes_args(
    pos: &[ruby_prism::Node<'_>],
    kw: &[(String, ruby_prism::Node<'_>)],
    model_spec: &ModelSpec,
    sql: &SqlIr,
) -> Result<Vec<IncludeNode>, String> {
    if pos.is_empty() && kw.is_empty() {
        return Err(format!("`{}.includes` requires at least one association", model_spec.name));
    }
    let mut out = Vec::new();
    for p in pos {
        parse_include_spec(p, model_spec, sql, &mut out)?;
    }
    for (k, v) in kw {
        parse_include_kv(k, v, model_spec, sql, &mut out)?;
    }
    Ok(out)
}

/// Recognize and parse `Model[.where(...)].find_each(...) { |r| ... }` and `.in_batches(...) { |b| ... }`.
pub fn parse_find_batch_call<'a>(
    call: &ruby_prism::CallNode<'a>,
    sql: &SqlIr,
) -> Result<Option<ParsedModelChain<'a>>, String> {
    if sql.models.is_empty() || call.block().is_none() {
        return Ok(None);
    }
    let verb = std::str::from_utf8(call.name().as_slice()).unwrap_or("");
    if !matches!(verb, "find_each" | "in_batches") {
        return Ok(None);
    }
    let Some(mut cur) = call.receiver() else { return Ok(None); };
    let mut links: Vec<ruby_prism::CallNode<'a>> = Vec::new();
    let model_spec: &ModelSpec = loop {
        if let Some(cname) = constant_path_name(&cur) {
            let Some(m) = find_model(sql, &cname) else { return Ok(None); };
            break m;
        }
        if let Some(prev) = cur.as_call_node() {
            let next = prev.receiver();
            links.push(prev);
            match next {
                Some(r) => cur = r,
                None => return Ok(None),
            }
        } else {
            return Ok(None);
        }
    };
    links.reverse();

    let tbl = model_table(model_spec, sql.schema.as_ref()).ok_or_else(|| {
        format!("model `{}` references table `{}` which is not loaded in schema", model_spec.name, model_spec.table)
    })?;
    let col_types: BTreeMap<String, ScalarType> = tbl.columns.iter()
        .map(|c| (c.name.clone(), schema_col_to_scalar(c.col_type))).collect();
    let (pk_col, _) = model_primary_key(tbl);
    let mname = model_spec.name.as_str();

    let (mut filters, mut used_params, mut joins, mut order) = (Vec::new(), BTreeSet::new(), Vec::new(), Vec::new());
    let (mut limit, mut limit_lit, mut offset, mut offset_lit) = (None, None, None, None);
    let mut expr_args: Vec<ParsedExprArg<'a>> = Vec::new();
    let (mut pending_negate, mut strict_loading) = (false, false);

    for (idx, link) in links.iter().enumerate() {
        let next_verb = links.get(idx + 1).and_then(|l| std::str::from_utf8(l.name().as_slice()).ok());
        let lverb = std::str::from_utf8(link.name().as_slice()).unwrap_or("");
        if link.block().is_some() {
            return Err(format!("model method `{mname}.{lverb}` does not accept a block"));
        }
        let (pos, kw) = split_args(link)?;
        match lverb {
            "all" => if !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.all` takes no arguments")); },
            "strict_loading" => {
                if !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.strict_loading` takes no arguments")); }
                strict_loading = true;
            }
            "where" => {
                if pos.is_empty() && kw.is_empty() && next_verb == Some("not") { continue; }
                parse_where_link(model_spec, sql, pos, kw, &col_types, false, &mut used_params, &mut filters, &mut expr_args)?;
            }
            "where_not" => parse_where_link(model_spec, sql, pos, kw, &col_types, true, &mut used_params, &mut filters, &mut expr_args)?,
            "not" => {
                if pos.is_empty() && kw.is_empty() && matches!(next_verb, Some("in_ids" | "like")) {
                    pending_negate = true;
                } else {
                    parse_where_link(model_spec, sql, pos, kw, &col_types, true, &mut used_params, &mut filters, &mut expr_args)?;
                }
            }
            "in_ids" | "not_in_ids" => {
                if !kw.is_empty() || !(pos.len() == 1 || pos.len() == 2) {
                    return Err(format!("`{mname}.{lverb}` expects `(ids_expr)` or `(:col, ids_expr)`"));
                }
                let (col, vnode) = if pos.len() == 1 {
                    (pk_col.to_string(), pos.into_iter().next().unwrap())
                } else {
                    let mut it = pos.into_iter();
                    let c = prism_util::as_symbol_or_string(&it.next().unwrap()).ok_or_else(|| format!("`{mname}.{lverb}` column must be a symbol"))?;
                    if !col_types.contains_key(&c) { return Err(format!("unknown column `{c}` in `{mname}.{lverb}`")); }
                    (c, it.next().unwrap())
                };
                let neg = (lverb == "not_in_ids") ^ pending_negate;
                pending_negate = false;
                let param_name = unique_param(&format!("{col}_ids"), &mut used_params);
                filters.push(ParsedFilter {
                    filter: WhereFilter { column: col, op: FilterOp::InIds, param_name, ty: ScalarType::String, table_alias: None, negated: neg },
                    value_node: Some(vnode),
                });
            }
            "like" | "not_like" => {
                if !kw.is_empty() || pos.len() != 2 { return Err(format!("`{mname}.{lverb}` expects `(:col, pattern_expr)`")); }
                let mut it = pos.into_iter();
                let col = prism_util::as_symbol_or_string(&it.next().unwrap()).ok_or_else(|| format!("`{mname}.{lverb}` column must be a symbol"))?;
                if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.{lverb}`")); }
                let vnode = it.next().unwrap();
                let is_not = (lverb == "not_like") ^ pending_negate;
                pending_negate = false;
                let op = if is_not { FilterOp::NotLike } else { FilterOp::Like };
                let param_name = unique_param(&format!("{col}_like"), &mut used_params);
                filters.push(ParsedFilter {
                    filter: WhereFilter { column: col, op, param_name, ty: ScalarType::String, table_alias: None, negated: false },
                    value_node: Some(vnode),
                });
            }
            other => {
                if !apply_dynamic_link(sql, model_spec, other, pos, kw, &mut used_params, &mut filters, &mut joins, &mut order, &mut limit, &mut limit_lit, &mut offset, &mut offset_lit)? {
                    return Err(format!("unsupported method `{other}` before `{mname}.{verb}`"));
                }
            }
        }
    }
    if !joins.is_empty() || !order.is_empty() || limit.is_some() || limit_lit.is_some() || offset.is_some() || offset_lit.is_some() {
        return Err(format!("`{mname}.{verb}` only supports `where` filters before batching"));
    }

    let (pos, mut kw) = split_args(call)?;
    if !pos.is_empty() {
        return Err(format!("`{mname}.{verb}` only accepts keyword arguments"));
    }
    let batch_size = if verb == "in_batches" {
        kw_remove(&mut kw, "of").or_else(|| kw_remove(&mut kw, "batch_size"))
    } else {
        kw_remove(&mut kw, "batch_size")
    };
    let batch_start = kw_remove(&mut kw, "start");
    let batch_finish = kw_remove(&mut kw, "finish");
    if let Some((unknown, _)) = kw.first() {
        return Err(format!("unknown option `{unknown}:` in `{mname}.{verb}`"));
    }

    let filter_specs: Vec<WhereFilter> = filters.iter().map(|f| f.filter.clone()).collect();
    let mut c = ParsedModelChain::new(
        model_spec.name.clone(),
        ModelQueryKind::FindBatch {
            filters: filter_specs,
            has_start: batch_start.is_some(),
            has_finish: batch_finish.is_some(),
            has_batch_size: batch_size.is_some(),
        },
    );
    c.filters = filters;
    c.expr_args = expr_args;
    c.strict_loading = strict_loading;
    c.batch_start = batch_start;
    c.batch_finish = batch_finish;
    c.batch_size = batch_size;
    Ok(Some(c))
}

#[derive(Clone)]
struct StrictBinding {
    model: String,
    is_collection: bool,
    strict: bool,
    preloaded: BTreeSet<String>,
    nested: BTreeMap<String, Vec<IncludeNode>>,
}

fn binding_from_chain(chain: &ParsedModelChain<'_>, sql: &SqlIr) -> Option<StrictBinding> {
    let model_spec = sql.models.iter().find(|m| m.name == chain.model)?;
    let strict = model_spec.strict_loading.is_enabled() || chain.strict_loading;
    let mut preloaded = BTreeSet::new();
    let mut nested = BTreeMap::new();
    let is_collection = match &chain.kind {
        ModelQueryKind::Includes { assoc, .. } => {
            preloaded.insert(assoc.clone());
            true
        }
        ModelQueryKind::Preload { includes, .. } => {
            for inc in includes {
                preloaded.insert(inc.assoc.clone());
                if !inc.children.is_empty() {
                    nested.insert(inc.assoc.clone(), inc.children.clone());
                }
            }
            true
        }
        ModelQueryKind::List { eager_load, .. } | ModelQueryKind::Paginate { eager_load, .. } => {
            if let Some(a) = eager_load { preloaded.insert(a.clone()); }
            true
        }
        ModelQueryKind::Find { eager_load } => {
            if let Some(a) = eager_load { preloaded.insert(a.clone()); }
            false
        }
        ModelQueryKind::First { .. } => false,
        ModelQueryKind::FindBatch { .. } => true,
        _ => return None,
    };
    Some(StrictBinding { model: chain.model.clone(), is_collection, strict, preloaded, nested })
}

fn binding_for_child(parent: &StrictBinding, assoc_name: &str, sql: &SqlIr) -> Option<StrictBinding> {
    let pm = sql.models.iter().find(|m| m.name == parent.model)?;
    let assoc = pm.find_assoc(assoc_name)?;
    let tm = sql.models.iter().find(|m| m.name == assoc.target_model)?;
    let strict = tm.strict_loading.is_enabled() || parent.strict;
    let mut preloaded = BTreeSet::new();
    let mut nested = BTreeMap::new();
    if let Some(children) = parent.nested.get(assoc_name) {
        for inc in children {
            preloaded.insert(inc.assoc.clone());
            if !inc.children.is_empty() {
                nested.insert(inc.assoc.clone(), inc.children.clone());
            }
        }
    }
    let is_collection = assoc.kind == AssocKind::HasMany;
    Some(StrictBinding { model: tm.name.clone(), is_collection, strict, preloaded, nested })
}

fn extract_var_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lv.name().as_slice()).ok().map(str::to_string);
    }
    if let Some(iv) = node.as_instance_variable_read_node() {
        return std::str::from_utf8(iv.name().as_slice()).ok().map(str::to_string);
    }
    None
}

fn extract_var_col_read(node: &ruby_prism::Node<'_>) -> Option<(String, String)> {
    let call = node.as_call_node()?;
    if call.arguments().is_some() || call.block().is_some() { return None; }
    let recv = call.receiver()?;
    let var = extract_var_name(&recv)?;
    let col = std::str::from_utf8(call.name().as_slice()).ok()?.to_string();
    Some((var, col))
}

fn first_block_param(block: &ruby_prism::BlockNode<'_>) -> Option<String> {
    let bparams = block.parameters()?.as_block_parameters_node()?.parameters()?;
    let pnode = bparams.requireds().iter().next()?.as_required_parameter_node()?;
    std::str::from_utf8(pnode.name().as_slice()).ok().map(str::to_string)
}

struct StrictLoadingChecker<'a> {
    path: &'a str,
    route_line: usize,
    sql: &'a SqlIr,
    bindings: BTreeMap<String, StrictBinding>,
    loop_vars: Vec<(String, StrictBinding)>,
    diags: &'a mut Vec<Diagnostic>,
}

impl StrictLoadingChecker<'_> {
    fn push_err(&mut self, msg: String) {
        let l = self.route_line.max(1);
        self.diags.push(Diagnostic::at(
            self.path,
            Span { line: l, col: 1, end_line: l, end_col: 1 },
            "E-STRICT-LOADING",
            msg,
        ));
    }

    fn resolve_expr_binding(&self, node: &ruby_prism::Node<'_>) -> Option<StrictBinding> {
        if let Some(v) = extract_var_name(node) {
            return self.bindings.get(&v).cloned();
        }
        if let Some(call) = node.as_call_node() {
            let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
            if matches!(cname, "track" | "track_new") && call.arguments().is_none() {
                if let Some(recv) = call.receiver() {
                    return self.resolve_expr_binding(&recv);
                }
            }
            if call.arguments().is_none() && call.block().is_none() {
                if let Some(recv) = call.receiver() {
                    if let Some(pb) = self.resolve_expr_binding(&recv) {
                        if !pb.is_collection && pb.preloaded.contains(cname) {
                            return binding_for_child(&pb, cname, self.sql);
                        }
                    }
                }
            }
        }
        if let Ok(Some(chain)) = parse_model_chain(node, self.sql) {
            return binding_from_chain(&chain, self.sql);
        }
        None
    }

    fn check_n_plus_one_query(&mut self, chain: &ParsedModelChain<'_>) {
        let mut refs: Vec<(String, String, Option<&str>)> = Vec::new();
        for f in &chain.filters {
            if let Some(ref vn) = f.value_node {
                if let Some((var, col)) = extract_var_col_read(vn) {
                    refs.push((var, col, Some(f.filter.column.as_str())));
                }
            }
        }
        if let Some(ref fid) = chain.find_id {
            if let Some((var, col)) = extract_var_col_read(fid) {
                refs.push((var, col, None));
            }
        }
        for (var, col, filter_col) in refs {
            let Some((_, lb)) = self.loop_vars.iter().rev().find(|(lv, _)| lv == &var) else { continue; };
            if !lb.strict { continue; }
            let Some(pm) = self.sql.models.iter().find(|m| m.name == lb.model) else { continue; };
            let matched_assoc = pm.associations.iter().find(|a| {
                if a.target_model != chain.model { return false; }
                match a.kind {
                    AssocKind::HasMany | AssocKind::HasOne => filter_col == Some(a.foreign_key.as_str()),
                    AssocKind::BelongsTo => col == a.foreign_key,
                }
            });
            if let Some(a) = matched_assoc {
                self.push_err(format!(
                    "strict_loading violation: N+1 query on `{}` inside loop over `{}`; preload with `.includes(:{})`",
                    chain.model, lb.model, a.name
                ));
            }
        }
    }

    fn visit_binding_write<'pr>(&mut self, name: String, value: &ruby_prism::Node<'pr>) {
        ruby_prism::Visit::visit(self, value);
        if let Some(b) = self.resolve_expr_binding(value) {
            self.bindings.insert(name, b);
        } else {
            self.bindings.remove(&name);
        }
    }
}

impl<'pr> ruby_prism::Visit<'pr> for StrictLoadingChecker<'_> {
    fn visit_local_variable_write_node(&mut self, node: &ruby_prism::LocalVariableWriteNode<'pr>) {
        if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
            self.visit_binding_write(name.to_string(), &node.value());
        }
    }

    fn visit_instance_variable_write_node(&mut self, node: &ruby_prism::InstanceVariableWriteNode<'pr>) {
        if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
            self.visit_binding_write(name.to_string(), &node.value());
        }
    }

    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        let cname = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        if let Ok(Some(chain)) = parse_find_batch_call(node, self.sql) {
            if let Some(block) = node.block().and_then(|b| b.as_block_node()) {
                if let Some(pname) = first_block_param(&block) {
                    if let Some(mut b) = binding_from_chain(&chain, self.sql) {
                        b.is_collection = cname == "in_batches";
                        let prev = self.bindings.insert(pname.clone(), b.clone());
                        if !b.is_collection { self.loop_vars.push((pname.clone(), b)); }
                        if let Some(body) = block.body() { ruby_prism::Visit::visit(self, &body); }
                        if cname == "find_each" { self.loop_vars.pop(); }
                        if let Some(old) = prev { self.bindings.insert(pname, old); } else { self.bindings.remove(&pname); }
                        return;
                    }
                }
            }
        }
        if matches!(cname, "each" | "map") && node.arguments().is_none() {
            if let (Some(recv), Some(block)) = (node.receiver(), node.block().and_then(|b| b.as_block_node())) {
                ruby_prism::Visit::visit(self, &recv);
                if let (Some(mut b), Some(pname)) = (self.resolve_expr_binding(&recv), first_block_param(&block)) {
                    b.is_collection = false;
                    let prev = self.bindings.insert(pname.clone(), b.clone());
                    self.loop_vars.push((pname.clone(), b));
                    if let Some(body) = block.body() { ruby_prism::Visit::visit(self, &body); }
                    self.loop_vars.pop();
                    if let Some(old) = prev { self.bindings.insert(pname, old); } else { self.bindings.remove(&pname); }
                    return;
                }
            }
        }
        if !self.loop_vars.is_empty() {
            if let Ok(Some(chain)) = parse_model_chain(&node.as_node(), self.sql) {
                self.check_n_plus_one_query(&chain);
            }
        }
        if node.arguments().is_none() && node.block().is_none() {
            if let Some(recv) = node.receiver() {
                if let Some(b) = self.resolve_expr_binding(&recv) {
                    if !b.is_collection && b.strict && !b.preloaded.contains(cname) {
                        if let Some(m) = self.sql.models.iter().find(|m| m.name == b.model) {
                            if m.find_assoc(cname).is_some() {
                                self.push_err(format!(
                                    "strict_loading violation: association `{cname}` on `{}` was not preloaded; add `.includes(:{cname})`",
                                    b.model
                                ));
                            }
                        }
                    }
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

/// Validate compile-time `strict_loading` rules for a single route body, appending `E-STRICT-LOADING` diagnostics.
pub(crate) fn validate_strict_loading_route(
    path: &str,
    route_line: usize,
    body_node: &ruby_prism::Node<'_>,
    sql: &SqlIr,
    diags: &mut Vec<Diagnostic>,
) {
    if sql.models.is_empty() {
        return;
    }
    let mut checker = StrictLoadingChecker {
        path,
        route_line,
        sql,
        bindings: BTreeMap::new(),
        loop_vars: Vec::new(),
        diags,
    };
    ruby_prism::Visit::visit(&mut checker, body_node);
}
