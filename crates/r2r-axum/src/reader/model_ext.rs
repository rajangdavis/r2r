//! Axum-side model depth: namespaced STI lookup, enum/scope chain links, joined/parameterized exprs, nested scopes.
#![allow(clippy::too_many_arguments)]
use crate::reader::decl::bad_loc;
use crate::reader::model::{
    hash_pairs, kw_remove, parse_model_chain, parse_order_link, parse_where_predicate,
    resolve_assoc_table_cols, resolve_kw_col_op, split_args, split_sql_and, table_col_map,
    to_snake, unique_param, ParsedExprArg, ParsedFilter,
};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::reflect::Effect;
use r2r_core::types::ScalarType;
use r2r_sql::model_ext::expr_param_spec;
use r2r_sql::{
    expand_expr_sql, model_table, parse_concern_call, parse_expr_call, parse_model_call,
    parse_serializer_call, resolve_model_expr, resolve_model_scope, schema_col_to_scalar, CallbackKind,
    EnumSpec, EnumVariant, EnumValue, FilterOp, JoinClause, JoinKind, ModelQueryKind, ModelQuerySpec,
    ModelSpec, OrderClause, QueryReturn, QuerySpec, ScopeSpec, SqlIr, WhereFilter,
};
use std::collections::{BTreeMap, BTreeSet};
const MAX_SCOPE_DEPTH: usize = 8;
/// Resolve a Prism constant node (Room or Rooms::Open) to its Rails class name.
pub(crate) fn constant_path_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(read) = node.as_constant_read_node() {
        return std::str::from_utf8(read.name().as_slice()).ok().map(str::to_string);
    }
    let path = node.as_constant_path_node()?;
    let leaf = std::str::from_utf8(path.name()?.as_slice()).ok()?;
    match path.parent() {
        Some(parent) => Some(format!("{}::{leaf}", constant_path_name(&parent)?)),
        None => Some(leaf.to_string()),
    }
}
/// Find a model by normalized Rust name or persisted STI class name.
pub(crate) fn find_model<'a>(sql: &'a SqlIr, name: &str) -> Option<&'a ModelSpec> {
    sql.models.iter().find(|m| m.name == name || m.sti_type_name() == name)
}
/// Wire a top-level model, serializer, concern, or expr declaration into the IR.
pub(crate) fn parse_top_decl(
    path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, sql: &mut SqlIr,
) -> Result<(), CompileError> {
    match call.name.as_str() {
        "model" => parse_model_decl(path, source, call, index, sql)?,
        "serializer" => sql.serializers.push(parse_serializer_call(path, source, call, index)?),
        "concern" => {
            let mut c = parse_concern_call(path, source, call, index)?;
            sql.queries.extend(std::mem::take(&mut c.queries));
            sql.executes.extend(std::mem::take(&mut c.executes));
            sql.records.extend(std::mem::take(&mut c.records));
            sql.concerns.push(c);
        }
        "expr" => sql.exprs.push(parse_expr_call(path, source, call, index, None)?),
        other => return Err(bad_loc(path, source, &call.loc, "E-AXUM-DSL", format!("{other} is not a model declaration"))),
    }
    Ok(())
}
pub(crate) use r2r_record::expand_model_concerns;
fn enum_models<'a>(sql: &'a SqlIr, model: &'a ModelSpec) -> Vec<&'a ModelSpec> {
    let mut out = vec![model];
    if let Some(parent) = model.inherits_from.as_deref() {
        if let Some(p) = sql.models.iter().find(|m| m.name == parent) {
            out.push(p);
        }
    }
    out
}
fn enum_variant_filter(spec: &EnumSpec, variant: &EnumVariant, negated: bool) -> WhereFilter {
    let (param_name, ty) = match &variant.value {
        EnumValue::Int(v) => (v.to_string(), ScalarType::I64),
        EnumValue::Str(s) => (s.clone(), ScalarType::String),
    };
    WhereFilter { column: spec.column.clone(), op: FilterOp::LiteralEq, param_name, ty, table_alias: None, negated }
}
fn enum_scope_filter(sql: &SqlIr, model: &ModelSpec, link: &str) -> Option<WhereFilter> {
    for m in enum_models(sql, model) {
        for spec in &m.enums {
            for variant in &spec.variants {
                if spec.scope_name(&variant.name) == link {
                    return Some(enum_variant_filter(spec, variant, false));
                }
            }
        }
    }
    let base = link.strip_prefix("not_")?;
    for m in enum_models(sql, model) {
        for spec in &m.enums {
            for variant in &spec.variants {
                if spec.scope_name(&variant.name) == base {
                    return Some(enum_variant_filter(spec, variant, true));
                }
            }
        }
    }
    None
}
fn col_types(sql: &SqlIr, model: &ModelSpec) -> BTreeMap<String, ScalarType> {
    model_table(model, sql.schema.as_ref())
        .map(|tbl| tbl.columns.iter().map(|c| (c.name.clone(), schema_col_to_scalar(c.col_type))).collect())
        .unwrap_or_default()
}
enum ScopeVal<'a> {
    Node(ruby_prism::Node<'a>),
    Lit(String),
    Nil,
}
fn local_or_param_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lv.name().as_slice()).ok().map(str::to_string);
    }
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.arguments().is_some() {
        return None;
    }
    std::str::from_utf8(call.name().as_slice()).ok().map(str::to_string)
}
fn scope_value<'a>(node: &ruby_prism::Node<'_>, params: &mut BTreeMap<String, ScopeVal<'a>>) -> Result<ScopeVal<'a>, String> {
    if let Some(name) = local_or_param_name(node) {
        if params.contains_key(&name) {
            return params.remove(&name).ok_or_else(|| "scope parameter used more than once".to_string());
        }
    }
    if node.as_nil_node().is_some() {
        return Ok(ScopeVal::Nil);
    }
    if let Some(v) = prism_util::as_i64(node) {
        return Ok(ScopeVal::Lit(v.to_string()));
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Ok(ScopeVal::Lit(if b { "1" } else { "0" }.to_string()));
    }
    if let Some(s) = prism_util::as_symbol(node) {
        return Ok(ScopeVal::Lit(s));
    }
    if let Some(s) = prism_util::as_string(node) {
        return Ok(ScopeVal::Lit(s));
    }
    Err("scope body values must be literals or scope parameters".to_string())
}
fn is_op_suffix(k: &str) -> bool {
    matches!(k, "gte" | "lte" | "gt" | "lt" | "ne" | "eq")
}
fn scope_push_leaf<'a>(
    base_key: &str, col: &str, op: FilterOp, ty: ScalarType, vnode: &ruby_prism::Node<'_>,
    table_alias: Option<&str>, negated: bool, params: &mut BTreeMap<String, ScopeVal<'a>>,
    used: &mut BTreeSet<String>, filters: &mut Vec<ParsedFilter<'a>>,
) -> Result<(), String> {
    let value = scope_value(vnode, params)?;
    let alias_owned = table_alias.map(str::to_string);
    let base = match table_alias {
        Some(t) => format!("{t}_{base_key}"),
        None => base_key.to_string(),
    };
    match value {
        ScopeVal::Nil => {
            let null_op = if negated { FilterOp::IsNotNull } else { FilterOp::IsNull };
            filters.push(ParsedFilter {
                filter: WhereFilter { column: col.to_string(), op: null_op, param_name: String::new(), ty, table_alias: alias_owned, negated: false },
                value_node: None,
            });
        }
        ScopeVal::Lit(lit) => {
            if op != FilterOp::Eq {
                return Err(format!("scope literal comparison on {col} only supports equality"));
            }
            filters.push(ParsedFilter {
                filter: WhereFilter { column: col.to_string(), op: FilterOp::LiteralEq, param_name: lit, ty, table_alias: alias_owned, negated },
                value_node: None,
            });
        }
        ScopeVal::Node(node) => {
            let param_name = unique_param(&base, used);
            filters.push(ParsedFilter {
                filter: WhereFilter { column: col.to_string(), op, param_name, ty, table_alias: alias_owned, negated },
                value_node: Some(node),
            });
        }
    }
    Ok(())
}
fn scope_push_pair<'a>(
    sql: &SqlIr, model: &ModelSpec, key: &str, vnode: &ruby_prism::Node<'_>,
    table_alias: Option<&str>, cols: &BTreeMap<String, ScalarType>, negated: bool,
    params: &mut BTreeMap<String, ScopeVal<'a>>, used: &mut BTreeSet<String>,
    filters: &mut Vec<ParsedFilter<'a>>,
) -> Result<(), String> {
    if let Some(hash) = vnode.as_hash_node() {
        let pairs = hash_pairs(&hash)?;
        if table_alias.is_none() && pairs.iter().all(|(k, _)| is_op_suffix(k)) {
            for (suffix, node) in pairs {
                let combined = format!("{key}_{suffix}");
                let (_, op, ty) = resolve_kw_col_op(&combined, cols)
                    .ok_or_else(|| format!("unknown column {key} in scope on model {}", model.name))?;
                scope_push_leaf(key, key, op, ty, &node, None, negated, params, used, filters)?;
            }
            return Ok(());
        }
        let (tbl, jcols) = resolve_assoc_table_cols(model, key, sql)?;
        let alias = if model.find_assoc(key).is_some() { key.to_string() } else { tbl };
        for (nk, nv) in pairs {
            scope_push_pair(sql, model, &nk, &nv, Some(&alias), &jcols, negated, params, used, filters)?;
        }
        return Ok(());
    }
    let (_, op, ty) = resolve_kw_col_op(key, cols)
        .ok_or_else(|| format!("unknown column {key} in scope on model {}", model.name))?;
    scope_push_leaf(key, key, op, ty, vnode, table_alias, negated, params, used, filters)
}
fn scope_apply_where<'a>(
    sql: &SqlIr, model: &ModelSpec, pos: &[ruby_prism::Node<'_>],
    kw: Vec<(String, ruby_prism::Node<'_>)>, negated: bool,
    params: &mut BTreeMap<String, ScopeVal<'a>>, used: &mut BTreeSet<String>,
    filters: &mut Vec<ParsedFilter<'a>>,
) -> Result<(), String> {
    let cols = col_types(sql, model);
    if pos.len() == 1 {
        if let Some(clause) = prism_util::as_string(&pos[0]) {
            let mut kw = kw;
            for pred in split_sql_and(&clause) {
                let (col, op, pname) = parse_where_predicate(pred)
                    .ok_or_else(|| format!("invalid scope predicate {pred}"))?;
                let vnode = kw_remove(&mut kw, pname)
                    .ok_or_else(|| format!("missing {pname} in scope where"))?;
                let (_, resolved_op, ty) = resolve_kw_col_op(col, &cols)
                    .ok_or_else(|| format!("unknown column {col} in scope"))?;
                let effective = if op == FilterOp::Eq { resolved_op } else { op };
                scope_push_leaf(col, col, effective, ty, &vnode, None, negated, params, used, filters)?;
            }
            return Ok(());
        }
        if let Some(hash) = pos[0].as_hash_node() {
            for (k, v) in hash_pairs(&hash)? {
                scope_push_pair(sql, model, &k, &v, None, &cols, negated, params, used, filters)?;
            }
            return Ok(());
        }
        return Err("scope where expects keyword filters or a SQL predicate string".to_string());
    }
    if pos.is_empty() && !kw.is_empty() {
        for (k, v) in kw {
            scope_push_pair(sql, model, &k, &v, None, &cols, negated, params, used, filters)?;
        }
        return Ok(());
    }
    Err("scope where requires at least one filter".to_string())
}
fn collect_links<'p>(first: ruby_prism::Node<'p>, scope: &ScopeSpec) -> Result<Vec<ruby_prism::CallNode<'p>>, String> {
    let mut cur = first.as_call_node().ok_or_else(|| format!("scope {} body must be a relation chain", scope.name))?;
    let mut links = Vec::new();
    loop {
        let recv = cur.receiver();
        let is_root = recv.is_none();
        let next = recv.and_then(|r| r.as_call_node());
        links.push(cur);
        if is_root { break; }
        cur = next.ok_or_else(|| format!("scope {} body must be a relation chain", scope.name))?;
    }
    links.reverse();
    Ok(links)
}
fn expand_scope<'a>(
    sql: &SqlIr, model: &ModelSpec, scope: &ScopeSpec, call_args: Vec<ScopeVal<'a>>,
    used: &mut BTreeSet<String>, filters: &mut Vec<ParsedFilter<'a>>, joins: &mut Vec<JoinClause>,
    order: &mut Vec<OrderClause>, limit_node: &mut Option<ruby_prism::Node<'a>>,
    limit_lit: &mut Option<i64>, offset_node: &mut Option<ruby_prism::Node<'a>>,
    offset_lit: &mut Option<i64>, depth: usize,
) -> Result<(), String> {
    if depth > MAX_SCOPE_DEPTH {
        return Err(format!("scope {} nests deeper than {MAX_SCOPE_DEPTH} levels (cycle?)", scope.name));
    }
    if scope.params.len() != call_args.len() {
        return Err(format!("scope {} expects {} argument(s), got {}", scope.name, scope.params.len(), call_args.len()));
    }
    let mut params: BTreeMap<String, ScopeVal<'a>> = scope.params.iter().cloned().zip(call_args.into_iter()).collect();
    let src = scope.body_source.clone();
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() {
        return Err(format!("scope {} body does not parse", scope.name));
    }
    let Some(program) = parsed.node().as_program_node() else { return Err(format!("scope {} body is empty", scope.name)); };
    let Some(first) = program.statements().body().iter().next() else { return Err(format!("scope {} body is empty", scope.name)); };
    let links = collect_links(first, scope)?;
    let cols = col_types(sql, model);
    let mut idx = 0;
    while idx < links.len() {
        let link = &links[idx];
        let verb = std::str::from_utf8(link.name().as_slice()).map_err(|_| "invalid scope method name".to_string())?;
        let (pos, kw) = split_args(link)?;
        let next = links.get(idx + 1).and_then(|l| std::str::from_utf8(l.name().as_slice()).ok());
        if link.block().is_some() {
            return Err(format!("scope {} uses a block, which is unsupported", scope.name));
        }
        match verb {
            "where" => {
                if pos.is_empty() && kw.is_empty() && next == Some("not") {
                    idx += 1;
                    continue;
                }
                scope_apply_where(sql, model, &pos, kw, false, &mut params, used, filters)?;
            }
            "where_not" | "not" => scope_apply_where(sql, model, &pos, kw, true, &mut params, used, filters)?,
            "joins" | "left_joins" => {
                let kind = if verb == "left_joins" { JoinKind::Left } else { JoinKind::Inner };
                for p in &pos {
                    let aname = prism_util::as_symbol_or_string(p)
                        .ok_or_else(|| format!("scope {} {verb} expects symbols", scope.name))?;
                    if model.find_assoc(&aname).is_none() {
                        return Err(format!("model {} has no association {aname}", model.name));
                    }
                    joins.push(JoinClause { kind, assoc: aname });
                }
            }
            "order" => parse_order_link(model.name.as_str(), &pos, &kw, &cols, order)?,
            "limit" | "offset" => {
                if pos.len() != 1 || !kw.is_empty() {
                    return Err(format!("scope {} {verb} requires one value", scope.name));
                }
                match scope_value(&pos[0], &mut params)? {
                    ScopeVal::Node(n) => {
                        if verb == "limit" { *limit_node = Some(n); } else { *offset_node = Some(n); }
                    }
                    ScopeVal::Lit(v) => {
                        let n: i64 = v.parse().map_err(|_| format!("scope {} {verb} literal must be an integer", scope.name))?;
                        if verb == "limit" { *limit_lit = Some(n); } else { *offset_lit = Some(n); }
                    }
                    ScopeVal::Nil => return Err(format!("scope {} {verb} cannot be nil", scope.name)),
                }
            }
            other => {
                let nested = resolve_model_scope(sql, model, other);
                if let Some(nested_scope) = nested {
                    let args = if pos.is_empty() && kw.is_empty() {
                        Vec::new()
                    } else {
                        if !kw.is_empty() {
                            return Err(format!("scope {other} takes positional arguments only"));
                        }
                        let mut args = Vec::with_capacity(pos.len());
                        for p in &pos {
                            args.push(scope_value(p, &mut params)?);
                        }
                        args
                    };
                    expand_scope(sql, model, nested_scope, args, used, filters, joins, order, limit_node, limit_lit, offset_node, offset_lit, depth + 1)?;
                } else if pos.is_empty() && kw.is_empty() {
                    if let Some(filter) = enum_scope_filter(sql, model, other) {
                        filters.push(ParsedFilter { filter, value_node: None });
                    } else {
                        return Err(format!("unsupported scope method {other} on model {}", model.name));
                    }
                } else {
                    return Err(format!("unsupported scope method {other} on model {}", model.name));
                }
            }
        }
        idx += 1;
    }
    Ok(())
}
/// Apply one dynamic chain link (enum scope, named scope, or nested scope) to a model chain.
pub(crate) fn apply_dynamic_link<'a>(
    sql: &SqlIr, model: &ModelSpec, link: &str, pos: Vec<ruby_prism::Node<'a>>,
    kw: Vec<(String, ruby_prism::Node<'a>)>, used: &mut BTreeSet<String>,
    filters: &mut Vec<ParsedFilter<'a>>, joins: &mut Vec<JoinClause>, order: &mut Vec<OrderClause>,
    limit_node: &mut Option<ruby_prism::Node<'a>>, limit_lit: &mut Option<i64>,
    offset_node: &mut Option<ruby_prism::Node<'a>>, offset_lit: &mut Option<i64>,
) -> Result<bool, String> {
    if pos.is_empty() && kw.is_empty() {
        if let Some(filter) = enum_scope_filter(sql, model, link) {
            filters.push(ParsedFilter { filter, value_node: None });
            return Ok(true);
        }
    }
    let Some(scope) = resolve_model_scope(sql, model, link) else { return Ok(false) };
    if !kw.is_empty() {
        return Err(format!("scope {link} takes positional arguments only"));
    }
    let args: Vec<ScopeVal<'a>> = pos.into_iter().map(ScopeVal::Node).collect();
    expand_scope(sql, model, scope, args, used, filters, joins, order, limit_node, limit_lit, offset_node, offset_lit, 0)?;
    Ok(true)
}
/// Lower a where(expr(...)) predicate (1-arg or joined 2-arg) into filters plus bound arguments.
pub(crate) fn parse_where_expr<'a>(
    sql: &SqlIr, model: &ModelSpec, pos: &[ruby_prism::Node<'a>], negated: bool,
    filters: &mut Vec<ParsedFilter<'a>>, expr_args: &mut Vec<ParsedExprArg<'a>>,
) -> Result<bool, String> {
    if pos.len() != 1 {
        return Ok(false);
    }
    let Some(call) = pos[0].as_call_node() else { return Ok(false) };
    if call.receiver().is_some() || call.name().as_slice() != b"expr" {
        return Ok(false);
    }
    let (epos, mut ekw) = split_args(&call)?;
    if epos.len() > 2 {
        return Err("expr accepts a name and an optional association".to_string());
    }
    let Some(ename) = epos.first().and_then(prism_util::as_symbol_or_string) else {
        return Err("expr requires a name".to_string());
    };
    let (target, table) = if epos.len() == 2 {
        let assoc_name = prism_util::as_symbol_or_string(&epos[1])
            .ok_or_else(|| "2-arg expr requires an association symbol".to_string())?;
        let assoc = model.find_assoc(&assoc_name)
            .ok_or_else(|| format!("model {} has no association {assoc_name} for joined expr", model.name))?;
        let tm = sql.models.iter().find(|m| m.name == assoc.target_model)
            .ok_or_else(|| format!("unknown model {} for association {assoc_name}", assoc.target_model))?;
        (tm, tm.table.clone())
    } else {
        (model, model.table.clone())
    };
    let expr = resolve_model_expr(sql, target, &ename)
        .ok_or_else(|| format!("unknown expr {ename} on model {}", target.name))?;
    filters.push(ParsedFilter {
        filter: WhereFilter {
            column: expand_expr_sql(expr, &table),
            op: FilterOp::Expr,
            param_name: expr_param_spec(&expr.args),
            ty: ScalarType::Bool,
            table_alias: None,
            negated,
        },
        value_node: None,
    });
    for arg in &expr.args {
        let idx = ekw.iter().position(|(k, _)| *k == arg.name)
            .ok_or_else(|| format!("expr {ename} requires {}:", arg.name))?;
        let (_, node) = ekw.remove(idx);
        expr_args.push(ParsedExprArg { param_name: arg.name.clone(), ty: arg.ty, value_node: node });
    }
    if let Some((k, _)) = ekw.first() {
        return Err(format!("expr {ename} got unexpected argument {k}"));
    }
    Ok(true)
}

/// Return the emitted predicate method for an enum-derived record.<scope>? call.
pub(crate) fn enum_predicate_fn(sql: &SqlIr, model: &str, base: &str) -> Option<String> {
    let m = sql.models.iter().find(|m| m.name == model)?;
    m.enums.iter().find_map(|e| e.variants.iter().find(|v| e.scope_name(&v.name) == base).map(|v| e.predicate_fn_name(&v.name)))
}
/// Return the persisted STI type name for a model constant.
pub(crate) fn sti_type_name(sql: &SqlIr, name: &str) -> Option<String> {
    find_model(sql, name).map(|m| m.sti_type_name())
}
/// Resolve a constant path or a string argument to a model name.
pub(crate) fn constant_arg_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    constant_path_name(node).or_else(|| prism_util::as_string(node))
}
/// Parse a model declaration, hoisting nested query/execute blocks and synthesizing the
/// queries behind has_secure_password, before_create exprs, and exists? model predicates.
pub(crate) fn parse_model_decl(
    path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, sql: &mut SqlIr,
) -> Result<(), CompileError> {
    let mut model = parse_model_call(path, source, call, index)?;
    sql.queries.extend(std::mem::take(&mut model.queries)); sql.executes.extend(std::mem::take(&mut model.executes)); sql.records.extend(std::mem::take(&mut model.records));
    synthesize_password_query(path, source, &call.loc, &model, sql)?;
    for cb in &model.callbacks {
        if cb.kind != CallbackKind::BeforeCreate { continue; }
        let Some((column, expr_name)) = cb.body_source.as_deref().and_then(before_create_injection) else { continue; };
        let Some(expr) = resolve_model_expr(sql, &model, &expr_name) else {
            return Err(bad_loc(path, source, &call.loc, "E-MODEL-CALLBACK",
                format!("before_create on {} names unknown expr {expr_name}", model.name)));
        };
        let qname = before_create_query_name(&model, &column);
        if sql.queries.iter().any(|q| q.name == qname) { continue; }
        sql.queries.push(QuerySpec {
            name: qname, args: Vec::new(), returns: QueryReturn::Scalar(expr.ty),
            sql: format!("SELECT {}", expand_expr_sql(expr, &model.table)), placeholders: Vec::new(),
            effects: vec![Effect::DbRead], declared_effects: None, line: cb.line,
        });
    }
    sql.models.push(model);
    let model = sql.models.last().expect("model was just pushed").clone();
    let mut pending = Vec::new();
    for keys in exists_call_key_lists(&model) {
        if keys.is_empty() { continue; }
        let kind = synthesized_exists_kind(&model.name, &keys, sql)
            .map_err(|msg| bad_loc(path, source, &call.loc, "E-MODEL-DEF", msg))?;
        if pending.iter().any(|q: &ModelQuerySpec| q.kind == kind) { continue; }
        let fn_name = exists_query_fn_name(&model.name, pending.len());
        pending.push(ModelQuerySpec { fn_name, model: model.name.clone(), kind, line: model.line });
    }
    sql.model_queries.extend(pending);
    Ok(())
}

pub(crate) fn exists_query_fn_name(model: &str, idx: usize) -> String { format!("mq_def_{}_{idx}", to_snake(model)) }

pub(crate) fn password_query_name(model: &ModelSpec) -> String { format!("mq_pw_{}", to_snake(&model.rust_name())) }

pub(crate) fn before_create_query_name(model: &ModelSpec, column: &str) -> String {
    format!("mq_bc_{}_{column}", to_snake(&model.rust_name()))
}

/// Column names auto-populated by `before_create` blocks on a model.
pub(crate) fn before_create_columns(model: &ModelSpec) -> Vec<String> {
    model.callbacks.iter().filter(|cb| cb.kind == CallbackKind::BeforeCreate)
        .filter_map(|cb| cb.body_source.as_deref().and_then(before_create_injection).map(|(c, _)| c))
        .collect()
}

fn synthesize_password_query(
    path: &str, source: &str, loc: &ruby_prism::Location<'_>, model: &ModelSpec, sql: &mut SqlIr,
) -> Result<(), CompileError> {
    let Some(ref pw) = model.password else { return Ok(()); };
    let Some(column) = password_lookup_column(sql, model) else {
        return Err(bad_loc(path, source, loc, "E-MODEL-PASSWORD",
            format!("has_secure_password on {} needs a string lookup column", model.name)));
    };
    let filter = WhereFilter {
        column: column.clone(), op: FilterOp::Eq, param_name: column, ty: ScalarType::String,
        table_alias: None, negated: false,
    };
    let kind = ModelQueryKind::First { filters: vec![filter], joins: Vec::new(), order: Vec::new(), bang: false };
    sql.model_queries.push(ModelQuerySpec {
        fn_name: password_query_name(model), model: model.name.clone(), kind, line: pw.line,
    });
    Ok(())
}

fn password_lookup_column(sql: &SqlIr, model: &ModelSpec) -> Option<String> {
    let cols = table_col_map(&model.table, sql)?;
    if let Some(q) = model.password.as_ref()?.lookup_query.as_ref().and_then(|n| sql.queries.iter().find(|q| &q.name == n)) {
        if let Some(a) = q.args.iter().find(|a| a.ty == ScalarType::String && cols.contains_key(&a.name)) {
            return Some(a.name.clone());
        }
    }
    for preferred in ["email_address", "email"] {
        if cols.contains_key(preferred) { return Some(preferred.to_string()); }
    }
    cols.iter().find(|(_, ty)| **ty == ScalarType::String).map(|(k, _)| k.clone())
}

pub(crate) fn before_create_injection(body: &str) -> Option<(String, String)> {
    let parsed = ruby_prism::parse(body.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let stmt = parsed.node().as_program_node()?.statements().body().iter().next()?;
    if let Some(node) = stmt.as_call_or_write_node() {
        node.receiver()?.as_self_node()?;
        let column = String::from_utf8_lossy(node.read_name().as_slice()).into_owned();
        return expr_call_name(&node.value()).map(|name| (column, name));
    }
    if let Some(node) = stmt.as_call_operator_write_node() {
        node.receiver()?.as_self_node()?;
        let column = String::from_utf8_lossy(node.read_name().as_slice()).into_owned();
        return expr_call_name(&node.value()).map(|name| (column, name));
    }
    None
}

fn expr_call_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.name().as_slice() != b"expr" { return None; }
    prism_util::as_symbol_or_string(&call.arguments()?.arguments().iter().next()?)
}

pub(crate) fn synthesized_exists_kind(
    model_name: &str, keys: &[String], sql: &SqlIr,
) -> Result<ModelQueryKind, String> {
    let source = if keys.is_empty() { format!("{model_name}.all.exists?") } else {
        let args = keys.iter().map(|k| format!("{k}: __r2r_v")).collect::<Vec<_>>().join(", ");
        format!("{model_name}.where({args}).exists?")
    };
    let parsed = ruby_prism::parse(source.as_bytes());
    if parsed.errors().next().is_some() { return Err(format!("cannot synthesize exists? on {model_name}")); }
    let program = parsed.node().as_program_node().ok_or_else(|| "empty exists? body".to_string())?;
    let first = program.statements().body().iter().next().ok_or_else(|| "empty exists? body".to_string())?;
    let chain = parse_model_chain(&first, sql)?.ok_or_else(|| "exists? body is not a model chain".to_string())?;
    Ok(chain.kind)
}

struct ExistsCalls(Vec<Vec<String>>);

impl<'pr> ruby_prism::Visit<'pr> for ExistsCalls {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.name().as_slice() == b"exists?" {
            if let Some(args) = node.arguments() {
                let mut keys = Vec::new();
                for arg in args.arguments().iter() {
                    let Some(kh) = arg.as_keyword_hash_node() else { continue; };
                    for elem in kh.elements().iter() {
                        if let Some(assoc) = elem.as_assoc_node() {
                            if let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) { keys.push(k); }
                        }
                    }
                }
                self.0.push(keys);
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

pub(crate) fn exists_call_key_lists(model: &ModelSpec) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for method in &model.methods {
        let src = format!("__r2r_def {}", method.body_source);
        let parsed = ruby_prism::parse(src.as_bytes());
        if parsed.errors().next().is_some() { continue; }
        let mut visit = ExistsCalls(Vec::new());
        ruby_prism::Visit::visit(&mut visit, &parsed.node());
        out.extend(visit.0);
    }
    out
}
