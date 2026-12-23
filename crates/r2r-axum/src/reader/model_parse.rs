use crate::reader::model::{
    kw_remove, parse_col_list, parse_having_clause, parse_on_duplicate_skip, parse_order_link,
    parse_where_link, split_args, table_col_map, unique_param, ParsedColValue, ParsedFilter,
    ParsedInsertParam, ParsedModelChain, ParsedExprArg,
};
use crate::reader::model_ext::{apply_dynamic_link, constant_path_name, find_model};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{
    model_primary_key, model_table, schema_col_to_scalar, AggregateFn, AssocKind, FilterOp,
    InsertFromExpr, JoinClause, JoinKind, ModelQueryKind, ModelSpec, OrderClause, SqlIr,
    WhereFilter,
};
use std::collections::{BTreeMap, BTreeSet};

const CHAIN_VERBS: &[&str] = &[
    "all", "where", "where_not", "not", "joins", "left_joins", "distinct", "strict_loading",
    "in_ids", "not_in_ids", "like", "not_like", "order", "limit", "offset",
    "eager_load", "includes", "group", "having", "count", "find", "paginate",
    "upsert_all", "exists?", "first", "first!", "last", "find_by", "find_by!",
    "pick", "pluck", "ids", "sum", "average", "minimum", "maximum",
    "insert", "insert!", "insert_from", "update_all", "touch_all", "delete_all", "destroy", "becomes!",
];

enum ChainTerminal<'a> {
    DefaultList,
    Count,
    Find(ruby_prism::Node<'a>),
    Paginate(ruby_prism::Node<'a>, Option<ruby_prism::Node<'a>>),
    UpsertAll(ruby_prism::Node<'a>, Vec<String>, Vec<String>, Vec<String>),
    Exists,
    First { bang: bool },
    Pick(String),
    Pluck(String),
    Aggregate(AggregateFn, String),
    Insert { columns: Vec<String>, returning_col: Option<String>, on_duplicate_skip: bool, values: Vec<ParsedColValue<'a>> },
    InsertFrom {
        source_model: String,
        source_joins: Vec<JoinClause>,
        source_filters: Vec<ParsedFilter<'a>>,
        dest_columns: Vec<String>,
        select_exprs: Vec<InsertFromExpr>,
        insert_params: Vec<ParsedInsertParam<'a>>,
        on_duplicate_skip: bool,
    },
    UpdateAll { set_columns: Vec<String>, touch_updated_at: bool, values: Vec<ParsedColValue<'a>> },
    DeleteAll,
    Becomes(String),
    Destroy(ruby_prism::Node<'a>),
}

/// Recognize and parse an inline Sokuryu model relation chain rooted at a declared `ModelSpec`.
/// Returns `Ok(None)` if `node` is not a model query chain (including `Model.new(...)`).
pub fn parse_model_chain<'a>(
    node: &ruby_prism::Node<'a>,
    sql: &SqlIr,
) -> Result<Option<ParsedModelChain<'a>>, String> {
    if sql.models.is_empty() { return Ok(None); }
    let Some(outer_call) = node.as_call_node() else { return Ok(None); };
    let outer_name = std::str::from_utf8(outer_call.name().as_slice()).unwrap_or("");
    if !CHAIN_VERBS.contains(&outer_name) {
        let rooted = outer_call.receiver().and_then(|r| constant_path_name(&r)).and_then(|n| find_model(sql, &n)).is_some();
        if !rooted || matches!(outer_name, "new" | "track" | "track_new" | "reset_counters" | "find_each" | "in_batches" | "generate_token_for" | "find_by_token_for" | "find_by_token_for!" | "authenticate_by") { return Ok(None); }
    }

    let mut links: Vec<ruby_prism::CallNode<'a>> = Vec::new();
    let mut cur = outer_call;
    let model_spec: &ModelSpec = loop {
        let Some(recv) = cur.receiver() else { return Ok(None); };
        if let Some(cname) = constant_path_name(&recv) {
            let Some(m) = find_model(sql, &cname) else { return Ok(None); };
            links.push(cur);
            break m;
        }
        if let Some(prev) = recv.as_call_node() {
            links.push(cur);
            cur = prev;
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
    let (mut distinct, mut reverse_rows, mut pending_negate, mut strict_loading) = (false, false, false, false);
    let (mut eager_load, mut preload_nodes, mut group_by) = (None, Vec::new(), Vec::new());
    let (mut having, mut limit, mut offset) = (None, None, None);
    let (mut limit_lit, mut offset_lit) = (None, None);
    let mut expr_args: Vec<ParsedExprArg> = Vec::new();
    let mut terminal = ChainTerminal::DefaultList;

    for (idx, link) in links.iter().enumerate() {
        let is_last = idx + 1 == links.len();
        let next_verb = links.get(idx + 1).and_then(|l| std::str::from_utf8(l.name().as_slice()).ok());
        let verb = std::str::from_utf8(link.name().as_slice()).unwrap_or("");
        if link.block().is_some() { return Err(format!("model method `{mname}.{verb}` does not accept a block")); }
        let (pos, mut kw) = split_args(link)?;
        match verb {
            "all" => if !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.all` takes no arguments")); },
            "distinct" => {
                if !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.distinct` takes no arguments")); }
                distinct = true;
            }
            "strict_loading" => {
                if !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.strict_loading` takes no arguments")); }
                strict_loading = true;
            }
            "joins" | "left_joins" => {
                if pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.{verb}` requires association symbols")); }
                let kind = if verb == "left_joins" { JoinKind::Left } else { JoinKind::Inner };
                for p in &pos {
                    let aname = prism_util::as_symbol_or_string(p).ok_or_else(|| format!("`{mname}.{verb}` expects association symbols"))?;
                    if model_spec.find_assoc(&aname).is_none() {
                        return Err(format!("model `{mname}` has no association `{aname}`"));
                    }
                    joins.push(JoinClause { kind, assoc: aname });
                }
            }
            "where" => {
                if pos.is_empty() && kw.is_empty() && next_verb == Some("not") {
                    continue;
                }
                parse_where_link(model_spec, sql, pos, kw, &col_types, false, &mut used_params, &mut filters, &mut expr_args)?;
            }
            "where_not" => {
                parse_where_link(model_spec, sql, pos, kw, &col_types, true, &mut used_params, &mut filters, &mut expr_args)?;
            }
            "not" => {
                if pos.is_empty() && kw.is_empty() && matches!(next_verb, Some("in_ids" | "like")) {
                    pending_negate = true;
                } else {
                    parse_where_link(model_spec, sql, pos, kw, &col_types, true, &mut used_params, &mut filters, &mut expr_args)?;
                }
            }
            "in_ids" | "not_in_ids" => {
                if !kw.is_empty() || !(pos.len() == 1 || pos.len() == 2) {
                    return Err(format!("`{mname}.{verb}` expects `(ids_expr)` or `(:col, ids_expr)`"));
                }
                let (col, vnode) = if pos.len() == 1 {
                    (pk_col.to_string(), pos.into_iter().next().unwrap())
                } else {
                    let mut it = pos.into_iter();
                    let c = prism_util::as_symbol_or_string(&it.next().unwrap())
                        .ok_or_else(|| format!("`{mname}.{verb}` column must be a symbol"))?;
                    if !col_types.contains_key(&c) { return Err(format!("unknown column `{c}` in `{mname}.{verb}`")); }
                    (c, it.next().unwrap())
                };
                let neg = (verb == "not_in_ids") ^ pending_negate;
                pending_negate = false;
                let param_name = unique_param(&format!("{col}_ids"), &mut used_params);
                filters.push(ParsedFilter {
                    filter: WhereFilter { column: col, op: FilterOp::InIds, param_name, ty: ScalarType::String, table_alias: None, negated: neg },
                    value_node: Some(vnode),
                });
            }
            "like" | "not_like" => {
                if !kw.is_empty() || pos.len() != 2 {
                    return Err(format!("`{mname}.{verb}` expects `(:col, pattern_expr)`"));
                }
                let mut it = pos.into_iter();
                let col = prism_util::as_symbol_or_string(&it.next().unwrap())
                    .ok_or_else(|| format!("`{mname}.{verb}` column must be a symbol"))?;
                if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.{verb}`")); }
                let vnode = it.next().unwrap();
                let is_not = (verb == "not_like") ^ pending_negate;
                pending_negate = false;
                let op = if is_not { FilterOp::NotLike } else { FilterOp::Like };
                let param_name = unique_param(&format!("{col}_like"), &mut used_params);
                filters.push(ParsedFilter {
                    filter: WhereFilter { column: col, op, param_name, ty: ScalarType::String, table_alias: None, negated: false },
                    value_node: Some(vnode),
                });
            }
            "order" => parse_order_link(mname, &pos, &kw, &col_types, &mut order)?,
            "limit" => {
                if pos.len() != 1 || !kw.is_empty() { return Err(format!("`{mname}.limit` requires one integer expression")); }
                limit = Some(pos.into_iter().next().unwrap());
            }
            "offset" => {
                if pos.len() != 1 || !kw.is_empty() { return Err(format!("`{mname}.offset` requires one integer expression")); }
                offset = Some(pos.into_iter().next().unwrap());
            }
            "eager_load" => {
                if pos.len() != 1 || !kw.is_empty() { return Err(format!("`{mname}.eager_load` requires one association symbol")); }
                let aname = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| format!("`{mname}.eager_load` requires a symbol"))?;
                let assoc = model_spec.find_assoc(&aname).ok_or_else(|| format!("model `{mname}` has no association `{aname}`"))?;
                if assoc.kind != AssocKind::BelongsTo {
                    return Err(format!("`{mname}.eager_load(:{aname})` requires a `belongs_to` association"));
                }
                eager_load = Some(aname);
            }
            "includes" => {
                let nodes = crate::reader::model_r2::parse_includes_args(&pos, &kw, model_spec, sql)?;
                preload_nodes.extend(nodes);
            }
            "group" => {
                if pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.group` requires column symbols")); }
                for p in &pos {
                    let col = prism_util::as_symbol_or_string(p).ok_or_else(|| format!("`{mname}.group` expects column symbols"))?;
                    if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.group`")); }
                    group_by.push(col);
                }
            }
            "having" => {
                if pos.len() == 1 {
                    let clause = prism_util::as_string(&pos[0]).ok_or_else(|| format!("`{mname}.having` expects a SQL clause string"))?;
                    let (op, pname) = parse_having_clause(&clause).ok_or_else(|| format!("invalid `having` clause `{clause}`"))?;
                    let vnode = kw_remove(&mut kw, &pname).ok_or_else(|| format!("missing `{pname}:` in `{mname}.having`"))?;
                    having = Some((op, pname, vnode));
                } else if pos.is_empty() && kw.len() == 1 {
                    let (pname, vnode) = kw.into_iter().next().unwrap();
                    having = Some((FilterOp::Gte, pname, vnode));
                } else {
                    return Err(format!("`{mname}.having` expects `min: expr` or `\"COUNT(*) >= :min\", min: expr`"));
                }
            }
            "count" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.count` must be terminal with no args")); }
                terminal = ChainTerminal::Count;
            }
            "exists?" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.exists?` must be terminal with no args")); }
                terminal = ChainTerminal::Exists;
            }
            "first" | "first!" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.{verb}` must be terminal with no args")); }
                terminal = ChainTerminal::First { bang: verb == "first!" };
            }
            "last" => {
                if !is_last || !kw.is_empty() || pos.len() > 1 { return Err(format!("`{mname}.last` must be terminal with 0 or 1 args")); }
                if order.is_empty() {
                    order.push(OrderClause { column: pk_col.to_string(), desc: true });
                } else {
                    for o in &mut order { o.desc = !o.desc; }
                }
                if pos.is_empty() {
                    terminal = ChainTerminal::First { bang: false };
                } else {
                    limit = Some(pos.into_iter().next().unwrap());
                    reverse_rows = true;
                    terminal = ChainTerminal::DefaultList;
                }
            }
            "find_by" | "find_by!" => {
                if !is_last { return Err(format!("`{mname}.{verb}` must be terminal")); }
                parse_where_link(model_spec, sql, pos, kw, &col_types, false, &mut used_params, &mut filters, &mut expr_args)?;
                terminal = ChainTerminal::First { bang: verb == "find_by!" };
            }
            "pick" | "pluck" => {
                if !is_last || pos.len() != 1 || !kw.is_empty() { return Err(format!("`{mname}.{verb}` requires one column symbol")); }
                let col = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| format!("`{mname}.{verb}` requires a column symbol"))?;
                if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.{verb}`")); }
                terminal = if verb == "pick" { ChainTerminal::Pick(col) } else { ChainTerminal::Pluck(col) };
            }
            "ids" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.ids` must be terminal with no args")); }
                terminal = ChainTerminal::Pluck(pk_col.to_string());
            }
            "sum" | "average" | "minimum" | "maximum" => {
                if !is_last || pos.len() != 1 || !kw.is_empty() { return Err(format!("`{mname}.{verb}` requires one column symbol")); }
                let col = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| format!("`{mname}.{verb}` requires a column symbol"))?;
                if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.{verb}`")); }
                let func = match verb {
                    "sum" => AggregateFn::Sum, "average" => AggregateFn::Avg,
                    "minimum" => AggregateFn::Min, _ => AggregateFn::Max,
                };
                terminal = ChainTerminal::Aggregate(func, col);
            }
            "find" => {
                if !is_last { return Err(format!("`{mname}.find` must be terminal")); }
                let id_node = if pos.len() == 1 && kw.is_empty() { pos.into_iter().next().unwrap() }
                    else if pos.is_empty() { kw_remove(&mut kw, "id").ok_or_else(|| format!("`{mname}.find` requires an id"))? }
                    else { return Err(format!("`{mname}.find` requires one id argument")); };
                terminal = ChainTerminal::Find(id_node);
            }
            "paginate" => {
                if !is_last || !pos.is_empty() { return Err(format!("`{mname}.paginate` requires keyword args `page:`, `per_page:`")); }
                let page_node = kw_remove(&mut kw, "page").ok_or_else(|| format!("`{mname}.paginate` requires `page:`"))?;
                terminal = ChainTerminal::Paginate(page_node, kw_remove(&mut kw, "per_page"));
            }
            "upsert_all" => {
                if !is_last || pos.len() != 1 { return Err(format!("`{mname}.upsert_all` must be terminal with a rows argument")); }
                let rows_node = pos.into_iter().next().unwrap();
                let columns = match kw_remove(&mut kw, "columns") { Some(n) => parse_col_list(&n, "columns")?, None => tbl.columns.iter().map(|c| c.name.clone()).collect() };
                let conflict = match kw_remove(&mut kw, "conflict") { Some(n) => parse_col_list(&n, "conflict")?, None => vec![pk_col.to_string()] };
                let update = match kw_remove(&mut kw, "update") { Some(n) => parse_col_list(&n, "update")?, None => Vec::new() };
                for c in columns.iter().chain(conflict.iter()).chain(update.iter()) {
                    if !col_types.contains_key(c) { return Err(format!("unknown column `{c}` in `{mname}.upsert_all`")); }
                }
                terminal = ChainTerminal::UpsertAll(rows_node, columns, conflict, update);
            }
            "insert" | "insert!" => {
                if !is_last || !pos.is_empty() { return Err(format!("`{mname}.{verb}` must be terminal with keyword column arguments")); }
                let returning_col = match kw_remove(&mut kw, "returning") {
                    None => None,
                    Some(n) => {
                        let rc = prism_util::as_symbol_or_string(&n).ok_or_else(|| format!("`{mname}.{verb}` `returning:` must be a column symbol"))?;
                        if !col_types.contains_key(&rc) { return Err(format!("unknown column `{rc}` in `{mname}.{verb}` `returning:`")); }
                        Some(rc)
                    }
                };
                let on_duplicate_skip = parse_on_duplicate_skip(&mut kw, &format!("{mname}.{verb}"))?;
                if kw.is_empty() { return Err(format!("`{mname}.{verb}` requires at least one column value")); }
                let (mut columns, mut values) = (Vec::with_capacity(kw.len()), Vec::with_capacity(kw.len()));
                for (col, vnode) in kw {
                    if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.{verb}`")); }
                    columns.push(col.clone());
                    values.push(ParsedColValue { column: col, value_node: vnode });
                }
                terminal = ChainTerminal::Insert { columns, returning_col, on_duplicate_skip, values };
            }
            "insert_from" => {
                if !is_last || pos.len() != 1 { return Err(format!("`{mname}.insert_from` must be terminal with a source model chain and keyword mappings")); }
                let on_duplicate_skip = parse_on_duplicate_skip(&mut kw, &format!("{mname}.insert_from"))?;
                if kw.is_empty() { return Err(format!("`{mname}.insert_from` requires at least one destination column mapping")); }
                let src = parse_model_chain(&pos[0], sql)?
                    .ok_or_else(|| format!("`{mname}.insert_from` first argument must be a model relation chain"))?;
                let ModelQueryKind::List { joins: src_joins, distinct, order, has_limit, has_offset, reverse_rows, eager_load, .. } = src.kind else {
                    return Err(format!("`{mname}.insert_from` source must be a list relation chain"));
                };
                if distinct || !order.is_empty() || has_limit || has_offset || reverse_rows || eager_load.is_some() {
                    return Err(format!("`{mname}.insert_from` source only supports `where`/`joins` filters"));
                }
                let src_model = sql.models.iter().find(|m| m.name == src.model)
                    .ok_or_else(|| format!("unknown source model `{}`", src.model))?;
                let src_cols = table_col_map(&src_model.table, sql).unwrap_or_default();
                let mut src_used: BTreeSet<String> = src.filters.iter()
                    .filter(|f| !f.filter.param_name.is_empty()).map(|f| f.filter.param_name.clone()).collect();
                let (mut dest_columns, mut select_exprs, mut insert_params) = (Vec::new(), Vec::new(), Vec::new());
                for (dest_col, vnode) in kw {
                    let &dest_ty = col_types.get(&dest_col)
                        .ok_or_else(|| format!("unknown destination column `{dest_col}` in `{mname}.insert_from`"))?;
                    dest_columns.push(dest_col.clone());
                    if let Some(sym) = vnode.as_symbol_node() {
                        let sname = std::str::from_utf8(sym.unescaped()).unwrap_or("");
                        if sname == "now" {
                            select_exprs.push(InsertFromExpr::Now);
                        } else if src_cols.contains_key(sname) {
                            select_exprs.push(InsertFromExpr::Column(sname.to_string()));
                        } else {
                            return Err(format!("unknown source column or keyword `{sname}` in `{mname}.insert_from`"));
                        }
                    } else {
                        let pname = unique_param(&format!("ins_{dest_col}"), &mut src_used);
                        select_exprs.push(InsertFromExpr::Param { name: pname.clone(), ty: dest_ty });
                        insert_params.push(ParsedInsertParam { param_name: pname, ty: dest_ty, value_node: vnode });
                    }
                }
                terminal = ChainTerminal::InsertFrom {
                    source_model: src.model, source_joins: src_joins, source_filters: src.filters,
                    dest_columns, select_exprs, insert_params, on_duplicate_skip,
                };
            }
            "update_all" => {
                if !is_last || !pos.is_empty() || kw.is_empty() { return Err(format!("`{mname}.update_all` must be terminal with keyword column updates")); }
                let (mut set_columns, mut values) = (Vec::with_capacity(kw.len()), Vec::with_capacity(kw.len()));
                for (col, vnode) in kw {
                    if !col_types.contains_key(&col) { return Err(format!("unknown column `{col}` in `{mname}.update_all`")); }
                    set_columns.push(col.clone());
                    values.push(ParsedColValue { column: col, value_node: vnode });
                }
                terminal = ChainTerminal::UpdateAll { set_columns, touch_updated_at: false, values };
            }
            "touch_all" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.touch_all` must be terminal with no args")); }
                terminal = ChainTerminal::UpdateAll { set_columns: Vec::new(), touch_updated_at: true, values: Vec::new() };
            }
            "delete_all" => {
                if !is_last || !pos.is_empty() || !kw.is_empty() { return Err(format!("`{mname}.delete_all` must be terminal with no args")); }
                terminal = ChainTerminal::DeleteAll;
            }
            "destroy" => {
                if !is_last { return Err(format!("`{mname}.destroy` must be terminal")); }
                let id_node = if pos.len() == 1 && kw.is_empty() { pos.into_iter().next().unwrap() }
                    else if pos.is_empty() { kw_remove(&mut kw, "id").ok_or_else(|| format!("`{mname}.destroy` requires an id"))? }
                    else { return Err(format!("`{mname}.destroy` requires one id argument")); };
                terminal = ChainTerminal::Destroy(id_node);
            }
            "becomes!" => {
                if !is_last || pos.len() != 1 || !kw.is_empty() {
                    return Err(format!("`{mname}.becomes!` must be terminal with one STI subclass"));
                }
                let target = constant_path_name(&pos[0])
                    .or_else(|| prism_util::as_symbol_or_string(&pos[0]))
                    .ok_or_else(|| format!("`{mname}.becomes!` requires an STI subclass"))?;
                let tm = find_model(sql, &target)
                    .ok_or_else(|| format!("`{mname}.becomes!` target `{target}` is not a model"))?;
                if tm.inherits_from.is_none() {
                    return Err(format!("`{mname}.becomes!` target `{target}` must be an STI subclass"));
                }
                terminal = ChainTerminal::Becomes(tm.sti_type_name());
            }
            other => {
                if model_spec.methods.iter().any(|m| m.name == other) {
                    return Ok(None);
                }
                if !apply_dynamic_link(sql, model_spec, other, pos, kw, &mut used_params, &mut filters, &mut joins, &mut order, &mut limit, &mut limit_lit, &mut offset, &mut offset_lit)? {
                    return Err(format!("unsupported method `{other}` on model `{mname}`"));
                }
            }
        }
    }

    let filter_specs: Vec<WhereFilter> = filters.iter().map(|f| f.filter.clone()).collect();
    let mut out = match terminal {
        ChainTerminal::Count => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Count { filters: filter_specs, joins, distinct });
            c.filters = filters; c
        }
        ChainTerminal::Find(id_node) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Find { eager_load });
            c.find_id = Some(id_node); c
        }
        ChainTerminal::Paginate(page_node, per_page_node) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Paginate { filters: filter_specs, order, eager_load });
            c.filters = filters; c.page = Some(page_node); c.per_page = per_page_node; c
        }
        ChainTerminal::UpsertAll(rows_node, columns, conflict_cols, update_cols) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::UpsertAll { columns, conflict_cols, update_cols });
            c.upsert_rows = Some(rows_node); c
        }
        ChainTerminal::Exists => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Exists { filters: filter_specs, joins });
            c.filters = filters; c
        }
        ChainTerminal::First { bang } => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::First { filters: filter_specs, joins, order, bang });
            c.filters = filters; c
        }
        ChainTerminal::Pick(column) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Pick { column, filters: filter_specs, joins, order });
            c.filters = filters; c
        }
        ChainTerminal::Pluck(column) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Pluck {
                column, distinct, filters: filter_specs, joins, order, has_limit: limit.is_some() || limit_lit.is_some(),
            });
            c.filters = filters; c.limit = limit; c
        }
        ChainTerminal::Aggregate(func, column) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Aggregate { func, column, filters: filter_specs, joins });
            c.filters = filters; c
        }
        ChainTerminal::Insert { columns, returning_col, on_duplicate_skip, values } => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Insert { columns, returning_col, on_duplicate_skip });
            c.col_values = values;
            if let ModelQueryKind::Insert { columns: injected, .. } = &mut c.kind {
                for column in crate::reader::model_ext::before_create_columns(model_spec) {
                    if !injected.contains(&column) { injected.push(column); }
                }
            }
            c
        }
        ChainTerminal::InsertFrom { source_model, source_joins, source_filters, dest_columns, select_exprs, insert_params, on_duplicate_skip } => {
            let sf_specs: Vec<WhereFilter> = source_filters.iter().map(|f| f.filter.clone()).collect();
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::InsertFrom {
                source_model, source_filters: sf_specs, source_joins, dest_columns, select_exprs, on_duplicate_skip,
            });
            c.filters = source_filters; c.insert_params = insert_params; c
        }
        ChainTerminal::UpdateAll { set_columns, touch_updated_at, values } => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::UpdateAll { set_columns, touch_updated_at, filters: filter_specs });
            c.filters = filters; c.col_values = values; c
        }
        ChainTerminal::DeleteAll => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::DeleteAll { filters: filter_specs });
            c.filters = filters; c
        }
        ChainTerminal::Becomes(target_type) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Becomes { filters: filter_specs, target_type });
            c.filters = filters; c
        }
        ChainTerminal::Destroy(id_node) => {
            let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Destroy);
            c.find_id = Some(id_node); c
        }
        ChainTerminal::DefaultList => {
            if preload_nodes.len() == 1 && preload_nodes[0].children.is_empty() {
                let assoc = preload_nodes[0].assoc.clone();
                let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Includes {
                    assoc, filters: filter_specs, order, has_limit: limit.is_some() || limit_lit.is_some(), has_offset: offset.is_some() || offset_lit.is_some(),
                });
                c.filters = filters; c.limit = limit; c.offset = offset; c
            } else if !preload_nodes.is_empty() {
                let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::Preload {
                    includes: preload_nodes.clone(), filters: filter_specs, order, has_limit: limit.is_some() || limit_lit.is_some(), has_offset: offset.is_some() || offset_lit.is_some(),
                });
                c.filters = filters; c.limit = limit; c.offset = offset; c
            } else if !group_by.is_empty() {
                let (having_op, having_param, having_val) = match having {
                    Some((op, p, v)) => (op, p, Some(v)),
                    None => (FilterOp::Gte, "min".to_string(), None),
                };
                let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::GroupHaving {
                    filters: filter_specs, group_by, having_op, having_param, order, has_limit: limit.is_some() || limit_lit.is_some(),
                });
                c.filters = filters; c.having_val = having_val; c.limit = limit; c
            } else {
                let mut c = ParsedModelChain::new(model_spec.name.clone(), ModelQueryKind::List {
                    filters: filter_specs, joins, distinct, order, has_limit: limit.is_some() || limit_lit.is_some(),
                    has_offset: offset.is_some() || offset_lit.is_some(), reverse_rows, eager_load,
                });
                c.filters = filters; c.limit = limit; c.offset = offset; c
            }
        }
    };
    out.expr_args = expr_args;
    out.limit_lit = limit_lit;
    out.offset_lit = offset_lit;
    out.preload_nodes = preload_nodes;
    out.strict_loading = strict_loading;
    Ok(Some(out))
}