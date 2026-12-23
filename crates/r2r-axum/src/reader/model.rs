use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{
    schema_col_to_scalar, FilterOp, IncludeNode, ModelQueryKind, ModelQuerySpec, ModelSpec,
    OrderClause, SqlIr, WhereFilter,
};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::reader::model_collect::collect_route_model_queries;
pub use crate::reader::model_parse::parse_model_chain;

/// Convert CamelCase/PascalCase to snake_case (matching `r2r-sql` codegen naming).
pub(crate) fn to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 { out.push('_'); }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Convert snake_case to PascalCase (matching `r2r-sql` codegen naming).
pub(crate) fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

/// Deterministic function name for a synthesized Sokuryu model query.
pub fn model_query_fn_name(route_idx: usize, chain_idx: usize, model: &str, op: &str) -> String {
    format!("mq_r{route_idx}_{chain_idx}_{}_{op}", to_snake(model))
}

/// Look up a previously collected `ModelQuerySpec` by exact `(model, kind)` match.
pub fn find_model_query<'a>(
    sql: &'a SqlIr,
    model: &str,
    kind: &ModelQueryKind,
) -> Option<&'a ModelQuerySpec> {
    sql.model_queries.iter().find(|mq| mq.model == model && mq.kind == *kind)
}

/// One parsed `WHERE` filter paired with its optional Ruby AST value expression.
pub struct ParsedFilter<'a> {
    pub filter: WhereFilter,
    pub value_node: Option<ruby_prism::Node<'a>>,
}

/// One parsed column assignment paired with its Ruby AST value expression.
pub struct ParsedColValue<'a> {
    pub column: String,
    pub value_node: ruby_prism::Node<'a>,
}

/// One parsed `insert_from` parameter value paired with its Ruby AST expression.
pub struct ParsedInsertParam<'a> {
    pub param_name: String,
    pub ty: ScalarType,
    pub value_node: ruby_prism::Node<'a>,
}

/// One bound argument of a `where(expr(...))` predicate.
pub struct ParsedExprArg<'a> {
    pub param_name: String,
    pub ty: ScalarType,
    pub value_node: ruby_prism::Node<'a>,
}

/// Fully parsed inline Sokuryu model relation chain inside a route body.
pub struct ParsedModelChain<'a> {
    pub model: String,
    pub kind: ModelQueryKind,
    pub filters: Vec<ParsedFilter<'a>>,
    pub find_id: Option<ruby_prism::Node<'a>>,
    pub limit: Option<ruby_prism::Node<'a>>,
    pub offset: Option<ruby_prism::Node<'a>>,
    pub page: Option<ruby_prism::Node<'a>>,
    pub per_page: Option<ruby_prism::Node<'a>>,
    pub having_val: Option<ruby_prism::Node<'a>>,
    pub upsert_rows: Option<ruby_prism::Node<'a>>,
    pub col_values: Vec<ParsedColValue<'a>>,
    pub insert_params: Vec<ParsedInsertParam<'a>>,
    pub expr_args: Vec<ParsedExprArg<'a>>,
    pub limit_lit: Option<i64>,
    pub offset_lit: Option<i64>,
    pub preload_nodes: Vec<IncludeNode>,
    pub strict_loading: bool,
    pub batch_start: Option<ruby_prism::Node<'a>>,
    pub batch_finish: Option<ruby_prism::Node<'a>>,
    pub batch_size: Option<ruby_prism::Node<'a>>,
}

impl<'a> ParsedModelChain<'a> {
    pub(crate) fn new(model: String, kind: ModelQueryKind) -> Self {
        Self {
            model,
            kind,
            filters: Vec::new(),
            find_id: None,
            limit: None,
            offset: None,
            page: None,
            per_page: None,
            having_val: None,
            upsert_rows: None,
            col_values: Vec::new(),
            insert_params: Vec::new(),
            expr_args: Vec::new(),
            limit_lit: None,
            offset_lit: None,
            preload_nodes: Vec::new(),
            strict_loading: false,
            batch_start: None,
            batch_finish: None,
            batch_size: None,
        }
    }

    /// Short operation slug for deterministic synthesized function names.
    pub fn op_slug(&self) -> &'static str {
        match &self.kind {
            ModelQueryKind::Count { .. } => "count",
            ModelQueryKind::Find { .. } => "find",
            ModelQueryKind::List { .. } => "list",
            ModelQueryKind::Paginate { .. } => "paginate",
            ModelQueryKind::Includes { .. } => "includes",
            ModelQueryKind::Preload { .. } => "preload",
            ModelQueryKind::FindBatch { .. } => "find_batch",
            ModelQueryKind::GroupHaving { .. } => "group",
            ModelQueryKind::UpsertAll { .. } => "upsert",
            ModelQueryKind::Exists { .. } => "exists",
            ModelQueryKind::First { .. } => "first",
            ModelQueryKind::Pick { .. } => "pick",
            ModelQueryKind::Pluck { .. } => "pluck",
            ModelQueryKind::Aggregate { .. } => "agg",
            ModelQueryKind::Insert { .. } => "insert",
            ModelQueryKind::InsertFrom { .. } => "insert_from",
            ModelQueryKind::UpdateAll { .. } => "update_all",
            ModelQueryKind::Becomes { .. } => "becomes",
            ModelQueryKind::DeleteAll { .. } => "delete_all",
            ModelQueryKind::Destroy => "destroy",
        }
    }

    /// Return true for mutating model query kinds.
    pub fn is_write(&self) -> bool {
        matches!(
            self.kind,
            ModelQueryKind::UpsertAll { .. }
                | ModelQueryKind::Insert { .. }
                | ModelQueryKind::InsertFrom { .. }
                | ModelQueryKind::UpdateAll { .. }
                | ModelQueryKind::DeleteAll { .. }
                | ModelQueryKind::Becomes { .. }
                | ModelQueryKind::Destroy
        )
    }
}

pub(crate) fn split_args<'a>(
    call: &ruby_prism::CallNode<'a>,
) -> Result<(Vec<ruby_prism::Node<'a>>, Vec<(String, ruby_prism::Node<'a>)>), String> {
    let (mut pos, mut kw) = (Vec::new(), Vec::new());
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kh) = arg.as_keyword_hash_node() {
                for elem in kh.elements().iter() {
                    let assoc = elem.as_assoc_node().ok_or("expected keyword argument pair")?;
                    let k = prism_util::as_symbol_or_string(&assoc.key())
                        .ok_or("keyword argument key must be a symbol or string")?;
                    kw.push((k, assoc.value()));
                }
            } else {
                pos.push(arg);
            }
        }
    }
    Ok((pos, kw))
}

pub(crate) fn hash_pairs<'a>(node: &ruby_prism::HashNode<'a>) -> Result<Vec<(String, ruby_prism::Node<'a>)>, String> {
    let mut pairs = Vec::new();
    for elem in node.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or("expected hash key/value pair")?;
        let k = prism_util::as_symbol_or_string(&assoc.key()).ok_or("hash keys must be symbols or strings")?;
        pairs.push((k, assoc.value()));
    }
    Ok(pairs)
}

pub(crate) fn parse_col_list(node: &ruby_prism::Node<'_>, label: &str) -> Result<Vec<String>, String> {
    let arr = node.as_array_node().ok_or_else(|| format!("`{label}` must be an array of column symbols"))?;
    arr.elements().iter().map(|elem| {
        prism_util::as_symbol_or_string(&elem)
            .ok_or_else(|| format!("`{label}` entries must be symbols or strings"))
    }).collect()
}

pub(crate) fn parse_op_str(op: &str) -> Option<FilterOp> {
    match op.trim() {
        "=" => Some(FilterOp::Eq), "!=" | "<>" => Some(FilterOp::Ne),
        "<" => Some(FilterOp::Lt), "<=" => Some(FilterOp::Lte),
        ">" => Some(FilterOp::Gt), ">=" => Some(FilterOp::Gte),
        _ => None,
    }
}

pub(crate) fn resolve_kw_col_op(key: &str, cols: &BTreeMap<String, ScalarType>) -> Option<(String, FilterOp, ScalarType)> {
    if let Some(&ty) = cols.get(key) {
        return Some((key.to_string(), FilterOp::Eq, ty));
    }
    for (sfx, op) in [
        ("_gte", FilterOp::Gte), ("_lte", FilterOp::Lte), ("_gt", FilterOp::Gt),
        ("_lt", FilterOp::Lt), ("_ne", FilterOp::Ne), ("_eq", FilterOp::Eq),
    ] {
        if let Some(base) = key.strip_suffix(sfx) {
            if let Some(&ty) = cols.get(base) {
                return Some((base.to_string(), op, ty));
            }
        }
    }
    None
}

pub(crate) fn unique_param(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) { return base.to_string(); }
    for i in 2usize.. {
        let cand = format!("{base}_{i}");
        if used.insert(cand.clone()) { return cand; }
    }
    unreachable!()
}

pub(crate) fn split_sql_and(clause: &str) -> Vec<&str> {
    let (bytes, mut parts, mut start, mut i) = (clause.as_bytes(), Vec::new(), 0, 0);
    while i + 5 <= bytes.len() {
        if bytes[i].is_ascii_whitespace() && bytes[i + 1..i + 4].eq_ignore_ascii_case(b"and")
            && bytes[i + 4].is_ascii_whitespace() {
            parts.push(clause[start..i].trim());
            i += 5; start = i; continue;
        }
        i += 1;
    }
    let tail = clause[start..].trim();
    if !tail.is_empty() { parts.push(tail); }
    parts
}

pub(crate) fn parse_where_predicate(pred: &str) -> Option<(&str, FilterOp, &str)> {
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some((lhs, rhs)) = pred.split_once(op) {
            let col = lhs.trim();
            let param = rhs.trim().strip_prefix(':')?;
            if !col.is_empty() && !param.is_empty() { return Some((col, parse_op_str(op)?, param)); }
        }
    }
    None
}

pub(crate) fn parse_having_clause(clause: &str) -> Option<(FilterOp, String)> {
    let t = clause.trim();
    let rest = if t.len() >= 8 && t[..8].eq_ignore_ascii_case("count(*)") { t[8..].trim() } else { t };
    for op in [">=", "<=", "!=", "<>", "=", ">", "<"] {
        if let Some(after) = rest.strip_prefix(op) {
            let p = after.trim().strip_prefix(':')?;
            if !p.is_empty() { return Some((parse_op_str(op)?, p.to_string())); }
        }
    }
    None
}

pub(crate) fn kw_remove<'a>(kw: &mut Vec<(String, ruby_prism::Node<'a>)>, key: &str) -> Option<ruby_prism::Node<'a>> {
    let pos = kw.iter().position(|(k, _)| k == key)?;
    Some(kw.remove(pos).1)
}

pub(crate) fn table_col_map(table_name: &str, sql: &SqlIr) -> Option<BTreeMap<String, ScalarType>> {
    let schema = sql.schema.as_ref()?;
    if let Some(tbl) = schema.tables.iter().find(|t| t.name == table_name) {
        return Some(tbl.columns.iter().map(|c| (c.name.clone(), schema_col_to_scalar(c.col_type))).collect());
    }
    if let Some(vt) = schema.virtual_tables.iter().find(|v| v.name == table_name) {
        let mut cols = BTreeMap::new();
        cols.insert("rowid".to_string(), ScalarType::I64);
        for arg in &vt.args {
            let t = arg.trim();
            if !t.is_empty() && !t.contains('=') {
                cols.insert(t.to_string(), ScalarType::String);
            }
        }
        return Some(cols);
    }
    None
}

pub(crate) fn resolve_assoc_table_cols(
    model_spec: &ModelSpec,
    key: &str,
    sql: &SqlIr,
) -> Result<(String, BTreeMap<String, ScalarType>), String> {
    if key == model_spec.table {
        let cols = table_col_map(&model_spec.table, sql)
            .ok_or_else(|| format!("unknown table `{key}`"))?;
        return Ok((model_spec.table.clone(), cols));
    }
    for a in &model_spec.associations {
        let target_tbl = if let Some(ref t) = a.table_override {
            t.clone()
        } else if let Some(tm) = sql.models.iter().find(|m| m.name == a.target_model) {
            tm.table.clone()
        } else {
            continue;
        };
        if a.name == key || target_tbl == key {
            let cols = table_col_map(&target_tbl, sql)
                .ok_or_else(|| format!("unknown table `{target_tbl}` for association `{key}`"))?;
            return Ok((target_tbl, cols));
        }
    }
    Err(format!("unknown joined association or table `{key}` on model `{}`", model_spec.name))
}

pub(crate) fn push_kv_filter<'a>(
    model_spec: &ModelSpec,
    sql: &SqlIr,
    k: &str,
    vnode: ruby_prism::Node<'a>,
    cols: &BTreeMap<String, ScalarType>,
    table_alias: Option<&str>,
    negated: bool,
    used: &mut BTreeSet<String>,
    filters: &mut Vec<ParsedFilter<'a>>,
) -> Result<(), String> {
    let mname = model_spec.name.as_str();
    if table_alias.is_none() {
        if let Some(nested) = vnode.as_hash_node() {
            let (resolved_tbl, jcols) = resolve_assoc_table_cols(model_spec, k, sql)?;
            for (nk, nv) in hash_pairs(&nested)? {
                push_kv_filter(model_spec, sql, &nk, nv, &jcols, Some(&resolved_tbl), negated, used, filters)?;
            }
            return Ok(());
        }
    }
    if vnode.as_nil_node().is_some() {
        let &ty = cols.get(k).ok_or_else(|| format!("unknown column `{k}` in `{mname}.where`"))?;
        let op = if negated { FilterOp::IsNotNull } else { FilterOp::IsNull };
        filters.push(ParsedFilter {
            filter: WhereFilter {
                column: k.to_string(),
                op,
                param_name: String::new(),
                ty,
                table_alias: table_alias.map(str::to_string),
                negated: false,
            },
            value_node: None,
        });
        return Ok(());
    }
    let (col, op, ty) = resolve_kw_col_op(k, cols)
        .ok_or_else(|| format!("unknown column `{k}` in `{mname}.where`"))?;
    let base_p = match table_alias {
        Some(t) => format!("{t}_{k}"),
        None => k.to_string(),
    };
    let param_name = unique_param(&base_p, used);
    filters.push(ParsedFilter {
        filter: WhereFilter {
            column: col,
            op,
            param_name,
            ty,
            table_alias: table_alias.map(str::to_string),
            negated,
        },
        value_node: Some(vnode),
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_where_link<'a>(
    model_spec: &ModelSpec,
    sql: &SqlIr,
    pos: Vec<ruby_prism::Node<'a>>,
    mut kw: Vec<(String, ruby_prism::Node<'a>)>,
    cols: &BTreeMap<String, ScalarType>,
    negated: bool,
    used: &mut BTreeSet<String>,
    filters: &mut Vec<ParsedFilter<'a>>,
    expr_args: &mut Vec<ParsedExprArg<'a>>,
) -> Result<(), String> {
    let mname = model_spec.name.as_str();
    if crate::reader::model_ext::parse_where_expr(sql, model_spec, &pos, negated, filters, expr_args)? {
        return Ok(());
    }
    if pos.len() == 1 {
        if let Some(clause) = prism_util::as_string(&pos[0]) {
            for pred in split_sql_and(&clause) {
                let (col, op, pname) = parse_where_predicate(pred)
                    .ok_or_else(|| format!("invalid `where` predicate `{pred}` on `{mname}`"))?;
                let &ty = cols.get(col).ok_or_else(|| format!("unknown column `{col}` on model `{mname}`"))?;
                let vnode = kw_remove(&mut kw, pname)
                    .ok_or_else(|| format!("missing `{pname}:` in `{mname}.where`"))?;
                let param_name = unique_param(pname, used);
                filters.push(ParsedFilter {
                    filter: WhereFilter { column: col.to_string(), op, param_name, ty, table_alias: None, negated },
                    value_node: Some(vnode),
                });
            }
            return Ok(());
        }
        if let Some(hash) = pos[0].as_hash_node() {
            for (k, v) in hash_pairs(&hash)? {
                push_kv_filter(model_spec, sql, &k, v, cols, None, negated, used, filters)?;
            }
            return Ok(());
        }
        return Err(format!("`{mname}.where` expects keyword filters or a SQL predicate string"));
    }
    if pos.is_empty() && !kw.is_empty() {
        for (k, vnode) in kw {
            push_kv_filter(model_spec, sql, &k, vnode, cols, None, negated, used, filters)?;
        }
        return Ok(());
    }
    Err(format!("`{mname}.where` requires at least one filter"))
}

pub(crate) fn parse_order_link(
    mname: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &[(String, ruby_prism::Node<'_>)],
    cols: &BTreeMap<String, ScalarType>,
    order: &mut Vec<OrderClause>,
) -> Result<(), String> {
    let parse_dir = |d: &str| -> Result<bool, String> {
        match d.to_ascii_lowercase().as_str() {
            "asc" => Ok(false), "desc" => Ok(true),
            other => Err(format!("invalid sort direction `{other}` in `{mname}.order`")),
        }
    };
    if pos.len() == 2 && kw.is_empty() {
        if let (Some(c), Some(d)) = (prism_util::as_symbol_or_string(&pos[0]), prism_util::as_symbol_or_string(&pos[1])) {
            if cols.contains_key(&c) && !cols.contains_key(&d) && matches!(d.to_ascii_lowercase().as_str(), "asc" | "desc") {
                order.push(OrderClause { column: c, desc: parse_dir(&d)? });
                return Ok(());
            }
        }
    }
    for p in pos {
        let raw = prism_util::as_symbol_or_string(p).ok_or_else(|| format!("`{mname}.order` expects column symbols"))?;
        let mut parts = raw.split_whitespace();
        let col = parts.next().unwrap_or("");
        if !cols.contains_key(col) { return Err(format!("unknown column `{col}` in `{mname}.order`")); }
        order.push(OrderClause { column: col.to_string(), desc: parse_dir(parts.next().unwrap_or("asc"))? });
    }
    for (col, dir_node) in kw {
        if !cols.contains_key(col.as_str()) { return Err(format!("unknown column `{col}` in `{mname}.order`")); }
        let dir = prism_util::as_symbol_or_string(dir_node)
            .ok_or_else(|| format!("`{mname}.order` direction for `{col}` must be :asc or :desc"))?;
        order.push(OrderClause { column: col.clone(), desc: parse_dir(&dir)? });
    }
    Ok(())
}

pub(crate) fn parse_on_duplicate_skip(kw: &mut Vec<(String, ruby_prism::Node<'_>)>, label: &str) -> Result<bool, String> {
    match kw_remove(kw, "on_duplicate") {
        None => Ok(false),
        Some(n) => match prism_util::as_symbol_or_string(&n).as_deref() {
            Some("skip") => Ok(true),
            _ => Err(format!("`{label}` `on_duplicate:` must be `:skip`")),
        },
    }
}

