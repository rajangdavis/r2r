//! Model `includes` and recursive `preload` struct/query emitters across SQLite, MySQL, and PostgreSQL.

use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_mysql::{emit_mysql_decode_rows, emit_mysql_plan_bind};
use crate::emit_model_postgres::emit_pg_plan_bind;
use crate::emit_model_sql::{append_order, append_where_dialect, dedup_filter_args, make_synth, make_synth_dialects, ModelParamSpec, ModelQueryPlan, SynthesizedSql};
use crate::emit_model_encrypts::{attach_filter_encrypts, emit_sqlite_plan_bind};
use crate::emit_model_sqlite_ext::emit_sqlite_read_wrapper;
use crate::ir::{RecordFieldSpec, SqlIr};
use crate::model::{model_primary_key, model_table, table_to_record_fields, AssocKind, ModelQueryKind, ModelQuerySpec, ModelSpec, OrderClause, WhereFilter};
use crate::model_ext::rust_field_ident;
use r2r_core::types::ScalarType;
use r2r_record::IncludeNode;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Resolved node in a recursive `preload` association tree.
#[derive(Debug, Clone)]
pub(crate) struct PreloadNodePlan {
    pub assoc_name: String,
    pub kind: AssocKind,
    pub foreign_key: String,
    pub parent_fk_optional: bool,
    pub child_fk_optional: bool,
    pub key_ty: ScalarType,
    pub parent_pk: String,
    pub target_model: String,
    pub target_table: String,
    pub target_pk: String,
    pub target_fields: Vec<RecordFieldSpec>,
    pub row_struct_name: String,
    pub children: Vec<PreloadNodePlan>,
}

/// Resolve an `IncludeNode` tree against `SqlIr` models and schema tables.
pub(crate) fn resolve_preload_tree(ir: &SqlIr, parent_model: &ModelSpec, struct_prefix: &str, nodes: &[IncludeNode]) -> Vec<PreloadNodePlan> {
    let Some(pt) = model_table(parent_model, ir.schema.as_ref()) else { return Vec::new(); };
    let parent_fields = table_to_record_fields(pt);
    let (parent_pk, parent_pk_ty) = model_primary_key(pt);
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let Some(a) = parent_model.find_assoc(&node.assoc) else { continue; };
        let Some(tm) = ir.models.iter().find(|m| m.name == a.target_model) else { continue; };
        let Some(tt) = model_table(tm, ir.schema.as_ref()) else { continue; };
        let target_fields = table_to_record_fields(tt);
        let (target_pk, target_pk_ty) = model_primary_key(tt);
        let parent_fk = parent_fields.iter().find(|f| f.name == a.foreign_key);
        let child_fk = target_fields.iter().find(|f| f.name == a.foreign_key);
        let (parent_fk_optional, child_fk_optional, key_ty) = match a.kind {
            AssocKind::BelongsTo => (parent_fk.is_some_and(|f| f.optional), false, parent_fk.map(|f| f.ty).unwrap_or(target_pk_ty)),
            AssocKind::HasMany | AssocKind::HasOne => (false, child_fk.is_some_and(|f| f.optional), parent_pk_ty),
        };
        let row_struct_name = if node.children.is_empty() { tm.rust_name() } else { format!("{struct_prefix}{}", to_pascal(&node.assoc)) };
        let children = resolve_preload_tree(ir, tm, &row_struct_name, &node.children);
        out.push(PreloadNodePlan {
            assoc_name: a.name.clone(), kind: a.kind, foreign_key: a.foreign_key.clone(),
            parent_fk_optional, child_fk_optional, key_ty, parent_pk: parent_pk.to_string(),
            target_model: tm.rust_name(), target_table: tt.name.clone(), target_pk: target_pk.to_string(),
            target_fields, row_struct_name, children,
        });
    }
    out
}

fn tree_has_f64(fields: &[RecordFieldSpec], nodes: &[PreloadNodePlan]) -> bool {
    fields.iter().any(|f| f.ty == ScalarType::F64) || nodes.iter().any(|n| tree_has_f64(&n.target_fields, &n.children))
}

fn preload_field_rust_type(node: &PreloadNodePlan) -> String {
    match node.kind {
        AssocKind::HasMany => format!("Vec<{}>", node.row_struct_name),
        AssocKind::HasOne => format!("Option<{}>", node.row_struct_name),
        AssocKind::BelongsTo if node.parent_fk_optional => format!("Option<{}>", node.row_struct_name),
        AssocKind::BelongsTo => node.row_struct_name.clone(),
    }
}

fn emit_preload_struct_one(
    name: &str,
    model: Option<&ModelSpec>,
    fields: &[RecordFieldSpec],
    nodes: &[PreloadNodePlan],
    model_map: &BTreeMap<&str, &ModelSpec>,
    out: &mut String,
) {
    for n in nodes {
        if !n.children.is_empty() {
            let child_model = model_map.get(n.target_model.as_str()).copied();
            emit_preload_struct_one(&n.row_struct_name, child_model, &n.target_fields, &n.children, model_map, out);
        }
    }
    let redact = fields.iter().any(|f| crate::emit_model::field_is_redacted(model, &f.name));
    let derive = match (redact, tree_has_f64(fields, nodes)) {
        (false, true) => "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
        (false, false) => "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
        (true, true) => "#[derive(Clone, PartialEq, Serialize, Deserialize)]",
        (true, false) => "#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]",
    };
    let _ = writeln!(out, "#[allow(dead_code)]\n{derive}\npub struct {name} {{");
    for f in fields { let _ = writeln!(out, "    pub {}: {},", rust_field_ident(&f.name), f.rust_type()); }
    for n in nodes { let _ = writeln!(out, "    pub {}: {},", rust_field_ident(&n.assoc_name), preload_field_rust_type(n)); }
    let _ = writeln!(out, "}}\n");
    if redact {
        let _ = writeln!(out, "impl std::fmt::Debug for {name} {{");
        let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
        let _ = writeln!(out, "        f.debug_struct(\"{name}\")");
        for f in fields {
            let ident = rust_field_ident(&f.name);
            if crate::emit_model::field_is_redacted(model, &f.name) {
                let _ = writeln!(out, "            .field(\"{}\", &\"[REDACTED]\")", f.name);
            } else {
                let _ = writeln!(out, "            .field(\"{}\", &self.{ident})", f.name);
            }
        }
        for n in nodes {
            let ident = rust_field_ident(&n.assoc_name);
            let _ = writeln!(out, "            .field(\"{}\", &self.{ident})", n.assoc_name);
        }
        let _ = writeln!(out, "            .finish()\n    }}\n}}\n");
    }
}

/// Emit `<FnPascal>Row` and recursive nested structs for every `ModelQueryKind::Preload`.
pub fn emit_preload_structs(ir: &SqlIr, out: &mut String) {
    let model_map: BTreeMap<&str, &ModelSpec> = ir.models.iter().map(|m| (m.name.as_str(), m)).collect();
    for mq in &ir.model_queries {
        let ModelQueryKind::Preload { includes, .. } = &mq.kind else { continue; };
        let Some(model) = model_map.get(mq.model.as_str()).copied() else { continue; };
        let Some(tbl) = model_table(model, ir.schema.as_ref()) else { continue; };
        let prefix = to_pascal(&mq.fn_name);
        let tree = resolve_preload_tree(ir, model, &prefix, includes);
        emit_preload_struct_one(&format!("{prefix}Row"), Some(model), &table_to_record_fields(tbl), &tree, &model_map, out);
    }
}

fn collect_preload_probe_sqls(upper: &str, fn_name: &str, nodes: &[PreloadNodePlan], seq: &mut usize, out: &mut Vec<SynthesizedSql>) {
    for n in nodes {
        let idx = *seq; *seq += 1;
        let cols: Vec<String> = n.target_fields.iter().map(|f| f.name.clone()).collect();
        let wcol = match n.kind { AssocKind::HasMany | AssocKind::HasOne => n.foreign_key.as_str(), AssocKind::BelongsTo => n.target_pk.as_str() };
        let probe_sql = format!("SELECT {} FROM {} WHERE {wcol} IN (:fk_0)", cols.join(", "), n.target_table);
        out.push(make_synth(&format!("SQL_{upper}_PRELOAD_{idx}"), &format!("{fn_name}_preload_{idx}"), false, probe_sql, format!("Vec<{}>", n.target_model), cols));
        collect_preload_probe_sqls(upper, fn_name, &n.children, seq, out);
    }
}

/// Synthesize a `ModelQueryPlan` for `ModelQueryKind::Preload`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn synthesize_preload_plan(
    mq: &ModelQuerySpec, model: &ModelSpec, pk_col: &str, fields: Vec<RecordFieldSpec>,
    upper: &str, params_name: &str, includes: &[IncludeNode], filters: &[WhereFilter],
    order: &[OrderClause], has_limit: bool, has_offset: bool, ir: &SqlIr,
) -> ModelQueryPlan {
    let fn_pascal = to_pascal(&mq.fn_name);
    let tree = resolve_preload_tree(ir, model, &fn_pascal, includes);
    let parent_cols: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
    let parent_cols_str = parent_cols.join(", ");
    let empty_alias = BTreeMap::new();
    let primary_sql = make_synth_dialects(&format!("SQL_{upper}"), &mq.fn_name, false, |d| {
        let mut sql = format!("SELECT {parent_cols_str} FROM {}", model.table);
        append_where_dialect(&mut sql, None, filters, &empty_alias, d);
        append_order(&mut sql, None, order);
        if has_limit { sql.push_str(" LIMIT :limit"); }
        if has_offset { sql.push_str(" OFFSET :offset"); }
        sql
    }, format!("Vec<{fn_pascal}Row>"), parent_cols);
    let (mut extra_sqls, mut seq) = (Vec::new(), 0usize);
    collect_preload_probe_sqls(upper, &mq.fn_name, &tree, &mut seq, &mut extra_sqls);
    let mut args = dedup_filter_args(filters, has_limit, has_offset, None);
    attach_filter_encrypts(model, filters, &mut args);
    ModelQueryPlan {
        spec: mq.clone(), model_table: model.table.clone(), model_encrypts: model.encrypts.clone(), model_digests: model.digests.clone(), eager_encrypts: Vec::new(), pk_col: pk_col.to_string(), fields, eager_assoc: None, includes_assoc: None,
        preload_nodes: tree, group_row_struct: None, params_struct: (!args.is_empty()).then_some((params_name.to_string(), args)),
        primary_sql, secondary_sql: None, extra_sqls, destroy_steps: Vec::new(), scalar_field: None, aggregate_ty: None,
    }
}

struct FlatNode<'a> { idx: usize, parent_vec: String, node: &'a PreloadNodePlan, child_indices: Vec<usize> }

fn flatten_tree<'a>(nodes: &'a [PreloadNodePlan], parent_vec: &str, out: &mut Vec<FlatNode<'a>>) -> Vec<usize> {
    let mut mine = Vec::with_capacity(nodes.len());
    for n in nodes {
        let idx = out.len();
        mine.push(idx);
        out.push(FlatNode { idx, parent_vec: parent_vec.to_string(), node: n, child_indices: Vec::new() });
        let c_idxs = flatten_tree(&n.children, &format!("rows_{idx}"), out);
        out[idx].child_indices = c_idxs;
    }
    mine
}

fn emit_collect_ids(fn_node: &FlatNode<'_>, out: &mut String) {
    let (i, pvec, n) = (fn_node.idx, &fn_node.parent_vec, fn_node.node);
    let _ = writeln!(out, "    let mut ids_{i} = Vec::new();");
    match n.kind {
        AssocKind::BelongsTo if n.parent_fk_optional => {
            let fk_rf = rust_field_ident(&n.foreign_key);
            let _ = writeln!(out, "    for r in &{pvec} {{ if let Some(ref k) = r.{fk_rf} {{ if !ids_{i}.contains(k) {{ ids_{i}.push(k.clone()); }} }} }}");
        }
        AssocKind::BelongsTo => {
            let fk_rf = rust_field_ident(&n.foreign_key);
            let _ = writeln!(out, "    for r in &{pvec} {{ let k = r.{fk_rf}.clone(); if !ids_{i}.contains(&k) {{ ids_{i}.push(k); }} }}");
        }
        AssocKind::HasMany | AssocKind::HasOne => {
            let pk_rf = rust_field_ident(&n.parent_pk);
            let _ = writeln!(out, "    for r in &{pvec} {{ let k = r.{pk_rf}.clone(); if !ids_{i}.contains(&k) {{ ids_{i}.push(k); }} }}");
        }
    }
}

fn emit_child_lookup(child: &FlatNode<'_>, src: &str, out: &mut String, ind: &str) {
    let (ci, cn) = (child.idx, child.node);
    match cn.kind {
        AssocKind::HasMany => { let _ = writeln!(out, "{ind}let __c_{ci} = map_{ci}.remove(&{src}.{}).unwrap_or_default();", rust_field_ident(&cn.parent_pk)); }
        AssocKind::HasOne => { let _ = writeln!(out, "{ind}let __c_{ci} = map_{ci}.remove(&{src}.{});", rust_field_ident(&cn.parent_pk)); }
        AssocKind::BelongsTo if cn.parent_fk_optional => { let _ = writeln!(out, "{ind}let __c_{ci} = {src}.{}.as_ref().and_then(|k| map_{ci}.get(k).cloned());", rust_field_ident(&cn.foreign_key)); }
        AssocKind::BelongsTo => {
            let fk_rf = rust_field_ident(&cn.foreign_key);
            let _ = writeln!(out, "{ind}let __c_{ci} = map_{ci}.get(&{src}.{fk_rf}).cloned().ok_or_else(|| format!(\"missing `{}` for fk={{:?}}\", {src}.{fk_rf}))?;", cn.assoc_name);
        }
    }
}

fn emit_preload_assembly(p: &ModelQueryPlan, flat: &[FlatNode<'_>], top: &[usize], ret_item: &str, out: &mut String) {
    for idx in (0..flat.len()).rev() {
        let fn_node = &flat[idx];
        let n = fn_node.node;
        let ty = &n.row_struct_name;
        match n.kind {
            AssocKind::HasMany => { let _ = writeln!(out, "    let mut map_{idx}: std::collections::HashMap<_, Vec<{ty}>> = std::collections::HashMap::new();"); }
            AssocKind::HasOne | AssocKind::BelongsTo => { let _ = writeln!(out, "    let mut map_{idx}: std::collections::HashMap<_, {ty}> = std::collections::HashMap::new();"); }
        }
        let _ = writeln!(out, "    for r in rows_{idx} {{");
        match n.kind {
            AssocKind::HasMany | AssocKind::HasOne if n.child_fk_optional => { let _ = writeln!(out, "        let Some(__k) = r.{}.clone() else {{ continue; }};", rust_field_ident(&n.foreign_key)); }
            AssocKind::HasMany | AssocKind::HasOne => { let _ = writeln!(out, "        let __k = r.{}.clone();", rust_field_ident(&n.foreign_key)); }
            AssocKind::BelongsTo => { let _ = writeln!(out, "        let __k = r.{}.clone();", rust_field_ident(&n.target_pk)); }
        }
        if fn_node.child_indices.is_empty() {
            let _ = writeln!(out, "        let __item = r;");
        } else {
            for &ci in &fn_node.child_indices { emit_child_lookup(&flat[ci], "r", out, "        "); }
            let _ = writeln!(out, "        let __item = {ty} {{");
            for f in &n.target_fields { let rf = rust_field_ident(&f.name); let _ = writeln!(out, "            {rf}: r.{rf},"); }
            for &ci in &fn_node.child_indices { let rf = rust_field_ident(&flat[ci].node.assoc_name); let _ = writeln!(out, "            {rf}: __c_{ci},"); }
            let _ = writeln!(out, "        }};");
        }
        match n.kind {
            AssocKind::HasMany => { let _ = writeln!(out, "        map_{idx}.entry(__k).or_default().push(__item);\n    }}"); }
            AssocKind::HasOne => { let _ = writeln!(out, "        map_{idx}.entry(__k).or_insert(__item);\n    }}"); }
            AssocKind::BelongsTo => { let _ = writeln!(out, "        map_{idx}.insert(__k, __item);\n    }}"); }
        }
    }
    let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());\n    for p in parents {{");
    for &ti in top { emit_child_lookup(&flat[ti], "p", out, "        "); }
    let _ = writeln!(out, "        out.push({ret_item} {{");
    for f in &p.fields { let rf = rust_field_ident(&f.name); let _ = writeln!(out, "            {rf}: p.{rf},"); }
    for &ti in top { let rf = rust_field_ident(&flat[ti].node.assoc_name); let _ = writeln!(out, "            {rf}: __c_{ti},"); }
    let _ = writeln!(out, "        }});\n    }}\n    Ok(out)");
}

#[derive(Clone, Copy)]
enum Adapter { Sqlite, Mysql, Pg }

#[allow(clippy::too_many_arguments)]
fn emit_preload_for(adapter: Adapter, p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    let fn_name = &p.spec.fn_name;
    let ret_item = format!("{}Row", to_pascal(fn_name));
    let (mut flat, p_snake) = (Vec::new(), to_snake(&p.spec.model));
    let top = flatten_tree(&p.preload_nodes, "parents", &mut flat);
    match adapter {
        Adapter::Sqlite => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{ret_item}>, String> {{\n    let parents: Vec<{}> = {{\n        let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;\n        let __p_idx = ModelIdx{}::from_stmt(&stmt).map_err(|e| format!(\"query `{fn_name}` cols: {{e}}\"))?;", p.spec.model, p.spec.model);
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "        ", out);
            let _ = writeln!(out, "        let rows = stmt.query_map(bound, |r| decode_model_{p_snake}_idx(r, &__p_idx)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;\n        let mut ps = Vec::new();\n        for item in rows {{ ps.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}\n        ps\n    }};");
        }
        Adapter::Mysql => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
            emit_mysql_plan_bind(prim_c, args, &p.primary_sql.mysql_order, &[], out);
            let _ = writeln!(out, "    let prows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            emit_mysql_decode_rows("prows", &format!("ModelIdx{}", p.spec.model), &format!("decode_model_{p_snake}_idx"), fn_name, "parents", out);
        }
        Adapter::Pg => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}_on_tx(conn: &mut ::sqlx::postgres::PgConnection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let prows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    let parents = prows.iter().map(decode_model_{p_snake}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
        }
    }
    let _ = writeln!(out, "    if parents.is_empty() {{ return Ok(Vec::new()); }}");
    for fn_node in &flat {
        let (i, n) = (fn_node.idx, fn_node.node);
        let cols: Vec<&str> = n.target_fields.iter().map(|f| f.name.as_str()).collect();
        let wcol = match n.kind { AssocKind::HasMany | AssocKind::HasOne => n.foreign_key.as_str(), AssocKind::BelongsTo => n.target_pk.as_str() };
        let sql_prefix = rust_str_lit(&format!("SELECT {} FROM {} WHERE {wcol} IN (", cols.join(", "), n.target_table));
        let t_snake = to_snake(&n.target_model);
        emit_collect_ids(fn_node, out);
        let _ = writeln!(out, "    let rows_{i}: Vec<{}> = if ids_{i}.is_empty() {{ Vec::new() }} else {{", n.target_model);
        let _ = writeln!(out, "        let mut in_sql = String::from({sql_prefix});");
        match adapter {
            Adapter::Sqlite => {
                let _ = writeln!(out, "        for k in 0..ids_{i}.len() {{ if k > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); in_sql.push_str(&(k + 1).to_string()); }}\n        in_sql.push(')');");
                let _ = writeln!(out, "        let id_params: Vec<&dyn ::rusqlite::ToSql> = ids_{i}.iter().map(|id| id as &dyn ::rusqlite::ToSql).collect();");
                let _ = writeln!(out, "        let mut cstmt = conn.prepare(&in_sql).map_err(|e| format!(\"prepare `{fn_name}` preload: {{e}}\"))?;\n        let __c_idx = ModelIdx{}::from_stmt(&cstmt).map_err(|e| format!(\"query `{fn_name}` preload cols: {{e}}\"))?;", n.target_model);
                let _ = writeln!(out, "        let crows = cstmt.query_map(id_params.as_slice(), |r| decode_model_{t_snake}_idx(r, &__c_idx)).map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;\n        let mut cs = Vec::new();\n        for item in crows {{ cs.push(item.map_err(|e| format!(\"query `{fn_name}` preload row: {{e}}\"))?); }}\n        cs");
            }
            Adapter::Mysql => {
                let bind = if n.key_ty == ScalarType::String { "id.as_str()" } else { "*id" };
                let _ = writeln!(out, "        for k in 0..ids_{i}.len() {{ if k > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); }}\n        in_sql.push(')');\n        let mut cq = ::sqlx::query(::sqlx::AssertSqlSafe(in_sql));\n        for id in &ids_{i} {{ cq = cq.bind({bind}); }}\n        let crows = cq.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;");
                emit_mysql_decode_rows("crows", &format!("ModelIdx{}", n.target_model), &format!("decode_model_{t_snake}_idx"), fn_name, "cs", out);
                let _ = writeln!(out, "        cs");
            }
            Adapter::Pg => {
                let bind = if n.key_ty == ScalarType::String { "id.as_str()" } else { "*id" };
                let _ = writeln!(out, "        for k in 0..ids_{i}.len() {{ if k > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('$'); in_sql.push_str(&(k + 1).to_string()); }}\n        in_sql.push(')');\n        let mut cq = ::sqlx::query(::sqlx::AssertSqlSafe(in_sql));\n        for id in &ids_{i} {{ cq = cq.bind({bind}); }}\n        let crows = cq.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;\n        crows.iter().map(decode_model_{t_snake}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` preload decode: {{e}}\"))?");
            }
        }
        let _ = writeln!(out, "    }};");
    }
    emit_preload_assembly(p, &flat, &top, &ret_item, out);
    let _ = writeln!(out, "}}\n");
    emit_async_acquire_wrapper(adapter, fn_name, params_sig, params_arg, &format!("Vec<{ret_item}>"), has_read_replica, enable_otel, out);
}

#[allow(clippy::too_many_arguments)]
fn emit_async_acquire_wrapper(adapter: Adapter, fn_name: &str, params_sig: &str, params_arg: &str, ret_ty: &str, has_read_replica: bool, enable_otel: bool, out: &mut String) {
    match adapter {
        Adapter::Sqlite => emit_sqlite_read_wrapper(fn_name, params_sig, params_arg, ret_ty, has_read_replica, enable_otel, out),
        Adapter::Mysql | Adapter::Pg => {
            let db_sys = if matches!(adapter, Adapter::Mysql) { "mysql" } else { "postgresql" };
            let role_expr = if has_read_replica { "current_db_role_or(DbRole::Reading)" } else { "current_db_role()" };
            let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{");
            emit_otel_async_open(out, ret_ty, enable_otel);
            let _ = writeln!(out, "    let mut conn = handle.pool_for({role_expr}).acquire().await.map_err(|e| format!(\"acquire `{fn_name}`: {{e}}\"))?;\n    {fn_name}_on_tx(&mut *conn{params_arg}).await");
            emit_otel_async_close(out, db_sys, fn_name, enable_otel);
            let _ = writeln!(out, "}}\n");
        }
    }
}

/// Emit SQLite `preload` functions (`<fn>_on_conn` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_sqlite_preload_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_preload_for(Adapter::Sqlite, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}

/// Emit MySQL `preload` functions (`<fn>_on_tx` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_mysql_preload_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_preload_for(Adapter::Mysql, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}

/// Emit PostgreSQL `preload` functions (`<fn>_on_tx` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_pg_preload_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_preload_for(Adapter::Pg, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}

#[allow(clippy::too_many_arguments)]
fn emit_includes_for(adapter: Adapter, p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    let Some((kind, ref aname, ref tmodel, ref ttable, ref fk, ref tfields)) = p.includes_assoc else { return; };
    let (fn_name, p_snake, t_snake) = (&p.spec.fn_name, to_snake(&p.spec.model), to_snake(tmodel));
    let ret_item = format!("{}With{}", p.spec.model, to_pascal(aname));
    let child_cols: Vec<&str> = tfields.iter().map(|f| f.name.as_str()).collect();
    match adapter {
        Adapter::Sqlite => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub fn {fn_name}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<Vec<{ret_item}>, String> {{\n    let parents: Vec<{}> = {{\n        let mut stmt = conn.prepare_cached({prim_c}).map_err(|e| format!(\"prepare `{fn_name}`: {{e}}\"))?;\n        let __p_idx = ModelIdx{}::from_stmt(&stmt).map_err(|e| format!(\"query `{fn_name}` cols: {{e}}\"))?;", p.spec.model, p.spec.model);
            emit_sqlite_plan_bind(args, &p.primary_sql.sqlite_order, &[], "        ", out);
            let _ = writeln!(out, "        let rows = stmt.query_map(bound, |r| decode_model_{p_snake}_idx(r, &__p_idx)).map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;\n        let mut ps = Vec::new();\n        for item in rows {{ ps.push(item.map_err(|e| format!(\"query `{fn_name}` row: {{e}}\"))?); }}\n        ps\n    }};");
        }
        Adapter::Mysql => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}_on_tx(conn: &mut ::sqlx::mysql::MySqlConnection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
            emit_mysql_plan_bind(prim_c, args, &p.primary_sql.mysql_order, &[], out);
            let _ = writeln!(out, "    let prows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            emit_mysql_decode_rows("prows", &format!("ModelIdx{}", p.spec.model), &format!("decode_model_{p_snake}_idx"), fn_name, "parents", out);
        }
        Adapter::Pg => {
            let _ = writeln!(out, "#[allow(dead_code)]\npub async fn {fn_name}_on_tx(conn: &mut ::sqlx::postgres::PgConnection{params_sig}) -> Result<Vec<{ret_item}>, String> {{");
            emit_pg_plan_bind(prim_c, args, &p.primary_sql.pg_order, &[], out);
            let _ = writeln!(out, "    let prows = q.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}`: {{e}}\"))?;");
            let _ = writeln!(out, "    let parents = prows.iter().map(decode_model_{p_snake}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` decode: {{e}}\"))?;");
        }
    }
    let _ = writeln!(out, "    if parents.is_empty() {{ return Ok(Vec::new()); }}");
    let (key_expr, where_col) = match kind { AssocKind::HasMany | AssocKind::HasOne => (format!("p.{}", p.pk_col), fk.as_str()), AssocKind::BelongsTo => (format!("p.{fk}"), "id") };
    let sql_prefix = rust_str_lit(&format!("SELECT {} FROM {ttable} WHERE {where_col} IN (", child_cols.join(", ")));
    let _ = writeln!(out, "    let mut ids = Vec::with_capacity(parents.len());\n    for p in &parents {{ if !ids.contains(&{key_expr}) {{ ids.push({key_expr}); }} }}\n    let mut in_sql = String::from({sql_prefix});");
    match adapter {
        Adapter::Sqlite => {
            let _ = writeln!(out, "    for i in 0..ids.len() {{ if i > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); in_sql.push_str(&(i + 1).to_string()); }}\n    in_sql.push(')');\n    let id_params: Vec<&dyn ::rusqlite::ToSql> = ids.iter().map(|id| id as &dyn ::rusqlite::ToSql).collect();\n    let mut cstmt = conn.prepare(&in_sql).map_err(|e| format!(\"prepare `{fn_name}` preload: {{e}}\"))?;\n    let __c_idx = ModelIdx{tmodel}::from_stmt(&cstmt).map_err(|e| format!(\"query `{fn_name}` preload cols: {{e}}\"))?;\n    let crows = cstmt.query_map(id_params.as_slice(), |r| decode_model_{t_snake}_idx(r, &__c_idx)).map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;");
        }
        Adapter::Mysql => {
            let _ = writeln!(out, "    for i in 0..ids.len() {{ if i > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('?'); }}\n    in_sql.push(')');\n    let mut cq = ::sqlx::query(::sqlx::AssertSqlSafe(in_sql));\n    for id in &ids {{ cq = cq.bind(*id); }}\n    let crows = cq.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;");
            emit_mysql_decode_rows("crows", &format!("ModelIdx{tmodel}"), &format!("decode_model_{t_snake}_idx"), fn_name, "children", out);
        }
        Adapter::Pg => {
            let _ = writeln!(out, "    for i in 0..ids.len() {{ if i > 0 {{ in_sql.push_str(\", \"); }} in_sql.push('$'); in_sql.push_str(&(i + 1).to_string()); }}\n    in_sql.push(')');\n    let mut cq = ::sqlx::query(::sqlx::AssertSqlSafe(in_sql));\n    for id in &ids {{ cq = cq.bind(*id); }}\n    let crows = cq.fetch_all(&mut *conn).await.map_err(|e| format!(\"query `{fn_name}` preload: {{e}}\"))?;\n    let children = crows.iter().map(decode_model_{t_snake}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query `{fn_name}` preload decode: {{e}}\"))?;");
        }
    }
    let is_sq = matches!(adapter, Adapter::Sqlite);
    match kind {
        AssocKind::HasMany => {
            let _ = writeln!(out, "    let mut grouped: std::collections::HashMap<_, Vec<{tmodel}>> = std::collections::HashMap::new();");
            if is_sq { let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` child: {{e}}\"))?; grouped.entry(c.{fk}).or_default().push(c); }}"); }
            else { let _ = writeln!(out, "    for c in children {{ grouped.entry(c.{fk}).or_default().push(c); }}"); }
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());\n    for p in parents {{\n        let children = grouped.remove(&p.{}).unwrap_or_default();\n        out.push({ret_item} {{", p.pk_col);
            for f in &p.fields { let rf = rust_field_ident(&f.name); let _ = writeln!(out, "            {rf}: p.{rf},"); }
            let _ = writeln!(out, "            {aname}: children,\n        }});\n    }}\n    Ok(out)");
        }
        AssocKind::HasOne => {
            let _ = writeln!(out, "    let mut by_fk: std::collections::HashMap<_, {tmodel}> = std::collections::HashMap::new();");
            if is_sq { let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` child: {{e}}\"))?; by_fk.entry(c.{fk}).or_insert(c); }}"); }
            else { let _ = writeln!(out, "    for c in children {{ by_fk.entry(c.{fk}).or_insert(c); }}"); }
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());\n    for p in parents {{\n        let child = by_fk.remove(&p.{});\n        out.push({ret_item} {{", p.pk_col);
            for f in &p.fields { let rf = rust_field_ident(&f.name); let _ = writeln!(out, "            {rf}: p.{rf},"); }
            let _ = writeln!(out, "            {aname}: child,\n        }});\n    }}\n    Ok(out)");
        }
        AssocKind::BelongsTo => {
            let _ = writeln!(out, "    let mut by_id: std::collections::HashMap<_, {tmodel}> = std::collections::HashMap::new();");
            if is_sq { let _ = writeln!(out, "    for c in crows {{ let c = c.map_err(|e| format!(\"query `{fn_name}` target: {{e}}\"))?; by_id.insert(c.id, c); }}"); }
            else { let _ = writeln!(out, "    for c in children {{ by_id.insert(c.id, c); }}"); }
            let _ = writeln!(out, "    let mut out = Vec::with_capacity(parents.len());\n    for p in parents {{\n        let target = by_id.get(&p.{fk}).cloned().ok_or_else(|| format!(\"missing `{aname}` for fk={{}}\", p.{fk}))?;\n        out.push({ret_item} {{");
            for f in &p.fields { let rf = rust_field_ident(&f.name); let _ = writeln!(out, "            {rf}: p.{rf},"); }
            let _ = writeln!(out, "            {aname}: target,\n        }});\n    }}\n    Ok(out)");
        }
    }
    let _ = writeln!(out, "}}\n");
    emit_async_acquire_wrapper(adapter, fn_name, params_sig, params_arg, &format!("Vec<{ret_item}>"), has_read_replica, enable_otel, out);
}

/// Emit SQLite `includes` functions (`<fn>_on_conn` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_sqlite_includes_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_includes_for(Adapter::Sqlite, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}

/// Emit MySQL `includes` functions (`<fn>_on_tx` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_mysql_includes_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_includes_for(Adapter::Mysql, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}

/// Emit PostgreSQL `includes` functions (`<fn>_on_tx` and async `<fn>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_pg_includes_fn(p: &ModelQueryPlan, prim_c: &str, params_sig: &str, params_arg: &str, args: &[ModelParamSpec], has_read_replica: bool, enable_otel: bool, out: &mut String) {
    emit_includes_for(Adapter::Pg, p, prim_c, params_sig, params_arg, args, has_read_replica, enable_otel, out);
}
