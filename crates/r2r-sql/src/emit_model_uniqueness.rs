//! SQL-adapter-specific DB uniqueness validation emitters (SQLite, MySQL, PostgreSQL).

use crate::emit::rust_str_lit;
use crate::ir::{RecordFieldSpec, SqlAdapter, SqlIr};
use crate::model::{model_primary_key, model_table, ModelSpec};
use crate::model_ext::{rust_field_ident, ModelMethodSpec};
use crate::model_validation::{collect_model_validation_items, UniquenessSpec, ValidationContext, ValidationRule};
use crate::schema::TableSpec;
use r2r_core::types::ScalarType;
use r2r_record::emit_validate::build_guard;
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn pg_col_cast(table: Option<&TableSpec>, col_name: &str) -> &'static str {
    table
        .and_then(|t| t.columns.iter().find(|c| c.name == col_name))
        .map(|c| c.col_type.pg_bind_cast(c.array_of))
        .unwrap_or("")
}

/// Emit adapter-specific `validate_uniqueness` (plus `validate_uniqueness_pool` on SQLite
/// and `validate_uniqueness_on_tx` on MySQL/PostgreSQL) when `uniqueness:` rules exist.
pub(crate) fn emit_model_uniqueness(m: &ModelSpec, fields: &[RecordFieldSpec], ir: &SqlIr, out: &mut String) {
    let Some(ref db) = ir.database else { return; };
    let field_map: BTreeMap<&str, &RecordFieldSpec> = fields.iter().map(|f| (f.name.as_str(), f)).collect();
    let (rules, _customs, methods) = collect_model_validation_items(ir, m);
    let uniqs: Vec<(&ValidationRule, &UniquenessSpec)> = rules
        .iter()
        .filter_map(|r| r.uniqueness.as_ref().map(|u| (*r, u)))
        .collect();
    if uniqs.is_empty() {
        return;
    }
    let _ = writeln!(out, "#[allow(dead_code)]\nimpl {} {{", m.rust_name());
    emit_uniqueness_fns(m, &field_map, &methods, &uniqs, db.adapter, ir, out);
    let _ = writeln!(out, "}}\n");
}

fn emit_uniqueness_body(
    m: &ModelSpec, table: Option<&TableSpec>, pk_col: &str,
    field_map: &BTreeMap<&str, &RecordFieldSpec>, methods: &BTreeMap<&str, &ModelMethodSpec>,
    uniqs: &[(&ValidationRule, &UniquenessSpec)], adapter: SqlAdapter, exec_expr: &str, out: &mut String,
) {
    let _ = writeln!(out, "        let mut errors = ValidationErrors::new();");
    for (rule, uniq) in uniqs {
        let Some(f) = field_map.get(rule.column.as_str()) else { continue };
        let guard = build_guard(ValidationContext::Any, &rule.if_cond, &rule.unless_cond, field_map, methods);
        if let Some(ref g) = guard { let _ = writeln!(out, "        if {g} {{"); }
        emit_one_uniqueness_check(&m.table, table, pk_col, rule, uniq, f, field_map, adapter, exec_expr, out);
        if guard.is_some() { let _ = writeln!(out, "        }}"); }
    }
    let _ = writeln!(out, "        if errors.is_empty() {{ Ok(()) }} else {{ Err(errors) }}\n    }}");
}

fn emit_uniqueness_fns(
    m: &ModelSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>,
    methods: &BTreeMap<&str, &ModelMethodSpec>, uniqs: &[(&ValidationRule, &UniquenessSpec)],
    adapter: SqlAdapter, ir: &SqlIr, out: &mut String,
) {
    let table = model_table(m, ir.schema.as_ref());
    let (pk_col, pk_ty) = table.map(model_primary_key).unwrap_or(("id", ScalarType::I64));
    let pk_rust = match pk_ty { ScalarType::String => "&str", ScalarType::I32 => "i32", _ => "i64" };
    match adapter {
        SqlAdapter::Sqlite => {
            let _ = writeln!(out, "    pub fn validate_uniqueness(&self, conn: &::rusqlite::Connection, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{");
            emit_uniqueness_body(m, table, pk_col, field_map, methods, uniqs, adapter, "conn", out);
            let _ = writeln!(out, "    pub fn validate_uniqueness_pool(&self, pool: &DbHandle, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{\n        match pool.lock_reader() {{\n            Ok(conn) => self.validate_uniqueness(&conn, exclude_id),\n            Err(e) => {{ let mut errs = ValidationErrors::new(); errs.add(\"base\", e); Err(errs) }}\n        }}\n    }}");
        }
        SqlAdapter::Mysql => {
            let _ = writeln!(out, "    pub async fn validate_uniqueness(&self, pool: &::sqlx::MySqlPool, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{");
            emit_uniqueness_body(m, table, pk_col, field_map, methods, uniqs, adapter, "pool", out);
            let _ = writeln!(out, "    pub async fn validate_uniqueness_on_tx(&self, conn: &mut ::sqlx::mysql::MySqlConnection, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{");
            emit_uniqueness_body(m, table, pk_col, field_map, methods, uniqs, adapter, "&mut *conn", out);
        }
        SqlAdapter::Postgres => {
            let _ = writeln!(out, "    pub async fn validate_uniqueness(&self, pool: &::sqlx::PgPool, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{");
            emit_uniqueness_body(m, table, pk_col, field_map, methods, uniqs, adapter, "pool", out);
            let _ = writeln!(out, "    pub async fn validate_uniqueness_on_tx(&self, conn: &mut ::sqlx::postgres::PgConnection, exclude_id: Option<{pk_rust}>) -> Result<(), ValidationErrors> {{");
            emit_uniqueness_body(m, table, pk_col, field_map, methods, uniqs, adapter, "&mut *conn", out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_uniq_clause(
    col: &str, rf: &str, opt: bool, case_sensitive: bool, prefix: &str,
    pg_cast: &str, adapter: SqlAdapter, out: &mut String,
) {
    let cast = if adapter == SqlAdapter::Postgres && case_sensitive { pg_cast } else { "" };
    let eq_tpl = if case_sensitive { format!("{prefix}{col} = {{ph}}{cast}") } else { format!("{prefix}LOWER({col}) = LOWER({{ph}})") };
    let ph_code = if adapter == SqlAdapter::Postgres { "p_idx += 1; let ph = format!(\"${p_idx}\");" } else { "let ph = \"?\";" };
    if opt {
        let _ = writeln!(out, "            match self.{rf} {{\n                Some(ref _v) => {{ {ph_code} sql.push_str(&format!(\"{eq_tpl}\"));");
        if adapter == SqlAdapter::Sqlite { let _ = writeln!(out, "                    bound.push(_v);"); }
        let _ = writeln!(out, "                }}\n                None => sql.push_str(\"{prefix}{col} IS NULL\"),\n            }}");
    } else {
        let _ = writeln!(out, "            {{ {ph_code} sql.push_str(&format!(\"{eq_tpl}\")); }}");
        if adapter == SqlAdapter::Sqlite { let _ = writeln!(out, "            bound.push(&self.{rf});"); }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_one_uniqueness_check(
    table_name: &str, table: Option<&TableSpec>, pk_col: &str, rule: &ValidationRule,
    uniq: &UniquenessSpec, f: &RecordFieldSpec, field_map: &BTreeMap<&str, &RecordFieldSpec>,
    adapter: SqlAdapter, exec_expr: &str, out: &mut String,
) {
    let (rf, col_lit) = (rust_field_ident(&f.name), rust_str_lit(&f.name));
    let msg = rust_str_lit(uniq.message.as_deref().or(rule.message.as_deref()).unwrap_or("has already been taken"));
    let skip_cond = match (f.ty, f.optional) {
        (ScalarType::String, false) if rule.allow_blank => format!("self.{rf}.trim().is_empty()"),
        (ScalarType::String, true) if rule.allow_blank => format!("self.{rf}.as_deref().is_none_or(|s| s.trim().is_empty())"),
        (_, true) if rule.allow_nil || rule.allow_blank => format!("self.{rf}.is_none()"),
        _ => "false".to_string(),
    };
    let _ = writeln!(out, "        if !({skip_cond}) {{\n            let mut sql = String::from(\"SELECT 1 FROM {table_name} WHERE \");");
    if adapter == SqlAdapter::Postgres { let _ = writeln!(out, "            let mut p_idx = 0usize;"); }
    if adapter == SqlAdapter::Sqlite { let _ = writeln!(out, "            let mut bound: Vec<&dyn ::rusqlite::ToSql> = Vec::new();"); }
    emit_uniq_clause(&f.name, &rf, f.optional, uniq.case_sensitive, "", pg_col_cast(table, &f.name), adapter, out);
    for sc in &uniq.scope {
        if let Some(sf) = field_map.get(sc.as_str()) {
            emit_uniq_clause(sc, &rust_field_ident(&sf.name), sf.optional, true, " AND ", pg_col_cast(table, sc), adapter, out);
        }
    }
    let pk_cast = if adapter == SqlAdapter::Postgres { pg_col_cast(table, pk_col) } else { "" };
    let pk_ph = if adapter == SqlAdapter::Postgres { "p_idx += 1; let ph = format!(\"${p_idx}\");" } else { "let ph = \"?\";" };
    let _ = writeln!(out, "            if let Some(ref _pk) = exclude_id {{ {pk_ph} sql.push_str(&format!(\" AND {pk_col} != {{ph}}{pk_cast}\"));");
    if adapter == SqlAdapter::Sqlite { let _ = writeln!(out, "                bound.push(_pk);"); }
    let _ = writeln!(out, "            }}");
    if adapter == SqlAdapter::Sqlite {
        let _ = writeln!(out, "            match {exec_expr}.query_row(&sql, bound.as_slice(), |_| Ok(())) {{\n                Ok(()) => errors.add({col_lit}, {msg}),\n                Err(::rusqlite::Error::QueryReturnedNoRows) => {{}}\n                Err(e) => errors.add(\"base\", format!(\"uniqueness check failed: {{e}}\")),\n            }}");
    } else {
        let _ = writeln!(out, "            let mut q = ::sqlx::query(&sql);");
        let be = |e: &str, ty: ScalarType| if ty == ScalarType::String { format!("{e}.as_str()") } else { e.to_string() };
        if f.optional { let _ = writeln!(out, "            if let Some(ref _v) = self.{rf} {{ q = q.bind({}); }}", be("_v", f.ty)); }
        else { let _ = writeln!(out, "            q = q.bind({});", be(&format!("self.{rf}"), f.ty)); }
        for sc in &uniq.scope {
            if let Some(sf) = field_map.get(sc.as_str()) {
                let srf = rust_field_ident(&sf.name);
                if sf.optional { let _ = writeln!(out, "            if let Some(ref _sv) = self.{srf} {{ q = q.bind({}); }}", be("_sv", sf.ty)); }
                else { let _ = writeln!(out, "            q = q.bind({});", be(&format!("self.{srf}"), sf.ty)); }
            }
        }
        let _ = writeln!(out, "            if let Some(_pk) = exclude_id {{ q = q.bind(_pk); }}");
        let _ = writeln!(out, "            match q.fetch_optional({exec_expr}).await {{\n                Ok(Some(_)) => errors.add({col_lit}, {msg}),\n                Ok(None) => {{}}\n                Err(e) => errors.add(\"base\", format!(\"uniqueness check failed: {{e}}\")),\n            }}");
    }
    let _ = writeln!(out, "        }}");
}
