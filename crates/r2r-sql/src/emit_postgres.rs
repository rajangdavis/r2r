use crate::emit::{emit_otel_async_close, emit_otel_async_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_postgres::{
    emit_pg_decode_ref_fields, emit_pg_hoist_ordinals, emit_pg_model_consts,
    emit_pg_model_decoders, emit_pg_model_fns, emit_pg_model_prepares, pg_ref_field_val,
};
use crate::emit_model_sql::ModelQueryPlan;
use crate::emit_mysql_helpers::SPLIT_SQL_HELPER;
use crate::emit_postgres_helpers::PG_DECODE_HELPERS;
use crate::emit_stream::fields_have_string;
use crate::ir::{QueryArgSpec, QueryReturn, SqlIr};
use crate::pg_placeholders::rewrite_placeholders_to_pg_dollar;
use r2r_core::types::ScalarType;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Emit real PostgreSQL runtime (sqlx): PgPool, migrations, startup prepare/column
/// check, decoder helpers (zero unsafe), schema_check, and typed async query/execute fns.
pub(crate) fn emit_postgres_runtime(
    ir: &SqlIr,
    model_plans: &[ModelQueryPlan],
    enable_otel: bool,
    out: &mut String,
) {
    let existing_db = ir.database.as_ref().map(|d| d.existing_db).unwrap_or(false);
    let mut q_binds: Vec<(String, Vec<String>)> = Vec::with_capacity(ir.queries.len());
    for q in &ir.queries {
        let (rewritten, order) = rewrite_placeholders_to_pg_dollar(q.sql.trim());
        let const_name = format!("SQL_{}_PG", q.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(&rewritten));
        q_binds.push((const_name, order));
    }
    let mut ex_binds: Vec<(String, Vec<String>)> = Vec::with_capacity(ir.executes.len());
    for ex in &ir.executes {
        let (rewritten, order) = rewrite_placeholders_to_pg_dollar(ex.sql.trim());
        let const_name = format!("SQL_{}_PG", ex.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(&rewritten));
        ex_binds.push((const_name, order));
    }
    if !ir.queries.is_empty() || !ir.executes.is_empty() {
        let _ = writeln!(out);
    }
    emit_pg_model_consts(model_plans, out);

    let _ = writeln!(out, "pub struct DbHandle {{");
    let _ = writeln!(out, "    pool: ::sqlx::PgPool,");
    let _ = writeln!(out, "    read_pool: Option<::sqlx::PgPool>,");
    let _ = writeln!(out, "    pub adapter: &'static str,");
    let _ = writeln!(out, "    pub target: String,");
    let _ = writeln!(out, "    pub reading_target: Option<String>,");
    let _ = writeln!(out, "    pub migrations_dir: Option<&'static str>,");
    let _ = writeln!(out, "    pub applied_migrations: Vec<String>,");
    let _ = writeln!(out, "    pub prepared_queries: usize,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl std::fmt::Debug for DbHandle {{");
    let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
    let _ = writeln!(out, "        f.debug_struct(\"DbHandle\")");
    let _ = writeln!(out, "            .field(\"adapter\", &self.adapter)");
    let _ = writeln!(out, "            .field(\"target\", &self.target)");
    let _ = writeln!(out, "            .field(\"reading_target\", &self.reading_target)");
    let _ = writeln!(out, "            .field(\"applied_migrations\", &self.applied_migrations)");
    let _ = writeln!(out, "            .field(\"prepared_queries\", &self.prepared_queries)");
    let _ = writeln!(out, "            .finish()");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl DbHandle {{");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn pool(&self) -> &::sqlx::PgPool {{ &self.pool }}");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn write_pool(&self) -> &::sqlx::PgPool {{ &self.pool }}");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn read_pool(&self) -> &::sqlx::PgPool {{ self.read_pool.as_ref().unwrap_or(&self.pool) }}");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn pool_for(&self, role: DbRole) -> &::sqlx::PgPool {{ match role {{ DbRole::Writing => self.write_pool(), DbRole::Reading => self.read_pool() }} }}");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn has_read_replica(&self) -> bool {{ self.read_pool.is_some() }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub async fn begin_tx(&self) -> Result<::sqlx::Transaction<'_, ::sqlx::Postgres>, String> {{");
    let _ = writeln!(out, "        guard_write_role(current_db_role())?;");
    let _ = writeln!(out, "        self.pool.begin().await.map_err(|e| format!(\"postgres begin tx: {{e}}\"))");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "{SPLIT_SQL_HELPER}");
    let _ = writeln!(out, "{PG_DECODE_HELPERS}");

    let _ = writeln!(out, "/// Open a configured PostgreSQL connection pool via sqlx.");
    let _ = writeln!(out, "pub async fn open_db() -> Result<DbHandle, String> {{");
    let _ = writeln!(out, "    let target = std::env::var(DB_ENV_VAR).ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DB_DEFAULT_URL.to_string());");
    let _ = writeln!(out, "    if target.trim().is_empty() {{");
    let _ = writeln!(out, "        return Err(format!(\"missing postgres connection string in {{DB_ENV_VAR}}\"));");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    let pool_size: u32 = std::env::var(\"DATABASE_POOL\").ok().and_then(|s| s.parse::<u32>().ok()).map(|n| n.clamp(1, 256)).unwrap_or(DB_DEFAULT_POOL);");
    let _ = writeln!(out, "    use ::sqlx::ConnectOptions as _;");
    let _ = writeln!(out, "    let opts = target.parse::<::sqlx::postgres::PgConnectOptions>().map_err(|e| format!(\"postgres options: {{e}}\"))?.disable_statement_logging();");
    let _ = writeln!(out, "    let pool = ::sqlx::postgres::PgPoolOptions::new()");
    let _ = writeln!(out, "        .max_connections(pool_size)");
    let _ = writeln!(out, "        .test_before_acquire(false)");
    let _ = writeln!(out, "        .idle_timeout(Some(std::time::Duration::from_secs(300)))");
    let _ = writeln!(out, "        .max_lifetime(Some(std::time::Duration::from_secs(1800)))");
    let _ = writeln!(out, "        .connect_with(opts)");
    let _ = writeln!(out, "        .await");
    let _ = writeln!(out, "        .map_err(|e| format!(\"postgres connect: {{e}}\"))?;");
    let _ = writeln!(out, "    let reading_target = if !DB_READING_ENV_VAR.is_empty() {{ std::env::var(DB_READING_ENV_VAR).ok().filter(|s| !s.trim().is_empty()) }} else {{ None }}.or_else(|| if !DB_READING_DEFAULT_URL.is_empty() {{ Some(DB_READING_DEFAULT_URL.to_string()) }} else {{ None }});");
    let _ = writeln!(out, "    let read_pool = if let Some(ref rt) = reading_target {{");
    let _ = writeln!(out, "        let r_opts = rt.parse::<::sqlx::postgres::PgConnectOptions>().map_err(|e| format!(\"postgres read replica options: {{e}}\"))?.disable_statement_logging();");
    let _ = writeln!(out, "        Some(::sqlx::postgres::PgPoolOptions::new().max_connections(DB_READING_DEFAULT_POOL.clamp(1, 256)).test_before_acquire(false).idle_timeout(Some(std::time::Duration::from_secs(300))).max_lifetime(Some(std::time::Duration::from_secs(1800))).connect_with(r_opts).await.map_err(|e| format!(\"postgres read replica connect: {{e}}\"))?)");
    let _ = writeln!(out, "    }} else {{ None }};");
    let _ = writeln!(out, "    Ok(DbHandle {{");
    let _ = writeln!(out, "        pool,");
    let _ = writeln!(out, "        read_pool,");
    let _ = writeln!(out, "        adapter: DB_ADAPTER,");
    let _ = writeln!(out, "        target,");
    let _ = writeln!(out, "        reading_target,");
    let _ = writeln!(out, "        migrations_dir: MIGRATIONS_DIR,");
    let _ = writeln!(out, "        applied_migrations: Vec::new(),");
    let _ = writeln!(out, "        prepared_queries: 0,");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    if existing_db {
        let _ = writeln!(out, "/// existing_db: true defers all DDL ownership to the legacy app (Rails/Laravel).");
        let _ = writeln!(out, "/// No schema DDL, embedded migrations, or migration bookkeeping is executed.");
        let _ = writeln!(out, "pub async fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {{");
        let _ = writeln!(out, "    let _ = handle;");
        let _ = writeln!(out, "    Ok(0)");
        let _ = writeln!(out, "}}");
    } else {
        let _ = writeln!(out, "/// Apply schema DDL and idempotently run embedded or disk SQL migrations on PostgreSQL.");
        let _ = writeln!(out, "pub async fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {{");
        let _ = writeln!(out, "    if !SCHEMA_DDL.trim().is_empty() {{");
        let _ = writeln!(out, "        for stmt in split_sql_statements(SCHEMA_DDL) {{");
        let _ = writeln!(out, "            ::sqlx::query(::sqlx::AssertSqlSafe(stmt.to_string())).execute(&handle.pool).await.map_err(|e| format!(\"apply schema DDL: {{e}}\"))?;");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    ::sqlx::query(\"CREATE TABLE IF NOT EXISTS r2r_schema_migrations (version VARCHAR(255) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())\")");
        let _ = writeln!(out, "        .execute(&handle.pool).await.map_err(|e| format!(\"create r2r_schema_migrations: {{e}}\"))?;");
        let _ = writeln!(out, "    let mut to_apply: Vec<(String, String)> = Vec::new();");
        let _ = writeln!(out, "    if !MIGRATIONS.is_empty() {{");
        let _ = writeln!(out, "        for (name, sql) in MIGRATIONS {{");
        let _ = writeln!(out, "            to_apply.push(((*name).to_string(), (*sql).to_string()));");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }} else if let Some(dir) = handle.migrations_dir {{");
        let _ = writeln!(out, "        let path = std::path::Path::new(dir);");
        let _ = writeln!(out, "        if path.exists() {{");
        let _ = writeln!(out, "            let mut files = Vec::new();");
        let _ = writeln!(out, "            let rd = std::fs::read_dir(path).map_err(|e| format!(\"read_dir {{dir}}: {{e}}\"))?;");
        let _ = writeln!(out, "            for entry in rd {{");
        let _ = writeln!(out, "                let entry = entry.map_err(|e| e.to_string())?;");
        let _ = writeln!(out, "                let name = entry.file_name().to_string_lossy().into_owned();");
        let _ = writeln!(out, "                if name.ends_with(\".sql\") {{ files.push((name, entry.path())); }}");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "            files.sort_by(|a, b| a.0.cmp(&b.0));");
        let _ = writeln!(out, "            for (name, fpath) in files {{");
        let _ = writeln!(out, "                let sql = std::fs::read_to_string(&fpath).map_err(|e| format!(\"read migration {{name}}: {{e}}\"))?;");
        let _ = writeln!(out, "                to_apply.push((name, sql));");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    let mut applied = 0usize;");
        let _ = writeln!(out, "    for (name, sql) in to_apply {{");
        let _ = writeln!(out, "        let row = ::sqlx::query(\"SELECT COUNT(*) FROM r2r_schema_migrations WHERE version = $1\").bind(name.as_str()).fetch_one(&handle.pool).await.map_err(|e| format!(\"check migration {{name}}: {{e}}\"))?;");
        let _ = writeln!(out, "        let already: i64 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| format!(\"check migration {{name}}: {{e}}\"))?;");
        let _ = writeln!(out, "        if already == 0 {{");
        let _ = writeln!(out, "            for stmt in split_sql_statements(&sql) {{");
        let _ = writeln!(out, "                ::sqlx::query(::sqlx::AssertSqlSafe(stmt.to_string())).execute(&handle.pool).await.map_err(|e| format!(\"apply migration {{name}}: {{e}}\"))?;");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "            ::sqlx::query(\"INSERT INTO r2r_schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING\").bind(name.as_str()).execute(&handle.pool).await.map_err(|e| format!(\"record migration {{name}}: {{e}}\"))?;");
        let _ = writeln!(out, "            handle.applied_migrations.push(name);");
        let _ = writeln!(out, "            applied += 1;");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    Ok(applied)");
        let _ = writeln!(out, "}}");
    }
    let _ = writeln!(out);

    let rec_map: BTreeMap<&str, &[crate::ir::RecordFieldSpec]> = ir
        .records
        .iter()
        .map(|r| (r.name.as_str(), r.fields.as_slice()))
        .collect();

    let _ = writeln!(out, "/// Prepare every declared query/execute against PostgreSQL and verify record columns.");
    let _ = writeln!(out, "pub async fn prepare_all_queries(handle: &mut DbHandle) -> Result<usize, String> {{");
    if ir.queries.is_empty() && ir.executes.is_empty() && model_plans.is_empty() {
        let _ = writeln!(out, "    let _conn = handle.pool.acquire().await.map_err(|e| format!(\"postgres acquire: {{e}}\"))?;");
    } else {
        let _ = writeln!(out, "    let mut conn = handle.pool.acquire().await.map_err(|e| format!(\"postgres acquire: {{e}}\"))?;");
    }
    for (idx, q) in ir.queries.iter().enumerate() {
        let const_name = &q_binds[idx].0;
        if let Some(rec_name) = q.returns.referenced_record() {
            let _ = writeln!(out, "    {{");
            let _ = writeln!(out, "        let stmt = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({const_name})).await.map_err(|e| format!(\"prepare query {}: {{e}}\"))?;", q.name);
            let _ = writeln!(out, "        let cols = ::sqlx::Statement::columns(&stmt);");
            if let Some(fields) = rec_map.get(rec_name) {
                for f in *fields {
                    let _ = writeln!(out, "        if !cols.iter().any(|c| ::sqlx::Column::name(c) == {}) {{", rust_str_lit(&f.name));
                    let _ = writeln!(out, "            return Err(\"query {} missing column {} for record {rec_name}\".to_string());", q.name, f.name);
                    let _ = writeln!(out, "        }}");
                }
            }
            let _ = writeln!(out, "    }}");
        } else {
            let _ = writeln!(out, "    let _ = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({const_name})).await.map_err(|e| format!(\"prepare query {}: {{e}}\"))?;", q.name);
        }
    }
    for (idx, ex) in ir.executes.iter().enumerate() {
        let const_name = &ex_binds[idx].0;
        let _ = writeln!(out, "    let _ = ::sqlx::Executor::prepare(&mut *conn, ::sqlx::SqlStr::from_static({const_name})).await.map_err(|e| format!(\"prepare execute {}: {{e}}\"))?;", ex.name);
    }
    emit_pg_model_prepares(model_plans, out);
    let _ = writeln!(out, "    handle.prepared_queries = QUERY_SPECS.len();");
    let _ = writeln!(out, "    Ok(handle.prepared_queries)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "/// Verify PostgreSQL schema migrations and prepare every declared statement.");
    let _ = writeln!(out, "pub async fn schema_check() -> Result<usize, String> {{");
    let _ = writeln!(out, "    let mut handle = open_db().await?;");
    let _ = writeln!(out, "    run_migrations(&mut handle).await?;");
    let _ = writeln!(out, "    prepare_all_queries(&mut handle).await");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    for rec in &ir.records {
        let row_param = if rec.fields.is_empty() { "_row" } else { "row" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_row_{}({row_param}: &::sqlx::postgres::PgRow) -> Result<{}, ::sqlx::Error> {{", to_snake(&rec.name), rec.name);
        let _ = writeln!(out, "    Ok({} {{", rec.name);
        for f in &rec.fields {
            let col = rust_str_lit(&f.name);
            let expr = match (f.ty, f.optional) {
                (ScalarType::String, false) => format!("pg_get_string(row, {col})?"),
                (ScalarType::String, true) => format!("pg_get_opt_string(row, {col})?"),
                (ScalarType::Bool, false) => format!("pg_get_bool(row, {col})?"),
                (ScalarType::Bool, true) => format!("pg_get_opt_bool(row, {col})?"),
                (ScalarType::F64, false) => format!("pg_get_f64(row, {col})?"),
                (ScalarType::F64, true) => format!("pg_get_opt_f64(row, {col})?"),
                (ScalarType::I64 | ScalarType::I32, false) => format!("::sqlx::Row::try_get::<{}, _>(row, {col})?", f.ty.as_rust()),
                (ScalarType::I64 | ScalarType::I32, true) => format!("::sqlx::Row::try_get::<Option<{}>, _>(row, {col})?", f.ty.as_rust()),
            };
            let _ = writeln!(out, "        {}: {expr},", f.name);
        }
        for h in &rec.hydrated_fields {
            let _ = writeln!(out, "        {}: Vec::new(),", h.name);
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
    emit_pg_model_decoders(ir, out);
    let hydrated_recs: BTreeSet<&str> = ir.records.iter().filter(|r| !r.hydrated_fields.is_empty()).map(|r| r.name.as_str()).collect();
    let query_map: BTreeMap<&str, &crate::ir::QuerySpec> = ir.queries.iter().map(|q| (q.name.as_str(), q)).collect();
    for rec in &ir.records {
        if !rec.hydrated_fields.is_empty() {
            crate::emit_hydrate::emit_async_hydrate_fn(rec, &query_map, out);
        }
    }

    for (idx, q) in ir.queries.iter().enumerate() {
        let (const_name, order) = &q_binds[idx];
        let ret_ty = q.returns.rust_type();
        let params_sig = if q.args.is_empty() {
            String::new()
        } else {
            format!(", params: &{}Params", to_pascal(&q.name))
        };
        let params_arg = if q.args.is_empty() { "" } else { ", params" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub async fn {}_on_tx<'e, E>(exec: E{params_sig}) -> Result<{ret_ty}, String>", q.name);
        let _ = writeln!(out, "where");
        let _ = writeln!(out, "    E: ::sqlx::Executor<'e, Database = ::sqlx::Postgres>,");
        let _ = writeln!(out, "{{");
        emit_pg_query_bind(const_name, &q.args, order, out);
        match &q.returns {
            QueryReturn::Scalar(s) => {
                let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query {}: {{e}}\"))?;", q.name);
                let dec = match s {
                    ScalarType::String => "pg_get_string(&row, 0usize)".to_string(),
                    ScalarType::Bool => "pg_get_bool(&row, 0usize)".to_string(),
                    ScalarType::F64 => "pg_get_f64(&row, 0usize)".to_string(),
                    ScalarType::I64 | ScalarType::I32 => format!("::sqlx::Row::try_get::<{}, _>(&row, 0usize)", s.as_rust()),
                };
                let _ = writeln!(out, "    {dec}.map_err(|e| format!(\"query {} decode: {{e}}\"))", q.name);
            }
            QueryReturn::OptionalScalar(s) => {
                let dec = match s {
                    ScalarType::String => "pg_get_opt_string(&row, 0usize)".to_string(),
                    ScalarType::Bool => "pg_get_opt_bool(&row, 0usize)".to_string(),
                    ScalarType::F64 => "pg_get_opt_f64(&row, 0usize)".to_string(),
                    ScalarType::I64 | ScalarType::I32 => format!("::sqlx::Row::try_get::<Option<{}>, _>(&row, 0usize)", s.as_rust()),
                };
                let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query {}: {{e}}\"))? {{", q.name);
                let _ = writeln!(out, "        Some(row) => {dec}.map_err(|e| format!(\"query {} decode: {{e}}\")),", q.name);
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "    }}");
            }
            QueryReturn::Record(rec) => {
                let _ = writeln!(out, "    let row = q.fetch_one(exec).await.map_err(|e| format!(\"query {}: {{e}}\"))?;", q.name);
                let _ = writeln!(out, "    decode_row_{}(&row).map_err(|e| format!(\"query {} decode: {{e}}\"))", to_snake(rec), q.name);
            }
            QueryReturn::OptionalRecord(rec) => {
                let _ = writeln!(out, "    match q.fetch_optional(exec).await.map_err(|e| format!(\"query {}: {{e}}\"))? {{", q.name);
                let _ = writeln!(out, "        Some(row) => decode_row_{}(&row).map(Some).map_err(|e| format!(\"query {} decode: {{e}}\")),", to_snake(rec), q.name);
                let _ = writeln!(out, "        None => Ok(None),");
                let _ = writeln!(out, "    }}");
            }
            QueryReturn::ListRecord(rec) => {
                let _ = writeln!(out, "    let rows = q.fetch_all(exec).await.map_err(|e| format!(\"query {}: {{e}}\"))?;", q.name);
                let _ = writeln!(out, "    rows.iter().map(decode_row_{}).collect::<Result<Vec<_>, _>>().map_err(|e| format!(\"query {} decode: {{e}}\"))", to_snake(rec), q.name);
            }
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let is_write = q.effects.contains(&r2r_core::reflect::Effect::DbWrite);
        let pool_expr = if is_write { "handle.write_pool()" } else { "handle.pool_for(current_db_role())" };
        let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
        if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); }
        emit_otel_async_open(out, &ret_ty, enable_otel);
        match &q.returns {
            QueryReturn::Record(rec) if hydrated_recs.contains(rec.as_str()) => {
                let _ = writeln!(out, "    let mut row = {}_on_tx({pool_expr}{params_arg}).await?;", q.name);
                let _ = writeln!(out, "    hydrate_{}(handle, &mut row).await?;", to_snake(rec));
                let _ = writeln!(out, "    Ok(row)");
            }
            QueryReturn::OptionalRecord(rec) if hydrated_recs.contains(rec.as_str()) => {
                let _ = writeln!(out, "    let mut opt = {}_on_tx({pool_expr}{params_arg}).await?;", q.name);
                let _ = writeln!(out, "    if let Some(row) = opt.as_mut() {{ hydrate_{}(handle, row).await?; }}", to_snake(rec));
                let _ = writeln!(out, "    Ok(opt)");
            }
            QueryReturn::ListRecord(rec) if hydrated_recs.contains(rec.as_str()) => {
                let _ = writeln!(out, "    let mut out = {}_on_tx({pool_expr}{params_arg}).await?;", q.name);
                let _ = writeln!(out, "    for row in &mut out {{ hydrate_{}(handle, row).await?; }}", to_snake(rec));
                let _ = writeln!(out, "    Ok(out)");
            }
            _ => {
                let _ = writeln!(out, "    {}_on_tx({pool_expr}{params_arg}).await", q.name);
            }
        }
        emit_otel_async_close(out, "postgresql", &q.name, enable_otel);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);

        match &q.returns {
            QueryReturn::ListRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn for_each_{}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>", q.name);
                    let _ = writeln!(out, "where F: FnMut(&{rec}Ref<'_>) -> Result<(), String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); }
                    emit_otel_async_open(out, "()", enable_otel);
                    emit_pg_query_bind(const_name, &q.args, order, out);
                    let _ = writeln!(out, "    let rows = q.fetch_all({pool_expr}).await.map_err(|e| format!(\"query {}: {{e}}\"))?;", q.name);
                    let _ = writeln!(out, "    if !rows.is_empty() {{");
                    let _ = writeln!(out, "        let cols = ::sqlx::Row::columns(&rows[0]);");
                    emit_pg_hoist_ordinals(fields, "", "v_", "        ", out);
                    let _ = writeln!(out, "        for row in &rows {{");
                    emit_pg_decode_ref_fields(fields, "v_", &q.name, "            ", out);
                    let _ = writeln!(out, "            let ref_row = {rec}Ref {{");
                    for f in *fields {
                        let _ = writeln!(out, "                {}: {},", f.name, pg_ref_field_val(f, "v_"));
                    }
                    if !fields_have_string(fields) {
                        let _ = writeln!(out, "                _marker: std::marker::PhantomData,");
                    }
                    let _ = writeln!(out, "            }};");
                    let _ = writeln!(out, "            f(&ref_row)?;");
                    let _ = writeln!(out, "        }}");
                    let _ = writeln!(out, "    }}");
                    let _ = writeln!(out, "    Ok(())");
                    emit_otel_async_close(out, "postgresql", &format!("for_each_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::Record(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<R, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); }
                    emit_otel_async_open(out, "R", enable_otel);
                    emit_pg_query_bind(const_name, &q.args, order, out);
                    let _ = writeln!(out, "    let row = q.fetch_one({pool_expr}).await.map_err(|e| format!(\"query {}: {{e}}\"))?;", q.name);
                    let _ = writeln!(out, "    let row = &row;");
                    let _ = writeln!(out, "    let cols = ::sqlx::Row::columns(row);");
                    emit_pg_hoist_ordinals(fields, "", "v_", "    ", out);
                    emit_pg_decode_ref_fields(fields, "v_", &q.name, "    ", out);
                    let _ = writeln!(out, "    let ref_row = {rec}Ref {{");
                    for f in *fields {
                        let _ = writeln!(out, "        {}: {},", f.name, pg_ref_field_val(f, "v_"));
                    }
                    if !fields_have_string(fields) {
                        let _ = writeln!(out, "        _marker: std::marker::PhantomData,");
                    }
                    let _ = writeln!(out, "    }};");
                    let _ = writeln!(out, "    f(&ref_row)");
                    emit_otel_async_close(out, "postgresql", &format!("with_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::OptionalRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); }
                    emit_otel_async_open(out, "Option<R>", enable_otel);
                    emit_pg_query_bind(const_name, &q.args, order, out);
                    let _ = writeln!(out, "    match q.fetch_optional({pool_expr}).await.map_err(|e| format!(\"query {}: {{e}}\"))? {{", q.name);
                    let _ = writeln!(out, "        None => Ok(None),");
                    let _ = writeln!(out, "        Some(ref row) => {{");
                    let _ = writeln!(out, "            let cols = ::sqlx::Row::columns(row);");
                    emit_pg_hoist_ordinals(fields, "", "v_", "            ", out);
                    emit_pg_decode_ref_fields(fields, "v_", &q.name, "            ", out);
                    let _ = writeln!(out, "            let ref_row = {rec}Ref {{");
                    for f in *fields {
                        let _ = writeln!(out, "                {}: {},", f.name, pg_ref_field_val(f, "v_"));
                    }
                    if !fields_have_string(fields) {
                        let _ = writeln!(out, "                _marker: std::marker::PhantomData,");
                    }
                    let _ = writeln!(out, "            }};");
                    let _ = writeln!(out, "            f(&ref_row).map(Some)");
                    let _ = writeln!(out, "        }}");
                    let _ = writeln!(out, "    }}");
                    emit_otel_async_close(out, "postgresql", &format!("with_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::Scalar(_) | QueryReturn::OptionalScalar(_) => {}
        }
    }

    for (idx, ex) in ir.executes.iter().enumerate() {
        let (const_name, order) = &ex_binds[idx];
        let params_sig = if ex.args.is_empty() {
            String::new()
        } else {
            format!(", params: &{}Params", to_pascal(&ex.name))
        };
        let params_arg = if ex.args.is_empty() { "" } else { ", params" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub async fn {}_on_tx<'e, E>(exec: E{params_sig}) -> Result<u64, String>", ex.name);
        let _ = writeln!(out, "where");
        let _ = writeln!(out, "    E: ::sqlx::Executor<'e, Database = ::sqlx::Postgres>,");
        let _ = writeln!(out, "{{");
        emit_pg_query_bind(const_name, &ex.args, order, out);
        let _ = writeln!(out, "    let done = q.execute(exec).await.map_err(|e| format!(\"execute {}: {{e}}\"))?;", ex.name);
        let _ = writeln!(out, "    Ok(done.rows_affected())");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{", ex.name);
        let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
        emit_otel_async_open(out, "u64", enable_otel);
        let _ = writeln!(out, "    {}_on_tx(handle.write_pool(){params_arg}).await", ex.name);
        emit_otel_async_close(out, "postgresql", &ex.name, enable_otel);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    emit_pg_model_fns(ir, model_plans, enable_otel, out);
    crate::emit_model_partial_update::emit_pg_model_partial_updates(ir, enable_otel, out);
}

fn emit_pg_query_bind(const_name: &str, args: &[QueryArgSpec], order: &[String], out: &mut String) {
    let mut ty_map: BTreeMap<&str, ScalarType> = BTreeMap::new();
    for a in args {
        ty_map.insert(a.name.as_str(), a.ty);
    }
    let _ = write!(out, "    let q = ::sqlx::query({const_name})");
    for name in order {
        match ty_map.get(name.as_str()) {
            Some(ScalarType::String) => {
                let _ = write!(out, ".bind(params.{name}.as_str())");
            }
            _ => {
                let _ = write!(out, ".bind(params.{name})");
            }
        }
    }
    let _ = writeln!(out, ";");
}

