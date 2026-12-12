use crate::emit::{emit_otel_sync_close, emit_otel_sync_open, rust_str_lit, to_pascal, to_snake};
use crate::emit_model_sql::ModelQueryPlan;
use crate::emit_model_sqlite::{
    emit_sqlite_decode_ref_fields, emit_sqlite_hoist_indices, emit_sqlite_model_consts,
    emit_sqlite_model_decoders, emit_sqlite_model_fns, emit_sqlite_model_prepares,
    emit_sqlite_ref_struct_literal,
};
use crate::emit_stream::{emit_sqlite_tuple_bind, rewrite_placeholders_to_sqlite_positional};
use crate::ir::{QueryReturn, SqlIr};
use r2r_core::reflect::Effect;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emit real SQLite WAL runtime (`rusqlite`): writer + WAL reader pool, migrations,
/// startup query preparation/column verification, `schema_check`, and typed async query fns.
pub(crate) fn emit_sqlite_runtime(
    ir: &SqlIr,
    model_plans: &[ModelQueryPlan],
    enable_otel: bool,
    out: &mut String,
) {
    let existing_db = ir.database.as_ref().map(|d| d.existing_db).unwrap_or(false);
    let mut q_binds: Vec<(String, Vec<String>)> = Vec::with_capacity(ir.queries.len());
    for q in &ir.queries {
        let (rewritten, order) = rewrite_placeholders_to_sqlite_positional(q.sql.trim());
        let const_name = format!("SQL_{}_SQLITE", q.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(&rewritten));
        q_binds.push((const_name, order));
    }
    let mut ex_binds: Vec<(String, Vec<String>)> = Vec::with_capacity(ir.executes.len());
    for ex in &ir.executes {
        let (rewritten, order) = rewrite_placeholders_to_sqlite_positional(ex.sql.trim());
        let const_name = format!("SQL_{}_SQLITE", ex.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(&rewritten));
        ex_binds.push((const_name, order));
    }
    if !ir.queries.is_empty() || !ir.executes.is_empty() {
        let _ = writeln!(out);
    }
    emit_sqlite_model_consts(model_plans, out);
    let _ = writeln!(out, "pub struct DbHandle {{");
    let _ = writeln!(out, "    writer: std::sync::Mutex<::rusqlite::Connection>,");
    let _ = writeln!(out, "    readers: Vec<std::sync::Mutex<::rusqlite::Connection>>,");
    let _ = writeln!(out, "    next_reader: std::sync::atomic::AtomicUsize,");
    let _ = writeln!(out, "    pub adapter: &'static str,");
    let _ = writeln!(out, "    pub target: String,");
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
    let _ = writeln!(out, "            .field(\"readers\", &self.readers.len())");
    let _ = writeln!(out, "            .field(\"applied_migrations\", &self.applied_migrations)");
    let _ = writeln!(out, "            .field(\"prepared_queries\", &self.prepared_queries)");
    let _ = writeln!(out, "            .finish()");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl DbHandle {{");
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> {{");
    let _ = writeln!(out, "        self.writer.lock().map_err(|_| \"sqlite writer lock poisoned\".to_string())");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    fn lock_reader(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> {{");
    let _ = writeln!(out, "        if self.readers.is_empty() {{");
    let _ = writeln!(out, "            return self.lock_writer();");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        let idx = self.next_reader.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.readers.len();");
    let _ = writeln!(out, "        self.readers[idx].lock().map_err(|_| \"sqlite reader lock poisoned\".to_string())");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
    let _ = writeln!(out, "    #[allow(dead_code)]");
    let _ = writeln!(out, "    pub fn with_tx<T, F>(&self, work: F) -> Result<T, String>");
    let _ = writeln!(out, "    where");
    let _ = writeln!(out, "        F: FnOnce(&::rusqlite::Connection) -> Result<T, String>,");
    let _ = writeln!(out, "    {{");
    let _ = writeln!(out, "        let mut conn = self.lock_writer()?;");
    let _ = writeln!(out, "        let tx = conn");
    let _ = writeln!(out, "            .transaction_with_behavior(::rusqlite::TransactionBehavior::Immediate)");
    let _ = writeln!(out, "            .map_err(|e| format!(\"sqlite begin tx: {{e}}\"))?;");
    let _ = writeln!(out, "        let out = work(&tx)?;");
    let _ = writeln!(out, "        tx.commit().map_err(|e| format!(\"sqlite commit tx: {{e}}\"))?;");
    let _ = writeln!(out, "        Ok(out)");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn db_tx<T, F>(handle: &DbHandle, work: F) -> Result<T, String>");
    let _ = writeln!(out, "where");
    let _ = writeln!(out, "    F: FnOnce(&::rusqlite::Connection) -> Result<T, String>,");
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "    handle.with_tx(work)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "/// Open a SQLite WAL database handle at `target` with `reader_count` read-only WAL readers.");
    let _ = writeln!(out, "pub fn open_db_at(target: &str, reader_count: usize) -> Result<DbHandle, String> {{");
    let _ = writeln!(out, "    if target.trim().is_empty() {{");
    let _ = writeln!(out, "        return Err(format!(\"missing sqlite database path (set {{DB_ENV_VAR}})\"));");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    let writer = if target == \":memory:\" {{");
    let _ = writeln!(out, "        ::rusqlite::Connection::open_in_memory()");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(out, "        ::rusqlite::Connection::open(target)");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    .map_err(|e| format!(\"sqlite open `{{target}}`: {{e}}\"))?;");
    let _ = writeln!(out, "    writer");
    let _ = writeln!(out, "        .execute_batch(\"PRAGMA journal_mode = WAL;\\nPRAGMA synchronous = NORMAL;\\nPRAGMA foreign_keys = ON;\\nPRAGMA busy_timeout = 5000;\")");
    let _ = writeln!(out, "        .map_err(|e| format!(\"sqlite writer pragmas: {{e}}\"))?;");
    let _ = writeln!(out, "    let mut readers = Vec::new();");
    let _ = writeln!(out, "    if target != \":memory:\" {{");
    let _ = writeln!(out, "        let count = reader_count.clamp(1, 64);");
    let _ = writeln!(out, "        let flags = ::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;");
    let _ = writeln!(out, "        for _ in 0..count {{");
    let _ = writeln!(out, "            let r = ::rusqlite::Connection::open_with_flags(target, flags)");
    let _ = writeln!(out, "                .map_err(|e| format!(\"sqlite open reader `{{target}}`: {{e}}\"))?;");
    let _ = writeln!(out, "            r.execute_batch(\"PRAGMA foreign_keys = ON;\\nPRAGMA busy_timeout = 5000;\\nPRAGMA query_only = ON;\")");
    let _ = writeln!(out, "                .map_err(|e| format!(\"sqlite reader pragmas: {{e}}\"))?;");
    let _ = writeln!(out, "            readers.push(std::sync::Mutex::new(r));");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(DbHandle {{");
    let _ = writeln!(out, "        writer: std::sync::Mutex::new(writer),");
    let _ = writeln!(out, "        readers,");
    let _ = writeln!(out, "        next_reader: std::sync::atomic::AtomicUsize::new(0),");
    let _ = writeln!(out, "        adapter: DB_ADAPTER,");
    let _ = writeln!(out, "        target: target.to_string(),");
    let _ = writeln!(out, "        migrations_dir: MIGRATIONS_DIR,");
    let _ = writeln!(out, "        applied_migrations: Vec::new(),");
    let _ = writeln!(out, "        prepared_queries: 0,");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "/// Open a configured SQLite WAL database handle from env/default settings.");
    let _ = writeln!(out, "pub async fn open_db() -> Result<DbHandle, String> {{");
    let _ = writeln!(out, "    let target = std::env::var(DB_ENV_VAR).ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DB_DEFAULT_PATH.to_string());");
    let _ = writeln!(out, "    let pool_size = std::env::var(\"DATABASE_POOL\").ok().and_then(|s| s.parse::<usize>().ok()).map(|n| n.clamp(1, 64)).unwrap_or(DB_DEFAULT_POOL as usize);");
    let _ = writeln!(out, "    open_db_at(&target, pool_size)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    if existing_db {
        let _ = writeln!(out, "/// existing_db: true defers all DDL ownership to the legacy app (Rails/Laravel).");
        let _ = writeln!(out, "/// No schema DDL, embedded migrations, or _r2r_migrations bookkeeping is executed.");
        let _ = writeln!(out, "pub async fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {{");
        let _ = writeln!(out, "    let _ = handle;");
        let _ = writeln!(out, "    Ok(0)");
        let _ = writeln!(out, "}}");
    } else {
        let _ = writeln!(out, "/// Apply schema DDL and idempotently run embedded or disk SQL migrations.");
        let _ = writeln!(out, "pub async fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {{");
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
        let _ = writeln!(out, "                if name.ends_with(\".sql\") {{");
        let _ = writeln!(out, "                    files.push((name, entry.path()));");
        let _ = writeln!(out, "                }}");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "            files.sort_by(|a, b| a.0.cmp(&b.0));");
        let _ = writeln!(out, "            for (name, fpath) in files {{");
        let _ = writeln!(out, "                let sql = std::fs::read_to_string(&fpath).map_err(|e| format!(\"read migration `{{name}}`: {{e}}\"))?;");
        let _ = writeln!(out, "                to_apply.push((name, sql));");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    let mut newly_applied = Vec::new();");
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "        let conn = handle.lock_writer()?;");
        let _ = writeln!(out, "        if !SCHEMA_DDL.trim().is_empty() {{");
        let _ = writeln!(out, "            conn.execute_batch(SCHEMA_DDL).map_err(|e| format!(\"apply schema DDL: {{e}}\"))?;");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "        conn.execute_batch(\"CREATE TABLE IF NOT EXISTS _r2r_migrations (name TEXT PRIMARY KEY, applied_at TEXT NOT NULL);\")");
        let _ = writeln!(out, "            .map_err(|e| format!(\"create _r2r_migrations: {{e}}\"))?;");
        let _ = writeln!(out, "        for (name, sql) in to_apply {{");
        let _ = writeln!(out, "            let already: i64 = conn");
        let _ = writeln!(out, "                .query_row(\"SELECT COUNT(*) FROM _r2r_migrations WHERE name = ?1\", [name.as_str()], |row| row.get(0))");
        let _ = writeln!(out, "                .map_err(|e| format!(\"check migration `{{name}}`: {{e}}\"))?;");
        let _ = writeln!(out, "            if already == 0 {{");
        let _ = writeln!(out, "                conn.execute_batch(&sql).map_err(|e| format!(\"apply migration `{{name}}`: {{e}}\"))?;");
        let _ = writeln!(out, "                conn.execute(\"INSERT INTO _r2r_migrations (name, applied_at) VALUES (?1, datetime('now'))\", [name.as_str()])");
        let _ = writeln!(out, "                    .map_err(|e| format!(\"record migration `{{name}}`: {{e}}\"))?;");
        let _ = writeln!(out, "                newly_applied.push(name);");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "    let count = newly_applied.len();");
        let _ = writeln!(out, "    handle.applied_migrations.extend(newly_applied);");
        let _ = writeln!(out, "    Ok(count)");
        let _ = writeln!(out, "}}");
    }
    let _ = writeln!(out);

    let rec_map: BTreeMap<&str, &[crate::ir::RecordFieldSpec]> = ir
        .records
        .iter()
        .map(|r| (r.name.as_str(), r.fields.as_slice()))
        .collect();

    let _ = writeln!(out, "/// Prepare every declared query/execute against SQLite and verify record columns.");
    let _ = writeln!(out, "pub async fn prepare_all_queries(handle: &mut DbHandle) -> Result<usize, String> {{");
    let _ = writeln!(out, "    {{");
    if ir.queries.is_empty() && ir.executes.is_empty() && model_plans.is_empty() {
        let _ = writeln!(out, "        let _conn = handle.lock_writer()?;");
    } else {
        let _ = writeln!(out, "        let conn = handle.lock_writer()?;");
    }
    for (idx, q) in ir.queries.iter().enumerate() {
        let const_name = &q_binds[idx].0;
        if let Some(rec_name) = q.returns.referenced_record() {
            let _ = writeln!(out, "        {{");
            let _ = writeln!(out, "            let stmt = conn.prepare({const_name}).map_err(|e| format!(\"prepare query `{}`: {{e}}\" ))?;", q.name);
            let _ = writeln!(out, "            let cols: Vec<&str> = stmt.column_names().into_iter().collect();");
            if let Some(fields) = rec_map.get(rec_name) {
                for f in *fields {
                    let _ = writeln!(out, "            if !cols.iter().any(|c| *c == {}) {{", rust_str_lit(&f.name));
                    let _ = writeln!(out, "                return Err(\"query `{}` missing column `{}` for record `{rec_name}`\".to_string());", q.name, f.name);
                    let _ = writeln!(out, "            }}");
                }
            }
            let _ = writeln!(out, "        }}");
        } else {
            let _ = writeln!(out, "        let _ = conn.prepare({const_name}).map_err(|e| format!(\"prepare query `{}`: {{e}}\" ))?;", q.name);
        }
    }
    for (idx, ex) in ir.executes.iter().enumerate() {
        let const_name = &ex_binds[idx].0;
        let _ = writeln!(out, "        let _ = conn.prepare({const_name}).map_err(|e| format!(\"prepare execute `{}`: {{e}}\" ))?;", ex.name);
    }
    emit_sqlite_model_prepares(model_plans, out);
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    handle.prepared_queries = QUERY_SPECS.len();");
    let _ = writeln!(out, "    Ok(handle.prepared_queries)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    if existing_db {
        let _ = writeln!(out, "/// existing_db: true connects to the live database and verifies only declared queries (no DDL).");
        let _ = writeln!(out, "pub async fn schema_check() -> Result<usize, String> {{");
        let _ = writeln!(out, "    let mut handle = open_db().await?;");
        let _ = writeln!(out, "    run_migrations(&mut handle).await?;");
        let _ = writeln!(out, "    prepare_all_queries(&mut handle).await");
        let _ = writeln!(out, "}}");
    } else {
        let _ = writeln!(out, "/// Offline-safe SQLite schema & query verification using an in-memory database.");
        let _ = writeln!(out, "pub async fn schema_check() -> Result<usize, String> {{");
        let _ = writeln!(out, "    let mut handle = open_db_at(\":memory:\", 1)?;");
        let _ = writeln!(out, "    run_migrations(&mut handle).await?;");
        let _ = writeln!(out, "    prepare_all_queries(&mut handle).await");
        let _ = writeln!(out, "}}");
    }
    let _ = writeln!(out);

    for rec in &ir.records {
        let row_param = if rec.fields.is_empty() { "_row" } else { "row" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_row_{}({row_param}: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{}> {{", to_snake(&rec.name), rec.name);
        let _ = writeln!(out, "    Ok({} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "        {}: row.get::<_, {}>({})?,", f.name, f.rust_type(), rust_str_lit(&f.name));
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
    emit_sqlite_model_decoders(ir, out);

    for (idx, q) in ir.queries.iter().enumerate() {
        let (const_name, order) = &q_binds[idx];
        let ret_ty = q.returns.rust_type();
        let params_sig = if q.args.is_empty() {
            String::new()
        } else {
            format!(", params: &{}Params", to_pascal(&q.name))
        };
        let params_arg = if q.args.is_empty() { "" } else { ", params" };
        let is_write = q.effects.contains(&Effect::DbWrite);
        let lock_fn = if is_write { "lock_writer" } else { "lock_reader" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub fn {}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
        let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
        emit_sqlite_tuple_bind(&q.args, order, out);
        match &q.returns {
            QueryReturn::Scalar(s) => {
                let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, {}>(0)).map_err(|e| format!(\"query `{}`: {{e}}\" ))", s.as_rust(), q.name);
            }
            QueryReturn::Record(rec) => {
                let _ = writeln!(out, "    stmt.query_row(bound, decode_row_{}).map_err(|e| format!(\"query `{}`: {{e}}\" ))", to_snake(rec), q.name);
            }
            QueryReturn::OptionalRecord(rec) => {
                let _ = writeln!(out, "    match stmt.query_row(bound, decode_row_{}) {{", to_snake(rec));
                let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{}`: {{e}}\" )),", q.name);
                let _ = writeln!(out, "    }}");
            }
            QueryReturn::ListRecord(rec) => {
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, decode_row_{}).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", to_snake(rec), q.name);
                let _ = writeln!(out, "    let mut out = Vec::new();");
                let _ = writeln!(out, "    for item in rows {{");
                let _ = writeln!(out, "        out.push(item.map_err(|e| format!(\"query `{}` row: {{e}}\" ))?);", q.name);
                let _ = writeln!(out, "    }}");
                let _ = writeln!(out, "    Ok(out)");
            }
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
        emit_otel_sync_open(out, &ret_ty, enable_otel);
        let _ = writeln!(out, "    let conn = handle.{lock_fn}()?;");
        let _ = writeln!(out, "    {}_on_conn(&conn{params_arg})", q.name);
        emit_otel_sync_close(out, &q.name, enable_otel);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);

        match &q.returns {
            QueryReturn::ListRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn for_each_{}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>", q.name);
                    let _ = writeln!(out, "where F: FnMut(&{rec}Ref<'_>) -> Result<(), String> {{");
                    emit_otel_sync_open(out, "()", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}()?;");
                    let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
                    emit_sqlite_hoist_indices(fields, "", "v_", &q.name, "    ", out);
                    emit_sqlite_tuple_bind(&q.args, order, out);
                    let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                    let _ = writeln!(out, "    while let Some(row) = rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))? {{", q.name);
                    emit_sqlite_decode_ref_fields(fields, "v_", &q.name, "        ", out);
                    let _ = writeln!(out, "        let ref_row = ");
                    emit_sqlite_ref_struct_literal(rec, fields, "v_", "        ", out);
                    let _ = writeln!(out, "        ;");
                    let _ = writeln!(out, "        f(&ref_row)?;");
                    let _ = writeln!(out, "    }}");
                    let _ = writeln!(out, "    Ok(())");
                    emit_otel_sync_close(out, &format!("for_each_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::Record(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<R, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    emit_otel_sync_open(out, "R", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}()?;");
                    let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
                    emit_sqlite_hoist_indices(fields, "", "v_", &q.name, "    ", out);
                    emit_sqlite_tuple_bind(&q.args, order, out);
                    let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                    let _ = writeln!(out, "    let Some(row) = rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))? else {{ return Err(\"query `{}`: no rows\".to_string()); }};", q.name, q.name);
                    emit_sqlite_decode_ref_fields(fields, "v_", &q.name, "    ", out);
                    let _ = writeln!(out, "    let ref_row = ");
                    emit_sqlite_ref_struct_literal(rec, fields, "v_", "    ", out);
                    let _ = writeln!(out, "    ;");
                    let _ = writeln!(out, "    f(&ref_row)");
                    emit_otel_sync_close(out, &format!("with_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::OptionalRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    emit_otel_sync_open(out, "Option<R>", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}()?;");
                    let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
                    emit_sqlite_hoist_indices(fields, "", "v_", &q.name, "    ", out);
                    emit_sqlite_tuple_bind(&q.args, order, out);
                    let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                    let _ = writeln!(out, "    let Some(row) = rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))? else {{ return Ok(None); }};", q.name);
                    emit_sqlite_decode_ref_fields(fields, "v_", &q.name, "    ", out);
                    let _ = writeln!(out, "    let ref_row = ");
                    emit_sqlite_ref_struct_literal(rec, fields, "v_", "    ", out);
                    let _ = writeln!(out, "    ;");
                    let _ = writeln!(out, "    f(&ref_row).map(Some)");
                    emit_otel_sync_close(out, &format!("with_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::Scalar(_) => {}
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
        let _ = writeln!(out, "pub fn {}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{", ex.name);
        let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", ex.name);
        emit_sqlite_tuple_bind(&ex.args, order, out);
        let _ = writeln!(out, "    let affected = stmt.execute(bound).map_err(|e| format!(\"execute `{}`: {{e}}\" ))?;", ex.name);
        let _ = writeln!(out, "    Ok(affected as u64)");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{", ex.name);
        emit_otel_sync_open(out, "u64", enable_otel);
        let _ = writeln!(out, "    let conn = handle.lock_writer()?;");
        let _ = writeln!(out, "    {}_on_conn(&conn{params_arg})", ex.name);
        emit_otel_sync_close(out, &ex.name, enable_otel);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    emit_sqlite_model_fns(model_plans, enable_otel, out);
}
