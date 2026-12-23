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
use std::collections::{BTreeMap, BTreeSet};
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
    let uses_udf = crate::emit_sqlite_udf::uses_action_text_attachable_ids(ir);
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
    let cache_plan = crate::emit_sqlite_cache::analyze_sqlite_cache(ir, model_plans);
    emit_sqlite_model_consts(model_plans, out);
    let _ = writeln!(out, "const DB_TABLE_GEN_COUNT: usize = {};", cache_plan.slot_count.max(1));
    out.push_str(crate::emit_sqlite_rt::SQLITE_ASYNC_RT);
    crate::emit_sqlite_rt::emit_sqlite_handle_and_tx_fns(out);

    if uses_udf {
        crate::emit_sqlite_udf::emit_attachable_udf_runtime(out);
    }
    let _ = writeln!(out, "/// Open a SQLite WAL database handle at `target` with `reader_count` read-only WAL readers.");
    let _ = writeln!(out, "pub fn open_db_at(target: &str, reader_count: usize) -> Result<DbHandle, String> {{ open_db_with_replica(target, None, reader_count) }}");
    let _ = writeln!(out, "/// Open a SQLite WAL database handle with an optional read-only replica path.");
    let _ = writeln!(out, "pub fn open_db_with_replica(target: &str, reading_target: Option<&str>, reader_count: usize) -> Result<DbHandle, String> {{");
    let _ = writeln!(out, "    let read_target_opt: Option<String> = reading_target.map(str::trim).filter(|s| !s.is_empty() && *s != target).map(str::to_string);");
    let _ = writeln!(out, "    if target.trim().is_empty() {{");
    let _ = writeln!(out, "        return Err(format!(\"missing sqlite database path (set {{DB_ENV_VAR}})\"));");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    let is_memory = target == \":memory:\";");
    let _ = writeln!(out, "    let mut writer = if is_memory {{");
    let _ = writeln!(out, "        ::rusqlite::Connection::open_in_memory()");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(out, "        ::rusqlite::Connection::open_with_flags(target, ::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | ::rusqlite::OpenFlags::SQLITE_OPEN_CREATE | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    .map_err(|e| format!(\"sqlite open `{{target}}`: {{e}}\"))?;");
    let _ = writeln!(out, "    writer");
    let _ = writeln!(out, "        .execute_batch(\"PRAGMA journal_mode = WAL;\\nPRAGMA synchronous = NORMAL;\\nPRAGMA foreign_keys = ON;\\nPRAGMA busy_timeout = 5000;\\nPRAGMA cache_size = -32000;\\nPRAGMA temp_store = MEMORY;\")");
    let _ = writeln!(out, "        .map_err(|e| format!(\"sqlite writer pragmas: {{e}}\"))?;");
    let _ = writeln!(out, "    writer.set_prepared_statement_cache_capacity(256);");
    if uses_udf {
        let _ = writeln!(out, "    register_sqlite_udfs(&writer)?;");
    }
    let _ = writeln!(out, "    let mut readers = Vec::new();");
    let _ = writeln!(out, "    let wal_state = std::sync::Arc::new(WalCheckpointState::new());");
    let _ = writeln!(out, "    let table_gens = std::sync::Arc::new(TableGenTable::new());");
    let _ = writeln!(out, "    if !is_memory {{");
    let _ = writeln!(out, "        let _ = writer.execute_batch(\"PRAGMA wal_autocheckpoint = 0;\\nPRAGMA journal_size_limit = 67108864;\");");
    let _ = writeln!(out, "        writer.wal_hook(Some(db_note_wal_size)).map_err(|e| format!(\"sqlite wal_hook `{{target}}`: {{e}}\"))?;");
    let _ = writeln!(out, "        if let Ok(cp_conn) = ::rusqlite::Connection::open_with_flags(target, ::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX) {{");
    let _ = writeln!(out, "            let _ = cp_conn.execute_batch(\"PRAGMA synchronous = NORMAL;\\nPRAGMA busy_timeout = 5000;\\nPRAGMA wal_autocheckpoint = 0;\\nPRAGMA cache_size = -32000;\\nPRAGMA temp_store = MEMORY;\\nPRAGMA journal_size_limit = 67108864;\");");
    let _ = writeln!(out, "            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);");
    let _ = writeln!(out, "            let cp_wal = wal_state.clone();");
    let _ = writeln!(out, "            if std::thread::Builder::new().name(\"r2r-sqlite-checkpointer\".into()).spawn(move || {{");
    let _ = writeln!(out, "                while rx.recv().is_ok() {{");
    let _ = writeln!(out, "                    if cp_wal.restart_wanted.load(std::sync::atomic::Ordering::Acquire) {{ continue; }}");
    let _ = writeln!(out, "                    let _g = cp_wal.checkpoint_running.lock().unwrap_or_else(|p| p.into_inner());");
    let _ = writeln!(out, "                    let _ = db_checkpoint_stats(&cp_conn, \"PRAGMA wal_checkpoint(PASSIVE)\");");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}).is_ok() {{ if let Ok(mut w) = wal_state.checkpoint_wake.lock() {{ *w = Some(tx); }} }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    let reader_path = read_target_opt.as_deref().unwrap_or(target);");
    let _ = writeln!(out, "    if (!is_memory || read_target_opt.is_some()) && reader_path != \":memory:\" {{");
    let _ = writeln!(out, "        let count = reader_count.clamp(1, 64);");
    let _ = writeln!(out, "        let flags = ::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;");
    let _ = writeln!(out, "        for _ in 0..count {{");
    let _ = writeln!(out, "            let r = ::rusqlite::Connection::open_with_flags(reader_path, flags)");
    let _ = writeln!(out, "                .map_err(|e| format!(\"sqlite open reader `{{reader_path}}`: {{e}}\"))?;");
    let _ = writeln!(out, "            r.execute_batch(\"PRAGMA busy_timeout = 5000;\\nPRAGMA query_only = ON;\\nPRAGMA cache_size = -32000;\\nPRAGMA temp_store = MEMORY;\")");
    let _ = writeln!(out, "                .map_err(|e| format!(\"sqlite reader pragmas: {{e}}\"))?;");
    let _ = writeln!(out, "            r.set_prepared_statement_cache_capacity(256);");
    if uses_udf {
        let _ = writeln!(out, "            register_sqlite_udfs(&r)?;");
    }
    let _ = writeln!(out, "            readers.push(std::sync::Mutex::new(r));");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    if cache_plan.has_any_cache() {
        let _ = writeln!(out, "    let observer_stop = if !is_memory {{ spawn_sqlite_observer(target, table_gens.clone()) }} else {{ None }};");
    } else {
        let _ = writeln!(out, "    let observer_stop = None;");
    }
    let _ = writeln!(out, "    let writer = std::sync::Arc::new(std::sync::Mutex::new(writer));");
    let _ = writeln!(out, "    let mut writer_tx = None;");
    let _ = writeln!(out, "    if !is_memory {{");
    let _ = writeln!(out, "        let (wtx, wrx) = std::sync::mpsc::sync_channel::<WriterTxJob>(256);");
    let _ = writeln!(out, "        let w_conn = writer.clone();");
    let _ = writeln!(out, "        let w_wal = wal_state.clone();");
    let _ = writeln!(out, "        let w_gens = table_gens.clone();");
    let _ = writeln!(out, "        if std::thread::Builder::new().name(\"r2r-sqlite-writer\".into()).spawn(move || {{");
    let _ = writeln!(out, "            let mut batch: std::collections::VecDeque<WriterTxJob> = std::collections::VecDeque::with_capacity(DB_WRITE_BATCH_MAX);");
    let _ = writeln!(out, "            while let Ok(first) = wrx.recv() {{");
    let _ = writeln!(out, "                batch.push_back(first);");
    let _ = writeln!(out, "                while batch.len() < DB_WRITE_BATCH_MAX {{");
    let _ = writeln!(out, "                    match wrx.try_recv() {{ Ok(next) => batch.push_back(next), Err(_) => break }}");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "                let mut conn = w_conn.lock().unwrap_or_else(|p| p.into_inner());");
    let _ = writeln!(out, "                run_writer_batch(&mut conn, &mut batch, &w_wal, &w_gens, false);");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}).is_ok() {{ writer_tx = Some(wtx); }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(DbHandle {{");
    let _ = writeln!(out, "        db_id: NEXT_DB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),");
    let _ = writeln!(out, "        is_memory,");
    let _ = writeln!(out, "        writer,");
    let _ = writeln!(out, "        writer_gate: AsyncGate::new(),");
    let _ = writeln!(out, "        writer_tx,");
    let _ = writeln!(out, "        wal_state,");
    let _ = writeln!(out, "        table_gens,");
    let _ = writeln!(out, "        observer_stop,");
    let _ = writeln!(out, "        readers,");
    let _ = writeln!(out, "        next_reader: std::sync::atomic::AtomicUsize::new(0),");
    let _ = writeln!(out, "        adapter: DB_ADAPTER,");
    let _ = writeln!(out, "        target: target.to_string(),");
    let _ = writeln!(out, "        reading_target: read_target_opt,");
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
    let _ = writeln!(out, "    let reading_target = if !DB_READING_ENV_VAR.is_empty() {{ std::env::var(DB_READING_ENV_VAR).ok().filter(|s| !s.trim().is_empty()) }} else {{ None }}.or_else(|| if !DB_READING_DEFAULT_PATH.is_empty() {{ Some(DB_READING_DEFAULT_PATH.to_string()) }} else {{ None }});");
    let _ = writeln!(out, "    let reader_count = if reading_target.is_some() {{ (DB_READING_DEFAULT_POOL as usize).clamp(1, 64) }} else {{ pool_size }};");
    let _ = writeln!(out, "    open_db_with_replica(&target, reading_target.as_deref(), reader_count)");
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
        let _ = writeln!(out, "        DB_WAL_PAGES.with(|p| p.set(0));");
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
        let _ = writeln!(out, "    if DB_WAL_PAGES.with(|p| p.replace(0)) > 0 {{ handle.table_gens.own_commits.fetch_add(1, std::sync::atomic::Ordering::Release); }}");
        let _ = writeln!(out, "    handle.table_gens.bump_all();");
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

    crate::emit_sqlite_rt::emit_sqlite_record_decoders(&ir.records, out);
    emit_sqlite_model_decoders(ir, out);
    let hydrated_recs: BTreeSet<&str> = ir.records.iter().filter(|r| !r.hydrated_fields.is_empty()).map(|r| r.name.as_str()).collect();
    let query_map: BTreeMap<&str, &crate::ir::QuerySpec> = ir.queries.iter().map(|q| (q.name.as_str(), q)).collect();
    for rec in &ir.records {
        if !rec.hydrated_fields.is_empty() {
            crate::emit_hydrate::emit_sqlite_hydrate_fn(rec, &query_map, out);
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
        let is_write = q.effects.contains(&Effect::DbWrite);
        let lock_fn = if is_write { "lock_writer()" } else { "lock_for_read(current_db_role())" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub fn {}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
        if is_write {
            let wmask = cache_plan.query_write_masks.get(&q.name).copied().unwrap_or(u64::MAX);
            let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
        }
        let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
        emit_sqlite_tuple_bind(&q.args, order, out);
        match &q.returns {
            QueryReturn::Scalar(s) if is_write => {
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                let _ = writeln!(out, "    let first = match rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))? {{ Some(r) => Some(r.get::<_, {}>(0).map_err(|e| format!(\"query `{}`: {{e}}\" ))?), None => None }};", q.name, s.as_rust(), q.name);
                let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))?.is_some() {{}}", q.name);
                let _ = writeln!(out, "    first.ok_or_else(|| \"query `{}`: no rows\".to_string())", q.name);
            }
            QueryReturn::Scalar(s) => {
                let _ = writeln!(out, "    stmt.query_row(bound, |row| row.get::<_, {}>(0)).map_err(|e| format!(\"query `{}`: {{e}}\" ))", s.as_rust(), q.name);
            }
            QueryReturn::OptionalScalar(s) if is_write => {
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                let _ = writeln!(out, "    let first = match rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))? {{ Some(r) => r.get::<_, Option<{}>>(0).map_err(|e| format!(\"query `{}`: {{e}}\" ))?, None => None }};", q.name, s.as_rust(), q.name);
                let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))?.is_some() {{}}", q.name);
                let _ = writeln!(out, "    Ok(first)");
            }
            QueryReturn::OptionalScalar(s) => {
                let _ = writeln!(out, "    match stmt.query_row(bound, |row| row.get::<_, Option<{}>>(0)) {{", s.as_rust());
                let _ = writeln!(out, "        Ok(v) => Ok(v),");
                let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{}`: {{e}}\" )),", q.name);
                let _ = writeln!(out, "    }}");
            }
            QueryReturn::Record(rec) if is_write => {
                let row_mut = if hydrated_recs.contains(rec.as_str()) { "mut " } else { "" };
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                let _ = writeln!(out, "    let first = match rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))? {{ Some(r) => Some(decode_row_{}(r).map_err(|e| format!(\"query `{}`: {{e}}\" ))?), None => None }};", q.name, to_snake(rec), q.name);
                let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))?.is_some() {{}}", q.name);
                let _ = writeln!(out, "    drop(rows); drop(stmt);");
                let _ = writeln!(out, "    let {row_mut}row = first.ok_or_else(|| \"query `{}`: no rows\".to_string())?;", q.name);
                if hydrated_recs.contains(rec.as_str()) { let _ = writeln!(out, "    hydrate_{}(conn, &mut row)?;", to_snake(rec)); }
                let _ = writeln!(out, "    Ok(row)");
            }
            QueryReturn::Record(rec) => {
                if hydrated_recs.contains(rec.as_str()) {
                    let _ = writeln!(out, "    let mut row = stmt.query_row(bound, decode_row_{}).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", to_snake(rec), q.name);
                    let _ = writeln!(out, "    drop(stmt);");
                    let _ = writeln!(out, "    hydrate_{}(conn, &mut row)?;", to_snake(rec));
                    let _ = writeln!(out, "    Ok(row)");
                } else {
                    let _ = writeln!(out, "    stmt.query_row(bound, decode_row_{}).map_err(|e| format!(\"query `{}`: {{e}}\" ))", to_snake(rec), q.name);
                }
            }
            QueryReturn::OptionalRecord(rec) if is_write => {
                let opt_mut = if hydrated_recs.contains(rec.as_str()) { "mut " } else { "" };
                let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                let _ = writeln!(out, "    let {opt_mut}opt = match rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))? {{ Some(r) => Some(decode_row_{}(r).map_err(|e| format!(\"query `{}`: {{e}}\" ))?), None => None }};", q.name, to_snake(rec), q.name);
                let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}`: {{e}}\" ))?.is_some() {{}}", q.name);
                let _ = writeln!(out, "    drop(rows); drop(stmt);");
                if hydrated_recs.contains(rec.as_str()) { let _ = writeln!(out, "    if let Some(ref mut v) = opt {{ hydrate_{}(conn, v)?; }}", to_snake(rec)); }
                let _ = writeln!(out, "    Ok(opt)");
            }
            QueryReturn::OptionalRecord(rec) => {
                if hydrated_recs.contains(rec.as_str()) {
                    let _ = writeln!(out, "    let opt = match stmt.query_row(bound, decode_row_{}) {{", to_snake(rec));
                    let _ = writeln!(out, "        Ok(v) => Some(v),");
                    let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => None,");
                    let _ = writeln!(out, "        Err(e) => return Err(format!(\"query `{}`: {{e}}\" )),", q.name);
                    let _ = writeln!(out, "    }};");
                    let _ = writeln!(out, "    drop(stmt);");
                    let _ = writeln!(out, "    if let Some(mut v) = opt {{");
                    let _ = writeln!(out, "        hydrate_{}(conn, &mut v)?;", to_snake(rec));
                    let _ = writeln!(out, "        Ok(Some(v))");
                    let _ = writeln!(out, "    }} else {{");
                    let _ = writeln!(out, "        Ok(None)");
                    let _ = writeln!(out, "    }}");
                } else {
                    let _ = writeln!(out, "    match stmt.query_row(bound, decode_row_{}) {{", to_snake(rec));
                    let _ = writeln!(out, "        Ok(v) => Ok(Some(v)),");
                    let _ = writeln!(out, "        Err(::rusqlite::Error::QueryReturnedNoRows) => Ok(None),");
                    let _ = writeln!(out, "        Err(e) => Err(format!(\"query `{}`: {{e}}\" )),", q.name);
                    let _ = writeln!(out, "    }}");
                }
            }
            QueryReturn::ListRecord(rec) => {
                let _ = writeln!(out, "    let __idx = RowIdx{rec}::from_stmt(&stmt).map_err(|e| format!(\"query `{}` cols: {{e}}\" ))?;", q.name);
                let _ = writeln!(out, "    let rows = stmt.query_map(bound, |r| decode_row_{}_idx(r, &__idx)).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", to_snake(rec), q.name);
                let _ = writeln!(out, "    let mut out = Vec::new();");
                let _ = writeln!(out, "    for item in rows {{");
                let _ = writeln!(out, "        out.push(item.map_err(|e| format!(\"query `{}` row: {{e}}\" ))?);", q.name);
                let _ = writeln!(out, "    }}");
                if hydrated_recs.contains(rec.as_str()) {
                    let _ = writeln!(out, "    drop(stmt);");
                    let _ = writeln!(out, "    for row in &mut out {{");
                    let _ = writeln!(out, "        hydrate_{}(conn, row)?;", to_snake(rec));
                    let _ = writeln!(out, "    }}");
                }
                let _ = writeln!(out, "    Ok(out)");
            }
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        if !is_write {
            if let Some(cp) = cache_plan.cached_queries.get(&q.name) {
                crate::emit_sqlite_rt::emit_sqlite_cached_async_fn(&q.name, &params_sig, params_arg, cp, false, enable_otel, out);
            } else {
                let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
                emit_otel_sync_open(out, &ret_ty, enable_otel);
                let _ = writeln!(out, "    let conn = handle.{lock_fn}?;");
                let _ = writeln!(out, "    {}_on_conn(&conn{params_arg})", q.name);
                emit_otel_sync_close(out, &q.name, enable_otel);
                let _ = writeln!(out, "}}");
                let _ = writeln!(out);
            }
        } else {
            let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<{ret_ty}, String> {{", q.name);
            let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
            let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;");
            emit_otel_sync_open(out, &ret_ty, enable_otel);
            let _ = writeln!(out, "    let conn = handle.{lock_fn}?;");
            let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0));");
            let _ = writeln!(out, "    db_clear_table_write_mask();");
            let _ = writeln!(out, "    let out = {}_on_conn(&conn{params_arg});", q.name);
            let _ = writeln!(out, "    if out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
            let _ = writeln!(out, "    out");
            emit_otel_sync_close(out, &q.name, enable_otel);
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }

        let wmask = cache_plan.query_write_masks.get(&q.name).copied().unwrap_or(u64::MAX);
        match &q.returns {
            QueryReturn::ListRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn for_each_{}_ref<F>(handle: &DbHandle{params_sig}, mut f: F) -> Result<(), String>", q.name);
                    let _ = writeln!(out, "where F: FnMut(&{rec}Ref<'_>) -> Result<(), String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;"); }
                    emit_otel_sync_open(out, "()", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}?;");
                    if is_write {
                        let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); db_note_table_write({wmask:#x}u64);");
                        let _ = writeln!(out, "    let __out: Result<(), String> = (|| {{");
                    }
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
                    if is_write {
                        let _ = writeln!(out, "    }})();");
                        let _ = writeln!(out, "    if __out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
                        let _ = writeln!(out, "    __out");
                    }
                    emit_otel_sync_close(out, &format!("for_each_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::Record(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<R, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;"); }
                    emit_otel_sync_open(out, "R", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}?;");
                    if is_write {
                        let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); db_note_table_write({wmask:#x}u64);");
                        let _ = writeln!(out, "    let __out: Result<R, String> = (|| {{");
                    }
                    let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
                    emit_sqlite_hoist_indices(fields, "", "v_", &q.name, "    ", out);
                    emit_sqlite_tuple_bind(&q.args, order, out);
                    let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                    let _ = writeln!(out, "    let __res = {{");
                    let _ = writeln!(out, "        let Some(row) = rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))? else {{ return Err(\"query `{}`: no rows\".to_string()); }};", q.name, q.name);
                    emit_sqlite_decode_ref_fields(fields, "v_", &q.name, "        ", out);
                    let _ = writeln!(out, "        let ref_row = ");
                    emit_sqlite_ref_struct_literal(rec, fields, "v_", "        ", out);
                    let _ = writeln!(out, "        ;");
                    let _ = writeln!(out, "        f(&ref_row)");
                    let _ = writeln!(out, "    }};");
                    if is_write {
                        let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))?.is_some() {{}}", q.name);
                        let _ = writeln!(out, "    __res");
                        let _ = writeln!(out, "    }})();");
                        let _ = writeln!(out, "    if __out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
                        let _ = writeln!(out, "    __out");
                    } else {
                        let _ = writeln!(out, "    __res");
                    }
                    emit_otel_sync_close(out, &format!("with_{}_ref", q.name), enable_otel);
                    let _ = writeln!(out, "}}");
                    let _ = writeln!(out);
                }
            }
            QueryReturn::OptionalRecord(rec) => {
                if let Some(fields) = rec_map.get(rec.as_str()) {
                    let _ = writeln!(out, "pub async fn with_{}_ref<R, F>(handle: &DbHandle{params_sig}, f: F) -> Result<Option<R>, String>", q.name);
                    let _ = writeln!(out, "where F: FnOnce(&{rec}Ref<'_>) -> Result<R, String> {{");
                    if is_write { let _ = writeln!(out, "    guard_write_role(current_db_role())?;"); let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;"); }
                    emit_otel_sync_open(out, "Option<R>", enable_otel);
                    let _ = writeln!(out, "    let conn = handle.{lock_fn}?;");
                    if is_write {
                        let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); db_note_table_write({wmask:#x}u64);");
                        let _ = writeln!(out, "    let __out: Result<Option<R>, String> = (|| {{");
                    }
                    let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", q.name);
                    emit_sqlite_hoist_indices(fields, "", "v_", &q.name, "    ", out);
                    emit_sqlite_tuple_bind(&q.args, order, out);
                    let _ = writeln!(out, "    let mut rows = stmt.query(bound).map_err(|e| format!(\"query `{}`: {{e}}\" ))?;", q.name);
                    let _ = writeln!(out, "    let __res = match rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))? {{", q.name);
                    let _ = writeln!(out, "        Some(row) => {{");
                    emit_sqlite_decode_ref_fields(fields, "v_", &q.name, "            ", out);
                    let _ = writeln!(out, "            let ref_row = ");
                    emit_sqlite_ref_struct_literal(rec, fields, "v_", "            ", out);
                    let _ = writeln!(out, "            ;");
                    let _ = writeln!(out, "            f(&ref_row).map(Some)");
                    let _ = writeln!(out, "        }}");
                    let _ = writeln!(out, "        None => Ok(None),");
                    let _ = writeln!(out, "    }};");
                    if is_write {
                        let _ = writeln!(out, "    while rows.next().map_err(|e| format!(\"query `{}` row: {{e}}\" ))?.is_some() {{}}", q.name);
                        let _ = writeln!(out, "    __res");
                        let _ = writeln!(out, "    }})();");
                        let _ = writeln!(out, "    if __out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
                        let _ = writeln!(out, "    __out");
                    } else {
                        let _ = writeln!(out, "    __res");
                    }
                    emit_otel_sync_close(out, &format!("with_{}_ref", q.name), enable_otel);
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
        let wmask = cache_plan.execute_write_masks.get(&ex.name).copied().unwrap_or(u64::MAX);
        let _ = writeln!(out, "pub fn {}_on_conn(conn: &::rusqlite::Connection{params_sig}) -> Result<u64, String> {{", ex.name);
        let _ = writeln!(out, "    db_note_table_write({wmask:#x}u64);");
        let _ = writeln!(out, "    let mut stmt = conn.prepare_cached({const_name}).map_err(|e| format!(\"prepare `{}`: {{e}}\" ))?;", ex.name);
        emit_sqlite_tuple_bind(&ex.args, order, out);
        let _ = writeln!(out, "    let affected = stmt.execute(bound).map_err(|e| format!(\"execute `{}`: {{e}}\" ))?;", ex.name);
        let _ = writeln!(out, "    Ok(affected as u64)");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let _ = writeln!(out, "pub async fn {}(handle: &DbHandle{params_sig}) -> Result<u64, String> {{", ex.name);
        let _ = writeln!(out, "    guard_write_role(current_db_role())?;");
        let _ = writeln!(out, "    let _gate = handle.writer_gate.acquire().await;");
        emit_otel_sync_open(out, "u64", enable_otel);
        let _ = writeln!(out, "    let conn = handle.lock_writer()?;");
        let _ = writeln!(out, "    DB_WAL_PAGES.with(|p| p.set(0));");
        let _ = writeln!(out, "    db_clear_table_write_mask();");
        let _ = writeln!(out, "    let out = {}_on_conn(&conn{params_arg});", ex.name);
        let _ = writeln!(out, "    if out.is_ok() {{ handle.note_write_commit(&conn); }} else {{ DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); }}");
        let _ = writeln!(out, "    out");
        emit_otel_sync_close(out, &ex.name, enable_otel);
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    emit_sqlite_model_fns(ir, model_plans, &cache_plan, enable_otel, out);
    crate::emit_model_partial_update::emit_sqlite_model_partial_updates(ir, &cache_plan, enable_otel, out);
}

