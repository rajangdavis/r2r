use crate::emit_model::emit_models_and_serializers;
use crate::emit_model_sql::{emit_model_query_defs, synthesize_model_queries};
use crate::emit_stream::{emit_byte_sink_and_json_helpers, emit_record_ref_struct};
use crate::ir::{QueryArgSpec, SqlAdapter, SqlIr};
use crate::schema::emit_ddl;
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

pub(crate) use r2r_record::util::{rust_str_lit, to_pascal, to_snake};

fn sanitize_crate_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        format!("r2r_sql_{out}")
    } else {
        out
    }
}

/// Return the external Cargo dependencies required for the configured SQL adapter.
pub fn cargo_sql_deps(ir: &SqlIr) -> Vec<(&'static str, &'static str)> {
    let mut deps = match ir.database.as_ref().map(|d| d.adapter) {
        Some(SqlAdapter::Sqlite) => {
            let features = if crate::emit_sqlite_udf::uses_action_text_attachable_ids(ir) {
                r#"{ version = "0.42", features = ["bundled", "hooks", "functions"] }"#
            } else {
                r#"{ version = "0.42", features = ["bundled", "hooks"] }"#
            };
            vec![("rusqlite", features)]
        }
        Some(SqlAdapter::Mysql) => vec![(
            "sqlx",
            r#"{ version = "0.9", default-features = false, features = ["mysql", "runtime-tokio", "tls-rustls-ring-webpki"] }"#,
        )],
        Some(SqlAdapter::Postgres) => vec![(
            "sqlx",
            r#"{ version = "0.9", default-features = false, features = ["postgres", "runtime-tokio", "tls-rustls-ring-webpki"] }"#,
        )],
        None => Vec::new(),
    };
    if crate::model_r2b::sql_has_encrypts(ir) || crate::model_r2b::sql_has_token_generators(ir) {
        deps.push(("zeroize", "\"1\""));
        deps.push(("subtle", "\"2\""));
    }
    if crate::sql_has_digests(ir) {
        deps.push(("sha2", r#"{ version = "0.11", default-features = false }"#));
    }
    deps
}

pub(crate) fn emit_otel_sync_open(out: &mut String, ret_ty: &str, enable_otel: bool) {
    if enable_otel {
        let _ = writeln!(out, "    let __otel_t0 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "    let __otel_res = (|| -> Result<{ret_ty}, String> {{");
    }
}

pub(crate) fn emit_otel_sync_close(out: &mut String, op: &str, enable_otel: bool) {
    if enable_otel {
        let _ = writeln!(out, "    }})();");
        let _ = writeln!(
            out,
            "    __otel_db_finish(__otel_t0, \"sqlite\", {}, __otel_res)",
            rust_str_lit(op)
        );
    }
}

pub(crate) fn emit_otel_async_open(out: &mut String, ret_ty: &str, enable_otel: bool) {
    if enable_otel {
        let _ = writeln!(out, "    let __otel_t0 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "    let __otel_res: Result<{ret_ty}, String> = async {{");
    }
}

/// Async close that records `db.system` as the given database system tag
/// (`"mysql"` or `"postgresql"`).
pub(crate) fn emit_otel_async_close(
    out: &mut String,
    db_system: &str,
    op: &str,
    enable_otel: bool,
) {
    if enable_otel {
        let _ = writeln!(out, "    }}.await;");
        let _ = writeln!(
            out,
            "    __otel_db_finish(__otel_t0, {}, {}, __otel_res)",
            rust_str_lit(db_system),
            rust_str_lit(op)
        );
    }
}

fn emit_otel_db_helper(out: &mut String) {
    out.push_str(
        r##"#[allow(dead_code)]
fn __otel_db_finish<T>(
    t0: u128,
    system: &str,
    op: &str,
    res: Result<T, String>,
) -> Result<T, String> {
    let t1 = crate::otel::unix_time_nanos();
    crate::otel::record_child_span(
        "db.query",
        3,
        t0,
        t1,
        res.is_ok(),
        res.as_ref().err().map(|e| e.as_str()),
        &[("db.system", system), ("db.operation.name", op)],
    );
    res
}

"##,
    );
}

fn emit_redacted_debug_impl<'a>(
    struct_name: &str,
    fields: impl Iterator<Item = (&'a str, bool)>,
    extra: impl Iterator<Item = &'a str>,
    out: &mut String,
) {
    let _ = writeln!(out, "impl std::fmt::Debug for {struct_name} {{");
    let _ = writeln!(out, "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{");
    let _ = writeln!(out, "        f.debug_struct(\"{struct_name}\")");
    for (name, redacted) in fields {
        if redacted {
            let _ = writeln!(out, "            .field(\"{name}\", &\"[REDACTED]\")");
        } else {
            let _ = writeln!(out, "            .field(\"{name}\", &self.{name})");
        }
    }
    for name in extra {
        let _ = writeln!(out, "            .field(\"{name}\", &self.{name})");
    }
    let _ = writeln!(out, "            .finish()\n    }}\n}}\n");
}

fn emit_params_struct(struct_name: &str, args: &[QueryArgSpec], has_f64: bool, out: &mut String) {
    let redact = args.iter().any(|a| r2r_record::is_any_password_col_name(&a.name));
    let derive = match (redact, has_f64) {
        (false, true) => "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
        (false, false) => "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
        (true, true) => "#[derive(Clone, PartialEq, Serialize, Deserialize)]",
        (true, false) => "#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]",
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {struct_name} {{");
    for arg in args {
        let _ = writeln!(out, "    pub {}: {},", arg.name, arg.ty.as_rust());
    }
    let _ = writeln!(out, "}}\n");
    if redact {
        let iter = args.iter().map(|a| (a.name.as_str(), r2r_record::is_any_password_col_name(&a.name)));
        emit_redacted_debug_impl(struct_name, iter, std::iter::empty(), out);
    }
}

/// Emit `src/db.rs` containing typed records, SQL constants, parameter structs,
/// `QUERY_SPECS` metadata, schema DDL, embedded migrations, and adapter runtime.
pub fn emit_db_rs(ir: &SqlIr) -> String {
    emit_db_rs_with_otel(ir, false)
}

/// Emit `src/db.rs`, optionally instrumenting generated query, execute, and model
/// database functions with `crate::otel::record_child_span` CLIENT spans.
pub fn emit_db_rs_with_otel(ir: &SqlIr, enable_otel: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-sql for unit `{}`.", ir.name);
    let _ = writeln!(out, "#![allow(dead_code)]");
    if !ir.records.is_empty()
        || !ir.queries.is_empty()
        || !ir.executes.is_empty()
        || !ir.models.is_empty()
        || !ir.model_queries.is_empty()
    {
        let _ = writeln!(out, "use serde::{{Deserialize, Serialize}};");
    }
    let _ = writeln!(out);

    emit_byte_sink_and_json_helpers(&mut out);

    let mut used_stdlib = BTreeSet::new();
    for rec in &ir.records {
        let redact = rec.fields.iter().any(|f| r2r_record::is_any_password_col_name(&f.name));
        let derive = match (redact, rec.contains_f64_in(&ir.records), rec.methods.is_empty()) {
            (false, true, true) => "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
            (false, false, true) => "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
            (false, true, false) => "#[derive(Debug, Clone, PartialEq, Deserialize)]",
            (false, false, false) => "#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]",
            (true, true, true) => "#[derive(Clone, PartialEq, Serialize, Deserialize)]",
            (true, false, true) => "#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]",
            (true, true, false) => "#[derive(Clone, PartialEq, Deserialize)]",
            (true, false, false) => "#[derive(Clone, PartialEq, Eq, Deserialize)]",
        };
        let _ = writeln!(out, "{derive}");
        let _ = writeln!(out, "pub struct {} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "    pub {}: {},", f.name, f.rust_type());
        }
        for h in &rec.hydrated_fields {
            let _ = writeln!(out, "    pub {}: Vec<{}>,", h.name, h.item_record);
        }
        let _ = writeln!(out, "}}\n");
        if redact {
            let f_iter = rec.fields.iter().map(|f| (f.name.as_str(), r2r_record::is_any_password_col_name(&f.name)));
            let h_iter = rec.hydrated_fields.iter().map(|h| h.name.as_str());
            emit_redacted_debug_impl(&rec.name, f_iter, h_iter, &mut out);
        }
        if !rec.methods.is_empty() {
            crate::record_ext::emit_record_methods_and_serialize(rec, &ir.records, &mut used_stdlib, &mut out);
        }
        emit_record_ref_struct(&rec.name, &rec.fields, &mut out);
    }
    if !used_stdlib.is_empty() {
        out.push_str(&r2r_core::body::emit_stdlib_runtime(&used_stdlib));
    }

    emit_models_and_serializers(ir, &mut out);
    let model_plans = synthesize_model_queries(ir);
    emit_model_query_defs(&model_plans, &mut out);

    for q in &ir.queries {
        let const_name = format!("SQL_{}", q.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(q.sql.trim()));
        emit_params_struct(&format!("{}Params", to_pascal(&q.name)), &q.args, q.contains_f64(), &mut out);
    }

    for ex in &ir.executes {
        let const_name = format!("SQL_{}", ex.name.to_ascii_uppercase());
        let _ = writeln!(out, "pub const {const_name}: &str = {};", rust_str_lit(ex.sql.trim()));
        emit_params_struct(&format!("{}Params", to_pascal(&ex.name)), &ex.args, ex.contains_f64(), &mut out);
    }

    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub enum QueryKind {{");
    let _ = writeln!(out, "    Query,");
    let _ = writeln!(out, "    Execute,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct QueryMeta {{");
    let _ = writeln!(out, "    pub name: &'static str,");
    let _ = writeln!(out, "    pub kind: QueryKind,");
    let _ = writeln!(out, "    pub sql: &'static str,");
    let _ = writeln!(out, "    pub placeholders: &'static [&'static str],");
    let _ = writeln!(out, "    pub return_type: &'static str,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub const QUERY_SPECS: &[QueryMeta] = &[");
    for q in &ir.queries {
        let const_name = format!("SQL_{}", q.name.to_ascii_uppercase());
        let phs: Vec<String> = q.placeholders.iter().map(|p| rust_str_lit(p)).collect();
        let _ = writeln!(
            out,
            "    QueryMeta {{ name: {}, kind: QueryKind::Query, sql: {const_name}, placeholders: &[{}], return_type: {} }},",
            rust_str_lit(&q.name),
            phs.join(", "),
            rust_str_lit(&q.returns.rust_type()),
        );
    }
    for ex in &ir.executes {
        let const_name = format!("SQL_{}", ex.name.to_ascii_uppercase());
        let phs: Vec<String> = ex.placeholders.iter().map(|p| rust_str_lit(p)).collect();
        let _ = writeln!(
            out,
            "    QueryMeta {{ name: {}, kind: QueryKind::Execute, sql: {const_name}, placeholders: &[{}], return_type: \"u64\" }},",
            rust_str_lit(&ex.name),
            phs.join(", "),
        );
    }
    for plan in &model_plans {
        for s in std::iter::once(&plan.primary_sql).chain(plan.secondary_sql.iter()).chain(plan.extra_sqls.iter()) {
            let kind = if s.kind_is_execute { "QueryKind::Execute" } else { "QueryKind::Query" };
            let phs: Vec<String> = s.placeholders.iter().map(|p| rust_str_lit(p)).collect();
            let _ = writeln!(
                out,
                "    QueryMeta {{ name: {}, kind: {kind}, sql: {}, placeholders: &[{}], return_type: {} }},",
                rust_str_lit(&s.query_name),
                s.const_name,
                phs.join(", "),
                rust_str_lit(&s.return_type),
            );
        }
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);

    let (adapter_str, default_path, default_url, env_var, default_pool) = match &ir.database {
        Some(db) => (
            db.adapter.as_str(),
            db.path.as_deref().unwrap_or(""),
            db.url.as_deref().unwrap_or(""),
            db.env.as_deref().unwrap_or(match db.adapter {
                SqlAdapter::Sqlite => "DATABASE_PATH",
                SqlAdapter::Mysql => "DATABASE_URL",
                SqlAdapter::Postgres => "DATABASE_URL",
            }),
            db.pool.unwrap_or(match db.adapter {
                SqlAdapter::Sqlite => 4,
                SqlAdapter::Mysql => 32,
                SqlAdapter::Postgres => 32,
            }),
        ),
        None => ("none", "", "", "DATABASE_URL", 1),
    };
    let mig_dir = ir.migrations.as_deref().unwrap_or("");
    let ddl_adapter = ir.database.as_ref().map(|d| d.adapter).unwrap_or(SqlAdapter::Sqlite);
    let mut ddl = match &ir.schema {
        Some(schema) => emit_ddl(schema, ddl_adapter),
        None => String::new(),
    };
    if ir.has_attachments() {
        ddl.push_str(crate::emit_attachments::emit_attachments_ddl(ddl_adapter));
    }

    let (reading_env_var, reading_default_path, reading_default_url, reading_default_pool) = match &ir.database {
        Some(db) => (
            db.reading_env.as_deref().unwrap_or(""),
            if db.adapter == SqlAdapter::Sqlite { db.reading_path.as_deref().unwrap_or("") } else { "" },
            if matches!(db.adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) { db.reading_url.as_deref().unwrap_or("") } else { "" },
            db.reading_pool.unwrap_or(default_pool),
        ),
        None => ("", "", "", default_pool),
    };
    let has_read_replica = crate::sql_has_read_replica(ir);
    let _ = writeln!(out, "pub const DB_ADAPTER: &str = {};", rust_str_lit(adapter_str));
    let _ = writeln!(out, "pub const DB_ENV_VAR: &str = {};", rust_str_lit(env_var));
    let _ = writeln!(out, "pub const DB_DEFAULT_PATH: &str = {};", rust_str_lit(default_path));
    let _ = writeln!(out, "pub const DB_DEFAULT_URL: &str = {};", rust_str_lit(default_url));
    let _ = writeln!(out, "pub const DB_DEFAULT_POOL: u32 = {default_pool};");
    let _ = writeln!(out, "pub const DB_READING_ENV_VAR: &str = {};", rust_str_lit(reading_env_var));
    let _ = writeln!(out, "pub const DB_READING_DEFAULT_PATH: &str = {};", rust_str_lit(reading_default_path));
    let _ = writeln!(out, "pub const DB_READING_DEFAULT_URL: &str = {};", rust_str_lit(reading_default_url));
    let _ = writeln!(out, "pub const DB_READING_DEFAULT_POOL: u32 = {reading_default_pool};");
    let _ = writeln!(out, "pub const DB_HAS_READ_REPLICA: bool = {has_read_replica};");
    if mig_dir.is_empty() {
        let _ = writeln!(out, "pub const MIGRATIONS_DIR: Option<&str> = None;");
    } else {
        let _ = writeln!(out, "pub const MIGRATIONS_DIR: Option<&str> = Some({});", rust_str_lit(mig_dir));
    }
    let _ = writeln!(out, "pub const SCHEMA_DDL: &str = {};", rust_str_lit(&ddl));
    let _ = writeln!(out, "pub const MIGRATIONS: &[(&str, &str)] = &[");
    for mf in &ir.migration_files {
        let _ = writeln!(out, "    ({}, {}),", rust_str_lit(&mf.name), rust_str_lit(&mf.sql));
    }
    let _ = writeln!(out, "];");
    let _ = writeln!(out);

    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub enum DbRole {{ Writing, Reading }}");
    let _ = writeln!(out);
    if ir.database.is_some() {
        out.push_str(r##"std::thread_local! {
    static DB_ACTIVE_ROLE: std::cell::Cell<Option<DbRole>> = const { std::cell::Cell::new(None) };
    static DB_PREVENT_WRITES: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[allow(dead_code)]
pub fn current_db_role() -> DbRole {
    DB_ACTIVE_ROLE.with(|r| r.get()).unwrap_or(DbRole::Writing)
}

#[allow(dead_code)]
pub fn current_db_role_or(default: DbRole) -> DbRole {
    DB_ACTIVE_ROLE.with(|r| r.get()).unwrap_or(default)
}

#[allow(dead_code)]
pub async fn with_db_role_opts<F, T>(role: DbRole, prevent_writes: bool, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    struct DbRoleGuard(Option<DbRole>, Option<bool>);
    impl Drop for DbRoleGuard {
        fn drop(&mut self) {
            DB_ACTIVE_ROLE.with(|c| c.set(self.0));
            DB_PREVENT_WRITES.with(|c| c.set(self.1));
        }
    }
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        let prev_role = DB_ACTIVE_ROLE.with(|c| c.replace(Some(role)));
        let prev_pw = DB_PREVENT_WRITES.with(|c| c.replace(Some(prevent_writes)));
        let _guard = DbRoleGuard(prev_role, prev_pw);
        fut.as_mut().poll(cx)
    })
    .await
}

#[allow(dead_code)]
pub async fn with_db_role<F, T>(role: DbRole, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    with_db_role_opts(role, role == DbRole::Reading, fut).await
}

#[allow(dead_code)]
pub fn guard_write_role(role: DbRole) -> Result<(), String> {
    let prevent = DB_PREVENT_WRITES.with(|p| p.get()).unwrap_or(role == DbRole::Reading);
    if prevent {
        return Err("ReadOnlyError: cannot execute write query while connected_to(role: :reading) or prevent_writes is active".to_string());
    }
    Ok(())
}

"##);
    }
    if enable_otel {
        emit_otel_db_helper(&mut out);
    }
    match ir.database.as_ref().map(|d| d.adapter) {
        Some(SqlAdapter::Sqlite) => {
            crate::emit_sqlite::emit_sqlite_runtime(ir, &model_plans, enable_otel, &mut out)
        }
        Some(SqlAdapter::Mysql) => {
            crate::emit_mysql::emit_mysql_runtime(ir, &model_plans, enable_otel, &mut out)
        }
        Some(SqlAdapter::Postgres) => {
            crate::emit_postgres::emit_postgres_runtime(ir, &model_plans, enable_otel, &mut out)
        }
        None => emit_none_runtime(&mut out),
    }
    if ir.has_attachments() {
        out.push_str(&crate::emit_attachments::emit_model_attachments(ir));
    }
    out
}

fn emit_none_runtime(out: &mut String) {
    let _ = writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct DbHandle {{");
    let _ = writeln!(out, "    pub adapter: &'static str,");
    let _ = writeln!(out, "    pub target: String,");
    let _ = writeln!(out, "    pub migrations_dir: Option<&'static str>,");
    let _ = writeln!(out, "    pub applied_migrations: Vec<String>,");
    let _ = writeln!(out, "    pub prepared_queries: usize,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Open a metadata-only handle when no `database` adapter is configured.");
    let _ = writeln!(out, "pub fn open_db() -> Result<DbHandle, String> {{");
    let _ = writeln!(out, "    let target = std::env::var(DB_ENV_VAR).unwrap_or_default();");
    let _ = writeln!(out, "    Ok(DbHandle {{");
    let _ = writeln!(out, "        adapter: DB_ADAPTER,");
    let _ = writeln!(out, "        target,");
    let _ = writeln!(out, "        migrations_dir: MIGRATIONS_DIR,");
    let _ = writeln!(out, "        applied_migrations: Vec::new(),");
    let _ = writeln!(out, "        prepared_queries: 0,");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Discover and record sorted `*.sql` migration files from `migrations_dir`.");
    let _ = writeln!(out, "pub fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {{");
    let _ = writeln!(out, "    let Some(dir) = handle.migrations_dir else {{ return Ok(0); }};");
    let _ = writeln!(out, "    let path = std::path::Path::new(dir);");
    let _ = writeln!(out, "    if !path.exists() {{ return Ok(0); }}");
    let _ = writeln!(out, "    let mut files = Vec::new();");
    let _ = writeln!(out, "    let rd = std::fs::read_dir(path).map_err(|e| format!(\"read_dir {{dir}}: {{e}}\"))?;");
    let _ = writeln!(out, "    for entry in rd {{");
    let _ = writeln!(out, "        let entry = entry.map_err(|e| e.to_string())?;");
    let _ = writeln!(out, "        let name = entry.file_name().to_string_lossy().into_owned();");
    let _ = writeln!(out, "        if name.ends_with(\".sql\") {{ files.push(name); }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    files.sort();");
    let _ = writeln!(out, "    let count = files.len();");
    let _ = writeln!(out, "    handle.applied_migrations = files;");
    let _ = writeln!(out, "    Ok(count)");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "/// Verify every declared query/execute in `QUERY_SPECS` at startup.");
    let _ = writeln!(out, "pub fn prepare_all_queries(handle: &mut DbHandle) -> Result<usize, String> {{");
    let _ = writeln!(out, "    for spec in QUERY_SPECS {{");
    let _ = writeln!(out, "        if spec.sql.trim().is_empty() {{ return Err(format!(\"empty SQL for {{}}\", spec.name)); }}");
    let _ = writeln!(out, "        for ph in spec.placeholders {{");
    let _ = writeln!(out, "            let needle = format!(\":{{ph}}\");");
    let _ = writeln!(out, "            if !spec.sql.contains(&needle) {{ return Err(format!(\"placeholder {{needle}} missing from {{}}\", spec.name)); }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    handle.prepared_queries = QUERY_SPECS.len();");
    let _ = writeln!(out, "    Ok(handle.prepared_queries)");
    let _ = writeln!(out, "}}");
}

/// Emit complete Cargo crate files (`Cargo.toml`, `src/lib.rs`, `src/db.rs`) for `ir`.
pub fn files(ir: &SqlIr) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let pkg_name = sanitize_crate_name(&ir.name);
    let mut cargo = format!(
        "[package]\nname = \"{pkg_name}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\nserde = {{ version = \"1\", features = [\"derive\"] }}\nserde_json = \"1\"\n",
        ir.version
    );
    for (dep, spec) in cargo_sql_deps(ir) {
        let _ = writeln!(cargo, "{dep} = {spec}");
    }
    if ir.database.is_some() {
        let _ = writeln!(cargo, "tokio = {{ version = \"1\", features = [\"macros\", \"rt-multi-thread\"] }}");
    }
    let mut lib_rs = String::new();
    let _ = writeln!(lib_rs, "// Generated by r2r-sql for unit `{}`.", ir.name);
    let _ = writeln!(lib_rs, "pub mod db;");
    let _ = writeln!(lib_rs, "pub use db::*;");
    for te in &ir.tagged_enums {
        let _ = writeln!(lib_rs);
        let _ = writeln!(lib_rs, "{}", emit_tagged_enum_rust(te));
    }
    for nt in &ir.newtypes {
        let _ = writeln!(lib_rs);
        let _ = writeln!(lib_rs, "{}", emit_newtype_rust(nt));
    }
    map.insert("Cargo.toml".to_string(), cargo);
    map.insert("src/lib.rs".to_string(), lib_rs);
    map.insert("src/db.rs".to_string(), emit_db_rs(ir));
    map
}
