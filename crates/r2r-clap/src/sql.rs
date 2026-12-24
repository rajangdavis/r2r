//! Declarative `database :sqlite` surface, `db.<query>`/`db.<execute>` body lowering,
//! and SQL + stdlib preamble emission helpers for `r2r-clap`.

use crate::fragments::DeclEntry;
use crate::schema::{ClapBodyExtension, CliIr};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::domain::{BodyExtCtx, BodyExtension, ExtCall};
use r2r_core::prism_util::{self, loc_byte_range, ParsedFile};
use r2r_core::r2r_zero::EffectMask;
use r2r_core::reflect::Effect;
use r2r_core::types::{ScalarType, Type};
use r2r_sql::{ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, SchemaSpec, SqlAdapter, SqlIr};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// SQL declarations recognized inside a `cli` block.
pub const SQL_DECLS: &[&str] = &["database", "schema", "migrations", "table", "record", "query", "execute"];

/// Opaque body type assigned to the implicit `db` parameter in SQL-enabled commands.
pub(crate) const DB_HANDLE_TY: &str = "__R2rDb";

/// Parsed SQL surface plus lookup maps handed to command body lowering.
pub struct SqlSurface {
    pub ir: SqlIr,
    pub queries: BTreeMap<String, QuerySpec>,
    pub executes: BTreeMap<String, ExecuteSpec>,
}

/// Returns true when `name` is one of the declarative SQL DSL keywords.
pub fn is_sql_decl(name: &str) -> bool {
    SQL_DECLS.contains(&name)
}

fn bad_loc(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn validate_rel_asset(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    rel: &str,
    code: &str,
    label: &str,
) -> Result<(), CompileError> {
    if rel.trim().is_empty() || rel.contains("..") || Path::new(rel).is_absolute() {
        return Err(bad_loc(
            path,
            source,
            loc,
            code,
            format!("{label} path must be a non-empty relative path"),
        ));
    }
    Ok(())
}

/// Parse and validate any declarative SQL surface (`database :sqlite`, `schema`, `migrations`,
/// `table`, `record`, `query`, `execute`) delegating directly to `r2r-sql`.
#[allow(clippy::too_many_arguments)]
pub fn parse_sql_surface<'a>(
    path: &str,
    source: &str,
    name: &str,
    version: &str,
    pure_dsl: bool,
    entries: &[DeclEntry<'a>],
    parsed_units: &[ParsedFile<'a>],
) -> Result<Option<SqlSurface>, CompileError> {
    if !entries.iter().any(|e| is_sql_decl(e.dsl.name.as_str())) {
        return Ok(None);
    }
    let mut ir = SqlIr::empty(name.to_string(), version.to_string(), path.to_string());
    ir.pure_dsl = pure_dsl;
    let mut database_seen = false;
    for entry in entries {
        let u = &parsed_units[entry.unit_idx];
        let up = u.path.as_str();
        let us = u.source;
        let dsl = &entry.dsl;
        match dsl.name.as_str() {
            "database" => {
                if database_seen {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate database declaration"));
                }
                let db = r2r_sql::parse_database_call(up, us, dsl, &u.index)?;
                if db.adapter != SqlAdapter::Sqlite {
                    return Err(bad_loc(
                        up,
                        us,
                        &dsl.loc,
                        "E-CLI-SQL",
                        format!("r2r-clap supports only `database :sqlite` (got `:{}`)", db.adapter.as_str()),
                    ));
                }
                ir.database = Some(db);
                database_seen = true;
            }
            "schema" => {
                if ir.schema_path.is_some() {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate schema declaration"));
                }
                let rel = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                    bad_loc(up, us, &dsl.loc, "E-SYNTAX", "schema requires a file path string")
                })?;
                validate_rel_asset(up, us, &dsl.loc, &rel, "E-SQL-SCHEMA", "schema")?;
                ir.schema_path = Some(rel);
            }
            "migrations" => {
                if ir.migrations.is_some() {
                    return Err(bad_loc(up, us, &dsl.loc, "E-SQL-DUP", "duplicate migrations declaration"));
                }
                let rel = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                    bad_loc(up, us, &dsl.loc, "E-SYNTAX", "migrations requires a directory string")
                })?;
                validate_rel_asset(up, us, &dsl.loc, &rel, "E-SQL-MIGRATIONS", "migrations")?;
                ir.migrations = Some(rel);
            }
            "table" => {
                let table = r2r_sql::parse_table_call(up, us, dsl, &u.index)?;
                ir.schema
                    .get_or_insert_with(|| SchemaSpec::empty(path))
                    .tables
                    .push(table);
            }
            "record" => ir.records.push(r2r_sql::parse_record_call(up, us, dsl, &u.index)?),
            "query" => ir.queries.push(r2r_sql::parse_query_call(up, us, dsl, &u.index)?),
            "execute" => ir.executes.push(r2r_sql::parse_execute_call(up, us, dsl, &u.index)?),
            _ => {}
        }
    }
    if (!ir.queries.is_empty() || !ir.executes.is_empty()) && ir.database.is_none() {
        let entry = entries
            .iter()
            .find(|e| matches!(e.dsl.name.as_str(), "query" | "execute"))
            .expect("query/execute entry present");
        let u = &parsed_units[entry.unit_idx];
        return Err(bad_loc(
            &u.path,
            u.source,
            &entry.dsl.loc,
            "E-SQL-NO-DB",
            "query/execute require a `database :sqlite` declaration",
        ));
    }
    if ir.schema_path.is_some() || ir.migrations.is_some() {
        r2r_sql::hydrate_sql_ir(path, &mut ir)?;
    }
    r2r_sql::validate_sql_ir(path, source, &ir)?;
    let queries = ir.queries.iter().cloned().map(|q| (q.name.clone(), q)).collect();
    let executes = ir.executes.iter().cloned().map(|e| (e.name.clone(), e)).collect();
    Ok(Some(SqlSurface { ir, queries, executes }))
}

/// `BodyExtension` adding `db.<query>(...)` / `db.<execute>(...)` support on top of `ClapBodyExtension`.
pub(crate) struct ClapBodyExt<'a> {
    sql: Option<&'a SqlSurface>,
    allow_db: bool,
    allow_net: bool,
    uses_http_client: Cell<bool>,
    effects: Cell<EffectMask>,
}

impl<'a> ClapBodyExt<'a> {
    pub fn new(sql: Option<&'a SqlSurface>, allow_db: bool, allow_net: bool) -> Self {
        Self {
            sql,
            allow_db,
            allow_net,
            uses_http_client: Cell::new(false),
            effects: Cell::new(EffectMask::EMPTY),
        }
    }

    pub fn recorded_effects(&self) -> EffectMask {
        self.effects.get()
    }

    pub fn uses_http_client(&self) -> bool {
        self.uses_http_client.get()
    }

    fn record_effect(&self, mask: EffectMask) {
        self.effects.set(self.effects.get().union(mask));
    }
}

impl BodyExtension for ClapBodyExt<'_> {
    fn refused_builtin(&self, name: &str) -> Option<&'static str> {
        ClapBodyExtension.refused_builtin(name)
    }

    fn handles_bare_call(&self, name: &str) -> bool {
        crate::http_client::handles_bare_call(name)
    }

    fn lower_bare_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        if let Some(lowered) = crate::http_client::lower_bare_call(ctx, call, self.allow_net)? {
            self.uses_http_client.set(true);
            self.record_effect(lowered.effects);
            return Ok(Some((lowered.code, lowered.ty)));
        }
        Ok(None)
    }

    fn handles_receiver_call(&self, name: &str) -> bool {
        self.sql.is_some_and(|s| s.queries.contains_key(name) || s.executes.contains_key(name))
    }

    fn lower_receiver_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        recv_code: &str,
        recv_ty: &Type,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        if !matches!(recv_ty, Type::Opaque(n) if n == DB_HANDLE_TY) {
            return Ok(None);
        }
        let Some(sql) = self.sql else {
            return Ok(None);
        };
        if !self.allow_db {
            return Err(ctx.bad(
                call.byte_start,
                call.byte_end,
                "database calls `db.*` are only allowed inside `command` bodies",
            ));
        }
        if let Some(q) = sql.queries.get(call.name) {
            let fields = bind_db_args(ctx, call, &q.args)?;
            ctx.mark_fallible();
            let eff = if q.effects.contains(&Effect::DbWrite) {
                EffectMask::DB_WRITE
            } else {
                EffectMask::DB_READ
            };
            self.record_effect(eff.union(EffectMask::FALLIBLE));
            let raw = db_call_expr(recv_code, &q.name, &fields);
            let (code, ty) = match &q.returns {
                QueryReturn::Scalar(s) => (raw, Type::Scalar(*s)),
                QueryReturn::OptionalScalar(s) => (raw, Type::opt(Type::Scalar(*s))),
                QueryReturn::Record(_) | QueryReturn::OptionalRecord(_) | QueryReturn::ListRecord(_) => (
                    format!("serde_json::to_string(&({raw})).map_err(|e| e.to_string())?"),
                    Type::string(),
                ),
            };
            return Ok(Some((code, ty)));
        }
        if let Some(ex) = sql.executes.get(call.name) {
            let fields = bind_db_args(ctx, call, &ex.args)?;
            ctx.mark_fallible();
            self.record_effect(EffectMask::DB_WRITE.union(EffectMask::FALLIBLE));
            let raw = db_call_expr(recv_code, &ex.name, &fields);
            return Ok(Some((format!("({raw} as i64)"), Type::i64())));
        }
        Ok(None)
    }
}

fn bind_db_args(
    ctx: &BodyExtCtx<'_>,
    call: &ExtCall<'_>,
    specs: &[QueryArgSpec],
) -> Result<Vec<String>, CompileError> {
    let mut kw_map: BTreeMap<&str, (&str, &Type)> = BTreeMap::new();
    for (k, code, ty) in &call.kw {
        if kw_map.insert(k.as_str(), (code.as_str(), ty)).is_some() {
            return Err(ctx.bad(call.byte_start, call.byte_end, format!("duplicate keyword argument `{k}:`")));
        }
        if !specs.iter().any(|s| s.name == *k) {
            return Err(ctx.bad(call.byte_start, call.byte_end, format!("unknown keyword argument `{k}:` on `db.{}`", call.name)));
        }
    }
    let mut fields = Vec::with_capacity(specs.len());
    let mut pos_idx = 0usize;
    for spec in specs {
        let (code, ty) = if let Some(&(c, t)) = kw_map.get(spec.name.as_str()) {
            (c, t)
        } else if pos_idx < call.args.len() {
            let (c, t) = &call.args[pos_idx];
            pos_idx += 1;
            (c.as_str(), t)
        } else {
            return Err(ctx.bad(
                call.byte_start,
                call.byte_end,
                format!("missing argument `{}` for `db.{}`", spec.name, call.name),
            ));
        };
        fields.push(format!("{}: {}", spec.name, pass_scalar(ctx, call, code, ty, spec.ty)?));
    }
    if pos_idx < call.args.len() {
        return Err(ctx.bad(call.byte_start, call.byte_end, format!("too many positional arguments for `db.{}`", call.name)));
    }
    Ok(fields)
}

fn pass_scalar(
    ctx: &BodyExtCtx<'_>,
    call: &ExtCall<'_>,
    code: &str,
    ty: &Type,
    expected: ScalarType,
) -> Result<String, CompileError> {
    match (expected, ty) {
        (ScalarType::String, Type::Scalar(ScalarType::String)) => Ok(format!("({code}).to_string()")),
        (ScalarType::I32, Type::Scalar(ScalarType::I32 | ScalarType::I64) | Type::IntLit) => Ok(format!("({code}) as i32")),
        (ScalarType::I64, Type::Scalar(ScalarType::I64 | ScalarType::I32) | Type::IntLit) => Ok(format!("({code}) as i64")),
        (ScalarType::F64, Type::Scalar(ScalarType::F64 | ScalarType::I64 | ScalarType::I32) | Type::IntLit) => Ok(format!("({code}) as f64")),
        (ScalarType::Bool, Type::Scalar(ScalarType::Bool)) => Ok(code.to_string()),
        _ => Err(ctx.bad(
            call.byte_start,
            call.byte_end,
            format!("type mismatch in `db.{}`: expected `{}`, got `{}`", call.name, expected.as_dsl(), ty.rust_type()),
        )),
    }
}

fn to_pascal(s: &str) -> String {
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

fn db_call_expr(recv_code: &str, name: &str, fields: &[String]) -> String {
    if fields.is_empty() {
        format!("r2r_block_on(db::{name}({recv_code}))?")
    } else {
        let params = format!("{}Params", to_pascal(name));
        format!("r2r_block_on(db::{name}({recv_code}, &db::{params} {{ {} }}))?", fields.join(", "))
    }
}

/// Returns `true` when `ir` declares a `database :sqlite` surface.
pub fn has_db(ir: &CliIr) -> bool {
    ir.sql.as_ref().is_some_and(|s| s.database.is_some())
}

/// Emit `src/db.rs` when `ir` declares a `database :sqlite` surface.
pub fn emit_db_rs(ir: &CliIr) -> Option<String> {
    ir.sql.as_ref().filter(|s| s.database.is_some()).map(r2r_sql::emit_db_rs)
}

/// Append SQL/SQLite Cargo dependencies to `deps` without duplicating `ir.crates`.
pub fn append_cargo_deps(ir: &CliIr, deps: &mut Vec<String>) {
    let declared: BTreeSet<&str> = ir.crates.iter().map(|c| c.name.as_str()).collect();
    let mut added: BTreeSet<&str> = BTreeSet::new();
    if let Some(sql) = ir.sql.as_ref().filter(|s| s.database.is_some()) {
        if !declared.contains("serde") && added.insert("serde") {
            deps.push(r#"serde = { version = "1", features = ["derive"] }"#.to_string());
        }
        if !declared.contains("serde_json") && added.insert("serde_json") {
            deps.push(r#"serde_json = "1""#.to_string());
        }
        for (name, spec) in r2r_sql::cargo_sql_deps(sql) {
            if !declared.contains(name) && added.insert(name) {
                deps.push(format!("{name} = {spec}"));
            }
        }
    }
    if ir.uses_sqlite_runtime && !declared.contains("rusqlite") && added.insert("rusqlite") {
        deps.push(r#"rusqlite = { version = "0.42", features = ["bundled"] }"#.to_string());
    }
    if ir.uses_crypto_aead_runtime {
        if !declared.contains("ring") && added.insert("ring") {
            deps.push(r#"ring = "0.17""#.to_string());
        }
        if !declared.contains("base64") && added.insert("base64") {
            deps.push(r#"base64 = "0.22""#.to_string());
        }
    }
}

/// Emit `mod db;`, zero-unsafe `r2r_block_on`, embedded file constants, and stdlib runtime helpers.
pub fn emit_preamble(o: &mut Vec<String>, ir: &CliIr) {
    if ir.uses_http_client {
        o.push("mod http_client;".to_string());
        o.push(String::new());
    }
    if has_db(ir) {
        o.push("mod db;".to_string());
        o.push(String::new());
        o.push(R2R_BLOCK_ON_RUNTIME.trim_end().to_string());
        o.push(String::new());
    }
    if !ir.embedded_files.is_empty() {
        o.push(r2r_core::emit_embedded_file_consts(&ir.embedded_files).trim_end().to_string());
        o.push(String::new());
    }
    let runtime_memchr = !ir.stdlib_runtime.is_empty() && ir.uses_memchr();
    if !ir.stdlib_runtime.is_empty() {
        let rt = if runtime_memchr {
            let mut tags = ir.stdlib_runtime.clone();
            tags.insert("memchr".to_string());
            r2r_core::emit_stdlib_runtime(&tags)
        } else {
            r2r_core::emit_stdlib_runtime(&ir.stdlib_runtime)
        };
        o.push(rt.trim_end().to_string());
        o.push(String::new());
    }
    if !ir.law_stdlib_runtime.is_empty() {
        let mut law_tags = ir.law_stdlib_runtime.clone();
        let main_has_find = runtime_memchr
            || ["json_read", "json_fast", "json_scan", "json_stream", "stream_line", "par_line", "memchr", "bytes_scan", "str_fields"]
                .iter().any(|t| ir.stdlib_runtime.contains(*t));
        let main_has_io_buf = ["io_buffered", "par_line", "json_fast", "json_scan", "json_stream"]
            .iter().any(|t| ir.stdlib_runtime.contains(*t));
        if main_has_find { law_tags.insert("no_find_byte".to_string()); }
        else if ir.uses_memchr() { law_tags.insert("memchr".to_string()); }
        if main_has_io_buf { law_tags.insert("no_io_buffered".to_string()); }
        let raw_law = r2r_core::emit_stdlib_runtime(&law_tags);
        if !raw_law.trim().is_empty() {
            let law_rt = raw_law.replace("#[allow(dead_code)]\n", "#[cfg(test)]\n#[allow(dead_code)]\n");
            o.push(law_rt.trim_end().to_string());
            o.push(String::new());
        }
    }
}

/// Emit database startup (`open_db`, `run_migrations`, `prepare_all_queries`) inside `run()`.
pub fn emit_db_open_lines(o: &mut Vec<String>) {
    o.extend([
        "    let mut __db = match r2r_block_on(db::open_db()) {".to_string(),
        "        Ok(h) => h,".to_string(),
        "        Err(e) => return fail(cli.json, 2, &format!(\"database init error: {e}\")),".to_string(),
        "    };".to_string(),
        "    if let Err(e) = r2r_block_on(db::run_migrations(&mut __db)) {".to_string(),
        "        return fail(cli.json, 2, &format!(\"database migration error: {e}\"));".to_string(),
        "    }".to_string(),
        "    if let Err(e) = r2r_block_on(db::prepare_all_queries(&mut __db)) {".to_string(),
        "        return fail(cli.json, 2, &format!(\"database prepare error: {e}\"));".to_string(),
        "    }".to_string(),
    ]);
}

const R2R_BLOCK_ON_RUNTIME: &str = r#"struct R2rNoopWake;
impl std::task::Wake for R2rNoopWake {
    fn wake(self: std::sync::Arc<Self>) {}
}
#[allow(dead_code)]
fn r2r_block_on<F: std::future::Future>(fut: F) -> F::Output {
    let waker = std::task::Waker::from(std::sync::Arc::new(R2rNoopWake));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => return v,
            std::task::Poll::Pending => std::thread::yield_now(),
        }
    }
}"#;
