use crate::ir::{
    DatabaseSpec, QueryArgSpec, SqlAdapter, SqlIr,
};
use crate::model_reader::{
    parse_model_call, parse_serializer_call, validate_models_and_serializers,
};
use crate::schema::{hydrate_sql_ir, parse_table_call, parse_virtual_table_call, validate_schema, SchemaSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use std::collections::BTreeSet;
use std::path::Path;

const KNOWN_SQL_DECLS: &[&str] = &[
    "set", "database", "migrations", "schema", "table", "create_table", "create_virtual_table", "virtual_table",
    "record", "model", "serializer", "query", "execute", "enum", "newtype", "budget", "resource_budget",
    "concern", "expr"
];

fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}


pub(crate) use r2r_record::util::skip_sql_trivia;
pub use r2r_record::util::{extract_sql_placeholders, infer_query_effects, rewrite_placeholders_to_qmark};
pub use r2r_record::query_reader::{parse_execute_call, parse_query_call, parse_record_call};

pub fn parse_database_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<DatabaseSpec, CompileError> {
    let adapter_name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER", "`database` requires `:sqlite`, `:mysql`, or `:postgres`")
    })?;
    let adapter = SqlAdapter::from_dsl(&adapter_name).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            format!("unsupported database adapter `{adapter_name}` (expected `:sqlite`, `:mysql`, or `:postgres`)"))
    })?;
    for (k, kloc, _) in &call.kw {
        if !matches!(
            k.as_str(),
            "path" | "url" | "env" | "pool" | "existing_db"
                | "reading_path" | "reading_url" | "reading_env" | "reading_pool"
        ) {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX",
                format!("unknown keyword `{k}` on `database` (expected `path`, `url`, `env`, `pool`, `existing_db`, `reading_path`, `reading_url`, `reading_env`, or `reading_pool`)")));
        }
    }
    let db_path = match call.kw_get("path") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database path:` must be a string")
        })?),
    };
    let url = match call.kw_get("url") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database url:` must be a string")
        })?),
    };
    let env = match call.kw_get("env") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database env:` must be a string")
        })?),
    };
    let pool = match call.kw_get("pool") {
        None => None,
        Some(n) => {
            let v = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-SQL-ADAPTER", "`database pool:` must be an integer in 1..=256")
            })?;
            if !(1..=256).contains(&v) {
                return Err(diag_loc(path, source, index, &n.location(), "E-SQL-ADAPTER",
                    format!("`database pool:` {v} out of range (expected 1..=256)")));
            }
            Some(v as u32)
        }
    };
    let existing_db = match call.kw_get("existing_db") {
        None => false,
        Some(n) => prism_util::as_bool(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SQL-DB-EXISTING",
                "`database existing_db:` must be `true` or `false`")
        })?,
    };
    let reading_path = match call.kw_get("reading_path") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database reading_path:` must be a string")
        })?),
    };
    let reading_url = match call.kw_get("reading_url") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database reading_url:` must be a string")
        })?),
    };
    let reading_env = match call.kw_get("reading_env") {
        None => None,
        Some(n) => Some(prism_util::as_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-SYNTAX", "`database reading_env:` must be a string")
        })?),
    };
    let reading_pool = match call.kw_get("reading_pool") {
        None => None,
        Some(n) => {
            let v = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-SQL-ADAPTER", "`database reading_pool:` must be an integer in 1..=256")
            })?;
            if !(1..=256).contains(&v) {
                return Err(diag_loc(path, source, index, &n.location(), "E-SQL-ADAPTER",
                    format!("`database reading_pool:` {v} out of range (expected 1..=256)")));
            }
            Some(v as u32)
        }
    };
    if matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) && db_path.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            format!("`database :{}` does not accept `path:`; use `env: \"DATABASE_URL\"` or `url:`", adapter.as_str())));
    }
    if adapter == SqlAdapter::Sqlite && url.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            "`database :sqlite` does not accept `url:`; use `path:` and/or `env:`"));
    }
    if matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) && reading_path.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            format!("`database :{}` does not accept `reading_path:`; use `reading_env:` or `reading_url:`", adapter.as_str())));
    }
    if adapter == SqlAdapter::Sqlite && reading_url.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            "`database :sqlite` does not accept `reading_url:`; use `reading_path:` and/or `reading_env:`"));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(DatabaseSpec {
        adapter,
        path: db_path,
        url,
        env,
        pool,
        existing_db,
        reading_path,
        reading_url,
        reading_env,
        reading_pool,
        line,
    })
}

/// Parse a `record :Note do field :id, :i64; ... end` call.

pub fn validate_sql_ir(path: &str, _source: &str, ir: &SqlIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    if let Some(ref schema) = ir.schema {
        validate_schema(path, schema)?;
        if ir.database.as_ref().map(|d| d.adapter).unwrap_or(SqlAdapter::Sqlite) != SqlAdapter::Sqlite {
            for vt in &schema.virtual_tables {
                diags.push(diag_line(path, vt.line, "E-SQL-SCHEMA", format!("virtual_table `{}` is only supported on SQLite", vt.name)));
            }
        }
    }
    let mut record_names = BTreeSet::new();
    for rec in &ir.records {
        if !record_names.insert(rec.name.as_str()) {
            diags.push(diag_line(path, rec.line, "E-SQL-DUP", format!("duplicate record `{}`", rec.name)));
        }
    }
    let mut fn_names = BTreeSet::new();
    for q in &ir.queries {
        if !fn_names.insert(q.name.as_str()) {
            diags.push(diag_line(path, q.line, "E-SQL-DUP", format!("duplicate query/execute `{}`", q.name)));
        }
        if q.sql.trim().is_empty() {
            diags.push(diag_line(path, q.line, "E-SQL-EMPTY", format!("query `{}` has empty SQL", q.name)));
        }
        if let Some(rec_name) = q.returns.referenced_record() {
            if !record_names.contains(rec_name) {
                diags.push(diag_line(path, q.line, "E-SQL-RETURN",
                    format!("query `{}` references unknown record `{rec_name}`", q.name)));
            }
        }
        check_placeholders(path, "query", &q.name, q.line, &q.sql, &q.args, &mut diags);
    }
    for ex in &ir.executes {
        if !fn_names.insert(ex.name.as_str()) {
            diags.push(diag_line(path, ex.line, "E-SQL-DUP", format!("duplicate query/execute `{}`", ex.name)));
        }
        if ex.sql.trim().is_empty() {
            diags.push(diag_line(path, ex.line, "E-SQL-EMPTY", format!("execute `{}` has empty SQL", ex.name)));
        }
        check_placeholders(path, "execute", &ex.name, ex.line, &ex.sql, &ex.args, &mut diags);
    }
    crate::record_ext::validate_record_hydrations(path, ir, &mut diags);
    if !diags.is_empty() { return Err(CompileError::from_diagnostics(diags)); }
    validate_models_and_serializers(path, ir)
}

fn check_placeholders(path: &str, kind: &str, name: &str, line: usize, sql: &str, args: &[QueryArgSpec], diags: &mut Vec<Diagnostic>) {
    let placeholders = extract_sql_placeholders(sql);
    let ph_set: BTreeSet<&str> = placeholders.iter().map(String::as_str).collect();
    let arg_set: BTreeSet<&str> = args.iter().map(|a| a.name.as_str()).collect();
    for ph in &placeholders {
        if !arg_set.contains(ph.as_str()) {
            diags.push(diag_line(path, line, "E-SQL-PLACEHOLDER",
                format!("SQL placeholder `:{ph}` in {kind} `{name}` is missing from `args:`")));
        }
    }
    for arg in args {
        if !ph_set.contains(arg.name.as_str()) {
            diags.push(diag_line(path, line, "E-SQL-PLACEHOLDER",
                format!("unused argument `{}` in {kind} `{name}`: no `:{}` placeholder in SQL", arg.name, arg.name)));
        }
    }
}

fn collect_block_call_nodes<'a>(block: &ruby_prism::BlockNode<'a>, index: &LineIndex, path: &str, source: &str) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else { return Ok(Vec::new()); };
    let Some(stmts) = body.as_statements_node() else {
        return Err(diag_loc(path, source, index, &body.location(), "E-SYNTAX", "expected DSL calls inside block"));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            return Err(diag_loc(path, source, index, &node.location(), "E-SYNTAX", "expected a DSL call statement"));
        };
        out.push(call);
    }
    Ok(out)
}

/// Parse and validate a complete `sql "name", version: "0.1.0" do ... end` file.
pub fn read(path: &str, source: &str) -> Result<SqlIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.is_empty() {
        return Err(CompileError::new(format!("{path}: expected a top-level `sql \"name\" do ... end` declaration")));
    }
    if top.len() > 1 {
        return Err(diag_loc(path, source, &parsed.index, &top[1].loc, "E-SYNTAX", "expected a single top-level `sql` declaration"));
    }
    let root = &top[0];
    if root.name != "sql" {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-ROOT", format!("expected root keyword `sql`, found `{}`", root.name)));
    }
    let name = root.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, &parsed.index, &root.loc, "E-SYNTAX", "`sql` requires a unit name string"))?;
    let version = root.kw_get("version").and_then(prism_util::as_string).unwrap_or_else(|| "0.1.0".to_string());
    let Some(ref root_block) = root.block else {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-SYNTAX", format!("`sql \"{name}\"` requires a `do ... end` block")));
    };
    let raw_calls = collect_block_call_nodes(root_block, &parsed.index, path, source)?;
    let mut ir = SqlIr::empty(name, version, path.to_string());

    for raw in &raw_calls {
        let dsl = DslCall::from_call(raw, &parsed.index, path, source)?;
        if !KNOWN_SQL_DECLS.contains(&dsl.name.as_str()) {
            return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-DECL", format!("unknown declaration `{}` inside `sql`", dsl.name)));
        }
        match dsl.name.as_str() {
            "set" => apply_set(path, source, &dsl, &parsed.index, &mut ir)?,
            "database" => {
                if ir.database.is_some() {
                    return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-SQL-DUP", "duplicate `database` declaration"));
                }
                ir.database = Some(parse_database_call(path, source, &dsl, &parsed.index)?);
            }
            "migrations" => {
                if ir.migrations.is_some() {
                    return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-SQL-DUP", "duplicate `migrations` declaration"));
                }
                let dir = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                    diag_loc(path, source, &parsed.index, &dsl.loc, "E-SYNTAX", "`migrations` requires a directory string")
                })?;
                if dir.trim().is_empty() || dir.contains("..") || Path::new(&dir).is_absolute() {
                    return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-SQL-MIGRATIONS", "invalid `migrations` path"));
                }
                ir.migrations = Some(dir);
            }
            "schema" => {
                if ir.schema_path.is_some() {
                    return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-SQL-DUP", "duplicate `schema` declaration"));
                }
                let sp = dsl.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                    diag_loc(path, source, &parsed.index, &dsl.loc, "E-SYNTAX", "`schema` requires a file path string")
                })?;
                if sp.trim().is_empty() || sp.contains("..") || Path::new(&sp).is_absolute() {
                    return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-SQL-SCHEMA", "invalid `schema` path"));
                }
                ir.schema_path = Some(sp);
            }
            "table" | "create_table" => {
                let tbl = parse_table_call(path, source, &dsl, &parsed.index)?;
                ir.schema.get_or_insert_with(|| SchemaSpec::empty(path)).tables.push(tbl);
            }
            "create_virtual_table" | "virtual_table" => {
                let vt = parse_virtual_table_call(path, source, &dsl, &parsed.index)?;
                ir.schema.get_or_insert_with(|| SchemaSpec::empty(path)).virtual_tables.push(vt);
            }
            "record" => ir.records.push(parse_record_call(path, source, &dsl, &parsed.index)?),
            "model" => ir.models.push(parse_model_call(path, source, &dsl, &parsed.index)?),
            "serializer" => ir.serializers.push(parse_serializer_call(path, source, &dsl, &parsed.index)?),
            "query" => ir.queries.push(parse_query_call(path, source, &dsl, &parsed.index)?),
            "execute" => ir.executes.push(parse_execute_call(path, source, &dsl, &parsed.index)?),
            "enum" => ir.tagged_enums.push(parse_tagged_enum_call(path, source, raw)?),
            "newtype" => ir.newtypes.push(parse_newtype_call(path, source, raw)?),
            "concern" | "expr" => crate::model_reader_ext::apply_top_level_decl(path, source, &dsl, &parsed.index, &mut ir)?,
            "budget" | "resource_budget" => ir.resource_budget = Some(parse_resource_budget_call(path, source, raw)?),
            _ => unreachable!(),
        }
    }
    hydrate_sql_ir(path, &mut ir)?;
    crate::model_validate_ext::hydrate_sti_tables(&mut ir);
    validate_sql_ir(path, source, &ir)?;
    Ok(ir)
}

fn apply_set(path: &str, source: &str, dsl: &DslCall<'_>, index: &LineIndex, ir: &mut SqlIr) -> Result<(), CompileError> {
    let key = dsl.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &dsl.loc, "E-SYNTAX", "`set` requires a setting name"))?;
    let val = dsl.pos.get(1).and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &dsl.loc, "E-SYNTAX", "`set` requires a value symbol"))?;
    match (key.as_str(), val.as_str()) {
        ("rust", "none") => ir.pure_dsl = true,
        ("rust", "allow") => ir.pure_dsl = false,
        ("fips", "strict") => ir.fips_strict = true,
        ("fips", "off") => ir.fips_strict = false,
        ("pqc", "strict") => ir.pqc_strict = true,
        ("pqc", "off") => ir.pqc_strict = false,
        _ => return Err(diag_loc(path, source, index, &dsl.loc, "E-SETTING", format!("unsupported setting `set :{key}, :{val}`"))),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2r_record::model_r2b::sql_has_read_replica;

    fn parse_db_unit(src: &str) -> Result<SqlIr, CompileError> {
        read("test.rbst", src)
    }

    #[test]
    fn database_replica_kwargs_sqlite_and_postgres_succeed() {
        let sqlite_src = r##"
sql "app" do
  database :sqlite, path: "primary.db", reading_path: "replica.db", reading_env: "READ_DB", reading_pool: 8
end
"##;
        let ir = parse_db_unit(sqlite_src).expect("valid sqlite replica");
        let db = ir.database.as_ref().unwrap();
        assert_eq!(db.reading_path.as_deref(), Some("replica.db"));
        assert_eq!(db.reading_env.as_deref(), Some("READ_DB"));
        assert_eq!(db.reading_pool, Some(8));
        assert!(db.has_reading_replica());
        assert!(sql_has_read_replica(&ir));

        let pg_src = r##"
sql "app" do
  database :postgres, env: "DATABASE_URL", reading_url: "postgres://ro@localhost/app", reading_env: "READ_URL", reading_pool: 16
end
"##;
        let pg_ir = parse_db_unit(pg_src).expect("valid postgres replica");
        let pg_db = pg_ir.database.as_ref().unwrap();
        assert_eq!(pg_db.reading_url.as_deref(), Some("postgres://ro@localhost/app"));
        assert_eq!(pg_db.reading_env.as_deref(), Some("READ_URL"));
        assert_eq!(pg_db.reading_pool, Some(16));
        assert!(pg_db.has_reading_replica());
    }

    #[test]
    fn database_replica_kwargs_reject_invalid_combinations() {
        let cases = [
            ("sql \"a\" do database :postgres, env: \"DB\", reading_path: \"r.db\" end", "E-SQL-ADAPTER"),
            ("sql \"a\" do database :mysql, env: \"DB\", reading_path: \"r.db\" end", "E-SQL-ADAPTER"),
            ("sql \"a\" do database :sqlite, path: \"p.db\", reading_url: \"postgres://x\" end", "E-SQL-ADAPTER"),
            ("sql \"a\" do database :sqlite, path: \"p.db\", reading_pool: 0 end", "E-SQL-ADAPTER"),
            ("sql \"a\" do database :sqlite, path: \"p.db\", reading_pool: 257 end", "E-SQL-ADAPTER"),
            ("sql \"a\" do database :sqlite, path: \"p.db\", reading_path: 123 end", "E-SYNTAX"),
            ("sql \"a\" do database :postgres, env: \"DB\", reading_url: 123 end", "E-SYNTAX"),
            ("sql \"a\" do database :postgres, env: \"DB\", reading_env: 123 end", "E-SYNTAX"),
        ];
        for (src, code) in cases {
            let msg = format!("{:?}", parse_db_unit(src).expect_err(src));
            assert!(msg.contains(code), "expected {code} for {src}, got {msg}");
        }
    }
}

