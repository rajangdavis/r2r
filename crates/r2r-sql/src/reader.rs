use crate::ir::{
    DatabaseSpec, ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, RecordFieldSpec, RecordSpec,
    SqlAdapter, SqlIr,
};
use crate::model_reader::{
    parse_model_call, parse_serializer_call, validate_models_and_serializers,
};
use crate::schema::{hydrate_sql_ir, parse_table_call, parse_virtual_table_call, validate_schema, SchemaSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::{
    parse_effects_value, parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::types::{ScalarType, RUST_KW};
use std::collections::BTreeSet;
use std::path::Path;

const KNOWN_SQL_DECLS: &[&str] = &[
    "set", "database", "migrations", "schema", "table", "create_virtual_table", "virtual_table",
    "record", "model", "serializer", "query", "execute", "enum", "newtype", "budget", "resource_budget",
];

fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn is_camel_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_uppercase()) && cs.all(|c| c.is_ascii_alphanumeric())
}

fn is_snake_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn skip_sql_quoted(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if i + 1 < bytes.len() && bytes[i + 1] == quote {
                i += 2;
            } else {
                return i + 1;
            }
        } else {
            i += 1;
        }
    }
    i
}

pub(crate) fn skip_sql_trivia(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let b = bytes[i];
    if b == b'$' {
        if let Some(next) = crate::pg_placeholders::skip_pg_dollar_quote(bytes, i) {
            return Some(next);
        }
    }
    if b == b'\'' || b == b'"' {
        return Some(skip_sql_quoted(bytes, i, b));
    }
    if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
        let mut j = i + 2;
        while j < len && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
        let mut j = i + 2;
        while j + 1 < len && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
            j += 1;
        }
        return Some((j + 2).min(len));
    }
    None
}

/// Rewrite every `:ident` placeholder outside quotes/comments/`::` to `?`
/// and return the ordered list of bound argument names (preserving repeats).
pub fn rewrite_placeholders_to_qmark(sql: &str) -> (String, Vec<String>) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = String::with_capacity(len);
    let mut args = Vec::new();

    while i < len {
        if let Some(next) = skip_sql_trivia(bytes, i) {
            out.push_str(&sql[i..next]);
            i = next;
            continue;
        }
        if bytes[i] == b':' {
            if i + 1 < len && bytes[i + 1] == b':' {
                out.push_str("::");
                i += 2;
                continue;
            }
            let prev_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b':');
            if !prev_ident && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let start = i + 1;
                let mut end = start + 1;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                args.push(sql[start..end].to_string());
                out.push('?');
                i = end;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, args)
}

/// Extract unique `:ident` SQL placeholders in order of first appearance.
///
/// Skips single-quoted literals, double-quoted identifiers, `--`/`/* */` comments, and `::` casts.
pub fn extract_sql_placeholders(sql: &str) -> Vec<String> {
    let (_, all) = rewrite_placeholders_to_qmark(sql);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for name in all {
        if seen.insert(name.clone()) {
            out.push(name);
        }
    }
    out
}

/// Infer `[Effect::DbWrite]` vs `[Effect::DbRead]` from SQL keywords outside literals/comments.
pub fn infer_query_effects(sql: &str) -> Vec<Effect> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if let Some(next) = skip_sql_trivia(bytes, i) {
            i = next;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = sql[start..i].to_ascii_uppercase();
            if matches!(word.as_str(), "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "CREATE" | "DROP" | "ALTER") {
                return vec![Effect::DbWrite];
            }
            continue;
        }
        i += 1;
    }
    vec![Effect::DbRead]
}

/// Parse a `database :sqlite, ...` or `database :mysql, ...` call.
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
        if !matches!(k.as_str(), "path" | "url" | "env" | "pool" | "existing_db") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX",
                format!("unknown keyword `{k}` on `database` (expected `path`, `url`, `env`, `pool`, or `existing_db`)")));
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
    if matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) && db_path.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            format!("`database :{}` does not accept `path:`; use `env: \"DATABASE_URL\"` or `url:`", adapter.as_str())));
    }
    if adapter == SqlAdapter::Sqlite && url.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ADAPTER",
            "`database :sqlite` does not accept `url:`; use `path:` and/or `env:`"));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(DatabaseSpec { adapter, path: db_path, url, env, pool, existing_db, line })
}

/// Parse a `record :Note do field :id, :i64; ... end` call.
pub fn parse_record_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<RecordSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`record` requires a CamelCase name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-RECORD",
            format!("invalid record name `{name}`: expected CamelCase non-keyword identifier")));
    }
    let Some(ref blk) = call.block else {
        return Err(diag_loc(path, source, index, &call.loc, "E-SYNTAX",
            format!("`record :{name}` requires a `do ... end` block")));
    };
    let children = prism_util::block_children(blk, index, path, source)?;
    let mut fields = Vec::with_capacity(children.len());
    let mut seen_fields = BTreeSet::new();
    for child in &children {
        if child.name != "field" {
            return Err(diag_loc(path, source, index, &child.loc, "E-SYNTAX",
                format!("unexpected `{}` inside `record :{name}` (expected `field`)", child.name)));
        }
        let fname = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-SYNTAX", "`field` requires a field name")
        })?;
        if !is_snake_ident(&fname) || RUST_KW.contains(&fname.as_str()) {
            return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD",
                format!("invalid field name `{fname}` in record `{name}`")));
        }
        if !seen_fields.insert(fname.clone()) {
            return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD",
                format!("duplicate field `{fname}` in record `{name}`")));
        }
        let ty_name = child.pos.get(1).and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-SYNTAX", "`field` requires a scalar type symbol")
        })?;
        let ty = ScalarType::from_dsl(&ty_name).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-SQL-TYPE",
                format!("unsupported record field type `{ty_name}` (expected :string, :i64, :i32, :f64, or :bool)"))
        })?;
        let optional = match child.kw_get("optional") {
            None => false,
            Some(v) => prism_util::as_bool(v).ok_or_else(|| {
                diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`optional:` must be true or false")
            })?,
        };
        let fline = prism_util::node_token_span(index, source, &child.loc).line;
        fields.push(RecordFieldSpec { name: fname, ty, optional, line: fline });
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(RecordSpec { name, fields, line })
}

fn parse_args_hash(path: &str, source: &str, node: &ruby_prism::Node<'_>, index: &LineIndex) -> Result<Vec<QueryArgSpec>, CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(diag_loc(path, source, index, &node.location(), "E-SYNTAX", "`args:` must be a hash literal like `{ id: :i64 }`"));
    };
    let mut args = Vec::new();
    let mut seen = BTreeSet::new();
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(path, source, index, &elem.location(), "E-SYNTAX", "splat not allowed in `args:`"));
        };
        let kname = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.key().location(), "E-SYNTAX", "`args:` key must be a symbol")
        })?;
        if !is_snake_ident(&kname) || RUST_KW.contains(&kname.as_str()) {
            return Err(diag_loc(path, source, index, &assoc.key().location(), "E-SQL-ARG", format!("invalid SQL arg name `{kname}`")));
        }
        if !seen.insert(kname.clone()) {
            return Err(diag_loc(path, source, index, &assoc.key().location(), "E-SQL-ARG", format!("duplicate SQL arg `{kname}`")));
        }
        let ty_name = prism_util::as_symbol_or_string(&assoc.value()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.value().location(), "E-SYNTAX", "`args:` type must be a scalar symbol")
        })?;
        let ty = ScalarType::from_dsl(&ty_name).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.value().location(), "E-SQL-TYPE", format!("unsupported SQL arg type `{ty_name}`"))
        })?;
        args.push(QueryArgSpec { name: kname, ty });
    }
    Ok(args)
}

fn parse_query_return(path: &str, source: &str, node: &ruby_prism::Node<'_>, index: &LineIndex) -> Result<QueryReturn, CompileError> {
    if let Some(call) = node.as_call_node() {
        if String::from_utf8_lossy(call.name().as_slice()) == "list" && call.receiver().is_none() {
            let inner = call.arguments().and_then(|a| a.arguments().iter().next())
                .and_then(|n| prism_util::as_symbol_or_string(&n))
                .ok_or_else(|| diag_loc(path, source, index, &node.location(), "E-SQL-RETURN", "`list(...)` requires a record symbol like `list(:Note)`"))?;
            if !is_camel_ident(&inner) {
                return Err(diag_loc(path, source, index, &node.location(), "E-SQL-RETURN", format!("`list(:{inner})` expects a CamelCase record name")));
            }
            return Ok(QueryReturn::ListRecord(inner));
        }
    }
    if let Some(sym) = prism_util::as_symbol_or_string(node) {
        if let Some(scalar) = ScalarType::from_dsl(&sym) {
            return Ok(QueryReturn::Scalar(scalar));
        }
        if let Some(base) = sym.strip_suffix('?') {
            if is_camel_ident(base) {
                return Ok(QueryReturn::OptionalRecord(base.to_string()));
            }
        } else if is_camel_ident(&sym) {
            return Ok(QueryReturn::Record(sym));
        }
    }
    Err(diag_loc(path, source, index, &node.location(), "E-SQL-RETURN",
        "invalid `returns:` type (expected :i64, :i32, :string, :bool, :f64, :Record, :Record?, or list(:Record))"))
}

/// Parse a `query :name, args: {...}, returns: ..., sql: ...` call.
pub fn parse_query_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<QuerySpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`query` requires a snake_case name")
    })?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-NAME", format!("invalid query name `{name}`")));
    }
    let args = match call.kw_get("args") {
        None => Vec::new(),
        Some(n) => parse_args_hash(path, source, n, index)?,
    };
    let returns_node = call.kw_get("returns").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-RETURN", format!("query `{name}` requires `returns:`"))
    })?;
    let returns = parse_query_return(path, source, returns_node, index)?;
    let sql_node = call.kw_get("sql").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("query `{name}` requires `sql:`"))
    })?;
    let sql = prism_util::as_string(sql_node).ok_or_else(|| {
        diag_loc(path, source, index, &sql_node.location(), "E-SYNTAX", "`sql:` must be a static string or heredoc")
    })?;
    let declared_effects = match call.kw_get("effects") {
        None => None,
        Some(n) => Some(parse_effects_value(path, source, n)?),
    };
    let placeholders = extract_sql_placeholders(&sql);
    let effects = normalize_effects(infer_query_effects(&sql));
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(QuerySpec { name, args, returns, sql, placeholders, effects, declared_effects, line })
}

/// Parse an `execute :name, args: {...}, sql: ...` call.
pub fn parse_execute_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<ExecuteSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`execute` requires a snake_case name")
    })?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-NAME", format!("invalid execute name `{name}`")));
    }
    let args = match call.kw_get("args") {
        None => Vec::new(),
        Some(n) => parse_args_hash(path, source, n, index)?,
    };
    let sql_node = call.kw_get("sql").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("execute `{name}` requires `sql:`"))
    })?;
    let sql = prism_util::as_string(sql_node).ok_or_else(|| {
        diag_loc(path, source, index, &sql_node.location(), "E-SYNTAX", "`sql:` must be a static string or heredoc")
    })?;
    let declared_effects = match call.kw_get("effects") {
        None => None,
        Some(n) => Some(parse_effects_value(path, source, n)?),
    };
    let placeholders = extract_sql_placeholders(&sql);
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ExecuteSpec { name, args, sql, placeholders, effects: vec![Effect::DbWrite], declared_effects, line })
}

/// Validate SQL IR semantics: schema, duplicate names, 1:1 placeholder/arg match, and record references.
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
            "table" => {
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
            "budget" | "resource_budget" => ir.resource_budget = Some(parse_resource_budget_call(path, source, raw)?),
            _ => unreachable!(),
        }
    }
    hydrate_sql_ir(path, &mut ir)?;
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
