use crate::ir::SqlIr;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Supported column types in a typed `schema.rbst` or inline `table` declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaColType {
    BigInt,
    Int,
    String,
    Text,
    Float,
    Bool,
    Timestamp,
    Blob,
    Json,
}

impl SchemaColType {
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "i64" | "bigint" => Some(Self::BigInt),
            "i32" | "int" | "integer" => Some(Self::Int),
            "string" => Some(Self::String),
            "text" => Some(Self::Text),
            "f64" | "float" => Some(Self::Float),
            "bool" | "boolean" => Some(Self::Bool),
            "timestamp" | "datetime" => Some(Self::Timestamp),
            "blob" | "binary" => Some(Self::Blob),
            "json" | "jsonb" => Some(Self::Json),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BigInt => "bigint",
            Self::Int => "int",
            Self::String => "string",
            Self::Text => "text",
            Self::Float => "float",
            Self::Bool => "bool",
            Self::Timestamp => "timestamp",
            Self::Blob => "blob",
            Self::Json => "json",
        }
    }
}

/// One typed column inside a `table :name do ... end` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableColumnSpec {
    pub name: String,
    pub col_type: SchemaColType,
    pub primary_key: bool,
    pub nullable: bool,
    pub limit: Option<u32>,
    pub default: Option<String>,
    pub line: usize,
}

/// One index inside a `table` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableIndexSpec {
    pub name: Option<String>,
    pub columns: Vec<String>,
    pub unique: bool,
    pub line: usize,
}

/// One foreign key constraint inside a `table` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeySpec {
    pub column: String,
    pub references_table: String,
    pub references_column: String,
    #[serde(default)]
    pub on_delete: Option<String>,
    pub line: usize,
}

/// One typed SQL table declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSpec {
    pub name: String,
    pub columns: Vec<TableColumnSpec>,
    pub indexes: Vec<TableIndexSpec>,
    pub foreign_keys: Vec<ForeignKeySpec>,
    pub line: usize,
}

/// One SQLite virtual table declaration (`create_virtual_table` / `virtual_table`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTableSpec {
    pub name: String,
    pub module: String,
    pub args: Vec<String>,
    pub line: usize,
}

/// Full typed schema specification from `schema.rbst` or inline `table` declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaSpec {
    pub version: Option<i64>,
    pub tables: Vec<TableSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub virtual_tables: Vec<VirtualTableSpec>,
    pub source: String,
}

impl SchemaSpec {
    /// Construct an empty schema bound to `source`.
    pub fn empty(source: impl Into<String>) -> Self {
        Self { version: None, tables: Vec::new(), virtual_tables: Vec::new(), source: source.into() }
    }
}

/// One SQL migration file loaded at compile time for embedded runtime execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationFileSpec {
    pub name: String,
    pub sql: String,
}

fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

/// Strict snake_case SQL identifier validation to prevent SQL injection in DDL.
pub fn is_sql_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn parse_default_literal(path: &str, source: &str, node: &ruby_prism::Node<'_>, index: &LineIndex) -> Result<String, CompileError> {
    if let Some(s) = prism_util::as_string(node) {
        if s.contains('\0') {
            return Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCHEMA", "column `default:` string cannot contain NUL bytes"));
        }
        return Ok(format!("'{}'", s.replace('\'', "''")));
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Ok(if b { "1" } else { "0" }.to_string());
    }
    if let Some(n) = prism_util::as_i64(node) {
        return Ok(n.to_string());
    }
    if let Some(f) = prism_util::as_f64(node) {
        if !f.is_finite() {
            return Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCHEMA", "column `default:` float must be finite"));
        }
        return Ok(format!("{f}"));
    }
    Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCHEMA", "column `default:` must be a static string, integer, float, or boolean literal"))
}

fn parse_column_call(path: &str, source: &str, table_name: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<TableColumnSpec, CompileError> {
    let col_name = call.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`column` requires a snake_case column name"))?;
    if !is_sql_ident(&col_name) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid column name `{col_name}` in table `{table_name}`")));
    }
    let ty_name = call.pos.get(1).and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`column :{col_name}` requires a column type symbol")))?;
    let col_type = SchemaColType::from_dsl(&ty_name).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("unsupported column type `{ty_name}` on `{table_name}.{col_name}`"))
    })?;
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "primary_key" | "null" | "limit" | "default") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `column`")));
        }
    }
    let primary_key = match call.kw_get("primary_key") {
        None => false,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`primary_key:` must be true or false"))?,
    };
    let nullable = match call.kw_get("null") {
        None => !primary_key,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`null:` must be true or false"))?,
    };
    if primary_key && nullable {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("primary key column `{table_name}.{col_name}` cannot be nullable")));
    }
    let limit = match call.kw_get("limit") {
        None => None,
        Some(v) => {
            let n = prism_util::as_i64(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", "`limit:` must be an integer"))?;
            if !(1..=65535).contains(&n) {
                return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("column `limit:` {n} out of range (1..=65535)")));
            }
            Some(n as u32)
        }
    };
    let default = match call.kw_get("default") {
        None => None,
        Some(v) => Some(parse_default_literal(path, source, v, index)?),
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(TableColumnSpec { name: col_name, col_type, primary_key, nullable, limit, default, line })
}

fn parse_index_call(path: &str, source: &str, table_name: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<TableIndexSpec, CompileError> {
    let first = call.pos.first()
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`index` requires a column or column array"))?;
    let mut columns = Vec::new();
    if let Some(arr) = first.as_array_node() {
        for elem in arr.elements().iter() {
            let c = prism_util::as_symbol_or_string(&elem)
                .ok_or_else(|| diag_loc(path, source, index, &elem.location(), "E-SYNTAX", "`index` column must be a symbol or string"))?;
            columns.push(c);
        }
    } else if let Some(single) = prism_util::as_symbol_or_string(first) {
        columns.push(single);
    } else {
        return Err(diag_loc(path, source, index, &first.location(), "E-SYNTAX", "`index` expects a symbol or array of symbols"));
    }
    if columns.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("`index` on `{table_name}` must list at least one column")));
    }
    for c in &columns {
        if !is_sql_ident(c) {
            return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid index column name `{c}` on `{table_name}`")));
        }
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "name" | "unique") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `index`")));
        }
    }
    let name = match call.kw_get("name") {
        None => None,
        Some(v) => {
            let s = prism_util::as_symbol_or_string(v)
                .ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`index name:` must be a string or symbol"))?;
            if !is_sql_ident(&s) {
                return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("invalid index name `{s}` on `{table_name}`")));
            }
            Some(s)
        }
    };
    let unique = match call.kw_get("unique") {
        None => false,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`index unique:` must be true or false"))?,
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(TableIndexSpec { name, columns, unique, line })
}

fn parse_foreign_key_call(path: &str, source: &str, table_name: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<ForeignKeySpec, CompileError> {
    let column = call.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`foreign_key` requires a column name"))?;
    if !is_sql_ident(&column) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid foreign_key column `{column}` on `{table_name}`")));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "references" | "column" | "on_delete") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `foreign_key`")));
        }
    }
    let ref_node = call.kw_get("references")
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("`foreign_key :{column}` requires `references:`")))?;
    let references_table = prism_util::as_symbol_or_string(ref_node)
        .ok_or_else(|| diag_loc(path, source, index, &ref_node.location(), "E-SYNTAX", "`references:` must be a table symbol or string"))?;
    if !is_sql_ident(&references_table) {
        return Err(diag_loc(path, source, index, &ref_node.location(), "E-SQL-SCHEMA", format!("invalid foreign_key target table `{references_table}`")));
    }
    let references_column = match call.kw_get("column") {
        None => "id".to_string(),
        Some(v) => {
            let c = prism_util::as_symbol_or_string(v)
                .ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`foreign_key column:` must be a symbol or string"))?;
            if !is_sql_ident(&c) {
                return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("invalid foreign_key target column `{c}`")));
            }
            c
        }
    };
    let on_delete = match call.kw_get("on_delete") {
        None => None,
        Some(v) => {
            let raw = prism_util::as_symbol_or_string(v)
                .ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SCHEMA-FK", "`foreign_key on_delete:` must be a symbol or string"))?;
            let action = match raw.to_ascii_lowercase().as_str() {
                "cascade" => "CASCADE",
                "restrict" => "RESTRICT",
                "set_null" => "SET NULL",
                "no_action" => "NO ACTION",
                _ => return Err(diag_loc(path, source, index, &v.location(), "E-SCHEMA-FK", format!("invalid `on_delete:` action `{raw}`; expected :cascade, :restrict, :set_null, or :no_action"))),
            };
            Some(action.to_string())
        }
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ForeignKeySpec { column, references_table, references_column, on_delete, line })
}

/// Parse one `table :name do ... end` declaration (works in `schema.rbst`, `sql`, or `application`).
pub fn parse_table_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<TableSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", "`table` requires a snake_case table name"))?;
    if !is_sql_ident(&name) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid table name `{name}`: expected snake_case SQL identifier")));
    }
    let Some(ref blk) = call.block else {
        return Err(diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`table :{name}` requires a `do ... end` block")));
    };
    let children = prism_util::block_children(blk, index, path, source)?;
    let mut columns = Vec::new();
    let mut seen_cols = BTreeSet::new();
    let mut indexes = Vec::new();
    let mut foreign_keys = Vec::new();
    for child in &children {
        match child.name.as_str() {
            "column" => {
                let col = parse_column_call(path, source, &name, child, index)?;
                if !seen_cols.insert(col.name.clone()) {
                    return Err(diag_loc(path, source, index, &child.loc, "E-SQL-SCHEMA", format!("duplicate column `{}` in table `{name}`", col.name)));
                }
                columns.push(col);
            }
            "index" => indexes.push(parse_index_call(path, source, &name, child, index)?),
            "foreign_key" => foreign_keys.push(parse_foreign_key_call(path, source, &name, child, index)?),
            other => return Err(diag_loc(path, source, index, &child.loc, "E-SYNTAX", format!("unexpected `{other}` inside `table :{name}`"))),
        }
    }
    if columns.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("table `{name}` must declare at least one column")));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(TableSpec { name, columns, indexes, foreign_keys, line })
}

pub(crate) fn is_safe_vtab_arg(s: &str) -> bool {
    !s.trim().is_empty()
        && !s.contains(';')
        && !s.contains('(')
        && !s.contains(')')
        && !s.contains("--")
        && !s.contains("/*")
        && !s.contains("*/")
        && !s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        && s.bytes().filter(|&b| b == b'\'').count() % 2 == 0
        && s.bytes().filter(|&b| b == b'"').count() % 2 == 0
}

/// Parse `create_virtual_table :name, :fts5, [...]` or `virtual_table :name, using: :fts5, columns: [...]`.
pub fn parse_virtual_table_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<VirtualTableSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`{}` requires a snake_case table name", call.name)))?;
    if !is_sql_ident(&name) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid virtual table name `{name}`")));
    }
    if call.pos.len() > 3 {
        return Err(diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`{}` accepts at most 3 positional arguments", call.name)));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "using" | "columns") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `{}`", call.name)));
        }
    }
    let module = call.kw_get("using").or_else(|| call.pos.get(1)).and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`{} :{name}` requires a virtual table module (e.g. `:fts5`)", call.name)))?;
    if !is_sql_ident(&module) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCHEMA", format!("invalid virtual table module `{module}` on `{name}`")));
    }
    let args_node = call.kw_get("columns").or_else(|| call.pos.get(2))
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SYNTAX", format!("`{} :{name}` requires an array of column/option arguments", call.name)))?;
    let Some(arr) = args_node.as_array_node() else {
        return Err(diag_loc(path, source, index, &args_node.location(), "E-SYNTAX", format!("`{} :{name}` arguments must be an array of strings", call.name)));
    };
    let mut args = Vec::new();
    for elem in arr.elements().iter() {
        let a = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
            diag_loc(path, source, index, &elem.location(), "E-SYNTAX", "virtual table argument must be a static string or symbol")
        })?;
        if !is_safe_vtab_arg(&a) {
            return Err(diag_loc(path, source, index, &elem.location(), "E-SQL-SCHEMA", format!("unsafe or empty virtual table argument `{a}` on `{name}`")));
        }
        args.push(a);
    }
    if args.is_empty() {
        return Err(diag_loc(path, source, index, &args_node.location(), "E-SQL-SCHEMA", format!("virtual table `{name}` requires at least one argument")));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(VirtualTableSpec { name, module, args, line })
}

/// Parse and validate a standalone `schema.rbst` file (`schema version: 1 do ... end`).
pub fn parse_schema_file(path: &str, source: &str) -> Result<SchemaSpec, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.is_empty() {
        return Err(CompileError::new(format!("{path}: expected a top-level `schema version: 1 do ... end` declaration")));
    }
    if top.len() > 1 {
        return Err(diag_loc(path, source, &parsed.index, &top[1].loc, "E-SYNTAX", "expected a single top-level `schema` declaration"));
    }
    let root = &top[0];
    if root.name != "schema" {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-ROOT", format!("expected root keyword `schema`, found `{}`", root.name)));
    }
    for (k, kloc, _) in &root.kw {
        if k != "version" {
            return Err(diag_loc(path, source, &parsed.index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `schema`")));
        }
    }
    let version = match root.kw_get("version") {
        None => None,
        Some(v) => {
            let n = prism_util::as_i64(v).ok_or_else(|| diag_loc(path, source, &parsed.index, &v.location(), "E-SQL-SCHEMA", "`schema version:` must be an integer"))?;
            if n < 0 {
                return Err(diag_loc(path, source, &parsed.index, &v.location(), "E-SQL-SCHEMA", "`schema version:` must be non-negative"));
            }
            Some(n)
        }
    };
    let Some(ref blk) = root.block else {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-SYNTAX", "`schema` requires a `do ... end` block"));
    };
    let children = prism_util::block_children(blk, &parsed.index, path, source)?;
    let mut tables = Vec::new();
    let mut virtual_tables = Vec::new();
    for child in &children {
        match child.name.as_str() {
            "table" => tables.push(parse_table_call(path, source, child, &parsed.index)?),
            "create_virtual_table" | "virtual_table" => virtual_tables.push(parse_virtual_table_call(path, source, child, &parsed.index)?),
            other => return Err(diag_loc(path, source, &parsed.index, &child.loc, "E-SYNTAX", format!("unexpected `{other}` inside `schema` (expected `table` or `create_virtual_table`)"))),
        }
    }
    let spec = SchemaSpec { version, tables, virtual_tables, source: path.to_string() };
    validate_schema(path, &spec)?;
    Ok(spec)
}

pub(crate) fn resolved_index_name(table_name: &str, idx: &TableIndexSpec) -> String {
    if let Some(ref name) = idx.name {
        name.clone()
    } else if idx.unique {
        format!("idx_u_{table_name}_{}", idx.columns.join("_"))
    } else {
        format!("idx_{table_name}_{}", idx.columns.join("_"))
    }
}

pub use crate::schema_ddl::{emit_ddl, validate_schema};

fn validate_rel_asset_path(path: &str, rel: &str, code: &str) -> Result<(), CompileError> {
    let p = Path::new(rel);
    if rel.trim().is_empty() || p.is_absolute() {
        return Err(CompileError::from_diagnostic(diag_line(path, 1, code, format!("invalid relative path `{rel}`"))));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(CompileError::from_diagnostic(diag_line(path, 1, code, format!("path traversal rejected: `{rel}`"))));
        }
    }
    Ok(())
}

fn resolve_confined(base_canon: &Path, candidate: &Path, path: &str, code: &str) -> Result<PathBuf, CompileError> {
    let canon = fs::canonicalize(candidate).map_err(|e| {
        CompileError::from_diagnostic(diag_line(path, 1, code, format!("cannot resolve `{}`: {e}", candidate.display())))
    })?;
    if !canon.starts_with(base_canon) {
        return Err(CompileError::from_diagnostic(diag_line(path, 1, code, format!("path escapes project directory: `{}`", candidate.display()))));
    }
    Ok(canon)
}

/// Safely hydrate `schema_path` and `migrations` from disk when `source_path` exists on disk.
pub fn hydrate_sql_ir(source_path: &str, ir: &mut SqlIr) -> Result<(), CompileError> {
    let src = Path::new(source_path);
    if !src.exists() {
        return Ok(());
    }
    let base_dir = src.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let base_canon = fs::canonicalize(base_dir).map_err(|e| {
        CompileError::from_diagnostic(diag_line(source_path, 1, "E-SQL-SCHEMA", format!("canonicalize base dir: {e}")))
    })?;
    if let Some(ref schema_rel) = ir.schema_path {
        validate_rel_asset_path(source_path, schema_rel, "E-SQL-SCHEMA")?;
        let canon = resolve_confined(&base_canon, &base_dir.join(schema_rel), source_path, "E-SQL-SCHEMA")?;
        let text = fs::read_to_string(&canon).map_err(|e| {
            CompileError::from_diagnostic(diag_line(source_path, 1, "E-SQL-SCHEMA", format!("read schema `{schema_rel}`: {e}")))
        })?;
        let mut parsed = parse_schema_file(schema_rel, &text)?;
        if let Some(inline) = ir.schema.take() {
            parsed.tables.extend(inline.tables);
            parsed.virtual_tables.extend(inline.virtual_tables);
            validate_schema(source_path, &parsed)?;
        }
        ir.schema = Some(parsed);
    }
    if let Some(ref mig_rel) = ir.migrations {
        validate_rel_asset_path(source_path, mig_rel, "E-SQL-MIGRATIONS")?;
        let candidate = base_dir.join(mig_rel);
        if candidate.exists() {
            let dir_canon = resolve_confined(&base_canon, &candidate, source_path, "E-SQL-MIGRATIONS")?;
            if dir_canon.is_dir() {
                let mut entries: Vec<(String, PathBuf)> = Vec::new();
                let rd = fs::read_dir(&dir_canon).map_err(|e| {
                    CompileError::from_diagnostic(diag_line(source_path, 1, "E-SQL-MIGRATIONS", format!("read migrations dir `{mig_rel}`: {e}")))
                })?;
                for ent in rd {
                    let ent = ent.map_err(|e| CompileError::from_diagnostic(diag_line(source_path, 1, "E-SQL-MIGRATIONS", e.to_string())))?;
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".sql") {
                        let f_canon = resolve_confined(&base_canon, &ent.path(), source_path, "E-SQL-MIGRATIONS")?;
                        if f_canon.is_file() {
                            entries.push((name, f_canon));
                        }
                    }
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                ir.migration_files.clear();
                for (name, fpath) in entries {
                    let sql = fs::read_to_string(&fpath).map_err(|e| {
                        CompileError::from_diagnostic(diag_line(source_path, 1, "E-SQL-MIGRATIONS", format!("read migration `{name}`: {e}")))
                    })?;
                    ir.migration_files.push(MigrationFileSpec { name, sql });
                }
            }
        }
    }
    Ok(())
}
