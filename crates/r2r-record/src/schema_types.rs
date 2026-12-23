//! Typed schema column types, array element types, and `create_table` block parser.

use crate::schema::{
    diag_loc, is_sql_ident, parse_column_call, parse_default_literal, parse_foreign_key_call,
    parse_index_call, ForeignKeySpec, TableIndexSpec,
};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::ScalarType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

/// Supported PostgreSQL typed array element types for `array_of:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArrayElemType {
    Text,
    Int,
    BigInt,
    Uuid,
}

impl ArrayElemType {
    /// Parse an `array_of:` symbol or string into an `ArrayElemType`.
    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "text" | "string" => Some(Self::Text),
            "int" | "integer" | "i32" => Some(Self::Int),
            "bigint" | "i64" => Some(Self::BigInt),
            "uuid" => Some(Self::Uuid),
            _ => None,
        }
    }

    /// Return the canonical DSL name for this element type.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Int => "int",
            Self::BigInt => "bigint",
            Self::Uuid => "uuid",
        }
    }

    /// Return the PostgreSQL array SQL type for this element type.
    pub fn pg_sql_type(self) -> &'static str {
        match self {
            Self::Text => "TEXT[]",
            Self::Int => "INTEGER[]",
            Self::BigInt => "BIGINT[]",
            Self::Uuid => "UUID[]",
        }
    }
}

/// Supported column types in a typed `schema.rbst` or inline `table`/`create_table` declaration.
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
    Uuid,
    Decimal,
    Date,
    Time,
    Timestamptz,
    Jsonb,
    Array,
    Inet,
    Citext,
    Tsvector,
}

impl SchemaColType {
    /// Parse a DSL column type symbol or `create_table` builder method name.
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
            "json" => Some(Self::Json),
            "jsonb" => Some(Self::Jsonb),
            "uuid" => Some(Self::Uuid),
            "decimal" | "numeric" => Some(Self::Decimal),
            "date" => Some(Self::Date),
            "time" => Some(Self::Time),
            "timestamptz" => Some(Self::Timestamptz),
            "array" => Some(Self::Array),
            "inet" => Some(Self::Inet),
            "citext" => Some(Self::Citext),
            "tsvector" => Some(Self::Tsvector),
            _ => None,
        }
    }

    /// Return the canonical DSL name for this column type.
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
            Self::Uuid => "uuid",
            Self::Decimal => "decimal",
            Self::Date => "date",
            Self::Time => "time",
            Self::Timestamptz => "timestamptz",
            Self::Jsonb => "jsonb",
            Self::Array => "array",
            Self::Inet => "inet",
            Self::Citext => "citext",
            Self::Tsvector => "tsvector",
        }
    }

    /// Map this schema column type to its Rust `ScalarType`.
    pub fn to_scalar_type(self) -> ScalarType {
        match self {
            Self::BigInt => ScalarType::I64,
            Self::Int => ScalarType::I32,
            Self::Float => ScalarType::F64,
            Self::Bool => ScalarType::Bool,
            _ => ScalarType::String,
        }
    }

    /// Return true when this column type supports numeric aggregates (`SUM`, `AVG`).
    pub fn is_numeric(self) -> bool {
        matches!(self, Self::BigInt | Self::Int | Self::Float | Self::Decimal)
    }

    /// Return true when this column type stores text suitable for STI discriminators.
    pub fn is_text_like(self) -> bool {
        matches!(self, Self::String | Self::Text | Self::Citext)
    }

    /// Return the PostgreSQL parameter bind cast suffix (e.g. `"::uuid"`) for write statements.
    pub fn pg_bind_cast(self, array_of: Option<ArrayElemType>) -> &'static str {
        match self {
            Self::Uuid => "::uuid",
            Self::Decimal => "::numeric",
            Self::Date => "::date",
            Self::Time => "::time",
            Self::Timestamptz => "::timestamptz",
            Self::Json => "::json",
            Self::Jsonb => "::jsonb",
            Self::Inet => "::inet",
            Self::Citext => "::citext",
            Self::Tsvector => "::tsvector",
            Self::Array => match array_of.unwrap_or(ArrayElemType::Text) {
                ArrayElemType::Text => "::text[]",
                ArrayElemType::Int => "::integer[]",
                ArrayElemType::BigInt => "::bigint[]",
                ArrayElemType::Uuid => "::uuid[]",
            },
            Self::BigInt | Self::Int | Self::String | Self::Text | Self::Float | Self::Bool | Self::Timestamp | Self::Blob => "",
        }
    }
}

/// One typed column inside a `table` or `create_table` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableColumnSpec {
    pub name: String,
    pub col_type: SchemaColType,
    pub primary_key: bool,
    pub nullable: bool,
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub array_of: Option<ArrayElemType>,
    pub default: Option<String>,
    pub line: usize,
}

type KwList<'a> = Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>;

fn kw_get<'a, 'b>(kw: &'b KwList<'a>, name: &str) -> Option<&'b ruby_prism::Node<'a>> {
    kw.iter().find(|(k, _, _)| k == name).map(|(_, _, v)| v)
}

fn parse_int_kw(
    path: &str,
    source: &str,
    index: &LineIndex,
    node: &ruby_prism::Node<'_>,
    name: &str,
    min: i64,
    max: i64,
) -> Result<u32, CompileError> {
    let n = prism_util::as_i64(node)
        .ok_or_else(|| diag_loc(path, source, index, &node.location(), "E-SQL-SCHEMA", format!("`{name}:` must be an integer")))?;
    if !(min..=max).contains(&n) {
        return Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCHEMA", format!("column `{name}:` {n} out of range ({min}..={max})")));
    }
    Ok(n as u32)
}

pub(crate) fn parse_column_from_kw(
    path: &str,
    source: &str,
    table_name: &str,
    col_name: String,
    col_type: SchemaColType,
    kw: &KwList<'_>,
    call_loc: &ruby_prism::Location<'_>,
    index: &LineIndex,
) -> Result<TableColumnSpec, CompileError> {
    if !is_sql_ident(&col_name) {
        return Err(diag_loc(path, source, index, call_loc, "E-SQL-SCHEMA", format!("invalid column name `{col_name}` in table `{table_name}`")));
    }
    for (k, kloc, _) in kw {
        if !matches!(k.as_str(), "primary_key" | "null" | "limit" | "precision" | "scale" | "array_of" | "default") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on column `{col_name}`")));
        }
    }
    let primary_key = match kw_get(kw, "primary_key") {
        None => false,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`primary_key:` must be true or false"))?,
    };
    let nullable = match kw_get(kw, "null") {
        None => !primary_key,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`null:` must be true or false"))?,
    };
    if primary_key && nullable {
        return Err(diag_loc(path, source, index, call_loc, "E-SQL-SCHEMA", format!("primary key column `{table_name}.{col_name}` cannot be nullable")));
    }
    let limit = kw_get(kw, "limit").map(|v| parse_int_kw(path, source, index, v, "limit", 1, 65535)).transpose()?;
    let precision = match kw_get(kw, "precision") {
        None => None,
        Some(v) if col_type != SchemaColType::Decimal => return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("`precision:` is only supported on :decimal columns (found :{col_name})"))),
        Some(v) => Some(parse_int_kw(path, source, index, v, "precision", 1, 38)?),
    };
    let scale = match kw_get(kw, "scale") {
        None => None,
        Some(v) if col_type != SchemaColType::Decimal => return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("`scale:` is only supported on :decimal columns (found :{col_name})"))),
        Some(v) => Some(parse_int_kw(path, source, index, v, "scale", 0, 38)?),
    };
    if let Some(s) = scale {
        let Some(p) = precision else {
            return Err(diag_loc(path, source, index, call_loc, "E-SQL-SCHEMA", format!("column `{table_name}.{col_name}` specifies `scale:` without `precision:`")));
        };
        if s > p {
            return Err(diag_loc(path, source, index, call_loc, "E-SQL-SCHEMA", format!("column `{table_name}.{col_name}` `scale:` ({s}) cannot exceed `precision:` ({p})")));
        }
    }
    let array_of = match kw_get(kw, "array_of") {
        None => None,
        Some(v) if col_type != SchemaColType::Array => return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("`array_of:` is only supported on :array columns (found :{col_name})"))),
        Some(v) => {
            let raw = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`array_of:` must be a symbol or string"))?;
            Some(ArrayElemType::from_dsl(&raw).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("unsupported `array_of:` element type `{raw}` (expected :text, :int, :bigint, or :uuid)")))?)
        }
    };
    let default = kw_get(kw, "default").map(|v| parse_default_literal(path, source, v, index)).transpose()?;
    let line = prism_util::node_token_span(index, source, call_loc).line;
    Ok(TableColumnSpec { name: col_name, col_type, primary_key, nullable, limit, precision, scale, array_of, default, line })
}

fn collect_assoc_kw<'a>(
    elems: impl Iterator<Item = ruby_prism::Node<'a>>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<KwList<'a>, CompileError> {
    let mut kw = Vec::new();
    let mut seen = HashSet::new();
    for elem in elems {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(path, source, index, &elem.location(), "E-SYNTAX", "splat keyword arguments are not supported"));
        };
        let key_node = assoc.key();
        let Some(kname) = prism_util::as_symbol_or_string(&key_node) else {
            return Err(diag_loc(path, source, index, &key_node.location(), "E-SYNTAX", "keyword argument key must be a symbol or string"));
        };
        if !seen.insert(kname.clone()) {
            return Err(diag_loc(path, source, index, &key_node.location(), "E-SYNTAX", format!("duplicate keyword argument `{kname}`")));
        }
        kw.push((kname, key_node.location(), assoc.value()));
    }
    Ok(kw)
}

fn extract_call_parts<'a>(
    call: &ruby_prism::CallNode<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<(String, Vec<ruby_prism::Node<'a>>, KwList<'a>), CompileError> {
    if call.block().is_some() {
        return Err(diag_loc(path, source, index, &call.location(), "E-SYNTAX", "nested blocks are not supported inside table definitions"));
    }
    let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    let mut pos = Vec::new();
    let mut kw = Vec::new();
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kw_hash) = arg.as_keyword_hash_node() {
                kw.extend(collect_assoc_kw(kw_hash.elements().iter(), index, path, source)?);
            } else {
                pos.push(arg);
            }
        }
    }
    Ok((name, pos, kw))
}

#[allow(clippy::too_many_arguments)]
fn parse_references_stmt(
    path: &str,
    source: &str,
    table_name: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &KwList<'_>,
    loc: &ruby_prism::Location<'_>,
    index: &LineIndex,
    columns: &mut Vec<TableColumnSpec>,
    seen_cols: &mut BTreeSet<String>,
    indexes: &mut Vec<TableIndexSpec>,
    foreign_keys: &mut Vec<ForeignKeySpec>,
) -> Result<(), CompileError> {
    if pos.len() != 1 {
        return Err(diag_loc(path, source, index, loc, "E-SYNTAX", "`references` expects a single association name"));
    }
    let ref_name = prism_util::as_symbol_or_string(&pos[0])
        .ok_or_else(|| diag_loc(path, source, index, &pos[0].location(), "E-SYNTAX", "`references` requires a symbol or string"))?;
    if !is_sql_ident(&ref_name) {
        return Err(diag_loc(path, source, index, &pos[0].location(), "E-SQL-SCHEMA", format!("invalid `references` name `{ref_name}` in table `{table_name}`")));
    }
    let col_name = format!("{ref_name}_id");
    if !is_sql_ident(&col_name) {
        return Err(diag_loc(path, source, index, loc, "E-SQL-SCHEMA", format!("invalid generated column name `{col_name}`")));
    }
    for (k, kloc, _) in kw {
        if !matches!(k.as_str(), "null" | "index" | "foreign_key" | "type") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `references`")));
        }
    }
    let nullable = match kw_get(kw, "null") {
        None => false,
        Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`references null:` must be true or false"))?,
    };
    let col_type = match kw_get(kw, "type") {
        None => SchemaColType::BigInt,
        Some(v) => match prism_util::as_symbol_or_string(v).as_deref() {
            Some("bigint" | "i64") => SchemaColType::BigInt,
            Some("int" | "integer" | "i32") => SchemaColType::Int,
            Some("uuid") => SchemaColType::Uuid,
            Some(raw) => return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("unsupported `references type:` `{raw}`"))),
            None => return Err(diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`references type:` must be a symbol or string")),
        },
    };
    let line = prism_util::node_token_span(index, source, loc).line;
    if !seen_cols.insert(col_name.clone()) {
        return Err(diag_loc(path, source, index, loc, "E-SQL-SCHEMA", format!("duplicate column `{col_name}` in table `{table_name}`")));
    }
    columns.push(TableColumnSpec { name: col_name.clone(), col_type, primary_key: false, nullable, limit: None, precision: None, scale: None, array_of: None, default: None, line });
    if let Some(idx_node) = kw_get(kw, "index") {
        if let Some(b) = prism_util::as_bool(idx_node) {
            if b { indexes.push(TableIndexSpec { name: None, columns: vec![col_name.clone()], unique: false, line }); }
        } else if let Some(h) = idx_node.as_hash_node() {
            let opts = collect_assoc_kw(h.elements().iter(), index, path, source)?;
            for (k, kloc, _) in &opts {
                if !matches!(k.as_str(), "unique" | "name") {
                    return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown `index:` hash key `{k}`")));
                }
            }
            let unique = kw_get(&opts, "unique").map(|v| prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`index unique:` must be true or false"))).transpose()?.unwrap_or(false);
            let name = match kw_get(&opts, "name") {
                None => None,
                Some(v) => {
                    let s = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`index name:` must be a symbol or string"))?;
                    if !is_sql_ident(&s) { return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("invalid index name `{s}`"))); }
                    Some(s)
                }
            };
            indexes.push(TableIndexSpec { name, columns: vec![col_name.clone()], unique, line });
        } else {
            return Err(diag_loc(path, source, index, &idx_node.location(), "E-SYNTAX", "`references index:` must be boolean or hash"));
        }
    }
    if let Some(fk_node) = kw_get(kw, "foreign_key") {
        let default_table = format!("{ref_name}s");
        if let Some(b) = prism_util::as_bool(fk_node) {
            if b {
                foreign_keys.push(ForeignKeySpec { column: col_name, references_table: default_table, references_column: "id".to_string(), on_delete: None, line });
            }
        } else if let Some(h) = fk_node.as_hash_node() {
            let opts = collect_assoc_kw(h.elements().iter(), index, path, source)?;
            for (k, kloc, _) in &opts {
                if !matches!(k.as_str(), "to_table" | "on_delete" | "column" | "primary_key") {
                    return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown `foreign_key:` hash key `{k}`")));
                }
            }
            let references_table = match kw_get(&opts, "to_table") {
                None => default_table,
                Some(v) => {
                    let s = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`to_table:` must be a symbol or string"))?;
                    if !is_sql_ident(&s) { return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("invalid `to_table:` `{s}`"))); }
                    s
                }
            };
            let references_column = match kw_get(&opts, "primary_key").or_else(|| kw_get(&opts, "column")) {
                None => "id".to_string(),
                Some(v) => {
                    let s = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`primary_key:` must be a symbol or string"))?;
                    if !is_sql_ident(&s) { return Err(diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("invalid foreign_key target column `{s}`"))); }
                    s
                }
            };
            let on_delete = match kw_get(&opts, "on_delete") {
                None => None,
                Some(v) => {
                    let raw = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SCHEMA-FK", "`on_delete:` must be a symbol or string"))?;
                    let action = match raw.to_ascii_lowercase().as_str() {
                        "cascade" => "CASCADE",
                        "restrict" => "RESTRICT",
                        "set_null" => "SET NULL",
                        "no_action" => "NO ACTION",
                        _ => return Err(diag_loc(path, source, index, &v.location(), "E-SCHEMA-FK", format!("invalid `on_delete:` action `{raw}`"))),
                    };
                    Some(action.to_string())
                }
            };
            foreign_keys.push(ForeignKeySpec { column: col_name, references_table, references_column, on_delete, line });
        } else {
            return Err(diag_loc(path, source, index, &fk_node.location(), "E-SYNTAX", "`references foreign_key:` must be boolean or hash"));
        }
    }
    Ok(())
}

/// Parse a `timestamps` macro call inside a `table` or `create_table` block.
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_timestamps_stmt(
    path: &str,
    source: &str,
    table_name: &str,
    pos: &[ruby_prism::Node<'_>],
    kw: &KwList<'_>,
    loc: &ruby_prism::Location<'_>,
    index: &LineIndex,
    columns: &mut Vec<TableColumnSpec>,
    seen_cols: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    if !pos.is_empty() {
        return Err(diag_loc(path, source, index, loc, "E-SYNTAX", "`timestamps` accepts no positional arguments"));
    }
    for (k, kloc, _) in kw {
        if !matches!(k.as_str(), "null" | "type" | "default") {
            return Err(diag_loc(path, source, index, kloc, "E-SYNTAX", format!("unknown keyword `{k}` on `timestamps`")));
        }
    }
    let nullable = kw_get(kw, "null")
        .map(|v| prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`timestamps null:` must be true or false")))
        .transpose()?
        .unwrap_or(false);
    let col_type = match kw_get(kw, "type") {
        None => SchemaColType::Timestamp,
        Some(v) => {
            let raw = prism_util::as_symbol_or_string(v)
                .ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`timestamps type:` must be a column type symbol"))?;
            SchemaColType::from_dsl(&raw).ok_or_else(|| {
                diag_loc(path, source, index, &v.location(), "E-SQL-SCHEMA", format!("unsupported `timestamps type:` `{raw}` in table `{table_name}`"))
            })?
        }
    };
    let default = kw_get(kw, "default").map(|v| parse_default_literal(path, source, v, index)).transpose()?;
    let line = prism_util::node_token_span(index, source, loc).line;
    for ts_col in ["created_at", "updated_at"] {
        if !seen_cols.insert(ts_col.to_string()) {
            return Err(diag_loc(path, source, index, loc, "E-SQL-SCHEMA", format!("duplicate column `{ts_col}` in table `{table_name}`")));
        }
        columns.push(TableColumnSpec {
            name: ts_col.to_string(),
            col_type,
            primary_key: false,
            nullable,
            limit: None,
            precision: None,
            scale: None,
            array_of: None,
            default: default.clone(),
            line,
        });
    }
    Ok(())
}

/// Parse a `do |t| ... end` block inside `create_table` or `table`.
pub(crate) fn parse_create_table_block(
    path: &str,
    source: &str,
    table_name: &str,
    blk: &ruby_prism::BlockNode<'_>,
    index: &LineIndex,
) -> Result<(Vec<TableColumnSpec>, Vec<TableIndexSpec>, Vec<ForeignKeySpec>), CompileError> {
    let pnode = blk.parameters().ok_or_else(|| diag_loc(path, source, index, &blk.location(), "E-SYNTAX", "expected block parameter `|t|`"))?;
    let bp = pnode.as_block_parameters_node().ok_or_else(|| diag_loc(path, source, index, &pnode.location(), "E-SYNTAX", "expected block parameter `|t|`"))?;
    let plist = bp.parameters().ok_or_else(|| diag_loc(path, source, index, &pnode.location(), "E-SYNTAX", "expected single block parameter `|t|`"))?;
    if plist.requireds().len() != 1 || !plist.optionals().is_empty() || plist.rest().is_some() || !plist.posts().is_empty() || !plist.keywords().is_empty() || plist.keyword_rest().is_some() || plist.block().is_some() {
        return Err(diag_loc(path, source, index, &pnode.location(), "E-SYNTAX", "table block must accept a single required parameter `|t|`"));
    }
    let req = plist.requireds().iter().next().and_then(|n| n.as_required_parameter_node())
        .ok_or_else(|| diag_loc(path, source, index, &pnode.location(), "E-SYNTAX", "expected identifier block parameter `|t|`"))?;
    let param_name = req.name().as_slice();
    let (mut columns, mut seen_cols, mut indexes, mut foreign_keys) = (Vec::new(), BTreeSet::new(), Vec::new(), Vec::new());
    let Some(body) = blk.body() else { return Ok((columns, indexes, foreign_keys)); };
    let Some(stmts) = body.as_statements_node() else {
        return Err(diag_loc(path, source, index, &body.location(), "E-SYNTAX", "expected statements inside table block"));
    };
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            return Err(diag_loc(path, source, index, &node.location(), "E-SYNTAX", "expected DSL statement inside table block"));
        };
        let has_param_recv = match call.receiver() {
            Some(recv) => {
                let Some(lv) = recv.as_local_variable_read_node() else {
                    return Err(diag_loc(path, source, index, &recv.location(), "E-SYNTAX", "expected call on table builder parameter"));
                };
                if lv.name().as_slice() != param_name {
                    return Err(diag_loc(path, source, index, &recv.location(), "E-SYNTAX", "receiver must match table block parameter"));
                }
                true
            }
            None => false,
        };
        let loc = call.location();
        let (method, pos, kw) = extract_call_parts(&call, index, path, source)?;
        if !has_param_recv && !matches!(method.as_str(), "column" | "index" | "foreign_key") {
            return Err(diag_loc(path, source, index, &loc, "E-SYNTAX", format!("unexpected bare call `{method}` inside block with parameter")));
        }
        match method.as_str() {
            "column" => {
                let dsl = DslCall { name: method, loc, pos, kw, block: None };
                let col = parse_column_call(path, source, table_name, &dsl, index)?;
                if !seen_cols.insert(col.name.clone()) {
                    return Err(diag_loc(path, source, index, &dsl.loc, "E-SQL-SCHEMA", format!("duplicate column `{}` in table `{table_name}`", col.name)));
                }
                columns.push(col);
            }
            "index" => indexes.push(parse_index_call(path, source, table_name, &DslCall { name: method, loc, pos, kw, block: None }, index)?),
            "foreign_key" => foreign_keys.push(parse_foreign_key_call(path, source, table_name, &DslCall { name: method, loc, pos, kw, block: None }, index)?),
            "timestamps" => parse_timestamps_stmt(path, source, table_name, &pos, &kw, &loc, index, &mut columns, &mut seen_cols)?,
            "references" | "belongs_to" => parse_references_stmt(path, source, table_name, &pos, &kw, &loc, index, &mut columns, &mut seen_cols, &mut indexes, &mut foreign_keys)?,
            other => {
                let Some(col_type) = SchemaColType::from_dsl(other) else {
                    return Err(diag_loc(path, source, index, &loc, "E-SYNTAX", format!("unexpected `{other}` inside `{table_name}`")));
                };
                if pos.len() != 1 {
                    return Err(diag_loc(path, source, index, &loc, "E-SYNTAX", format!("`{other}` requires a single column name argument")));
                }
                let col_name = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| diag_loc(path, source, index, &pos[0].location(), "E-SYNTAX", format!("`{other}` column name must be a symbol or string")))?;
                let col = parse_column_from_kw(path, source, table_name, col_name, col_type, &kw, &loc, index)?;
                if !seen_cols.insert(col.name.clone()) {
                    return Err(diag_loc(path, source, index, &loc, "E-SQL-SCHEMA", format!("duplicate column `{}` in table `{table_name}`", col.name)));
                }
                columns.push(col);
            }
        }
    }
    Ok((columns, indexes, foreign_keys))
}
