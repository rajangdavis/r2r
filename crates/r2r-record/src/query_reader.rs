//! Prism DSL parsers for `record`, `query`, and `execute` declarations.

use crate::ir::{ExecuteSpec, QueryArgSpec, QueryReturn, QuerySpec, RecordSpec};
use crate::util::{extract_sql_placeholders, infer_query_effects};
use r2r_core::reflect::Effect;
use std::collections::BTreeSet;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::effects::normalize_effects;
use r2r_core::type_def_reader::parse_effects_value;
use r2r_core::types::{ScalarType, RUST_KW};

fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn is_camel_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase()) && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_snake_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase()) && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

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
    let (fields, hydrated_fields, methods) = crate::record_ext::parse_record_body(path, source, blk, index, &name)?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(RecordSpec { name, fields, hydrated_fields, methods, line })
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
            if let Some(scalar) = ScalarType::from_dsl(base) {
                return Ok(QueryReturn::OptionalScalar(scalar));
            }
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

