//! Reusable Prism DSL reader combinators for `.rbst` domains.
//!
//! Built on top of [`crate::prism_util`] so domains share consistent parsing
//! and structured diagnostics for common directives (`set`, `rust_file`,
//! `use_dsl`, `use_bindings`), typed arguments, and block call extraction.

use crate::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use crate::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol, as_symbol_or_string, block_children,
    loc_byte_range, node_span, node_token_span, DslCall,
};

/// Typed scalar value parsed from a `set :key, <value>` directive.
#[derive(Debug, Clone, PartialEq)]
pub enum SettingValue {
    Symbol(String),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

impl SettingValue {
    pub fn as_symbol(&self) -> Option<&str> {
        match self { Self::Symbol(s) => Some(s.as_str()), _ => None }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self { Self::Str(s) => Some(s.as_str()), _ => None }
    }
    pub fn as_sym_or_str(&self) -> Option<&str> {
        match self { Self::Symbol(s) | Self::Str(s) => Some(s.as_str()), _ => None }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self { Self::Int(v) => Some(*v), _ => None }
    }
    pub fn as_float(&self) -> Option<f64> {
        match self { Self::Float(v) => Some(*v), Self::Int(v) => Some(*v as f64), _ => None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self { Self::Bool(b) => Some(*b), _ => None }
    }
}

/// Parsed `set :key, <value>` directive with source span.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingDirective {
    pub key: String,
    pub value: SettingValue,
    pub span: Span,
}

fn err_at(
    path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    let index = LineIndex::new(source);
    let span = node_token_span(&index, source, loc);
    CompileError::from_diagnostic(Diagnostic::at(path, span, code, msg))
}

fn call_span(source: &str, loc: &ruby_prism::Location<'_>) -> Span {
    let index = LineIndex::new(source);
    node_span(&index, source, loc)
}

fn find_kw<'a>(call: &'a DslCall<'a>, key: &str) -> Option<&'a ruby_prism::Node<'a>> {
    call.kw.iter().find(|(k, _, _)| k == key).map(|(_, _, v)| v)
}

fn reject_block(path: &str, source: &str, call: &DslCall<'_>, code: &str) -> Result<(), CompileError> {
    if call.block.is_some() {
        return Err(err_at(path, source, &call.loc, code, format!("`{}` does not accept a block", call.name)));
    }
    Ok(())
}

/// Parse a `set :key, :val | "str" | 123 | 1.5 | true/false` directive.
pub fn parse_set_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<SettingDirective, CompileError> {
    reject_block(path, source, call, "E-DSL-SET")?;
    if !call.kw.is_empty() {
        let (_, kw_loc, _) = &call.kw[0];
        return Err(err_at(path, source, kw_loc, "E-DSL-SET", "`set` expects two positional arguments: `set :key, value`"));
    }
    if call.pos.len() != 2 {
        return Err(err_at(
            path, source, &call.loc, "E-DSL-SET",
            format!("`set` expects exactly 2 positional arguments (`:key, value`), got {}", call.pos.len()),
        ));
    }
    let Some(key) = as_symbol_or_string(&call.pos[0]) else {
        return Err(err_at(path, source, &call.pos[0].location(), "E-DSL-SET", "`set` key must be a symbol or string literal"));
    };
    let val_node = &call.pos[1];
    let value = if let Some(sym) = as_symbol(val_node) {
        SettingValue::Symbol(sym)
    } else if let Some(s) = as_string(val_node) {
        SettingValue::Str(s)
    } else if let Some(b) = as_bool(val_node) {
        SettingValue::Bool(b)
    } else if let Some(i) = as_i64(val_node) {
        SettingValue::Int(i)
    } else if let Some(f) = as_f64(val_node) {
        SettingValue::Float(f)
    } else {
        return Err(err_at(
            path, source, &val_node.location(), "E-DSL-SET",
            format!("`set :{key}` value must be a symbol, string, integer, float, or boolean literal"),
        ));
    };
    Ok(SettingDirective { key, value, span: call_span(source, &call.loc) })
}

/// Parse `rust_file "path/to/mod.rs"` with optional `as: :mod_name` keyword argument.
pub fn parse_rust_file_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
) -> Result<(String, Option<String>, Span), CompileError> {
    reject_block(path, source, call, "E-DSL-RUST-FILE")?;
    reject_unknown_kws(path, source, call, &["as"], "E-DSL-RUST-FILE")?;
    if call.pos.len() != 1 {
        return Err(err_at(
            path, source, &call.loc, "E-DSL-RUST-FILE",
            format!("`rust_file` expects 1 positional path string, got {}", call.pos.len()),
        ));
    }
    let rel_path = req_pos_str(path, source, call, 0, "`rust_file` path", "E-DSL-RUST-FILE")?;
    let alias = opt_kw_sym_or_str(path, source, call, "as", "E-DSL-RUST-FILE")?;
    Ok((rel_path, alias, call_span(source, &call.loc)))
}

/// Parse `use_dsl "rel/path.rbst"`.
pub fn parse_use_dsl_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<(String, Span), CompileError> {
    reject_block(path, source, call, "E-DSL-USE-DSL")?;
    reject_unknown_kws(path, source, call, &[], "E-DSL-USE-DSL")?;
    if call.pos.len() != 1 {
        return Err(err_at(
            path, source, &call.loc, "E-DSL-USE-DSL",
            format!("`use_dsl` expects 1 positional path string, got {}", call.pos.len()),
        ));
    }
    let rel_path = req_pos_str(path, source, call, 0, "`use_dsl` path", "E-DSL-USE-DSL")?;
    Ok((rel_path, call_span(source, &call.loc)))
}

/// Parse `use_bindings :name` or `use_bindings "name"`.
pub fn parse_use_bindings_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<(String, Span), CompileError> {
    reject_block(path, source, call, "E-DSL-USE-BINDINGS")?;
    reject_unknown_kws(path, source, call, &[], "E-DSL-USE-BINDINGS")?;
    if call.pos.len() != 1 {
        return Err(err_at(
            path, source, &call.loc, "E-DSL-USE-BINDINGS",
            format!("`use_bindings` expects 1 positional binding name, got {}", call.pos.len()),
        ));
    }
    let name = req_pos_sym_or_str(path, source, call, 0, "`use_bindings` name", "E-DSL-USE-BINDINGS")?;
    Ok((name, call_span(source, &call.loc)))
}

/// Extract a required string keyword argument.
pub fn req_kw_str(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<String, CompileError> {
    opt_kw_str(path, source, call, key, code)?.ok_or_else(|| {
        err_at(path, source, &call.loc, code, format!("`{}` requires keyword argument `{key}:` (string)", call.name))
    })
}

/// Extract an optional string keyword argument.
pub fn opt_kw_str(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<String>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    as_string(val).map(Some).ok_or_else(|| {
        err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` must be a string literal", call.name))
    })
}

/// Extract a required symbol-or-string keyword argument.
pub fn req_kw_sym_or_str(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<String, CompileError> {
    opt_kw_sym_or_str(path, source, call, key, code)?.ok_or_else(|| {
        err_at(path, source, &call.loc, code, format!("`{}` requires keyword argument `{key}:` (symbol or string)", call.name))
    })
}

/// Extract an optional symbol-or-string keyword argument.
pub fn opt_kw_sym_or_str(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<String>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    as_symbol_or_string(val).map(Some).ok_or_else(|| {
        err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` must be a symbol or string literal", call.name))
    })
}

/// Extract an optional `i64` integer keyword argument.
pub fn opt_kw_int(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<i64>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    as_i64(val).map(Some).ok_or_else(|| {
        err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` must be an integer literal", call.name))
    })
}

/// Extract an optional `u16` integer keyword argument, validating range `0..=65535`.
pub fn opt_kw_u16(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<u16>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    let Some(n) = as_i64(val) else {
        return Err(err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` must be an integer literal", call.name)));
    };
    u16::try_from(n).map(Some).map_err(|_| {
        err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` value {n} is out of range for u16 (0..=65535)", call.name))
    })
}

/// Extract an optional boolean keyword argument.
pub fn opt_kw_bool(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<bool>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    as_bool(val).map(Some).ok_or_else(|| {
        err_at(path, source, &val.location(), code, format!("`{}` keyword `{key}:` must be a boolean (`true` or `false`)", call.name))
    })
}

/// Extract an optional string/symbol array keyword argument (`%w[...]`, `%i[...]`, `["a"]`, `[:a]`).
pub fn opt_kw_str_list(path: &str, source: &str, call: &DslCall<'_>, key: &str, code: &str) -> Result<Option<Vec<String>>, CompileError> {
    let Some(val) = find_kw(call, key) else { return Ok(None); };
    let what = format!("`{}` keyword `{key}:`", call.name);
    parse_string_array(path, source, val, &what, code).map(Some)
}

/// Extract a required positional symbol-or-string argument at index `idx`.
pub fn req_pos_sym_or_str(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    idx: usize,
    what: &str,
    code: &str,
) -> Result<String, CompileError> {
    let Some(node) = call.pos.get(idx) else {
        return Err(err_at(path, source, &call.loc, code, format!("`{}` is missing positional argument #{idx} ({what})", call.name)));
    };
    as_symbol_or_string(node).ok_or_else(|| {
        err_at(path, source, &node.location(), code, format!("{what} must be a symbol or string literal"))
    })
}

/// Extract a required positional string argument at index `idx`.
pub fn req_pos_str(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    idx: usize,
    what: &str,
    code: &str,
) -> Result<String, CompileError> {
    let Some(node) = call.pos.get(idx) else {
        return Err(err_at(path, source, &call.loc, code, format!("`{}` is missing positional argument #{idx} ({what})", call.name)));
    };
    as_string(node).ok_or_else(|| {
        err_at(path, source, &node.location(), code, format!("{what} must be a string literal"))
    })
}

/// Parse a Prism array node of symbols or strings with pinpoint diagnostics.
pub fn parse_string_array(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    what: &str,
    code: &str,
) -> Result<Vec<String>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(err_at(path, source, &node.location(), code, format!("{what} must be an array of strings or symbols")));
    };
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        let Some(s) = as_symbol_or_string(&elem) else {
            return Err(err_at(path, source, &elem.location(), code, format!("{what} elements must be string or symbol literals")));
        };
        out.push(s);
    }
    Ok(out)
}

/// Reject any keyword arguments not listed in `allowed`, emitting typo suggestions.
pub fn reject_unknown_kws(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    allowed: &[&str],
    code: &str,
) -> Result<(), CompileError> {
    for (k, loc, _) in &call.kw {
        if !allowed.iter().any(|&a| a == k) {
            let (start, end) = loc_byte_range(source, loc);
            let msg = if allowed.is_empty() {
                format!("`{}` does not accept keyword argument `{k}:`", call.name)
            } else {
                format!("unknown keyword argument `{k}:` on `{}` (allowed: {})", call.name, allowed.join(", "))
            };
            return Err(Diagnostic::bad(path, source, start, end, code, msg, Some(k.as_str()), allowed.iter().copied()));
        }
    }
    Ok(())
}

/// Extract direct DSL calls inside a call's `do ... end` block, failing cleanly
/// on unexpected non-call statements.
pub fn block_calls<'a>(call: &DslCall<'a>, path: &str, source: &str) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(block) = &call.block else { return Ok(Vec::new()); };
    let index = LineIndex::new(source);
    block_children(block, &index, path, source)
}
