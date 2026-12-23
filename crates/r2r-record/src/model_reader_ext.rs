/// Parsers for concerns, expressions, enums, scopes, and includes inside `model` blocks.
use crate::ir::QueryArgSpec;
use crate::model_ext::{
    model_rust_ident, ConcernSpec, EnumSpec, EnumValue, EnumVariant, ExprSpec, ScopeSpec,
};
use crate::util::extract_sql_placeholders;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{ScalarType, RUST_KW};
use std::collections::BTreeSet;

fn diag_loc(
    path: &str,
    src: &str,
    idx: &LineIndex,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        prism_util::node_token_span(idx, src, loc),
        code,
        msg,
    ))
}

fn is_snake_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Return the raw source slice covered by a Prism location.
fn source_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, stop) = prism_util::loc_byte_range(source, loc);
    source.get(start..stop).unwrap_or("")
}

/// Parse an `include :Timestamps, :Searchable` declaration inside a `model` block.
pub fn parse_include_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<Vec<String>, CompileError> {
    if !call.kw.is_empty() || call.block.is_some() || call.pos.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-CONCERN", "`include` accepts one or more concern symbols"));
    }
    let mut names = Vec::with_capacity(call.pos.len());
    for node in &call.pos {
        let name = prism_util::as_symbol_or_string(node).ok_or_else(|| {
            diag_loc(path, source, index, &node.location(), "E-SQL-CONCERN", "`include` requires CamelCase concern symbols")
        })?;
        if !crate::model_ext::is_model_name(&name) {
            return Err(diag_loc(path, source, index, &node.location(), "E-SQL-CONCERN", format!("invalid concern name `{name}`")));
        }
        names.push(name);
    }
    Ok(names)
}

/// Parse a `concern :Timestamps do ... end` declaration.
pub fn parse_concern_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ConcernSpec, CompileError> {
    if !call.kw.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-CONCERN", "`concern` takes no keyword arguments"));
    }
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SQL-CONCERN", "`concern` requires a CamelCase name"))?;
    if !crate::model_ext::is_model_name(&name) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-CONCERN", format!("invalid concern name `{name}`")));
    }
    let body = crate::model_reader_behavior::parse_model_body(path, source, call, index, "")?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ConcernSpec {
        name,
        exprs: body.exprs,
        scopes: body.scopes,
        associations: body.associations,
        validations: body.validations,
        custom_validations: body.custom_validations,
        attachments: body.attachments,
        enums: body.enums,
        methods: body.methods,
        callbacks: body.callbacks,
        queries: body.queries,
        executes: body.executes,
        records: body.records,
        encrypts: body.encrypts,
        digests: body.digests,
        token_generators: body.token_generators,
        connects_to: body.connects_to,
        line,
    })
}

/// Parse an `expr :name, type: :bool, args: {...}, sql: "..."` declaration.
pub fn parse_expr_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    owner_model: Option<&str>,
) -> Result<ExprSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", "`expr` takes no block"));
    }
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", "`expr` requires a snake_case name"))?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", format!("invalid expr name `{name}`")));
    }
    if call.pos.len() > 1 {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", "`expr` accepts exactly one positional name"));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "type" | "args" | "sql" | "of") {
            return Err(diag_loc(path, source, index, kloc, "E-SQL-EXPR", format!("unknown `expr` option `{k}` (expected `type`, `args`, `sql`, or `of`)")));
        }
    }
    let ty_node = call.kw_get("type").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", format!("`expr :{name}` requires `type:`"))
    })?;
    let ty_name = prism_util::as_symbol_or_string(ty_node).ok_or_else(|| {
        diag_loc(path, source, index, &ty_node.location(), "E-SQL-EXPR", "`type:` must be `:string`, `:i64`, `:f64`, or `:bool`")
    })?;
    let ty = match ty_name.as_str() {
        "string" => ScalarType::String,
        "i64" => ScalarType::I64,
        "f64" => ScalarType::F64,
        "bool" => ScalarType::Bool,
        other => {
            return Err(diag_loc(path, source, index, &ty_node.location(), "E-SQL-EXPR", format!("unsupported expr type `:{other}` (expected `string`, `i64`, `f64`, or `bool`)")));
        }
    };
    let sql_node = call.kw_get("sql").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-SQL-EXPR", format!("`expr :{name}` requires `sql:`"))
    })?;
    let sql = prism_util::as_string(sql_node).ok_or_else(|| {
        diag_loc(path, source, index, &sql_node.location(), "E-SQL-EXPR", "`sql:` must be a static string expression")
    })?;
    if sql.trim().is_empty() {
        return Err(diag_loc(path, source, index, &sql_node.location(), "E-SQL-EXPR", format!("`expr :{name}` has empty SQL")));
    }
    let args = match call.kw_get("args") {
        Some(node) => parse_expr_args(path, source, node, index)?,
        None => Vec::new(),
    };
    let of_model = match call.kw_get("of") {
        Some(node) => {
            let model = prism_util::as_symbol_or_string(node).ok_or_else(|| {
                diag_loc(path, source, index, &node.location(), "E-SQL-EXPR", "`of:` must be a model name")
            })?;
            if !crate::model_ext::is_model_name(&model) {
                return Err(diag_loc(path, source, index, &node.location(), "E-SQL-EXPR", format!("invalid `of:` model name `{model}`")));
            }
            Some(model_rust_ident(&model))
        }
        None => owner_model.map(|m| m.to_string()),
    };
    let declared: BTreeSet<&str> = args.iter().map(|a| a.name.as_str()).collect();
    for placeholder in extract_sql_placeholders(&sql) {
        if !declared.contains(placeholder.as_str()) {
            return Err(diag_loc(path, source, index, &sql_node.location(), "E-SQL-EXPR", format!("`expr :{name}` SQL placeholder :{} is missing from `args:`", placeholder)));
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ExprSpec { name, ty, args, sql, of_model, line })
}

fn parse_expr_args(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
) -> Result<Vec<QueryArgSpec>, CompileError> {
    let hash = node.as_hash_node().ok_or_else(|| {
        diag_loc(path, source, index, &node.location(), "E-SQL-EXPR", "`args:` must be a hash of name to type pairs")
    })?;
    let mut args = Vec::new();
    for elem in hash.elements().iter() {
        let assoc = elem.as_assoc_node().ok_or_else(|| {
            diag_loc(path, source, index, &elem.location(), "E-SQL-EXPR", "`args:` entries must be name to type pairs")
        })?;
        let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.key().location(), "E-SQL-EXPR", "`args:` keys must be symbols")
        })?;
        if !is_snake_ident(&name) {
            return Err(diag_loc(path, source, index, &assoc.key().location(), "E-SQL-EXPR", format!("invalid expr argument name `{name}`")));
        }
        let ty_name = prism_util::as_symbol_or_string(&assoc.value()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.value().location(), "E-SQL-EXPR", "`args:` values must be type symbols")
        })?;
        let ty = ScalarType::from_dsl(&ty_name).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.value().location(), "E-SQL-EXPR", format!("unsupported expr argument type `:{ty_name}`"))
        })?;
        args.push(QueryArgSpec { name, ty });
    }
    Ok(args)
}

/// Parse an `enum :status, %i[active deactivated banned]` declaration inside a `model` block.
pub fn parse_enum_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<EnumSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", "`enum` takes no block"));
    }
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", "`enum` requires a snake_case column name"))?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", format!("invalid enum name `{name}`")));
    }
    let Some(values_node) = call.pos.get(1) else {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", format!("`enum :{name}` requires a variant list")));
    };
    if call.pos.len() > 2 {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", "`enum` accepts exactly one variant list"));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "prefix" | "suffix") {
            return Err(diag_loc(path, source, index, kloc, "E-SQL-ENUM", format!("unknown `enum` option `{k}` (expected `prefix` or `suffix`)")));
        }
    }
    if call.kw_get("prefix").is_some() && call.kw_get("suffix").is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-ENUM", format!("`enum :{name}` cannot declare both `prefix:` and `suffix:`")));
    }
    let variants = parse_enum_variants(path, source, values_node, index)?;
    if variants.is_empty() {
        return Err(diag_loc(path, source, index, &values_node.location(), "E-SQL-ENUM", format!("`enum :{name}` requires at least one variant")));
    }
    let prefix = enum_affix(path, source, call, index, "prefix", &name)?;
    let suffix = enum_affix(path, source, call, index, "suffix", &name)?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(EnumSpec { name: name.clone(), column: name, variants, prefix, suffix, line })
}

fn enum_affix(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    key: &str,
    enum_name: &str,
) -> Result<Option<String>, CompileError> {
    let Some(node) = call.kw_get(key) else { return Ok(None) };
    if let Some(flag) = prism_util::as_bool(node) {
        return Ok(flag.then(|| enum_name.to_string()));
    }
    let value = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        diag_loc(path, source, index, &node.location(), "E-SQL-ENUM", format!("`{key}:` must be true, false, a symbol, or a string"))
    })?;
    if !is_snake_ident(&value) {
        return Err(diag_loc(path, source, index, &node.location(), "E-SQL-ENUM", format!("invalid `{key}:` name `{value}`")));
    }
    Ok(Some(value))
}

fn parse_enum_variants(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
) -> Result<Vec<EnumVariant>, CompileError> {
    if let Some(hash) = node.as_hash_node() {
        let mut out = Vec::new();
        for elem in hash.elements().iter() {
            let assoc = elem.as_assoc_node().ok_or_else(|| {
                diag_loc(path, source, index, &elem.location(), "E-SQL-ENUM", "`enum` hash entries must be name to value pairs")
            })?;
            let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                diag_loc(path, source, index, &assoc.key().location(), "E-SQL-ENUM", "`enum` keys must be symbols or strings")
            })?;
            let value = if let Some(iv) = prism_util::as_i64(&assoc.value()) {
                EnumValue::Int(iv)
            } else if let Some(sv) = prism_util::as_string(&assoc.value()) {
                EnumValue::Str(sv)
            } else {
                return Err(diag_loc(path, source, index, &assoc.value().location(), "E-SQL-ENUM", "`enum` values must be integers or strings"));
            };
            out.push(EnumVariant { name, value });
        }
        return Ok(out);
    }
    let array = enum_array(node).ok_or_else(|| {
        diag_loc(path, source, index, &node.location(), "E-SQL-ENUM", "`enum` requires a percent symbol array, a percent word array, index_by, or an explicit hash")
    })?;
    let mut out = Vec::with_capacity(array.elements().len());
    for (position, elem) in array.elements().iter().enumerate() {
        let name = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
            diag_loc(path, source, index, &elem.location(), "E-SQL-ENUM", "`enum` variant elements must be static symbols or strings")
        })?;
        let value = if elem.as_symbol_node().is_some() {
            EnumValue::Int(position as i64)
        } else {
            EnumValue::Str(name.clone())
        };
        out.push(EnumVariant { name, value });
    }
    Ok(out)
}

fn enum_array<'a>(node: &ruby_prism::Node<'a>) -> Option<ruby_prism::ArrayNode<'a>> {
    if let Some(array) = node.as_array_node() {
        return Some(array);
    }
    let call = node.as_call_node()?;
    if String::from_utf8_lossy(call.name().as_slice()) != "index_by" {
        return None;
    }
    call.receiver()?.as_array_node()
}

/// Parse a `scope :name, ->(arg) { ... }` declaration.
pub fn parse_scope_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ScopeSpec, CompileError> {
    if !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCOPE", "`scope` takes a name and a lambda literal"));
    }
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &call.loc, "E-SQL-SCOPE", "`scope` requires a snake_case name"))?;
    if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCOPE", format!("invalid scope name `{name}`")));
    }
    let Some(body_node) = call.pos.get(1) else {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCOPE", format!("`scope :{name}` requires a lambda body")));
    };
    let lambda = body_node.as_lambda_node().ok_or_else(|| {
        diag_loc(path, source, index, &body_node.location(), "E-SQL-SCOPE", "`scope` body must be a lambda literal")
    })?;
    if call.pos.len() > 2 {
        return Err(diag_loc(path, source, index, &call.loc, "E-SQL-SCOPE", "`scope` accepts exactly one lambda"));
    }
    let params = lambda_params(path, source, &lambda, index)?;
    let body = lambda.body().ok_or_else(|| {
        diag_loc(path, source, index, &lambda.location(), "E-SQL-SCOPE", "`scope` lambda requires a body")
    })?;
    let body_source = source_slice(source, &body.location()).trim().to_string();
    if body_source.is_empty() {
        return Err(diag_loc(path, source, index, &body.location(), "E-SQL-SCOPE", format!("`scope :{name}` has an empty lambda body")));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ScopeSpec { name, params, body_source, line })
}

fn lambda_params(
    path: &str,
    source: &str,
    lambda: &ruby_prism::LambdaNode<'_>,
    index: &LineIndex,
) -> Result<Vec<String>, CompileError> {
    let Some(params_node) = lambda.parameters() else { return Ok(Vec::new()) };
    let Some(block_params) = params_node.as_block_parameters_node() else {
        return Err(diag_loc(path, source, index, &params_node.location(), "E-SQL-SCOPE", "invalid `scope` lambda parameters"));
    };
    let Some(inner) = block_params.parameters() else { return Ok(Vec::new()) };
    let mut params = Vec::new();
    for node in inner.requireds().iter() {
        let name = source_slice(source, &node.location()).trim().to_string();
        if name.is_empty() {
            return Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCOPE", "`scope` lambda parameters must be plain names"));
        }
        if !is_snake_ident(&name) {
            return Err(diag_loc(path, source, index, &node.location(), "E-SQL-SCOPE", format!("invalid `scope` parameter `{name}`")));
        }
        params.push(name);
    }
    if !inner.optionals().iter().next().is_none() || !inner.rest().is_none() {
        return Err(diag_loc(path, source, index, &params_node.location(), "E-SQL-SCOPE", "`scope` lambdas accept only required positional parameters"));
    }
    Ok(params)
}

/// Wire a top-level `concern` or `expr` declaration into the SQL IR.
pub fn apply_top_level_decl(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut crate::ir::SqlIr,
) -> Result<(), CompileError> {
    match call.name.as_str() {
        "concern" => ir.concerns.push(parse_concern_call(path, source, call, index)?),
        "expr" => ir.exprs.push(parse_expr_call(path, source, call, index, None)?),
        other => {
            return Err(diag_loc(path, source, index, &call.loc, "E-DECL", format!("`{other}` is not a top-level model declaration")));
        }
    }
    Ok(())
}
