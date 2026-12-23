//! Prism parsers and compile-time validators for Wave R2b model declarations:
//! `encrypts` and `generates_token_for`.

use crate::ir::SqlIr;
use crate::model::{model_primary_key, schema_col_to_scalar, FilterOp, ModelQueryKind, ModelQuerySpec, ModelSpec, WhereFilter};
use crate::model_r2b::{model_encrypts_for, ConnectsToSpec, EncryptsSpec, TokenGeneratorSpec};
use crate::model_reader::{diag_loc, is_snake_ident};
use crate::schema::{is_sql_ident, TableSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::{ScalarType, RUST_KW};
use std::collections::{BTreeMap, BTreeSet};

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn source_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, stop) = prism_util::loc_byte_range(source, loc);
    source.get(start..stop).unwrap_or("")
}

/// Parse `encrypts :ssn` or `encrypts :email, :phone, deterministic: true, downcase: true`.
pub fn parse_encrypts_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<EncryptsSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-ENCRYPTS-OPT", "`encrypts` does not accept a block"));
    }
    if call.pos.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-ENCRYPTS-COL", "`encrypts` requires at least one column symbol"));
    }
    let mut columns = Vec::with_capacity(call.pos.len());
    let mut seen = BTreeSet::new();
    for node in &call.pos {
        let col = prism_util::as_symbol_or_string(node).ok_or_else(|| {
            diag_loc(path, source, index, &node.location(), "E-MODEL-ENCRYPTS-COL", "`encrypts` columns must be symbols or strings")
        })?;
        if !is_sql_ident(&col) || RUST_KW.contains(&col.as_str()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-ENCRYPTS-COL", format!("invalid column `{col}` in `encrypts`")));
        }
        if !seen.insert(col.clone()) {
            return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-ENCRYPTS-DUP", format!("duplicate column `{col}` in `encrypts`")));
        }
        columns.push(col);
    }
    let (mut deterministic, mut downcase, mut ignore_case, mut support_unencrypted_data) = (false, false, false, false);
    for (k, kloc, val) in &call.kw {
        let flag = prism_util::as_bool(val).ok_or_else(|| {
            diag_loc(path, source, index, &val.location(), "E-MODEL-ENCRYPTS-OPT", format!("`{k}:` in `encrypts` must be true or false"))
        });
        match k.as_str() {
            "deterministic" => deterministic = flag?,
            "downcase" => downcase = flag?,
            "ignore_case" => ignore_case = flag?,
            "support_unencrypted_data" => support_unencrypted_data = flag?,
            other => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-ENCRYPTS-OPT",
                    format!("unknown `encrypts` option `{other}` (expected `deterministic`, `downcase`, `ignore_case`, or `support_unencrypted_data`)")));
            }
        }
    }
    if ignore_case && !deterministic {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-ENCRYPTS-OPT", "`ignore_case: true` requires `deterministic: true`"));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(EncryptsSpec { columns, deterministic, downcase, ignore_case, support_unencrypted_data, line })
}

fn parse_expires_in(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    index: &LineIndex,
) -> Result<Option<i64>, CompileError> {
    r2r_core::parse_duration_secs(
        path,
        source,
        node,
        index,
        "E-MODEL-TOKEN-EXPIRY",
        "expires_in:",
        false,
        true,
    )
}

fn extract_optional_block_param(
    path: &str,
    source: &str,
    index: &LineIndex,
    params_node: Option<ruby_prism::Node<'_>>,
) -> Result<Option<String>, CompileError> {
    let Some(pnode) = params_node else { return Ok(None) };
    let Some(bp) = pnode.as_block_parameters_node() else {
        return Err(diag_loc(path, source, index, &pnode.location(), "E-MODEL-TOKEN-BLOCK", "invalid `generates_token_for` block parameters"));
    };
    let Some(ps) = bp.parameters() else { return Ok(None) };
    let unsupported = !ps.optionals().is_empty()
        || !ps.posts().is_empty()
        || !ps.keywords().is_empty()
        || ps.rest().is_some()
        || ps.keyword_rest().is_some()
        || ps.block().is_some();
    let reqs: Vec<_> = ps.requireds().iter().collect();
    if unsupported || reqs.len() > 1 {
        return Err(diag_loc(path, source, index, &ps.location(), "E-MODEL-TOKEN-BLOCK", "`generates_token_for` block accepts at most one plain parameter"));
    }
    if reqs.is_empty() {
        return Ok(None);
    }
    let Some(rp) = reqs[0].as_required_parameter_node() else {
        return Err(diag_loc(path, source, index, &reqs[0].location(), "E-MODEL-TOKEN-BLOCK", "`generates_token_for` expects a plain parameter identifier"));
    };
    let pname = String::from_utf8_lossy(rp.name().as_slice()).into_owned();
    if !is_snake_ident(&pname) {
        return Err(diag_loc(path, source, index, &reqs[0].location(), "E-MODEL-TOKEN-BLOCK", format!("invalid block parameter `{pname}` in `generates_token_for`")));
    }
    Ok(Some(pname))
}

fn push_unique_col(cols: &mut Vec<String>, col: String) {
    if !cols.iter().any(|c| c == &col) {
        cols.push(col);
    }
}

fn collect_state_columns(node: &ruby_prism::Node<'_>, block_param: Option<&str>, cols: &mut Vec<String>) {
    if let Some(stmts) = node.as_statements_node() {
        for stmt in stmts.body().iter() { collect_state_columns(&stmt, block_param, cols); }
        return;
    }
    if let Some(parens) = node.as_parentheses_node() {
        if let Some(body) = parens.body() { collect_state_columns(&body, block_param, cols); }
        return;
    }
    if let Some(arr) = node.as_array_node() {
        for elem in arr.elements().iter() { collect_state_columns(&elem, block_param, cols); }
        return;
    }
    if let Some(interp) = node.as_interpolated_string_node() {
        for part in interp.parts().iter() {
            if let Some(emb) = part.as_embedded_statements_node() {
                if let Some(stmts) = emb.statements() {
                    for stmt in stmts.body().iter() { collect_state_columns(&stmt, block_param, cols); }
                }
            }
        }
        return;
    }
    if let Some(and_node) = node.as_and_node() {
        collect_state_columns(&and_node.left(), block_param, cols);
        collect_state_columns(&and_node.right(), block_param, cols);
        return;
    }
    if let Some(or_node) = node.as_or_node() {
        collect_state_columns(&or_node.left(), block_param, cols);
        collect_state_columns(&or_node.right(), block_param, cols);
        return;
    }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let no_args = call.arguments().is_none() && call.block().is_none();
        match call.receiver() {
            None => {
                if no_args && block_param != Some(name.as_str()) && is_sql_ident(&name) {
                    push_unique_col(cols, name);
                }
            }
            Some(recv) => {
                let is_self = recv.as_self_node().is_some();
                let is_param = block_param.is_some_and(|p| {
                    recv.as_local_variable_read_node()
                        .is_some_and(|lv| String::from_utf8_lossy(lv.name().as_slice()) == p)
                });
                if (is_self || is_param) && no_args && is_sql_ident(&name) {
                    push_unique_col(cols, name);
                } else {
                    collect_state_columns(&recv, block_param, cols);
                }
            }
        }
        if let Some(args) = call.arguments() {
            for arg in args.arguments().iter() { collect_state_columns(&arg, block_param, cols); }
        }
    }
}

/// Parse `generates_token_for :password_reset, expires_in: 15.minutes do password_digest&.last(10) end`.
pub fn parse_generates_token_for_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<TokenGeneratorSpec, CompileError> {
    if call.pos.len() != 1 {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-TOKEN-PURPOSE", "`generates_token_for` requires exactly one purpose symbol"));
    }
    let purpose = prism_util::as_symbol_or_string(&call.pos[0]).ok_or_else(|| {
        diag_loc(path, source, index, &call.pos[0].location(), "E-MODEL-TOKEN-PURPOSE", "`generates_token_for` purpose must be a symbol or string")
    })?;
    if !is_snake_ident(&purpose) || RUST_KW.contains(&purpose.as_str()) {
        return Err(diag_loc(path, source, index, &call.pos[0].location(), "E-MODEL-TOKEN-PURPOSE", format!("invalid `generates_token_for` purpose `{purpose}`")));
    }
    let mut expires_in_secs = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "expires_in" => expires_in_secs = parse_expires_in(path, source, val, index)?,
            other => return Err(diag_loc(path, source, index, kloc, "E-MODEL-TOKEN-OPT", format!("unknown `generates_token_for` option `{other}` (expected `expires_in`)"))),
        }
    }
    let (block_param, state_expr, state_columns) = match &call.block {
        None => (None, None, Vec::new()),
        Some(blk) => {
            let param = extract_optional_block_param(path, source, index, blk.parameters())?;
            let Some(body) = blk.body() else {
                return Err(diag_loc(path, source, index, &blk.location(), "E-MODEL-TOKEN-BLOCK", "`generates_token_for` block body cannot be empty"));
            };
            let expr = source_slice(source, &body.location()).trim().to_string();
            if expr.is_empty() {
                return Err(diag_loc(path, source, index, &body.location(), "E-MODEL-TOKEN-BLOCK", "`generates_token_for` block body cannot be empty"));
            }
            let mut cols = Vec::new();
            collect_state_columns(&body, param.as_deref(), &mut cols);
            (param, Some(expr), cols)
        }
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(TokenGeneratorSpec { purpose, expires_in_secs, state_expr, state_columns, block_param, line })
}

fn extract_connects_to_ident(
    path: &str,
    source: &str,
    index: &LineIndex,
    node: &ruby_prism::Node<'_>,
    role: &str,
) -> Result<String, CompileError> {
    let name = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        diag_loc(
            path,
            source,
            index,
            &node.location(),
            "E-MODEL-CONNECTS-TO",
            format!("`connects_to {role}:` must be a snake_case symbol or string"),
        )
    })?;
    if name.is_empty() || !is_sql_ident(&name) {
        return Err(diag_loc(
            path,
            source,
            index,
            &node.location(),
            "E-MODEL-CONNECTS-TO",
            format!("invalid `connects_to {role}:` database name `{name}`"),
        ));
    }
    Ok(name)
}

/// Parse `connects_to database: { writing: :primary, reading: :replica }` or shorthand `connects_to writing: :primary, reading: :replica`.
pub fn parse_connects_to_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ConnectsToSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-CONNECTS-TO",
            "`connects_to` does not accept a block",
        ));
    }
    if !call.pos.is_empty() {
        return Err(diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-CONNECTS-TO",
            "`connects_to` does not accept positional arguments",
        ));
    }
    if call.kw.is_empty() {
        return Err(diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-CONNECTS-TO",
            "`connects_to` requires `database: { writing: ... }` or `writing: ...`",
        ));
    }
    let mut writing: Option<String> = None;
    let mut reading: Option<String> = None;
    if let Some((_, _, db_node)) = call.kw.iter().find(|(k, _, _)| k == "database") {
        if let Some((extra_k, extra_loc, _)) = call.kw.iter().find(|(k, _, _)| k != "database") {
            return Err(diag_loc(
                path,
                source,
                index,
                extra_loc,
                "E-MODEL-CONNECTS-TO",
                format!("unexpected `{extra_k}:` alongside `database:` in `connects_to`"),
            ));
        }
        let elems: Vec<ruby_prism::Node<'_>> = if let Some(h) = db_node.as_hash_node() {
            h.elements().iter().collect()
        } else if let Some(h) = db_node.as_keyword_hash_node() {
            h.elements().iter().collect()
        } else {
            return Err(diag_loc(
                path,
                source,
                index,
                &db_node.location(),
                "E-MODEL-CONNECTS-TO",
                "`connects_to database:` must be a hash `{ writing: :primary, reading: :replica }`",
            ));
        };
        for elem in elems {
            let Some(assoc) = elem.as_assoc_node() else {
                return Err(diag_loc(
                    path,
                    source,
                    index,
                    &elem.location(),
                    "E-MODEL-CONNECTS-TO",
                    "splat entries are not supported in `connects_to database:`",
                ));
            };
            let key = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
                diag_loc(
                    path,
                    source,
                    index,
                    &assoc.key().location(),
                    "E-MODEL-CONNECTS-TO",
                    "`connects_to database:` keys must be `:writing` or `:reading`",
                )
            })?;
            match key.as_str() {
                "writing" => {
                    if writing.is_some() {
                        return Err(diag_loc(
                            path,
                            source,
                            index,
                            &assoc.key().location(),
                            "E-MODEL-CONNECTS-TO",
                            "duplicate `writing:` key in `connects_to database:`",
                        ));
                    }
                    writing = Some(extract_connects_to_ident(path, source, index, &assoc.value(), "writing")?);
                }
                "reading" => {
                    if reading.is_some() {
                        return Err(diag_loc(
                            path,
                            source,
                            index,
                            &assoc.key().location(),
                            "E-MODEL-CONNECTS-TO",
                            "duplicate `reading:` key in `connects_to database:`",
                        ));
                    }
                    reading = Some(extract_connects_to_ident(path, source, index, &assoc.value(), "reading")?);
                }
                other => {
                    return Err(diag_loc(
                        path,
                        source,
                        index,
                        &assoc.key().location(),
                        "E-MODEL-CONNECTS-TO",
                        format!("unknown `connects_to database:` key `{other}` (expected `writing` or `reading`)"),
                    ));
                }
            }
        }
    } else {
        for (k, kloc, val) in &call.kw {
            match k.as_str() {
                "writing" => writing = Some(extract_connects_to_ident(path, source, index, val, "writing")?),
                "reading" => reading = Some(extract_connects_to_ident(path, source, index, val, "reading")?),
                other => {
                    return Err(diag_loc(
                        path,
                        source,
                        index,
                        kloc,
                        "E-MODEL-CONNECTS-TO",
                        format!("unknown option `{other}` in `connects_to` (expected `database`, `writing`, or `reading`)"),
                    ));
                }
            }
        }
    }
    let writing = writing.ok_or_else(|| {
        diag_loc(
            path,
            source,
            index,
            &call.loc,
            "E-MODEL-CONNECTS-TO",
            "`connects_to` requires a `writing:` database role",
        )
    })?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(ConnectsToSpec { writing, reading, line })
}

/// Validate Wave R2b declarations (`encrypts`, `generates_token_for`, `connects_to`, and encrypted query filters).
pub fn validate_model_r2b(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    table_map: &BTreeMap<&str, &TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for model in &ir.models {
        let table = table_map.get(model.table.as_str()).copied();
        validate_model_encrypts(path, model, table, diags);
        validate_model_token_generators(path, model, table, diags);
        validate_model_connects_to(path, model, diags);
    }
    validate_encrypted_queries(path, ir, model_map, diags);
}

fn validate_model_connects_to(path: &str, model: &ModelSpec, diags: &mut Vec<Diagnostic>) {
    let Some(ref spec) = model.connects_to else { return };
    if spec.writing.is_empty() || !is_sql_ident(&spec.writing) {
        diags.push(diag_line(
            path,
            spec.line,
            "E-MODEL-CONNECTS-TO",
            format!("invalid `connects_to writing:` name `{}` on model `{}`", spec.writing, model.name),
        ));
    }
    if let Some(ref reading) = spec.reading {
        if reading.is_empty() || !is_sql_ident(reading) {
            diags.push(diag_line(
                path,
                spec.line,
                "E-MODEL-CONNECTS-TO",
                format!("invalid `connects_to reading:` name `{reading}` on model `{}`", model.name),
            ));
        }
    }
}

fn validate_model_encrypts(
    path: &str,
    model: &ModelSpec,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut seen_cols = BTreeSet::new();
    let pk_name = table.map(|t| model_primary_key(t).0);
    for spec in &model.encrypts {
        for col in &spec.columns {
            if !seen_cols.insert(col.as_str()) {
                diags.push(diag_line(path, spec.line, "E-MODEL-ENCRYPTS-DUP", format!("duplicate `encrypts :{col}` on model `{}`", model.name)));
            }
            let Some(tbl) = table else { continue };
            match tbl.columns.iter().find(|c| c.name == *col) {
                None => diags.push(diag_line(path, spec.line, "E-MODEL-ENCRYPTS-COL",
                    format!("`encrypts :{col}` on model `{}` references unknown column on table `{}`", model.name, tbl.name))),
                Some(c) => {
                    if c.primary_key || pk_name == Some(col.as_str()) {
                        diags.push(diag_line(path, spec.line, "E-MODEL-ENCRYPTS-PK",
                            format!("cannot encrypt primary key column `{col}` on model `{}`", model.name)));
                    } else if schema_col_to_scalar(c.col_type) != ScalarType::String {
                        diags.push(diag_line(path, spec.line, "E-MODEL-ENCRYPTS-TYPE",
                            format!("`encrypts :{col}` on model `{}` requires a string/text column", model.name)));
                    }
                }
            }
        }
    }
}

fn validate_model_token_generators(
    path: &str,
    model: &ModelSpec,
    table: Option<&TableSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut seen_purposes = BTreeSet::new();
    for tg in &model.token_generators {
        if !seen_purposes.insert(tg.purpose.as_str()) {
            diags.push(diag_line(path, tg.line, "E-MODEL-TOKEN-DUP", format!("duplicate `generates_token_for :{}` on model `{}`", tg.purpose, model.name)));
        }
        let Some(tbl) = table else { continue };
        for col in &tg.state_columns {
            if !tbl.columns.iter().any(|c| c.name == *col) {
                diags.push(diag_line(path, tg.line, "E-MODEL-TOKEN-COL",
                    format!("`generates_token_for :{}` on model `{}` references unknown column `{col}` on table `{}`", tg.purpose, model.name, tbl.name)));
            }
        }
    }
}

pub(crate) fn model_query_filter_sets<'a>(mq: &'a ModelQuerySpec) -> Vec<(&'a str, &'a [WhereFilter])> {
    match &mq.kind {
        ModelQueryKind::Count { filters, .. }
        | ModelQueryKind::First { filters, .. }
        | ModelQueryKind::List { filters, .. }
        | ModelQueryKind::Paginate { filters, .. }
        | ModelQueryKind::Includes { filters, .. }
        | ModelQueryKind::GroupHaving { filters, .. }
        | ModelQueryKind::Exists { filters, .. }
        | ModelQueryKind::Pick { filters, .. }
        | ModelQueryKind::Pluck { filters, .. }
        | ModelQueryKind::Aggregate { filters, .. }
        | ModelQueryKind::UpdateAll { filters, .. }
        | ModelQueryKind::Becomes { filters, .. }
        | ModelQueryKind::DeleteAll { filters }
        | ModelQueryKind::Preload { filters, .. }
        | ModelQueryKind::FindBatch { filters, .. } => vec![(mq.model.as_str(), filters.as_slice())],
        ModelQueryKind::InsertFrom { source_model, source_filters, .. } => vec![(source_model.as_str(), source_filters.as_slice())],
        ModelQueryKind::Find { .. }
        | ModelQueryKind::UpsertAll { .. }
        | ModelQueryKind::Insert { .. }
        | ModelQueryKind::Destroy => Vec::new(),
    }
}

fn validate_encrypted_queries(
    path: &str,
    ir: &SqlIr,
    model_map: &BTreeMap<&str, &ModelSpec>,
    diags: &mut Vec<Diagnostic>,
) {
    for mq in &ir.model_queries {
        for (target_name, filters) in model_query_filter_sets(mq) {
            let Some(model) = model_map.get(target_name).copied() else { continue };
            for filter in filters {
                let targets_model =
                    filter.table_alias.is_none() || filter.table_alias.as_deref() == Some(model.table.as_str());
                if !targets_model { continue; }
                let Some(spec) = model_encrypts_for(model, &filter.column) else { continue };
                if !spec.deterministic {
                    diags.push(diag_line(path, mq.line, "E-MODEL-ENCRYPTS-QUERY",
                        format!("cannot query non-deterministic encrypted column `{}` on `{}`; pass `deterministic: true`", filter.column, model.name)));
                } else if !matches!(filter.op,
                    FilterOp::Eq | FilterOp::Ne | FilterOp::IsNull | FilterOp::IsNotNull
                ) {
                    diags.push(diag_line(path, mq.line, "E-MODEL-ENCRYPTS-QUERY",
                        format!("deterministic encrypted column `{}` only supports parameterized equality/NULL queries", filter.column)));
                }
            }
        }
    }
}
