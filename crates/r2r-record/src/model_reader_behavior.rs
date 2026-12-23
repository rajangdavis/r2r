/// Prism parsing for model lifecycle behaviour: `has_secure_password`, `def` methods, and callbacks.
use crate::ir::{ExecuteSpec, QuerySpec, RecordSpec};
use crate::model::{AssocKind, AssociationSpec, AttachmentKind, AttachmentSpec, ValidationRule};
use crate::model_ext::{
    extract_dirty_signal_column, CallbackEvent, CallbackKind, CallbackSpec, EnumSpec, ExprSpec,
    ModelMethodSpec, PasswordSpec, ScopeSpec,
};
use crate::model_r2::{NestedAttrsSpec, NormalizeSpec, StrictLoadingMode};
use crate::model_digests::{parse_digests_call, DigestsSpec};
use crate::model_r2b::{ConnectsToSpec, EncryptsSpec, TokenGeneratorSpec};
use crate::model_reader::{diag_loc, is_snake_ident, parse_assoc_call, parse_attachment_call};
use crate::model_reader_r2::{
    parse_locking_column_call, parse_nested_attributes_call, parse_normalizes_call,
    parse_strict_loading_call,
};
use crate::model_reader_r2b::{parse_connects_to_call, parse_encrypts_call, parse_generates_token_for_call};
use crate::model_validation::{parse_validate_call, parse_validates_call, CustomValidationSpec};
use crate::model_reader_ext::{parse_enum_call, parse_expr_call, parse_include_call, parse_scope_call};
use crate::schema::is_sql_ident;
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use std::collections::BTreeSet;

/// All 20 Rails 8.1 lifecycle callbacks a `model` block may declare.
pub(crate) const SUPPORTED_CALLBACKS: &[&str] = &[
    "before_validation",
    "after_validation",
    "before_save",
    "around_save",
    "after_save",
    "before_create",
    "around_create",
    "after_create",
    "before_update",
    "around_update",
    "after_update",
    "before_destroy",
    "around_destroy",
    "after_destroy",
    "after_commit",
    "after_create_commit",
    "after_update_commit",
    "after_save_commit",
    "after_destroy_commit",
    "after_rollback",
];

/// Every declaration collected from one `model ... do ... end` body.
#[derive(Default)]
pub(crate) struct ModelBody {
    pub associations: Vec<AssociationSpec>,
    pub validations: Vec<ValidationRule>,
    pub custom_validations: Vec<CustomValidationSpec>,
    pub attachments: Vec<AttachmentSpec>,
    pub includes: Vec<String>,
    pub exprs: Vec<ExprSpec>,
    pub enums: Vec<EnumSpec>,
    pub scopes: Vec<ScopeSpec>,
    pub normalizes: Vec<NormalizeSpec>,
    pub nested_attributes: Vec<NestedAttrsSpec>,
    pub locking_column: Option<String>,
    pub locking_enabled: Option<bool>,
    pub strict_loading: StrictLoadingMode,
    pub encrypts: Vec<EncryptsSpec>,
    pub digests: Vec<DigestsSpec>,
    pub token_generators: Vec<TokenGeneratorSpec>,
    pub connects_to: Option<ConnectsToSpec>,
    pub password: Option<PasswordSpec>,
    pub methods: Vec<ModelMethodSpec>,
    pub callbacks: Vec<CallbackSpec>,
    pub queries: Vec<QuerySpec>,
    pub executes: Vec<ExecuteSpec>,
    pub records: Vec<RecordSpec>,
}

/// Return the raw source slice covered by a Prism location.
fn source_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, stop) = prism_util::loc_byte_range(source, loc);
    source.get(start..stop).unwrap_or("")
}

/// Parse every declaration in a `model` block, including the `def` nodes Prism
/// delivers as `DefNode`s rather than `DslCall`s.
pub(crate) fn parse_model_body(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    model_name: &str,
) -> Result<ModelBody, CompileError> {
    let mut body = ModelBody::default();
    let Some(ref blk) = call.block else { return Ok(body) };
    let Some(block_body) = blk.body() else { return Ok(body) };
    let Some(stmts) = block_body.as_statements_node() else {
        return Err(diag_loc(path, source, index, &block_body.location(), "E-MODEL-DECL",
            format!("expected declarations inside `model :{model_name}`")));
    };
    let mut seen_attachments = BTreeSet::new();
    let mut seen_methods = BTreeSet::new();
    for stmt in stmts.body().iter() {
        if let Some(def_node) = stmt.as_def_node() {
            let method = parse_model_def(path, source, &def_node, index)?;
            if !seen_methods.insert((method.is_class, method.name.clone())) {
                return Err(diag_loc(path, source, index, &def_node.location(), "E-MODEL-DEF",
                    format!("duplicate `{}` on `model :{model_name}`", method.name)));
            }
            body.methods.push(method);
            continue;
        }
        let Some(call_node) = stmt.as_call_node() else {
            return Err(diag_loc(path, source, index, &stmt.location(), "E-MODEL-DECL",
                format!("unexpected statement inside `model :{model_name}` (expected a declaration or `def`)")));
        };
        let child = DslCall::from_call(&call_node, index, path, source)?;
        match child.name.as_str() {
            "belongs_to" => body.associations.push(parse_assoc_call(path, source, &child, index, model_name, AssocKind::BelongsTo)?),
            "has_many" => body.associations.push(parse_assoc_call(path, source, &child, index, model_name, AssocKind::HasMany)?),
            "has_one" => body.associations.push(parse_assoc_call(path, source, &child, index, model_name, AssocKind::HasOne)?),
            "validates" => body.validations.extend(parse_validates_call(path, source, &child, index)?),
            "validate" => body.custom_validations.push(parse_validate_call(path, source, &child, index)?),
            "has_one_attached" | "has_many_attached" => {
                let kind = if child.name == "has_one_attached" { AttachmentKind::HasOne } else { AttachmentKind::HasMany };
                let att = parse_attachment_call(path, source, &child, index, kind)?;
                if !seen_attachments.insert(att.name.clone()) {
                    return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-ATTACH",
                        format!("duplicate attachment `{}` on `model :{model_name}`", att.name)));
                }
                body.attachments.push(att);
            }
            "include" => body.includes.extend(parse_include_call(path, source, &child, index)?),
            "expr" => body.exprs.push(parse_expr_call(path, source, &child, index, (!model_name.is_empty()).then_some(model_name))?),
            "enum" => body.enums.push(parse_enum_call(path, source, &child, index)?),
            "scope" => body.scopes.push(parse_scope_call(path, source, &child, index)?),
            "normalizes" => body.normalizes.push(parse_normalizes_call(path, source, &child, index)?),
            "accepts_nested_attributes_for" => body.nested_attributes.extend(parse_nested_attributes_call(path, source, &child, index)?),
            "locking_column" => {
                let (col, enabled) = parse_locking_column_call(path, source, &child, index)?;
                body.locking_column = col;
                body.locking_enabled = enabled;
            }
            "strict_loading" => body.strict_loading = parse_strict_loading_call(path, source, &child, index)?,
            "encrypts" => body.encrypts.push(parse_encrypts_call(path, source, &child, index)?),
            "digests" => body.digests.push(parse_digests_call(path, source, &child, index)?),
            "generates_token_for" => body.token_generators.push(parse_generates_token_for_call(path, source, &child, index)?),
            "connects_to" => {
                if body.connects_to.is_some() {
                    let msg = if model_name.is_empty() {
                        "duplicate `connects_to`".to_string()
                    } else {
                        format!("duplicate `connects_to` on `model :{model_name}`")
                    };
                    return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-CONNECTS-TO", msg));
                }
                body.connects_to = Some(parse_connects_to_call(path, source, &child, index)?);
            }
            "query" => body.queries.push(crate::query_reader::parse_query_call(path, source, &child, index)?),
            "execute" => body.executes.push(crate::query_reader::parse_execute_call(path, source, &child, index)?),
            "record" => body.records.push(crate::query_reader::parse_record_call(path, source, &child, index)?),
            "has_secure_password" => {
                if body.password.is_some() {
                    return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-PASSWORD",
                        format!("model `{model_name}` declares `has_secure_password` twice")));
                }
                body.password = Some(parse_password_call(path, source, &child, index)?);
            }
            other if CallbackKind::from_dsl(other).is_some() => {
                body.callbacks.extend(parse_callback_call(path, source, &child, index)?);
            }
            other => {
                return Err(diag_loc(path, source, index, &child.loc, "E-MODEL-DECL",
                    format!("unexpected `{other}` inside `model :{model_name}` (expected associations, `validates`, attachments, `include`, `expr`, `enum`, `scope`, `has_secure_password`, callbacks, or `def`)")));
            }
        }
    }
    Ok(body)
}

/// Parse `has_secure_password validations: false, lookup: :active_user_by_email`.
fn parse_password_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<PasswordSpec, CompileError> {
    if call.block.is_some() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-PASSWORD",
            "`has_secure_password` takes keyword options, not a block"));
    }
    if !call.pos.is_empty() {
        return Err(diag_loc(path, source, index, &call.loc, "E-MODEL-PASSWORD",
            "`has_secure_password` takes no positional arguments; name the digest column with `column:`"));
    }
    let mut validations = true;
    let mut column = "password_digest".to_string();
    let mut lookup_query = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "validations" => {
                validations = prism_util::as_bool(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-PASSWORD", "`validations:` must be true or false")
                })?;
            }
            "column" => {
                let c = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-PASSWORD", "`column:` must be a column symbol")
                })?;
                if !is_sql_ident(&c) || RUST_KW.contains(&c.as_str()) {
                    return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-PASSWORD", format!("invalid digest column `{c}`")));
                }
                column = c;
            }
            "lookup" => {
                let q = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-PASSWORD", "`lookup:` must be a snake_case query name")
                })?;
                if !is_snake_ident(&q) {
                    return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-PASSWORD", format!("invalid `lookup:` name `{q}`")));
                }
                lookup_query = Some(q);
            }
            other => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-PASSWORD",
                    format!("unknown `has_secure_password` option `{other}` (expected `validations`, `lookup`, or `column`)")));
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(PasswordSpec { column, validations, lookup_query, line })
}

/// Parse a `def name(...)` or endless `def self.name(...) = ...` inside a model.
fn parse_model_def(
    path: &str,
    source: &str,
    def_node: &ruby_prism::DefNode<'_>,
    index: &LineIndex,
) -> Result<ModelMethodSpec, CompileError> {
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    let base = name.strip_suffix('?').or_else(|| name.strip_suffix('!')).unwrap_or(&name);
    if !is_snake_ident(base) || RUST_KW.contains(&base) {
        return Err(diag_loc(path, source, index, &def_node.location(), "E-MODEL-DEF",
            format!("method `{name}` must be snake_case with an optional trailing `?` or `!`")));
    }
    let is_class = match def_node.receiver() {
        None => false,
        Some(recv) => {
            if recv.as_self_node().is_none() {
                return Err(diag_loc(path, source, index, &recv.location(), "E-MODEL-DEF",
                    format!("`def {name}` takes no receiver; class methods are written `def self.{name}`")));
            }
            true
        }
    };
    let mut params = Vec::new();
    if let Some(ps) = def_node.parameters() {
        let unsupported = !ps.optionals().is_empty() || !ps.posts().is_empty() || !ps.keywords().is_empty()
            || ps.rest().is_some() || ps.keyword_rest().is_some() || ps.block().is_some();
        if unsupported {
            return Err(diag_loc(path, source, index, &ps.location(), "E-MODEL-DEF",
                format!("`{name}` takes only plain required positional parameters")));
        }
        for req in ps.requireds().iter() {
            let Some(rp) = req.as_required_parameter_node() else {
                return Err(diag_loc(path, source, index, &req.location(), "E-MODEL-DEF", "only plain parameter names are supported"));
            };
            let pname = String::from_utf8_lossy(rp.name().as_slice()).into_owned();
            if !is_snake_ident(&pname) {
                return Err(diag_loc(path, source, index, &req.location(), "E-MODEL-DEF", format!("invalid parameter `{pname}` on `{name}`")));
            }
            params.push(pname);
        }
    }
    let Some(def_body) = def_node.body() else {
        return Err(diag_loc(path, source, index, &def_node.location(), "E-MODEL-DEF", format!("`{name}` requires a body")));
    };
    let body_source = source_slice(source, &def_body.location()).trim().to_string();
    if body_source.is_empty() {
        return Err(diag_loc(path, source, index, &def_body.location(), "E-MODEL-DEF", format!("`{name}` has an empty body")));
    }
    let line = prism_util::node_token_span(index, source, &def_node.location()).line;
    Ok(ModelMethodSpec { name, is_class, params, body_source, line })
}

/// Parse `on: :create` or `on: [:create, :update]` on a callback declaration.
fn parse_callback_on(
    path: &str,
    source: &str,
    val: &ruby_prism::Node<'_>,
    index: &LineIndex,
    kind: CallbackKind,
) -> Result<Vec<CallbackEvent>, CompileError> {
    if !kind.accepts_on() {
        return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-CALLBACK",
            format!("`{}` does not accept `on:` (only `before_validation`, `after_validation`, `after_commit`, and `after_rollback` accept `on:`)", kind.as_dsl())));
    }
    let mut raw_events = Vec::new();
    if let Some(arr) = val.as_array_node() {
        if arr.elements().is_empty() {
            return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-CALLBACK", "`on:` array must not be empty"));
        }
        for elem in arr.elements().iter() {
            let s = prism_util::as_symbol_or_string(&elem).ok_or_else(|| {
                diag_loc(path, source, index, &elem.location(), "E-MODEL-CALLBACK", "`on:` elements must be `:create`, `:update`, or `:destroy`")
            })?;
            raw_events.push((s, elem.location()));
        }
    } else if let Some(s) = prism_util::as_symbol_or_string(val) {
        raw_events.push((s, val.location()));
    } else {
        return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-CALLBACK", "`on:` must be a symbol or array of symbols (`:create`, `:update`, `:destroy`)"));
    }
    let mut out = Vec::new();
    for (raw, loc) in raw_events {
        let ev = CallbackEvent::from_dsl(&raw).ok_or_else(|| {
            diag_loc(path, source, index, &loc, "E-MODEL-CALLBACK", format!("unknown `on:` lifecycle event `{raw}` (expected `:create`, `:update`, or `:destroy`)"))
        })?;
        if kind.is_validation() && ev == CallbackEvent::Destroy {
            return Err(diag_loc(path, source, index, &loc, "E-MODEL-CALLBACK", format!("`{}` does not support `on: :destroy`", kind.as_dsl())));
        }
        if !out.contains(&ev) {
            out.push(ev);
        }
    }
    Ok(out)
}

/// Collect dirty-tracking signal column names from `if:`/`unless:` and optional inline body.
fn collect_signal_columns(if_cond: Option<&str>, unless_cond: Option<&str>, body: Option<&str>) -> Vec<String> {
    let mut cols = BTreeSet::new();
    for cond in [if_cond, unless_cond].into_iter().flatten() {
        if let Some(col) = extract_dirty_signal_column(cond) {
            if is_snake_ident(col) {
                cols.insert(col.to_string());
            }
        }
    }
    if let Some(src) = body {
        for tok in src.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '?')) {
            if let Some(col) = extract_dirty_signal_column(tok) {
                if is_snake_ident(col) {
                    cols.insert(col.to_string());
                }
            }
        }
    }
    cols.into_iter().collect()
}

/// Parse one callback declaration into one or more `CallbackSpec` items.
fn parse_callback_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<Vec<CallbackSpec>, CompileError> {
    let kind = CallbackKind::from_dsl(&call.name).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-MODEL-CALLBACK", format!("unsupported Rails callback `{}` (supported: {})", call.name, SUPPORTED_CALLBACKS.join(", ")))
    })?;
    let mut on = Vec::new();
    let mut if_cond = None;
    let mut unless_cond = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "on" => on = parse_callback_on(path, source, val, index, kind)?,
            "if" | "unless" => {
                let cond = prism_util::as_symbol_or_string(val).ok_or_else(|| {
                    diag_loc(path, source, index, &val.location(), "E-MODEL-CALLBACK", format!("`{k}:` must be a snake_case symbol or string"))
                })?;
                let base = cond.strip_suffix('?').unwrap_or(&cond);
                if !is_snake_ident(base) {
                    return Err(diag_loc(path, source, index, &val.location(), "E-MODEL-CALLBACK", format!("invalid `{k}:` condition `{cond}`")));
                }
                if k == "if" { if_cond = Some(cond); } else { unless_cond = Some(cond); }
            }
            other => {
                return Err(diag_loc(path, source, index, kloc, "E-MODEL-CALLBACK",
                    format!("unknown `{}` option `{other}` (expected `on`, `if`, or `unless`)", call.name)));
            }
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    match (&call.block, call.pos.is_empty()) {
        (Some(blk), true) => {
            let body = blk.body().ok_or_else(|| {
                diag_loc(path, source, index, &blk.location(), "E-MODEL-CALLBACK", format!("`{}` block is empty", call.name))
            })?;
            let text = source_slice(source, &body.location()).trim().to_string();
            if text.is_empty() {
                return Err(diag_loc(path, source, index, &body.location(), "E-MODEL-CALLBACK", format!("`{}` block is empty", call.name)));
            }
            let signal_columns = collect_signal_columns(if_cond.as_deref(), unless_cond.as_deref(), Some(&text));
            Ok(vec![CallbackSpec { kind, target_name: None, body_source: Some(text), on, if_cond, unless_cond, signal_columns, line }])
        }
        (None, false) => {
            let signal_columns = collect_signal_columns(if_cond.as_deref(), unless_cond.as_deref(), None);
            let mut specs = Vec::with_capacity(call.pos.len());
            for node in &call.pos {
                let target = prism_util::as_symbol_or_string(node).ok_or_else(|| {
                    diag_loc(path, source, index, &node.location(), "E-MODEL-CALLBACK", format!("`{}` target must be a snake_case statement name", call.name))
                })?;
                let base = target.strip_suffix('?').or_else(|| target.strip_suffix('!')).unwrap_or(&target);
                if !is_snake_ident(base) {
                    return Err(diag_loc(path, source, index, &node.location(), "E-MODEL-CALLBACK", format!("`{}` target `{target}` must be a snake_case statement name", call.name)));
                }
                specs.push(CallbackSpec {
                    kind,
                    target_name: Some(target),
                    body_source: None,
                    on: on.clone(),
                    if_cond: if_cond.clone(),
                    unless_cond: unless_cond.clone(),
                    signal_columns: signal_columns.clone(),
                    line,
                });
            }
            Ok(specs)
        }
        (None, true) => Err(diag_loc(path, source, index, &call.loc, "E-MODEL-CALLBACK",
            format!("`{}` requires at least one target symbol (`{} :name`) or a block", call.name, call.name))),
        (Some(_), false) => Err(diag_loc(path, source, index, &call.loc, "E-MODEL-CALLBACK",
            format!("`{}` takes target symbols or a block, not both", call.name))),
    }
}