//! Model `digests` column resolution and fail-closed sink-filtering helpers for `E-SECRET-LEAK`.

use crate::ir::AxumIr;
use crate::reader::model_ext::constant_path_name;
use crate::reader::secret_check_sinks::{
    classify_receiver_sink, is_model_sql_sink, is_where_not_sink, SecretTag,
};
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};

/// Per-model metadata for `digests` column resolution and same-model chain allowlisting.
#[derive(Debug, Default)]
pub(super) struct ModelDigestMeta {
    pub(super) cols: BTreeSet<String>,
    pub(super) scopes: BTreeSet<String>,
}

/// Map from every declared model name to its digested columns and same-model scopes.
pub(super) type DigestedModels = BTreeMap<String, ModelDigestMeta>;

/// Build metadata for every declared model in `ir.sql.models`.
pub(super) fn build_digested_cols(ir: &AxumIr) -> DigestedModels {
    let mut out = BTreeMap::new();
    for m in &ir.sql.models {
        let cols: BTreeSet<String> = m
            .digests
            .iter()
            .flat_map(|d| d.columns.iter().cloned())
            .collect();
        let assoc_names: BTreeSet<&str> = m.associations.iter().map(|a| a.name.as_str()).collect();
        let scopes: BTreeSet<String> = m
            .scopes
            .iter()
            .map(|s| s.name.clone())
            .filter(|s| !assoc_names.contains(s.as_str()))
            .collect();
        out.insert(m.name.clone(), ModelDigestMeta { cols, scopes });
    }
    out
}

/// Return `true` only for known same-model query/relation/tracker/builder methods or declared scopes.
fn is_same_model_chain_method(cname: &str, meta: &ModelDigestMeta) -> bool {
    matches!(
        cname,
        "where" | "not" | "order" | "reorder" | "limit" | "offset" | "distinct"
            | "includes" | "eager_load" | "preload" | "joins" | "left_joins" | "left_outer_joins"
            | "find" | "find_by" | "find_by!" | "first" | "first!" | "last" | "last!"
            | "take" | "take!" | "track" | "new" | "create" | "create!" | "build"
            | "all" | "unscoped" | "rewhere" | "readonly" | "lock" | "strict_loading"
            | "merge" | "select" | "from"
    ) || meta.scopes.contains(cname)
}

/// Resolve a receiver AST node to a declared model name, propagating ONLY across allowlisted same-model methods.
pub(super) fn resolve_receiver_model(
    recv: &ruby_prism::Node<'_>,
    models: &DigestedModels,
    var_models: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(p) = recv.as_parentheses_node() {
        let mut it = p.body()?.as_statements_node()?.body().iter();
        let first = it.next()?;
        return if it.next().is_none() {
            resolve_receiver_model(&first, models, var_models)
        } else {
            None
        };
    }
    if let Some(name) = constant_path_name(recv) {
        return models.contains_key(&name).then_some(name);
    }
    if let Some(lv) = recv.as_local_variable_read_node() {
        let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
        return var_models.get(name).cloned();
    }
    if let Some(iv) = recv.as_instance_variable_read_node() {
        let name = std::str::from_utf8(iv.name().as_slice()).ok()?;
        return var_models.get(name).cloned();
    }
    if let Some(call) = recv.as_call_node() {
        if let Some(inner) = call.receiver() {
            let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
            let mname = resolve_receiver_model(&inner, models, var_models)?;
            let meta = models.get(&mname)?;
            return is_same_model_chain_method(cname, meta).then_some(mname);
        }
        if call.arguments().is_none() && call.block().is_none() {
            let name = std::str::from_utf8(call.name().as_slice()).ok()?;
            return var_models.get(name).cloned();
        }
    }
    None
}

/// Infer the model name produced by an assignment RHS expression (e.g. `Session.find_by(...)`, `s.track`).
pub(super) fn infer_assigned_model(
    rhs: &ruby_prism::Node<'_>,
    models: &DigestedModels,
    var_models: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(p) = rhs.as_parentheses_node() {
        let mut it = p.body()?.as_statements_node()?.body().iter();
        let first = it.next()?;
        return if it.next().is_none() {
            infer_assigned_model(&first, models, var_models)
        } else {
            None
        };
    }
    if rhs.as_call_node().is_some_and(|c| c.receiver().is_some())
        || rhs.as_local_variable_read_node().is_some()
        || rhs.as_instance_variable_read_node().is_some()
        || rhs.as_call_node().is_some_and(|c| c.receiver().is_none() && c.arguments().is_none() && c.block().is_none())
    {
        return resolve_receiver_model(rhs, models, var_models);
    }
    None
}

/// Update `var_models` after assigning `name = rhs` (inserting on `Some`, removing on `None`).
pub(super) fn update_var_model(
    var_models: &mut BTreeMap<String, String>,
    name: &str,
    rhs: &ruby_prism::Node<'_>,
    models: &DigestedModels,
) {
    if let Some(model) = infer_assigned_model(rhs, models, var_models) {
        var_models.insert(name.to_string(), model);
    } else {
        var_models.remove(name);
    }
}

/// Intersect `var_models` across branches (fail-closed: a binding keeps its model only if both branches agree).
pub(super) fn merge_var_models(dst: &mut BTreeMap<String, String>, other: BTreeMap<String, String>) {
    dst.retain(|k, v| other.get(k) == Some(v));
}

/// Restore `var_models` after a block: keep outer bindings only if not reassigned to a different/unknown model.
pub(super) fn restore_block_var_models(
    var_models: &mut BTreeMap<String, String>,
    saved: BTreeMap<String, String>,
    bparams: &[String],
) {
    let after = std::mem::replace(var_models, saved);
    var_models.retain(|k, v| bparams.contains(k) || after.get(k) == Some(v));
}

fn unwrap_single_paren<'pr>(node: &ruby_prism::Node<'pr>) -> Option<ruby_prism::Node<'pr>> {
    let p = node.as_parentheses_node()?;
    let mut it = p.body()?.as_statements_node()?.body().iter();
    let first = it.next()?;
    it.next().is_none().then_some(first)
}

/// Return `true` when a value expression is allowed for a digested column (non-bytes, non-password scalar secret or plain expr).
pub(super) fn is_allowed_digest_val(
    node: &ruby_prism::Node<'_>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> bool {
    let unwrapped = unwrap_single_paren(node);
    let inner = unwrapped.as_ref().unwrap_or(node);
    if inner.as_array_node().is_some()
        || inner.as_hash_node().is_some()
        || inner.as_keyword_hash_node().is_some()
    {
        return false;
    }
    expr_secret(inner).is_none_or(|tag| !tag.is_bytes && !tag.is_password)
}

fn filter_hash_elements<'pr>(
    cols: &BTreeSet<String>,
    els: impl Iterator<Item = ruby_prism::Node<'pr>>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
    out: &mut Vec<ruby_prism::Node<'pr>>,
) {
    for el in els {
        if let Some(assoc) = el.as_assoc_node() {
            let is_dig = prism_util::as_symbol_or_string(&assoc.key()).is_some_and(|k| cols.contains(&k));
            if is_dig && is_allowed_digest_val(&assoc.value(), expr_secret) {
                continue;
            }
            out.push(assoc.key());
            out.push(assoc.value());
        } else if let Some(sp) = el.as_assoc_splat_node() {
            if let Some(v) = sp.value() {
                out.push(v);
            }
        } else {
            out.push(el);
        }
    }
}

/// Filter model SQL call arguments, failing closed on any positional arg (e.g. raw SQL) or `SecretBytes`.
pub(super) fn filter_non_digested_sink_nodes<'pr>(
    model_name: &str,
    cname: &str,
    models: &DigestedModels,
    args: impl Iterator<Item = ruby_prism::Node<'pr>>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> Vec<ruby_prism::Node<'pr>> {
    let args: Vec<ruby_prism::Node<'pr>> = args.collect();
    let Some(cols) = models.get(model_name).map(|m| &m.cols).filter(|c| !c.is_empty()) else {
        return args;
    };
    if cname == "upsert_all" && args.len() == 1 {
        if let Some(arr) = args[0].as_array_node() {
            let items: Vec<_> = arr.elements().iter().collect();
            if items.iter().all(|it| it.as_hash_node().is_some()) {
                let mut out = Vec::new();
                for it in items {
                    if let Some(h) = it.as_hash_node() {
                        filter_hash_elements(cols, h.elements().iter(), expr_secret, &mut out);
                    }
                }
                return out;
            }
        }
        return args;
    }
    if args.iter().any(|a| a.as_keyword_hash_node().is_none() && a.as_hash_node().is_none()) {
        return args;
    }
    let mut out = Vec::new();
    for arg in args {
        if let Some(kh) = arg.as_keyword_hash_node() {
            filter_hash_elements(cols, kh.elements().iter(), expr_secret, &mut out);
        } else if let Some(h) = arg.as_hash_node() {
            filter_hash_elements(cols, h.elements().iter(), expr_secret, &mut out);
        }
    }
    out
}

/// Classify a receiver sink call (including `Model.new`/`build` and model setters) and return unchecked sink nodes.
#[allow(clippy::too_many_arguments)]
pub(super) fn classify_and_filter_receiver_sink<'pr>(
    recv: &ruby_prism::Node<'pr>,
    cname: &str,
    non_log_fns: &BTreeSet<String>,
    env: &BTreeMap<String, SecretTag>,
    models: &DigestedModels,
    var_models: &BTreeMap<String, String>,
    call: &ruby_prism::CallNode<'pr>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> Option<(String, &'static str, Vec<ruby_prism::Node<'pr>>)> {
    let arg_list = call.arguments()?;
    if let Some((label, prefix)) = classify_receiver_sink(recv, cname, non_log_fns, env) {
        let nodes = if is_model_sql_sink(cname) || is_where_not_sink(recv, cname) {
            if let Some(mname) = resolve_receiver_model(recv, models, var_models) {
                filter_non_digested_sink_nodes(&mname, cname, models, arg_list.arguments().iter(), expr_secret)
            } else {
                arg_list.arguments().iter().collect()
            }
        } else {
            arg_list.arguments().iter().collect()
        };
        return Some((label, prefix, nodes));
    }
    if matches!(cname, "new" | "build") {
        if let Some(mname) = resolve_receiver_model(recv, models, var_models) {
            let nodes = filter_non_digested_sink_nodes(&mname, cname, models, arg_list.arguments().iter(), expr_secret);
            return Some((cname.to_string(), "cannot pass secret value to SQL write/query via", nodes));
        }
    }
    if let Some(col) = cname.strip_suffix('=') {
        if !matches!(cname, "==" | "!=" | "<=" | ">=" | "[]=") {
            if let Some(mname) = resolve_receiver_model(recv, models, var_models) {
                let args: Vec<_> = arg_list.arguments().iter().collect();
                let allowed = args.len() == 1
                    && models.get(&mname).is_some_and(|m| m.cols.contains(col))
                    && is_allowed_digest_val(&args[0], expr_secret);
                if !allowed {
                    return Some((cname.to_string(), "cannot pass secret value to model setter via", args));
                }
            }
        }
    }
    None
}
