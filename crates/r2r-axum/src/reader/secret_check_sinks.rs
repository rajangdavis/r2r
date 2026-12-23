//! Sink classification and taint-helper predicates for `E-SECRET-LEAK` checking.

use crate::reader::model_ext::constant_path_name;
use r2r_core::types::SecretKind;
use std::collections::{BTreeMap, BTreeSet};

/// Taint metadata for a tracked secret expression: optionality, bytes-ness, and password-ness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SecretTag {
    pub(super) optional: bool,
    pub(super) is_bytes: bool,
    pub(super) is_password: bool,
}

impl SecretTag {
    pub(super) const STR: Self = Self { optional: false, is_bytes: false, is_password: false };
    pub(super) const OPT_STR: Self = Self { optional: true, is_bytes: false, is_password: false };
    pub(super) const PASSWORD: Self = Self { optional: true, is_bytes: false, is_password: true };

    pub(super) fn from_kind(kind: SecretKind, optional: bool) -> Self {
        Self { optional, is_bytes: matches!(kind, SecretKind::Bytes), is_password: false }
    }

    pub(super) fn merge(self, other: Self) -> Self {
        Self {
            optional: self.optional || other.optional,
            is_bytes: self.is_bytes || other.is_bytes,
            is_password: self.is_password || other.is_password,
        }
    }
}

/// Return `true` when `node` is a bare call or local variable named `name`.
pub(super) fn is_bare_ident_or_lvar(node: &ruby_prism::Node<'_>, name: &[u8]) -> bool {
    node.as_call_node()
        .is_some_and(|c| c.receiver().is_none() && c.arguments().is_none() && c.name().as_slice() == name)
        || node.as_local_variable_read_node().is_some_and(|lv| lv.name().as_slice() == name)
}

/// Return `true` when `recv.<cname>` reads a secret from `credentials` (`credentials.<k>`, `credentials[:k]`, `credentials.fetch`).
pub(super) fn is_credentials_access(recv: &ruby_prism::Node<'_>, cname: &str) -> bool {
    is_bare_ident_or_lvar(recv, b"credentials")
        && !matches!(cname, "nil?" | "is_nil" | "empty?" | "is_empty" | "present?" | "blank?" | "is_none" | "is_some" | "length" | "size" | "bytesize" | "len")
}

/// Return `true` when `call` is an approved one-way digest, constant-time compare, auth helper, or metadata helper.
pub(super) fn is_safe_secret_consumer(
    call: &ruby_prism::CallNode<'_>,
    cname: &str,
    auth_helpers: &BTreeSet<String>,
    auth_models: &BTreeSet<String>,
) -> bool {
    if let Some(recv) = call.receiver() {
        if let Some(cnst) = recv.as_constant_read_node() {
            if (cnst.name().as_slice() == b"Crypto" && matches!(cname, "ct_eq" | "sha256_hex"))
                || (cnst.name().as_slice() == b"Bcrypt" && matches!(cname, "hash" | "verify"))
            {
                return true;
            }
        }
        if cname == "authenticate_by"
            && constant_path_name(&recv).is_some_and(|m| auth_models.contains(&m))
        {
            return true;
        }
        return call.arguments().is_none()
            && call.block().is_none()
            && matches!(
                cname,
                "length" | "size" | "bytesize" | "len" | "empty?" | "is_empty"
                    | "nil?" | "is_nil" | "present?" | "blank?" | "is_none" | "is_some"
            );
    }
    matches!(cname, "password_hash" | "hash_password" | "password_verify" | "bcrypt_hash" | "bcrypt_verify")
        || auth_helpers.contains(cname)
}

/// Return `true` when `call` writes to stdout/stderr or a logger.
pub(super) fn is_log_call(
    call: &ruby_prism::CallNode<'_>,
    cname: &str,
    non_log_fns: &BTreeSet<String>,
) -> bool {
    match call.receiver() {
        None => matches!(cname, "puts" | "print" | "p") && !non_log_fns.contains(cname),
        Some(recv) => {
            if let Some(cnst) = recv.as_constant_read_node() {
                return matches!(cnst.name().as_slice(), b"Io" | b"IO")
                    && matches!(cname, "puts" | "print" | "eprintln");
            }
            is_bare_ident_or_lvar(&recv, b"logger")
                && matches!(cname, "info" | "warn" | "error" | "debug")
        }
    }
}

/// Return `true` when `call` is an HTTP response, header, cookie, broadcast, webhook, or exception sink.
pub(super) fn is_response_sink_call(
    call: &ruby_prism::CallNode<'_>,
    cname: &str,
    non_log_fns: &BTreeSet<String>,
) -> bool {
    if call.receiver().is_some() || non_log_fns.contains(cname) {
        return false;
    }
    cname == "broadcast"
        || cname.starts_with("broadcast_")
        || matches!(
            cname,
            "text"
                | "html"
                | "plain"
                | "json"
                | "render"
                | "render_json"
                | "redirect"
                | "redirect_to"
                | "set_header"
                | "response_header"
                | "headers"
                | "set_cookie"
                | "send_data"
                | "send_file"
                | "render_to_string"
                | "raise"
                | "deliver_webhook"
                | "send_web_push"
        )
}

/// Classify a bare or receiver-based background-job or mailer enqueue sink.
pub(super) fn classify_job_sink(
    call: &ruby_prism::CallNode<'_>,
    cname: &str,
    non_log_fns: &BTreeSet<String>,
) -> Option<(&'static str, &'static str)> {
    match call.receiver() {
        None if !non_log_fns.contains(cname) => match cname {
            "enqueue_job" => Some(("enqueue_job", "cannot pass secret value to background job via")),
            "perform_later" => Some(("perform_later", "cannot pass secret value to background job via")),
            "perform_later_in" => Some(("perform_later_in", "cannot pass secret value to background job via")),
            "perform_later_at" => Some(("perform_later_at", "cannot pass secret value to background job via")),
            "deliver_later" => Some(("deliver_later", "cannot pass secret value to mailer via")),
            "deliver_now" => Some(("deliver_now", "cannot pass secret value to mailer via")),
            "later" => Some(("later", "cannot pass secret value to deferred job via")),
            _ => None,
        },
        Some(recv) => {
            match cname {
                "perform_later" => Some(("perform_later", "cannot pass secret value to background job via")),
                "perform_later_in" => Some(("perform_later_in", "cannot pass secret value to background job via")),
                "perform_later_at" => Some(("perform_later_at", "cannot pass secret value to background job via")),
                "deliver_later" => Some(("deliver_later", "cannot pass secret value to mailer via")),
                "deliver_now" => Some(("deliver_now", "cannot pass secret value to mailer via")),
                "enqueue"
                    if recv.as_constant_read_node().is_some_and(|c| {
                        matches!(c.name().as_slice(), b"SokuryuBatch" | b"TraxBatch" | b"SokuryuJob")
                    }) =>
                {
                    Some(("batch.enqueue", "cannot pass secret value to batch job enqueue via"))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Return `true` when `cname` is a model SQL write/query sink checked by `classify_receiver_sink`.
pub(super) fn is_model_sql_sink(cname: &str) -> bool {
    matches!(
        cname,
        "create" | "create!" | "update" | "update!" | "update_all" | "insert" | "insert!"
            | "upsert_all" | "insert_all" | "where" | "find_by" | "find_by!"
    )
}

/// Return `true` for `<recv>.where.not(...)` negated model SQL filter calls.
pub(super) fn is_where_not_sink(recv: &ruby_prism::Node<'_>, cname: &str) -> bool {
    cname == "not" && recv.as_call_node().is_some_and(|c| c.name().as_slice() == b"where")
}

/// Classify receiver-based sinks: `flash[]=`, `session[]=`, `headers[]=`, `cookies[]=`, `db.*`, and Model SQL calls.
pub(super) fn classify_receiver_sink(
    recv: &ruby_prism::Node<'_>,
    cname: &str,
    non_log_fns: &BTreeSet<String>,
    env: &BTreeMap<String, SecretTag>,
) -> Option<(String, &'static str)> {
    if is_bare_ident_or_lvar(recv, b"flash") && cname == "[]=" {
        return Some(("flash[]=".to_string(), "cannot store secret value in flash via"));
    }
    if is_bare_ident_or_lvar(recv, b"session") && matches!(cname, "[]=" | "set") {
        return Some(("session[]=".to_string(), "cannot store secret value in session via"));
    }
    let is_headers = is_bare_ident_or_lvar(recv, b"headers")
        || recv.as_call_node().is_some_and(|c| {
            c.name().as_slice() == b"headers"
                && c.arguments().is_none()
                && c.receiver().is_some_and(|r| is_bare_ident_or_lvar(&r, b"response"))
        });
    if is_headers && matches!(cname, "[]=" | "set") {
        return Some(("headers[]=".to_string(), "cannot emit secret value in HTTP header via"));
    }
    let is_cookies = is_bare_ident_or_lvar(recv, b"cookies")
        || recv.as_call_node().is_some_and(|c| {
            matches!(c.name().as_slice(), b"signed" | b"encrypted" | b"permanent")
                && c.arguments().is_none()
                && c.receiver().is_some_and(|r| is_bare_ident_or_lvar(&r, b"cookies"))
        });
    if is_cookies && matches!(cname, "[]=" | "set") {
        return Some(("cookies[]=".to_string(), "cannot store secret value in cookie via"));
    }
    if is_bare_ident_or_lvar(recv, b"db") && !non_log_fns.contains("db") && !env.contains_key("db") {
        return Some((format!("db.{cname}"), "cannot pass secret value to SQL query/write via"));
    }
    if is_model_sql_sink(cname) || is_where_not_sink(recv, cname) {
        return Some((cname.to_string(), "cannot pass secret value to SQL write/query via"));
    }
    None
}

/// Find the first reference to a captured secret variable inside a `later do ... end` block.
pub(super) fn find_captured_secret_range(
    wrapped: &str,
    body: &ruby_prism::Node<'_>,
    env: &BTreeMap<String, SecretTag>,
    ivar_env: &BTreeMap<String, SecretTag>,
) -> Option<(usize, usize)> {
    struct CaptureScan<'a> {
        wrapped: &'a str,
        env: &'a BTreeMap<String, SecretTag>,
        ivar_env: &'a BTreeMap<String, SecretTag>,
        hit: Option<(usize, usize)>,
    }
    impl<'pr> ruby_prism::Visit<'pr> for CaptureScan<'_> {
        fn visit_local_variable_read_node(&mut self, node: &ruby_prism::LocalVariableReadNode<'pr>) {
            if self.hit.is_none() {
                if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
                    if self.env.contains_key(name) {
                        self.hit = Some(r2r_core::prism_util::loc_byte_range(self.wrapped, &node.location()));
                    }
                }
            }
        }
        fn visit_instance_variable_read_node(&mut self, node: &ruby_prism::InstanceVariableReadNode<'pr>) {
            if self.hit.is_none() {
                if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
                    if self.ivar_env.contains_key(name) {
                        self.hit = Some(r2r_core::prism_util::loc_byte_range(self.wrapped, &node.location()));
                    }
                }
            }
        }
        fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
            if self.hit.is_some() { return; }
            if node.receiver().is_none() && node.arguments().is_none() && node.block().is_none() {
                if let Ok(name) = std::str::from_utf8(node.name().as_slice()) {
                    if self.env.contains_key(name) {
                        self.hit = Some(r2r_core::prism_util::loc_byte_range(self.wrapped, &node.location()));
                        return;
                    }
                }
            }
            ruby_prism::visit_call_node(self, node);
        }
    }
    if env.is_empty() && ivar_env.is_empty() {
        return None;
    }
    let mut scan = CaptureScan { wrapped, env, ivar_env, hit: None };
    ruby_prism::Visit::visit(&mut scan, body);
    scan.hit
}

/// Extract required, optional, rest, and post parameter names from a Ruby block.
pub(super) fn extract_block_param_names(blk: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let Some(ps) = blk.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = ps
        .requireds()
        .iter()
        .chain(ps.posts().iter())
        .filter_map(|n| n.as_required_parameter_node().map(|r| String::from_utf8_lossy(r.name().as_slice()).into_owned()))
        .collect();
    out.extend(
        ps.optionals()
            .iter()
            .filter_map(|n| n.as_optional_parameter_node().map(|o| String::from_utf8_lossy(o.name().as_slice()).into_owned())),
    );
    if let Some(rest) = ps.rest().and_then(|r| r.as_rest_parameter_node()).and_then(|r| r.name()) {
        out.push(String::from_utf8_lossy(rest.as_slice()).into_owned());
    }
    out
}

/// Classify `&:sym` block arguments on a secret receiver: `Some(true)` = safe predicate/length, `Some(false)` = leak (`:to_s`/`:inspect`).
pub(super) fn block_arg_safe_or_leak(blk: &ruby_prism::Node<'_>) -> Option<bool> {
    let sym = blk.as_block_argument_node()?.expression()?.as_symbol_node()?;
    let bytes = sym.unescaped();
    if matches!(bytes, b"length" | b"size" | b"bytesize" | b"len" | b"empty?" | b"is_empty" | b"nil?" | b"is_nil" | b"present?" | b"blank?" | b"is_none" | b"is_some") {
        return Some(true);
    }
    if matches!(bytes, b"to_s" | b"inspect") {
        return Some(false);
    }
    None
}

/// Merge branch `env` and `ivar_env` taint maps conservatively.
pub(super) fn merge_secret_envs(
    env: &mut BTreeMap<String, SecretTag>,
    ivar_env: &mut BTreeMap<String, SecretTag>,
    src_env: BTreeMap<String, SecretTag>,
    src_ivars: BTreeMap<String, SecretTag>,
) {
    for (k, v) in src_env {
        env.entry(k).and_modify(|cur| *cur = cur.merge(v)).or_insert(v);
    }
    for (k, v) in src_ivars {
        ivar_env.entry(k).and_modify(|cur| *cur = cur.merge(v)).or_insert(v);
    }
}

/// Merge block-body outer variable and `@ivar` taint mutations back into the caller scope without leaking block parameters.
pub(super) fn restore_block_envs(
    env: &mut BTreeMap<String, SecretTag>,
    ivar_env: &mut BTreeMap<String, SecretTag>,
    saved_env: BTreeMap<String, SecretTag>,
    saved_ivars: BTreeMap<String, SecretTag>,
    bparams: &[String],
) {
    let block_env = std::mem::replace(env, saved_env.clone());
    let block_ivars = std::mem::replace(ivar_env, saved_ivars);
    for (k, v) in block_env {
        if saved_env.contains_key(&k) && !bparams.contains(&k) {
            env.entry(k).and_modify(|cur| *cur = cur.merge(v)).or_insert(v);
        }
    }
    for (k, v) in block_ivars {
        ivar_env.entry(k).and_modify(|cur| *cur = cur.merge(v)).or_insert(v);
    }
}

/// Merge optionality, secret-bytes, and password taint across two branches.
pub(super) fn merge_branch_secret(t_sec: Option<SecretTag>, e_sec: Option<SecretTag>) -> Option<SecretTag> {
    match (t_sec, e_sec) {
        (Some(a), Some(b)) => Some(a.merge(b)),
        (Some(a), None) | (None, Some(a)) => {
            Some(SecretTag { optional: true, is_bytes: a.is_bytes, is_password: a.is_password })
        }
        (None, None) => None,
    }
}

/// Merge container element secret tags (arrays/hashes become `is_bytes: true` while preserving `is_password`).
pub(super) fn merge_container_tags(tags: impl Iterator<Item = SecretTag>) -> Option<SecretTag> {
    let mut any = false;
    let mut is_password = false;
    for t in tags {
        any = true;
        is_password |= t.is_password;
    }
    any.then_some(SecretTag { optional: false, is_bytes: true, is_password })
}

/// Extract the body node of a wrapped `__r2r_body__ { ... }` snippet.
pub(super) fn route_block_body<'pr>(root: &ruby_prism::Node<'pr>) -> Option<ruby_prism::Node<'pr>> {
    let first = root.as_program_node()?.statements().body().iter().next()?;
    first.as_call_node()?.block()?.as_block_node()?.body()
}

/// Collect leaf expressions inside nested parens/arrays/hashes passed to a sink.
pub(super) fn visit_sink_leaves<'pr>(node: &ruby_prism::Node<'pr>, f: &mut impl FnMut(&ruby_prism::Node<'pr>) -> Result<(), r2r_core::diagnostic::CompileError>) -> Result<(), r2r_core::diagnostic::CompileError> {
    f(node)?;
    if let Some(p) = node.as_parentheses_node() {
        if let Some(stmts) = p.body().and_then(|b| b.as_statements_node()) {
            for st in stmts.body().iter() { visit_sink_leaves(&st, f)?; }
        }
    } else if let Some(arr) = node.as_array_node() {
        for el in arr.elements().iter() { visit_sink_leaves(&el, f)?; }
    } else if let Some(kh) = node.as_keyword_hash_node() {
        for el in kh.elements().iter() { if let Some(a) = el.as_assoc_node() { visit_sink_leaves(&a.key(), f)?; visit_sink_leaves(&a.value(), f)?; } }
    } else if let Some(h) = node.as_hash_node() {
        for el in h.elements().iter() { if let Some(a) = el.as_assoc_node() { visit_sink_leaves(&a.key(), f)?; visit_sink_leaves(&a.value(), f)?; } }
    }
    Ok(())
}

/// Return the combined container `SecretTag` if any key, value, or splat in a hash/keyword-hash is secret.
pub(super) fn assoc_secret_tag<'pr>(
    els: impl Iterator<Item = ruby_prism::Node<'pr>>,
    mut get: impl FnMut(&ruby_prism::Node<'pr>) -> Option<SecretTag>,
) -> Option<SecretTag> {
    let mut tags = Vec::new();
    for el in els {
        if let Some(a) = el.as_assoc_node() {
            if let Some(t) = get(&a.key()) { tags.push(t); }
            if let Some(t) = get(&a.value()) { tags.push(t); }
        } else if let Some(sp) = el.as_assoc_splat_node() {
            if let Some(v) = sp.value() {
                if let Some(t) = get(&v) { tags.push(t); }
            }
        }
    }
    merge_container_tags(tags.into_iter())
}
