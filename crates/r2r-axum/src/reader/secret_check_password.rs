//! Layer 2/3a/4b compile-time password guardrails: password-param auto-tainting,
//! `password_digest` write-provenance enforcement (`E-PASSWORD-UNHASHED-WRITE`),
//! and fast-hash misuse ban (`E-PASSWORD-WEAK-HASH`).

#[path = "secret_check_sql_pw.rs"]
mod secret_check_sql_pw;

use super::secret_check_digests::{resolve_receiver_model, DigestedModels};
use crate::emit::secret_rt::wrap_body_source;
use crate::ir::AxumIr;
use crate::reader::model_ext::constant_path_name;
use crate::reader::secret_check_sinks::{
    is_bare_ident_or_lvar, is_model_sql_sink, is_where_not_sink, route_block_body, SecretTag,
};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};

/// Precomputed password-guardrail metadata derived from `AxumIr`.
#[derive(Debug, Default)]
pub(super) struct PasswordGuardrailCtx {
    pub(super) auth_helpers: BTreeSet<String>,
    pub(super) auth_models: BTreeSet<String>,
    pub(super) model_digest_cols: BTreeMap<String, BTreeSet<String>>,
    pub(super) table_digest_cols: BTreeMap<String, BTreeSet<String>>,
    pub(super) sql_digest_args: BTreeMap<String, BTreeSet<String>>,
}

/// Flow-sensitive set of locals and @ivars proven to hold a password-hash expression.
#[derive(Debug, Clone, Default)]
pub(super) struct PwHashEnv {
    pub(super) locals: BTreeSet<String>,
    pub(super) ivars: BTreeSet<String>,
}

impl PwHashEnv {
    pub(super) fn set_local(&mut self, name: &str, rhs: &ruby_prism::Node<'_>, helpers: &BTreeSet<String>) {
        if expr_is_password_hash(rhs, self, helpers) { self.locals.insert(name.to_string()); } else { self.locals.remove(name); }
    }
    pub(super) fn set_ivar(&mut self, name: &str, rhs: &ruby_prism::Node<'_>, helpers: &BTreeSet<String>) {
        if expr_is_password_hash(rhs, self, helpers) { self.ivars.insert(name.to_string()); } else { self.ivars.remove(name); }
    }
    pub(super) fn update_compound(&mut self, name: &str, is_ivar: bool, rhs: &ruby_prism::Node<'_>, helpers: &BTreeSet<String>) {
        let was = if is_ivar { self.ivars.contains(name) } else { self.locals.contains(name) };
        if !(was && expr_is_password_hash(rhs, self, helpers)) {
            (if is_ivar { &mut self.ivars } else { &mut self.locals }).remove(name);
        }
    }
    /// Intersect proven bindings across control-flow branches (fail-closed).
    pub(super) fn intersect(&mut self, other: PwHashEnv) {
        self.locals.retain(|k| other.locals.contains(k));
        self.ivars.retain(|k| other.ivars.contains(k));
    }
    /// Restore after a block: retain outer bindings unless overwritten by an unproven value.
    pub(super) fn restore_block(&mut self, saved: PwHashEnv, bparams: &[String]) {
        let after = std::mem::replace(self, saved);
        self.locals.retain(|k| bparams.contains(k) || after.locals.contains(k));
        self.ivars.retain(|k| after.ivars.contains(k));
    }
    pub(super) fn invalidate_multi_write(&mut self, mw: &ruby_prism::MultiWriteNode<'_>, vm: &mut BTreeMap<String, String>) {
        let mut clr = |n: ruby_prism::Node<'_>| {
            if let Some(t) = n.as_local_variable_target_node() { if let Ok(k) = std::str::from_utf8(t.name().as_slice()) { self.locals.remove(k); vm.remove(k); } }
            else if let Some(t) = n.as_instance_variable_target_node() { if let Ok(k) = std::str::from_utf8(t.name().as_slice()) { self.ivars.remove(k); vm.remove(k); } }
        };
        for t in mw.lefts().iter() { clr(t); }
        if let Some(ex) = mw.rest().and_then(|r| r.as_splat_node()).and_then(|s| s.expression()) { clr(ex); }
        for t in mw.rights().iter() { clr(t); }
    }
}

/// Build `PasswordGuardrailCtx` from `ir` and validate SQL `INSERT`/`UPDATE` password-digest writes.
pub(super) fn build_password_ctx(path: &str, ir: &AxumIr) -> Result<PasswordGuardrailCtx, CompileError> {
    let mut ctx = PasswordGuardrailCtx::default();
    if let Some(schema) = ir.sql.schema.as_ref() {
        for tbl in &schema.tables {
            let entry = ctx.table_digest_cols.entry(tbl.name.to_ascii_lowercase()).or_default();
            for col in &tbl.columns {
                if r2r_record::is_password_digest_col_name(&col.name) { entry.insert(col.name.to_ascii_lowercase()); }
            }
        }
    }
    for m in &ir.sql.models {
        if m.password.is_some() {
            ctx.auth_helpers.insert(format!("authenticate_{}_by", r2r_record::to_snake(&m.name)));
            ctx.auth_models.insert(m.name.clone());
            ctx.auth_models.insert(m.sti_type_name());
        }
        let tbl_opt = ir.sql.schema.as_ref().and_then(|s| s.tables.iter().find(|t| t.name == m.table));
        let mut cols: BTreeSet<String> = r2r_record::model_password_digest_columns(m, tbl_opt).into_iter().map(str::to_string).collect();
        if let Some(ref pw) = m.password { cols.insert(pw.column.clone()); }
        let tbl_entry = ctx.table_digest_cols.entry(m.table.to_ascii_lowercase()).or_default();
        for c in &cols { tbl_entry.insert(c.to_ascii_lowercase()); }
        ctx.model_digest_cols.insert(m.name.clone(), cols.clone());
        let sti = m.sti_type_name();
        if sti != m.name { ctx.model_digest_cols.insert(sti, cols); }
    }
    let mut sql_items: Vec<(&str, &str, usize)> = ir.sql.executes.iter().map(|e| (e.name.as_str(), e.sql.as_str(), e.line))
        .chain(ir.sql.queries.iter().map(|q| (q.name.as_str(), q.sql.as_str(), q.line)))
        .collect();
    for m in &ir.sql.models {
        sql_items.extend(m.executes.iter().map(|e| (e.name.as_str(), e.sql.as_str(), e.line)));
        sql_items.extend(m.queries.iter().map(|q| (q.name.as_str(), q.sql.as_str(), q.line)));
    }
    for (fn_name, sql, line) in sql_items {
        secret_check_sql_pw::analyze_sql_password_writes(path, fn_name, sql, line, &ctx.table_digest_cols, &mut ctx.sql_digest_args)?;
    }
    Ok(ctx)
}

fn unwrap_single_paren<'pr>(node: &ruby_prism::Node<'pr>) -> Option<ruby_prism::Node<'pr>> {
    let mut it = node.as_parentheses_node()?.body()?.as_statements_node()?.body().iter();
    let first = it.next()?;
    it.next().is_none().then_some(first)
}

/// Return `true` only when `node` is proven to come from `hash_password`/`password_hash`, `nil`, or `""`.
pub(super) fn expr_is_password_hash(node: &ruby_prism::Node<'_>, pw: &PwHashEnv, helpers: &BTreeSet<String>) -> bool {
    if let Some(inner) = unwrap_single_paren(node) { return expr_is_password_hash(&inner, pw, helpers); }
    if node.as_nil_node().is_some() { return true; }
    if let Some(s) = node.as_string_node() { return s.unescaped().is_empty(); }
    if let Some(lv) = node.as_local_variable_read_node() { return std::str::from_utf8(lv.name().as_slice()).is_ok_and(|n| pw.locals.contains(n)); }
    if let Some(iv) = node.as_instance_variable_read_node() { return std::str::from_utf8(iv.name().as_slice()).is_ok_and(|n| pw.ivars.contains(n)); }
    fn tail<'pr>(stmts: Option<ruby_prism::StatementsNode<'pr>>) -> Option<ruby_prism::Node<'pr>> { stmts?.body().iter().last() }
    if let Some(if_n) = node.as_if_node() {
        let (Some(sub), Some(t)) = (if_n.subsequent(), tail(if_n.statements())) else { return false; };
        return expr_is_password_hash(&t, pw, helpers)
            && sub.as_else_node().map_or_else(|| expr_is_password_hash(&sub, pw, helpers), |el| tail(el.statements()).is_some_and(|x| expr_is_password_hash(&x, pw, helpers)));
    }
    if let Some(un_n) = node.as_unless_node() {
        return un_n.else_clause().is_some_and(|el| tail(un_n.statements()).is_some_and(|t| expr_is_password_hash(&t, pw, helpers)) && tail(el.statements()).is_some_and(|t| expr_is_password_hash(&t, pw, helpers)));
    }
    if let Some(case_n) = node.as_case_node() {
        let conds: Vec<_> = case_n.conditions().iter().collect();
        return !conds.is_empty()
            && case_n.else_clause().and_then(|e| tail(e.statements())).is_some_and(|t| expr_is_password_hash(&t, pw, helpers))
            && conds.iter().all(|c| c.as_when_node().and_then(|w| tail(w.statements())).is_some_and(|t| expr_is_password_hash(&t, pw, helpers)));
    }
    let Some(call) = node.as_call_node() else { return false; };
    let Ok(cname) = std::str::from_utf8(call.name().as_slice()) else { return false; };
    if let Some(recv) = call.receiver() {
        return recv.as_constant_read_node().is_some_and(|c| c.name().as_slice() == b"Bcrypt") && cname == "hash" && call.arguments().is_some_and(|a| !a.arguments().is_empty());
    }
    (matches!(cname, "hash_password" | "password_hash" | "bcrypt_hash") && call.arguments().is_some_and(|a| !a.arguments().is_empty()))
        || (call.arguments().is_none() && call.block().is_none() && pw.locals.contains(cname)) || helpers.contains(cname)
}

fn walk_helper_pw(node: &ruby_prism::Node<'_>, pw: &mut PwHashEnv, helpers: &BTreeSet<String>, ok: &mut bool, saw_ret: &mut bool) {
    if !*ok { return; }
    if let Some(stmts) = node.as_statements_node() { for s in stmts.body().iter() { walk_helper_pw(&s, pw, helpers, ok, saw_ret); } }
    else if let Some(lv) = node.as_local_variable_write_node() {
        walk_helper_pw(&lv.value(), pw, helpers, ok, saw_ret);
        pw.set_local(std::str::from_utf8(lv.name().as_slice()).unwrap_or(""), &lv.value(), helpers);
    } else if let Some(iv) = node.as_instance_variable_write_node() {
        walk_helper_pw(&iv.value(), pw, helpers, ok, saw_ret);
        pw.set_ivar(std::str::from_utf8(iv.name().as_slice()).unwrap_or(""), &iv.value(), helpers);
    } else if let Some(ret) = node.as_return_node() {
        *saw_ret = true;
        if !ret.arguments().is_some_and(|a| { let args: Vec<_> = a.arguments().iter().collect(); args.len() == 1 && expr_is_password_hash(&args[0], pw, helpers) }) { *ok = false; }
    } else if let Some(if_n) = node.as_if_node() {
        let saved = pw.clone();
        if let Some(s) = if_n.statements() { walk_helper_pw(&s.as_node(), pw, helpers, ok, saw_ret); }
        let then_pw = std::mem::replace(pw, saved);
        if let Some(sub) = if_n.subsequent() {
            if let Some(el) = sub.as_else_node() { if let Some(s) = el.statements() { walk_helper_pw(&s.as_node(), pw, helpers, ok, saw_ret); } }
            else { walk_helper_pw(&sub, pw, helpers, ok, saw_ret); }
        }
        pw.intersect(then_pw);
    } else if let Some(un_n) = node.as_unless_node() {
        let saved = pw.clone();
        if let Some(s) = un_n.statements() { walk_helper_pw(&s.as_node(), pw, helpers, ok, saw_ret); }
        let then_pw = std::mem::replace(pw, saved);
        if let Some(s) = un_n.else_clause().and_then(|e| e.statements()) { walk_helper_pw(&s.as_node(), pw, helpers, ok, saw_ret); }
        pw.intersect(then_pw);
    } else if let Some(p) = node.as_parentheses_node() { if let Some(b) = p.body() { walk_helper_pw(&b, pw, helpers, ok, saw_ret); } }
    else if let Some(c) = node.as_call_node() {
        if c.block().is_some() { *ok = false; return; }
        if let Some(r) = c.receiver() { walk_helper_pw(&r, pw, helpers, ok, saw_ret); }
        if let Some(a) = c.arguments() { for x in a.arguments().iter() { walk_helper_pw(&x, pw, helpers, ok, saw_ret); } }
    } else if node.as_begin_node().is_some() || node.as_case_node().is_some() || node.as_while_node().is_some() || node.as_until_node().is_some()
        || node.as_local_variable_or_write_node().is_some() || node.as_instance_variable_or_write_node().is_some()
        || node.as_local_variable_and_write_node().is_some() || node.as_instance_variable_and_write_node().is_some()
        || node.as_multi_write_node().is_some() { *ok = false; }
}

/// Infer helper functions whose return values are always proven password-hash expressions (<=8 iterations).
pub(super) fn infer_pw_hash_helpers(ir: &AxumIr) -> BTreeSet<String> {
    let mut proven = BTreeSet::new();
    for _ in 0..ir.cp5c.helpers.len().min(8) {
        let mut changed = false;
        for h in &ir.cp5c.helpers {
            if proven.contains(&h.name) { continue; }
            let Some(wrapped) = wrap_body_source(&h.body_source) else { continue; };
            let parsed = ruby_prism::parse(wrapped.as_bytes());
            if parsed.errors().next().is_some() { continue; }
            let Some(body) = route_block_body(&parsed.node()) else { continue; };
            let (mut pw, mut all_ret_ok, mut saw_ret) = (PwHashEnv::default(), true, false);
            walk_helper_pw(&body, &mut pw, &proven, &mut all_ret_ok, &mut saw_ret);
            if !all_ret_ok { continue; }
            let tail_ok = body.as_statements_node().and_then(|s| s.body().iter().last()).is_some_and(|last| {
                if last.as_return_node().is_some() { saw_ret }
                else if let Some(lv) = last.as_local_variable_write_node() { expr_is_password_hash(&lv.value(), &pw, &proven) }
                else { expr_is_password_hash(&last, &pw, &proven) }
            });
            if tail_ok { proven.insert(h.name.clone()); changed = true; }
        }
        if !changed { break; }
    }
    proven
}

/// Return `true` when `recv[:<key>]` / `recv["<key>"]` reads a password-named parameter.
pub(super) fn is_password_subscript(call: &ruby_prism::CallNode<'_>, cname: &str) -> bool {
    let Some(args) = call.arguments() else { return false; };
    let list: Vec<_> = args.arguments().iter().collect();
    match cname {
        "[]" => list.len() == 1 && prism_util::as_symbol_or_string(&list[0]).is_some_and(|k| r2r_record::is_password_param_name(&k)),
        "fetch" => matches!(list.len(), 1 | 2) && prism_util::as_symbol_or_string(&list[0]).is_some_and(|k| r2r_record::is_password_param_name(&k)),
        "dig" => !list.is_empty() && list.iter().any(|a| prism_util::as_symbol_or_string(a).is_some_and(|k| r2r_record::is_password_param_name(&k))),
        _ => false,
    }
}

/// If `arg` is arg 0 of `hash_password`/`password_hash`/`password_verify` and is `<pw>.to_s`, return `Some(<pw>)`.
pub(super) fn unwrap_password_consumer_arg<'pr>(
    call: &ruby_prism::CallNode<'pr>, cname: &str, idx: usize, arg: &ruby_prism::Node<'pr>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> Option<ruby_prism::Node<'pr>> {
    let ok_fn = match call.receiver() { None => matches!(cname, "hash_password" | "password_hash" | "password_verify" | "bcrypt_hash" | "bcrypt_verify"), Some(r) => r.as_constant_read_node().is_some_and(|c| c.name().as_slice() == b"Bcrypt") && matches!(cname, "hash" | "verify") };
    if idx != 0 || !ok_fn { return None; }
    let unwrapped = unwrap_single_paren(arg);
    let c = unwrapped.as_ref().unwrap_or(arg).as_call_node()?;
    if c.name().as_slice() != b"to_s" || c.arguments().is_some() || c.block().is_some() { return None; }
    c.receiver().filter(|r| expr_secret(r).is_some_and(|t| t.is_password))
}

/// Return `true` if `node` (or any leaf inside it, unwrapping `.to_s` / `SecretString.new`) carries password taint.
pub(super) fn expr_has_password_taint(node: &ruby_prism::Node<'_>, expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>) -> bool {
    if expr_secret(node).is_some_and(|t| t.is_password) { return true; }
    if let Some(inner) = unwrap_single_paren(node) { return expr_has_password_taint(&inner, expr_secret); }
    if let Some(c) = node.as_call_node() {
        let nm = c.name().as_slice();
        if nm == b"to_s" && c.arguments().is_none() && c.block().is_none() && c.receiver().is_some_and(|r| expr_has_password_taint(&r, expr_secret)) { return true; }
        if nm == b"new" && c.receiver().and_then(|r| r.as_constant_read_node()).is_some_and(|k| matches!(k.name().as_slice(), b"SecretString" | b"SecretBytes"))
            && c.arguments().is_some_and(|a| a.arguments().iter().any(|x| expr_has_password_taint(&x, expr_secret))) { return true; }
        if nm == b"+" && (c.receiver().is_some_and(|r| expr_has_password_taint(&r, expr_secret))
            || c.arguments().is_some_and(|a| a.arguments().iter().any(|x| expr_has_password_taint(&x, expr_secret)))) { return true; }
    }
    if let Some(arr) = node.as_array_node() { return arr.elements().iter().any(|el| expr_has_password_taint(&el, expr_secret)); }
    let assoc_pw = |el: ruby_prism::Node<'_>| {
        el.as_assoc_node().is_some_and(|a| expr_has_password_taint(&a.key(), expr_secret) || expr_has_password_taint(&a.value(), expr_secret))
            || el.as_assoc_splat_node().and_then(|s| s.value()).is_some_and(|v| expr_has_password_taint(&v, expr_secret))
    };
    if let Some(h) = node.as_hash_node() { return h.elements().iter().any(assoc_pw); }
    if let Some(kh) = node.as_keyword_hash_node() { return kh.elements().iter().any(assoc_pw); }
    node.as_interpolated_string_node().is_some_and(|interp| {
        interp.parts().iter().any(|p| p.as_embedded_statements_node().and_then(|e| e.statements()).is_some_and(|s| s.body().iter().any(|st| expr_has_password_taint(&st, expr_secret))))
    })
}

/// Layer 4b: reject fast-hash calls (`Crypto.sha256_hex`, `Digest::SHA256`, `MD5`, `SHA1`) on password-tainted args.
pub(super) fn check_fast_hash_call<'pr>(
    call: &ruby_prism::CallNode<'pr>, cname: &str, args: &[ruby_prism::Node<'pr>],
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> Result<(), (ruby_prism::Location<'pr>, String)> {
    let Some(const_name) = call.receiver().and_then(|r| constant_path_name(&r)) else { return Ok(()); };
    let is_fast = match const_name.as_str() {
        "Crypto" => matches!(cname, "sha256_hex" | "sha256"),
        "Digest::SHA256" | "Digest::MD5" | "Digest::SHA1" => matches!(cname, "hexdigest" | "digest"),
        _ => false,
    };
    if is_fast && args.iter().any(|a| expr_has_password_taint(a, expr_secret)) {
        return Err((call.location(), format!("cannot hash password value with fast hash `{const_name}.{cname}`: use `hash_password(...)` or `password_hash(...)` instead")));
    }
    Ok(())
}

/// Borrowed context for Layer 3a + Layer 4b call-site checks.
pub(super) struct PwCallCtx<'a> {
    pub(super) non_log_fns: &'a BTreeSet<String>,
    pub(super) env: &'a BTreeMap<String, SecretTag>,
    pub(super) models: &'a DigestedModels,
    pub(super) var_models: &'a BTreeMap<String, String>,
    pub(super) pw_ctx: &'a PasswordGuardrailCtx,
    pub(super) pw_hash: &'a PwHashEnv,
    pub(super) pw_hash_helpers: &'a BTreeSet<String>,
}

impl PwCallCtx<'_> {
    fn is_pw_digest(&self, mname: Option<&str>, key: &str) -> bool {
        r2r_record::is_password_digest_col_name(key) || mname.is_some_and(|m| self.pw_ctx.model_digest_cols.get(m).is_some_and(|c| c.contains(key)))
    }
    fn is_digested(&self, mname: Option<&str>, key: &str) -> bool {
        mname.is_some_and(|m| self.models.get(m).is_some_and(|meta| meta.cols.contains(key)))
    }
    fn check_pair<'pr>(
        &self, cname: &str, mname: Option<&str>, key: &str, val: &ruby_prism::Node<'pr>, check_pw: bool,
        expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
    ) -> Result<(), (&'static str, ruby_prism::Location<'pr>, String)> {
        if check_pw && self.is_pw_digest(mname, key) && !expr_is_password_hash(val, self.pw_hash, self.pw_hash_helpers) {
            return Err(("E-PASSWORD-UNHASHED-WRITE", val.location(), format!("cannot write unhashed value to password-digest column `{key}` via `{cname}`: use `hash_password(...)`, `password_hash(...)`, `nil`, or `\"\"`")));
        }
        if self.is_digested(mname, key) && expr_has_password_taint(val, expr_secret) {
            return Err(("E-PASSWORD-WEAK-HASH", val.location(), format!("cannot pass password value to SHA-256 `digests :{key}` column via `{cname}`: use `has_secure_password` + `hash_password`/`password_hash` instead")));
        }
        Ok(())
    }
    fn has_pw_digest_cols(&self, mname: Option<&str>) -> bool { mname.is_some_and(|m| self.pw_ctx.model_digest_cols.get(m).is_some_and(|c| !c.is_empty())) }
    fn check_arg_hashes<'pr>(
        &self, cname: &str, mname: Option<&str>, args: &[ruby_prism::Node<'pr>], check_pw: bool, allow_arr: bool,
        expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
    ) -> Result<(), (&'static str, ruby_prism::Location<'pr>, String)> {
        let (has_dig, mut saw_hash) = (check_pw && self.has_pw_digest_cols(mname), false);
        for arg in args {
            let mut hashes: Vec<Vec<ruby_prism::Node<'pr>>> = Vec::new();
            if allow_arr {
                if let Some(arr) = arg.as_array_node() {
                    saw_hash = true;
                    for it in arr.elements().iter() {
                        if let Some(h) = it.as_hash_node() { hashes.push(h.elements().iter().collect()); }
                        else if has_dig { return Err(("E-PASSWORD-UNHASHED-WRITE", it.location(), format!("`{cname}` on model with password-digest column requires literal hash entries"))); }
                    }
                } else if has_dig && arg.as_keyword_hash_node().is_none() { return Err(("E-PASSWORD-UNHASHED-WRITE", arg.location(), format!("`{cname}` on model with password-digest column requires an array of hash literals"))); }
            }
            if let Some(kh) = arg.as_keyword_hash_node() { saw_hash = true; hashes.push(kh.elements().iter().collect()); }
            else if let Some(h) = arg.as_hash_node() { saw_hash = true; hashes.push(h.elements().iter().collect()); }
            else if check_pw && cname == "update_all" && (arg.as_string_node().is_some() || arg.as_interpolated_string_node().is_some()) && (has_dig || arg.as_string_node().is_some_and(|s| String::from_utf8_lossy(s.unescaped()).to_ascii_lowercase().contains("password"))) {
                return Err(("E-PASSWORD-UNHASHED-WRITE", arg.location(), "cannot pass raw SQL string to `update_all` on model with password-digest column".to_string()));
            }
            for els in hashes {
                for el in els {
                    if let Some(a) = el.as_assoc_node() {
                        if let Some(k) = prism_util::as_symbol_or_string(&a.key()) { self.check_pair(cname, mname, &k, &a.value(), check_pw, expr_secret)?; }
                        else if has_dig { return Err(("E-PASSWORD-UNHASHED-WRITE", a.key().location(), format!("dynamic key in `{cname}` on model with password-digest column is forbidden"))); }
                    } else if el.as_assoc_splat_node().is_some() && has_dig { return Err(("E-PASSWORD-UNHASHED-WRITE", el.location(), format!("cannot use hash splat `**` in `{cname}` on model with password-digest column"))); }
                }
            }
        }
        if has_dig && !saw_hash && !args.is_empty() && cname != "update_attribute" { return Err(("E-PASSWORD-UNHASHED-WRITE", args[0].location(), format!("`{cname}` on model with password-digest column requires explicit keyword arguments"))); }
        Ok(())
    }
}

/// Layer 3a + Layer 4b call-site enforcement for ORM writes/queries/setters and declared SQL calls.
pub(super) fn check_password_call_site<'pr>(
    call: &ruby_prism::CallNode<'pr>, cname: &str, args: &[ruby_prism::Node<'pr>], ctx: &PwCallCtx<'_>,
    expr_secret: &impl Fn(&ruby_prism::Node<'_>) -> Option<SecretTag>,
) -> Result<(), (&'static str, ruby_prism::Location<'pr>, String)> {
    if let Some(recv) = call.receiver() {
        if is_bare_ident_or_lvar(&recv, b"db") && !ctx.non_log_fns.contains("db") && !ctx.env.contains_key("db") {
            return secret_check_sql_pw::check_sql_call_args(call, cname, args, ctx.pw_ctx, ctx.pw_hash, ctx.pw_hash_helpers);
        }
        let mname = if recv.as_self_node().is_some() { ctx.var_models.get("self").cloned() } else { resolve_receiver_model(&recv, ctx.models, ctx.var_models) };
        if matches!(cname, "create" | "create!" | "insert" | "insert!" | "insert_all" | "upsert_all" | "new" | "build" | "update" | "update!" | "update_all" | "update_attribute" | "update_columns" | "assign_attributes") {
            if cname == "update_attribute" && args.len() == 2 {
                if let Some(k) = prism_util::as_symbol_or_string(&args[0]) { ctx.check_pair(cname, mname.as_deref(), &k, &args[1], true, expr_secret)?; }
                else if ctx.has_pw_digest_cols(mname.as_deref()) { return Err(("E-PASSWORD-UNHASHED-WRITE", args[0].location(), "dynamic column name in `update_attribute` on model with password-digest column is forbidden".to_string())); }
            }
            return ctx.check_arg_hashes(cname, mname.as_deref(), args, true, matches!(cname, "upsert_all" | "insert_all"), expr_secret);
        }
        if (is_model_sql_sink(cname) || is_where_not_sink(&recv, cname)) && mname.is_some() {
            return ctx.check_arg_hashes(cname, mname.as_deref(), args, false, false, expr_secret);
        }
        if let Some(col) = cname.strip_suffix('=') {
            if !matches!(cname, "==" | "!=" | "<=" | ">=" | "[]=") {
                if ctx.is_pw_digest(mname.as_deref(), col) && (args.len() != 1 || !expr_is_password_hash(&args[0], ctx.pw_hash, ctx.pw_hash_helpers)) {
                    let loc = args.first().map(|a| a.location()).unwrap_or_else(|| call.location());
                    return Err(("E-PASSWORD-UNHASHED-WRITE", loc, format!("cannot assign unhashed value to password-digest setter `{cname}`: use `hash_password(...)`, `password_hash(...)`, `nil`, or `\"\"`")));
                }
                if ctx.is_digested(mname.as_deref(), col) && args.first().is_some_and(|a| expr_has_password_taint(a, expr_secret)) {
                    return Err(("E-PASSWORD-WEAK-HASH", args[0].location(), format!("cannot assign password value to SHA-256 `digests :{col}` setter `{cname}`: use `has_secure_password` + `hash_password`/`password_hash` instead")));
                }
            }
        }
        return Ok(());
    }
    if !ctx.non_log_fns.contains(cname) { return secret_check_sql_pw::check_sql_call_args(call, cname, args, ctx.pw_ctx, ctx.pw_hash, ctx.pw_hash_helpers); }
    Ok(())
}

