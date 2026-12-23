//! AST-level `E-SECRET-LEAK` pass over routes, filters, helpers, models, jobs, and services.

#[path = "secret_check_digests.rs"]
mod secret_check_digests;
#[path = "secret_check_password.rs"]
mod secret_check_password;
use crate::emit::secret_rt::wrap_body_source;
use crate::ir::AxumIr;
use crate::reader::secret_check_sinks::{
    assoc_secret_tag, block_arg_safe_or_leak, classify_job_sink, extract_block_param_names,
    find_captured_secret_range, is_credentials_access, is_log_call, is_response_sink_call,
    is_safe_secret_consumer, merge_branch_secret, merge_container_tags, merge_secret_envs,
    restore_block_envs, route_block_body, visit_sink_leaves, SecretTag,
};
use secret_check_digests::{
    build_digested_cols, classify_and_filter_receiver_sink, merge_var_models,
    restore_block_var_models, update_var_model, DigestedModels,
};
use secret_check_password::{
    build_password_ctx, check_fast_hash_call, check_password_call_site, expr_has_password_taint,
    infer_pw_hash_helpers, is_password_subscript, unwrap_password_consumer_arg,
    PasswordGuardrailCtx, PwCallCtx, PwHashEnv,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};

struct CheckCtx<'a> {
    secret_settings: &'a BTreeSet<String>,
    secret_helpers: &'a BTreeMap<String, SecretTag>,
    helper_arg_flows: &'a BTreeMap<String, Vec<bool>>,
    non_log_fns: &'a BTreeSet<String>,
    digested_models: &'a DigestedModels,
    pw_ctx: &'a PasswordGuardrailCtx,
    pw_hash_helpers: &'a BTreeSet<String>,
}

struct SecretChecker<'a> {
    path: &'a str,
    wrapped: &'a str,
    index: LineIndex,
    base_line: usize,
    line_offset: usize,
    ctx: &'a CheckCtx<'a>,
    env: BTreeMap<String, SecretTag>,
    ivar_env: BTreeMap<String, SecretTag>,
    var_models: BTreeMap<String, String>,
    pw_hash: PwHashEnv,
    track_return: bool,
    returned_secret: Option<SecretTag>,
}

impl<'a> SecretChecker<'a> {
    fn span_for_offsets(&self, start: usize, _end: usize) -> Span {
        let span = self.index.token_span(self.wrapped, start);
        let line = self.base_line.saturating_add(span.line).saturating_sub(1 + self.line_offset).max(1);
        let end_line = self.base_line.saturating_add(span.end_line).saturating_sub(1 + self.line_offset).max(line);
        Span { line, col: span.col, end_line, end_col: span.end_col }
    }

    fn diag_err(&self, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
        let span = prism_util::node_span(&self.index, self.wrapped, loc);
        let line = self.base_line.saturating_add(span.line).saturating_sub(1 + self.line_offset).max(1);
        let end_line = self.base_line.saturating_add(span.end_line).saturating_sub(1 + self.line_offset).max(line);
        CompileError::from_diagnostic(Diagnostic::at(
            self.path,
            Span { line, col: span.col, end_line, end_col: span.end_col },
            code,
            msg,
        ))
    }

    fn leak_err(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        self.diag_err(loc, "E-SECRET-LEAK", msg)
    }

    fn expr_secret(&self, node: &ruby_prism::Node<'_>) -> Option<SecretTag> {
        if let Some(p) = node.as_parentheses_node() {
            let mut it = p.body()?.as_statements_node()?.body().iter();
            let first = it.next()?;
            return if it.next().is_none() { self.expr_secret(&first) } else { None };
        }
        if let Some(lv) = node.as_local_variable_read_node() {
            let name = std::str::from_utf8(lv.name().as_slice()).ok()?;
            return self.env.get(name).copied();
        }
        if let Some(iv) = node.as_instance_variable_read_node() {
            let name = std::str::from_utf8(iv.name().as_slice()).ok()?;
            return self.ivar_env.get(name).copied();
        }
        if let Some(arr) = node.as_array_node() {
            return merge_container_tags(arr.elements().iter().filter_map(|el| self.expr_secret(&el)));
        }
        if let Some(h) = node.as_hash_node() { return assoc_secret_tag(h.elements().iter(), |n| self.expr_secret(n)); }
        if let Some(kh) = node.as_keyword_hash_node() { return assoc_secret_tag(kh.elements().iter(), |n| self.expr_secret(n)); }
        if let Some(if_n) = node.as_if_node() {
            let t_sec = if_n.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            let e_sec = if_n.subsequent().and_then(|sub| {
                if let Some(el) = sub.as_else_node() {
                    el.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n))
                } else {
                    self.expr_secret(&sub)
                }
            });
            return merge_branch_secret(t_sec, e_sec);
        }
        if let Some(un_n) = node.as_unless_node() {
            let t_sec = un_n.statements().and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            let e_sec = un_n.else_clause().and_then(|e| e.statements()).and_then(|s| s.body().iter().last()).and_then(|n| self.expr_secret(&n));
            return merge_branch_secret(t_sec, e_sec);
        }
        let call = node.as_call_node()?;
        let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
        if is_safe_secret_consumer(&call, cname, &self.ctx.pw_ctx.auth_helpers, &self.ctx.pw_ctx.auth_models) {
            return None;
        }
        if let Some(recv) = call.receiver() {
            if let Some(cnst) = recv.as_constant_read_node() {
                if cname == "new" {
                    let is_password = call.arguments().is_some_and(|a| a.arguments().iter().any(|x| expr_has_password_taint(&x, &|n| self.expr_secret(n))));
                    return match cnst.name().as_slice() {
                        b"SecretString" => Some(SecretTag { optional: false, is_bytes: false, is_password }),
                        b"SecretBytes" => Some(SecretTag { optional: false, is_bytes: true, is_password }),
                        _ => None,
                    };
                }
                return None;
            }
            if is_password_subscript(&call, cname) { return Some(SecretTag::PASSWORD); }
            if let Some(rcall) = recv.as_call_node() {
                if rcall.receiver().is_none() && rcall.arguments().is_none() && rcall.name().as_slice() == b"settings" && self.ctx.secret_settings.contains(cname) {
                    return Some(SecretTag::STR);
                }
            }
            if is_credentials_access(&recv, cname) { return Some(SecretTag::OPT_STR); }
            if matches!(cname, "==" | "!=" | "<" | "<=" | ">" | ">=" | "<=>") { return None; }
            if call.block().is_some_and(|b| block_arg_safe_or_leak(&b) == Some(true)) { return None; }
            if cname == "+" {
                let l = self.expr_secret(&recv);
                let r = call.arguments().and_then(|a| a.arguments().iter().next()).and_then(|a| self.expr_secret(&a));
                if let Some(tag) = l.zip(r).map(|(a, b)| a.merge(b)).or(l).or(r) {
                    return Some(SecretTag { optional: false, is_bytes: false, is_password: tag.is_password });
                }
            }
            return self.expr_secret(&recv);
        }
        if cname == "setting" {
            let arg0 = call.arguments()?.arguments().iter().next()?;
            return self.ctx.secret_settings.contains(&prism_util::as_symbol_or_string(&arg0)?).then_some(SecretTag::STR);
        }
        if call.arguments().is_none() && call.block().is_none() {
            if let Some(&opt) = self.env.get(cname) { return Some(opt); }
        }
        if let Some(&opt) = self.ctx.secret_helpers.get(cname) { return Some(opt); }
        if let Some(flows) = self.ctx.helper_arg_flows.get(cname) {
            if let Some(args) = call.arguments() {
                let mut merged: Option<SecretTag> = None;
                for (arg, &flows_ret) in args.arguments().iter().zip(flows.iter()) {
                    if flows_ret {
                        if let Some(tag) = self.expr_secret(&arg) {
                            let next = SecretTag { optional: false, is_bytes: tag.is_bytes, is_password: tag.is_password };
                            merged = Some(merged.map_or(next, |cur| cur.merge(next)));
                        }
                    }
                }
                if merged.is_some() { return merged; }
            }
        }
        None
    }

    fn check_node(&mut self, node: &ruby_prism::Node<'_>) -> Result<(), CompileError> {
        if let Some(prog) = node.as_program_node() {
            for stmt in prog.statements().body().iter() { self.check_node(&stmt)?; }
            return Ok(());
        }
        if let Some(stmts) = node.as_statements_node() {
            for stmt in stmts.body().iter() { self.check_node(&stmt)?; }
            return Ok(());
        }
        if let Some(p) = node.as_parentheses_node() {
            if let Some(b) = p.body() { self.check_node(&b)?; }
            return Ok(());
        }
        if let Some(beg) = node.as_begin_node() {
            let pre_pw = self.pw_hash.clone();
            if let Some(s) = beg.statements() { self.check_node(&s.as_node())?; }
            if let Some(s) = beg.else_clause().and_then(|e| e.statements()) { self.check_node(&s.as_node())?; }
            let (mut ok_pw, mut resc) = (self.pw_hash.clone(), beg.rescue_clause());
            while let Some(r) = resc {
                self.pw_hash = pre_pw.clone();
                if let Some(s) = r.statements() { self.check_node(&s.as_node())?; }
                ok_pw.intersect(std::mem::take(&mut self.pw_hash));
                resc = r.subsequent();
            }
            self.pw_hash = ok_pw;
            if let Some(s) = beg.ensure_clause().and_then(|e| e.statements()) { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(mw) = node.as_multi_write_node() { self.check_node(&mw.value())?; self.pw_hash.invalidate_multi_write(&mw, &mut self.var_models); return Ok(()); }
        if let Some(lv) = node.as_local_variable_write_node() {
            self.check_node(&lv.value())?;
            let name = std::str::from_utf8(lv.name().as_slice()).unwrap_or("").to_string();
            update_var_model(&mut self.var_models, &name, &lv.value(), self.ctx.digested_models);
            self.pw_hash.set_local(&name, &lv.value(), self.ctx.pw_hash_helpers);
            if let Some(opt) = self.expr_secret(&lv.value()) { self.env.insert(name, opt); } else { self.env.remove(&name); }
            return Ok(());
        }
        if let Some(iv) = node.as_instance_variable_write_node() {
            self.check_node(&iv.value())?;
            let name = std::str::from_utf8(iv.name().as_slice()).unwrap_or("").to_string();
            update_var_model(&mut self.var_models, &name, &iv.value(), self.ctx.digested_models);
            self.pw_hash.set_ivar(&name, &iv.value(), self.ctx.pw_hash_helpers);
            if let Some(opt) = self.expr_secret(&iv.value()) { self.ivar_env.insert(name, opt); } else { self.ivar_env.remove(&name); }
            return Ok(());
        }
        if let Some((raw_name, val, is_ivar, op)) = node.as_local_variable_or_write_node().map(|n| (n.name(), n.value(), false, "||="))
            .or_else(|| node.as_instance_variable_or_write_node().map(|n| (n.name(), n.value(), true, "||=")))
            .or_else(|| node.as_local_variable_and_write_node().map(|n| (n.name(), n.value(), false, "&&=")))
            .or_else(|| node.as_instance_variable_and_write_node().map(|n| (n.name(), n.value(), true, "&&=")))
        {
            let name = std::str::from_utf8(raw_name.as_slice()).unwrap_or("").to_string();
            if (if is_ivar { &self.ivar_env } else { &self.env }).contains_key(&name) {
                return Err(self.leak_err(&node.location(), format!("cannot branch on secret value in `{op}`")));
            }
            self.check_node(&val)?;
            self.var_models.remove(&name);
            self.pw_hash.update_compound(&name, is_ivar, &val, self.ctx.pw_hash_helpers);
            if let Some(opt) = self.expr_secret(&val) { (if is_ivar { &mut self.ivar_env } else { &mut self.env }).insert(name, opt); }
            return Ok(());
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            for part in interp.parts().iter() {
                if let Some(emb) = part.as_embedded_statements_node() {
                    if let Some(stmts) = emb.statements() {
                        self.check_node(&stmts.as_node())?;
                        if let Some(last) = stmts.body().iter().last() {
                            if self.expr_secret(&last).is_some() {
                                return Err(self.leak_err(&part.location(), "cannot interpolate secret value into a string"));
                            }
                        }
                    }
                }
            }
            return Ok(());
        }
        if let Some(if_n) = node.as_if_node() {
            self.check_node(&if_n.predicate())?;
            if self.expr_secret(&if_n.predicate()).is_some() {
                return Err(self.leak_err(&if_n.predicate().location(), "cannot branch on secret value in `if` condition"));
            }
            let (saved_env, saved_ivars, saved_m, saved_pw) = (self.env.clone(), self.ivar_env.clone(), self.var_models.clone(), self.pw_hash.clone());
            if let Some(s) = if_n.statements() { self.check_node(&s.as_node())?; }
            let (then_env, then_ivars, then_m, then_pw) = (std::mem::replace(&mut self.env, saved_env), std::mem::replace(&mut self.ivar_env, saved_ivars), std::mem::replace(&mut self.var_models, saved_m), std::mem::replace(&mut self.pw_hash, saved_pw));
            if let Some(sub) = if_n.subsequent() { self.check_node(&sub)?; }
            merge_secret_envs(&mut self.env, &mut self.ivar_env, then_env, then_ivars);
            merge_var_models(&mut self.var_models, then_m);
            self.pw_hash.intersect(then_pw);
            return Ok(());
        }
        if let Some(el) = node.as_else_node() {
            if let Some(s) = el.statements() { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(un_n) = node.as_unless_node() {
            self.check_node(&un_n.predicate())?;
            if self.expr_secret(&un_n.predicate()).is_some() {
                return Err(self.leak_err(&un_n.predicate().location(), "cannot branch on secret value in `unless` condition"));
            }
            let (saved_env, saved_ivars, saved_m, saved_pw) = (self.env.clone(), self.ivar_env.clone(), self.var_models.clone(), self.pw_hash.clone());
            if let Some(s) = un_n.statements() { self.check_node(&s.as_node())?; }
            let (then_env, then_ivars, then_m, then_pw) = (std::mem::replace(&mut self.env, saved_env), std::mem::replace(&mut self.ivar_env, saved_ivars), std::mem::replace(&mut self.var_models, saved_m), std::mem::replace(&mut self.pw_hash, saved_pw));
            if let Some(el) = un_n.else_clause() { if let Some(s) = el.statements() { self.check_node(&s.as_node())?; } }
            merge_secret_envs(&mut self.env, &mut self.ivar_env, then_env, then_ivars);
            merge_var_models(&mut self.var_models, then_m);
            self.pw_hash.intersect(then_pw);
            return Ok(());
        }
        if let Some(wh) = node.as_while_node() {
            self.check_node(&wh.predicate())?;
            if self.expr_secret(&wh.predicate()).is_some() {
                return Err(self.leak_err(&wh.predicate().location(), "cannot branch on secret value in `while`"));
            }
            let saved_pw = self.pw_hash.clone();
            if let Some(s) = wh.statements() { self.check_node(&s.as_node())?; }
            self.pw_hash.intersect(saved_pw);
            return Ok(());
        }
        if let Some(ut) = node.as_until_node() {
            self.check_node(&ut.predicate())?;
            if self.expr_secret(&ut.predicate()).is_some() {
                return Err(self.leak_err(&ut.predicate().location(), "cannot branch on secret value in `until`"));
            }
            let saved_pw = self.pw_hash.clone();
            if let Some(s) = ut.statements() { self.check_node(&s.as_node())?; }
            self.pw_hash.intersect(saved_pw);
            return Ok(());
        }
        if let Some(and_n) = node.as_and_node() {
            self.check_node(&and_n.left())?;
            self.check_node(&and_n.right())?;
            if self.expr_secret(&and_n.left()).is_some() || self.expr_secret(&and_n.right()).is_some() {
                return Err(self.leak_err(&node.location(), "cannot use secret value in `&&` expression"));
            }
            return Ok(());
        }
        if let Some(or_n) = node.as_or_node() {
            self.check_node(&or_n.left())?;
            self.check_node(&or_n.right())?;
            if self.expr_secret(&or_n.left()).is_some() || self.expr_secret(&or_n.right()).is_some() {
                return Err(self.leak_err(&node.location(), "cannot use secret value in `||` expression"));
            }
            return Ok(());
        }
        if let Some(case_n) = node.as_case_node() {
            if let Some(pred) = case_n.predicate() {
                self.check_node(&pred)?;
                if self.expr_secret(&pred).is_some() {
                    return Err(self.leak_err(&pred.location(), "cannot match secret value in `case`"));
                }
            }
            let (saved_env, saved_ivars, saved_m, saved_pw) = (self.env.clone(), self.ivar_env.clone(), self.var_models.clone(), self.pw_hash.clone());
            let (mut merged_env, mut merged_ivars, mut merged_m) = (saved_env.clone(), saved_ivars.clone(), saved_m.clone());
            let mut merged_pw: Option<PwHashEnv> = if case_n.else_clause().is_some() { None } else { Some(saved_pw.clone()) };
            for cond in case_n.conditions().iter() {
                self.env = saved_env.clone(); self.ivar_env = saved_ivars.clone(); self.var_models = saved_m.clone(); self.pw_hash = saved_pw.clone();
                self.check_node(&cond)?;
                merge_secret_envs(&mut merged_env, &mut merged_ivars, std::mem::take(&mut self.env), std::mem::take(&mut self.ivar_env));
                merge_var_models(&mut merged_m, std::mem::take(&mut self.var_models));
                let cur_pw = std::mem::take(&mut self.pw_hash);
                match &mut merged_pw { Some(m) => m.intersect(cur_pw), None => merged_pw = Some(cur_pw) }
            }
            if let Some(el) = case_n.else_clause() {
                self.env = saved_env; self.ivar_env = saved_ivars; self.var_models = saved_m; self.pw_hash = saved_pw;
                self.check_node(&el.as_node())?;
                merge_secret_envs(&mut merged_env, &mut merged_ivars, std::mem::take(&mut self.env), std::mem::take(&mut self.ivar_env));
                merge_var_models(&mut merged_m, std::mem::take(&mut self.var_models));
                let cur_pw = std::mem::take(&mut self.pw_hash);
                match &mut merged_pw { Some(m) => m.intersect(cur_pw), None => merged_pw = Some(cur_pw) }
            }
            self.env = merged_env; self.ivar_env = merged_ivars; self.var_models = merged_m; self.pw_hash = merged_pw.unwrap_or_default();
            return Ok(());
        }
        if let Some(when_n) = node.as_when_node() {
            for c in when_n.conditions().iter() { self.check_node(&c)?; }
            if let Some(s) = when_n.statements() { self.check_node(&s.as_node())?; }
            return Ok(());
        }
        if let Some(ret) = node.as_return_node() {
            if let Some(args) = ret.arguments() {
                for arg in args.arguments().iter() {
                    self.check_node(&arg)?;
                    if self.track_return {
                        if let Some(tag) = self.expr_secret(&arg) {
                            self.returned_secret = Some(self.returned_secret.map_or(tag, |cur| cur.merge(tag)));
                        }
                    }
                }
            }
            return Ok(());
        }
        if let Some(arr) = node.as_array_node() { for el in arr.elements().iter() { self.check_node(&el)?; } return Ok(()); }
        if let Some(h) = node.as_hash_node() { for el in h.elements().iter() { self.check_node(&el)?; } return Ok(()); }
        if let Some(kh) = node.as_keyword_hash_node() { for el in kh.elements().iter() { self.check_node(&el)?; } return Ok(()); }
        if let Some(a) = node.as_assoc_node() { self.check_node(&a.key())?; self.check_node(&a.value())?; return Ok(()); }
        if let Some(call) = node.as_call_node() { return self.check_call(&call); }
        Ok(())
    }

    fn check_call(&mut self, call: &ruby_prism::CallNode<'_>) -> Result<(), CompileError> {
        if let Some(recv) = call.receiver() {
            self.check_node(&recv)?;
        }
        let args: Vec<_> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let cname = std::str::from_utf8(call.name().as_slice()).unwrap_or("");
        if let Err((loc, msg)) = check_fast_hash_call(call, cname, &args, &|n| self.expr_secret(n)) {
            return Err(self.diag_err(&loc, "E-PASSWORD-WEAK-HASH", msg));
        }
        for (idx, arg) in args.iter().enumerate() {
            if let Some(inner) = unwrap_password_consumer_arg(call, cname, idx, arg, &|n| self.expr_secret(n)) {
                self.check_node(&inner)?;
            } else {
                self.check_node(arg)?;
            }
        }
        if let Some(blk_node) = call.block() {
            if block_arg_safe_or_leak(&blk_node) == Some(false) && call.receiver().is_some_and(|r| self.expr_secret(&r).is_some()) {
                return Err(self.leak_err(&call.location(), "cannot convert secret value with `:to_s`/`:inspect`"));
            }
            if let Some(blk) = blk_node.as_block_node() {
                if let Some(body) = blk.body() {
                    if call.receiver().is_none() && cname == "later" && !self.ctx.non_log_fns.contains("later") {
                        if let Some((start, end)) = find_captured_secret_range(self.wrapped, &body, &self.env, &self.ivar_env) {
                            return Err(CompileError::from_diagnostic(Diagnostic::at(
                                self.path, self.span_for_offsets(start, end), "E-SECRET-LEAK",
                                "cannot capture secret value inside `later` background job block",
                            )));
                        }
                    }
                    let (saved_env, saved_ivars, saved_m, saved_pw) = (self.env.clone(), self.ivar_env.clone(), self.var_models.clone(), self.pw_hash.clone());
                    let bparams = extract_block_param_names(&blk);
                    for p in &bparams { self.var_models.remove(p); self.pw_hash.locals.remove(p); }
                    if let Some(opt) = call.receiver().and_then(|r| self.expr_secret(&r)) {
                        let lim = if matches!(cname, "each_with_index" | "each_with_object") { 1 } else { bparams.len() };
                        for p in bparams.iter().take(lim) { self.env.insert(p.clone(), opt); }
                    }
                    self.check_node(&body)?;
                    restore_block_envs(&mut self.env, &mut self.ivar_env, saved_env, saved_ivars, &bparams);
                    restore_block_var_models(&mut self.var_models, saved_m, &bparams);
                    self.pw_hash.restore_block(saved_pw, &bparams);
                }
            }
        }
        if let Some(recv) = call.receiver() {
            if matches!(cname, "==" | "!=" | "<" | "<=" | ">" | ">=") && args.len() == 1 {
                let l_sec = self.expr_secret(&recv);
                let r_sec = self.expr_secret(&args[0]);
                if l_sec.is_some() || r_sec.is_some() {
                    let ok_nil = matches!(cname, "==" | "!=")
                        && ((l_sec.is_some_and(|s| s.optional) && args[0].as_nil_node().is_some())
                            || (r_sec.is_some_and(|s| s.optional) && recv.as_nil_node().is_some()));
                    if !ok_nil {
                        return Err(self.leak_err(
                            &call.location(),
                            format!("cannot compare secret value with `{cname}`; use `Crypto.ct_eq(a, b)` instead"),
                        ));
                    }
                }
            }
            if cname == "+" && args.len() == 1 && (self.expr_secret(&recv).is_some() || self.expr_secret(&args[0]).is_some()) {
                return Err(self.leak_err(&call.location(), "cannot concatenate secret value with `+`"));
            }
            if cname == "!" && args.is_empty() && self.expr_secret(&recv).is_some() {
                return Err(self.leak_err(&call.location(), "cannot negate secret value with `!`"));
            }
            if matches!(cname, "to_s" | "inspect") && args.is_empty() && self.expr_secret(&recv).is_some() {
                return Err(self.leak_err(
                    &call.location(),
                    format!("cannot convert secret value with `.{cname}`: secrets must not be formatted or serialized"),
                ));
            }
            if matches!(cname, "ct_eq" | "sha256_hex")
                && recv.as_call_node().is_some_and(|c| c.receiver().is_none() && c.arguments().is_none() && c.name().as_slice() == b"crypto")
                && !self.ctx.non_log_fns.contains("crypto")
                && !self.env.contains_key("crypto")
            {
                return Err(self.diag_err(&call.location(), "E-AXUM-CRYPTO", format!("use `Crypto.{cname}(...)` (uppercase `Crypto`), not `crypto.{cname}`")));
            }
        }
        let pw_call = PwCallCtx {
            non_log_fns: self.ctx.non_log_fns, env: &self.env, models: self.ctx.digested_models,
            var_models: &self.var_models, pw_ctx: self.ctx.pw_ctx, pw_hash: &self.pw_hash, pw_hash_helpers: self.ctx.pw_hash_helpers,
        };
        if let Err((code, loc, msg)) = check_password_call_site(call, cname, &args, &pw_call, &|n| self.expr_secret(n)) {
            return Err(self.diag_err(&loc, code, msg));
        }
        if let Some(recv) = call.receiver() {
            if let Some((label, prefix, nodes)) = classify_and_filter_receiver_sink(
                &recv, cname, self.ctx.non_log_fns, &self.env, self.ctx.digested_models, &self.var_models, call,
                &|n| self.expr_secret(n),
            ) {
                for n in &nodes { self.check_sink_node(n, &label, prefix)?; }
            }
        }
        if is_log_call(call, cname, self.ctx.non_log_fns) {
            for arg in &args { self.check_sink_node(arg, cname, "cannot log or print secret value via")?; }
        } else if is_response_sink_call(call, cname, self.ctx.non_log_fns) {
            for arg in &args { self.check_sink_node(arg, cname, "cannot emit secret value in HTTP response via")?; }
        } else if let Some((label, prefix)) = classify_job_sink(call, cname, self.ctx.non_log_fns) {
            for arg in &args { self.check_sink_node(arg, label, prefix)?; }
        }
        Ok(())
    }

    fn check_sink_node(&self, node: &ruby_prism::Node<'_>, label: &str, prefix: &str) -> Result<(), CompileError> {
        visit_sink_leaves(node, &mut |leaf| {
            if self.expr_secret(leaf).is_some() {
                return Err(self.leak_err(&leaf.location(), format!("{prefix} `{label}`")));
            }
            Ok(())
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn check_snippet(
    path: &str, src: &str, base_line: usize, ctx: &CheckCtx<'_>, self_model: Option<&str>,
    env: &mut BTreeMap<String, SecretTag>, ivar_env: &mut BTreeMap<String, SecretTag>, pw_hash: &mut PwHashEnv,
) -> Result<(), CompileError> {
    let trimmed = src.trim();
    if trimmed.is_empty() { return Ok(()); }
    let Some(wrapped) = wrap_body_source(src) else { return Ok(()); };
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return Ok(()); }
    let line_offset = usize::from(!(trimmed.starts_with("do") || trimmed.starts_with('{')));
    let mut var_models = BTreeMap::new();
    if let Some(m) = self_model { var_models.insert("self".to_string(), m.to_string()); }
    let mut checker = SecretChecker {
        path, wrapped: &wrapped, index: LineIndex::new(&wrapped), base_line, line_offset, ctx,
        env: std::mem::take(env), ivar_env: std::mem::take(ivar_env), var_models,
        pw_hash: std::mem::take(pw_hash), track_return: false, returned_secret: None,
    };
    let res = if let Some(body) = route_block_body(&parsed.node()) { checker.check_node(&body) } else { checker.check_node(&parsed.node()) };
    *env = checker.env; *ivar_env = checker.ivar_env; *pw_hash = checker.pw_hash;
    res
}

fn infer_helper_return(src: &str, ctx: &CheckCtx<'_>, seed_env: BTreeMap<String, SecretTag>) -> Option<SecretTag> {
    let wrapped = wrap_body_source(src)?;
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() { return None; }
    let body = route_block_body(&parsed.node())?;
    let mut checker = SecretChecker {
        path: "", wrapped: &wrapped, index: LineIndex::new(&wrapped), base_line: 1, line_offset: 1, ctx,
        env: seed_env, ivar_env: BTreeMap::new(), var_models: BTreeMap::new(),
        pw_hash: PwHashEnv::default(), track_return: true, returned_secret: None,
    };
    let _ = checker.check_node(&body);
    let tail_sec = body.as_statements_node().and_then(|s| s.body().iter().last()).and_then(|last| {
        if let Some(lv) = last.as_local_variable_write_node() { checker.expr_secret(&lv.value()) } else { checker.expr_secret(&last) }
    });
    match (checker.returned_secret, tail_sec) {
        (Some(a), Some(b)) => Some(a.merge(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

/// Run the AST-level `E-SECRET-LEAK` + password-guardrail pass over routes, filters, helpers, models, jobs, and services.
pub(crate) fn check_secrets(path: &str, _source: &str, ir: &AxumIr) -> Result<(), CompileError> {
    let pw_ctx = build_password_ctx(path, ir)?;
    let pw_hash_helpers = infer_pw_hash_helpers(ir);
    let secret_settings: BTreeSet<String> = ir.settings.iter().filter(|s| s.secret).map(|s| s.name.clone()).collect();
    let mut secret_helpers: BTreeMap<String, SecretTag> = ir.cp5c.helpers.iter().filter_map(|h| h.return_secret.map(|k| (h.name.clone(), SecretTag::from_kind(k, h.return_optional)))).collect();
    let mut helper_arg_flows: BTreeMap<String, Vec<bool>> = BTreeMap::new();
    let mut non_log_fns: BTreeSet<String> = ir.cp5c.helpers.iter().map(|h| h.name.clone()).collect();
    non_log_fns.extend(ir.cmd_fns.iter().map(|c| c.name.clone()));
    let empty_models = BTreeMap::new();

    for _ in 0..ir.cp5c.helpers.len().min(8) {
        let mut changed = false;
        for h in &ir.cp5c.helpers {
            let ctx = CheckCtx { secret_settings: &secret_settings, secret_helpers: &secret_helpers, helper_arg_flows: &helper_arg_flows, non_log_fns: &non_log_fns, digested_models: &empty_models, pw_ctx: &pw_ctx, pw_hash_helpers: &pw_hash_helpers };
            if !secret_helpers.contains_key(&h.name) {
                let seed: BTreeMap<String, SecretTag> = h.params.iter().filter_map(|p| p.secret.map(|k| (p.name.clone(), SecretTag::from_kind(k, p.optional)))).collect();
                if let Some(opt) = infer_helper_return(&h.body_source, &ctx, seed) { secret_helpers.insert(h.name.clone(), opt); changed = true; }
            }
            let ctx = CheckCtx { secret_settings: &secret_settings, secret_helpers: &secret_helpers, helper_arg_flows: &helper_arg_flows, non_log_fns: &non_log_fns, digested_models: &empty_models, pw_ctx: &pw_ctx, pw_hash_helpers: &pw_hash_helpers };
            let flows: Vec<bool> = h.params.iter().map(|p| {
                let mut seed = BTreeMap::new();
                for q in &h.params { if let Some(k) = q.secret { seed.insert(q.name.clone(), SecretTag::from_kind(k, q.optional)); } }
                seed.insert(p.name.clone(), SecretTag { optional: p.optional, is_bytes: false, is_password: false });
                infer_helper_return(&h.body_source, &ctx, seed).is_some()
            }).collect();
            if helper_arg_flows.get(&h.name) != Some(&flows) { helper_arg_flows.insert(h.name.clone(), flows); changed = true; }
        }
        if !changed { break; }
    }

    let digested_models = build_digested_cols(ir);
    let ctx = CheckCtx { secret_settings: &secret_settings, secret_helpers: &secret_helpers, helper_arg_flows: &helper_arg_flows, non_log_fns: &non_log_fns, digested_models: &digested_models, pw_ctx: &pw_ctx, pw_hash_helpers: &pw_hash_helpers };
    let chk = |src: &str, line: usize, self_m: Option<&str>, env: &mut BTreeMap<String, SecretTag>, ivar: &mut BTreeMap<String, SecretTag>, pw: &mut PwHashEnv| {
        check_snippet(path, src, line, &ctx, self_m, env, ivar, pw)
    };
    for h in &ir.cp5c.helpers {
        let mut seed: BTreeMap<String, SecretTag> = h.params.iter().filter_map(|p| p.secret.map(|k| (p.name.clone(), SecretTag::from_kind(k, p.optional)))).collect();
        chk(&h.body_source, h.line, None, &mut seed, &mut BTreeMap::new(), &mut PwHashEnv::default())?;
    }
    for r in &ir.routes { chk(&r.body_source, r.line, None, &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; }
    if let Some(ref nf) = ir.not_found { chk(&nf.body_source, nf.line, None, &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; }
    for ch in ir.cp5c.route_filters.values() {
        let (mut env, mut ivar, mut pw) = (BTreeMap::new(), BTreeMap::new(), PwHashEnv::default());
        chk(&ch.before_source, 1, None, &mut env, &mut ivar, &mut pw)?;
        for af in &ch.around_filters { chk(&af.pre_source, 1, None, &mut env, &mut ivar, &mut pw)?; }
        chk(&ch.action_source, 1, None, &mut env, &mut ivar, &mut pw)?;
        for af in ch.around_filters.iter().rev() { chk(&af.post_source, 1, None, &mut env, &mut ivar, &mut pw)?; }
        for after in &ch.after_sources { chk(after, 1, None, &mut env, &mut ivar, &mut pw)?; }
    }
    for cur in &ir.cp5c.currents { chk(&cur.body_source, cur.line, None, &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; }
    for m in &ir.sql.models {
        for mm in &m.methods { chk(&mm.body_source, mm.line, Some(&m.name), &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; }
        for cb in &m.callbacks { if let Some(ref b) = cb.body_source { chk(b, cb.line, Some(&m.name), &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; } }
    }
    for job in &ir.jobs.jobs { if let Some(ref b) = job.body_source { chk(b, job.line, None, &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; } }
    for svc in &ir.packs_cfg.services { chk(&svc.body_source, svc.line, None, &mut BTreeMap::new(), &mut BTreeMap::new(), &mut PwHashEnv::default())?; }
    Ok(())
}
