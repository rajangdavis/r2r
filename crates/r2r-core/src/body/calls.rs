use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::{BodyExtCtx, BodyExtension, ExtCall};
use crate::prism_util;
use crate::types::{ScalarType, Type};
use std::collections::BTreeMap;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn lower_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let loc = call.location();

        // Receiverless call: refused builtin -> local var -> extension -> helper -> extern -> error
        if call.receiver().is_none() {
            if let Some(reason) = self.config.extension.refused_builtin(&name) {
                return Err(self.bad(&loc, reason));
            }
            let has_args = call
                .arguments()
                .is_some_and(|a| !a.arguments().is_empty());
            if !has_args && call.block().is_none() && env.contains_key(&name) {
                return self.lower_var_read(&loc, &name, env);
            }
            self.check_bare_log_secret_leak(call, &name, env)?;
            if name == "raise" {
                return self.lower_raise(call, env);
            }
            if matches!(name.as_str(), "ok" | "err" | "fail" | "try!") {
                return self.lower_result_bare_call(call, &name, env, expected);
            }
            if name == "embed" {
                return self.lower_embed_call(call);
            }
            if let Some(res) = self.try_lower_self_or_module_bare_call(call, &name, env)? {
                return Ok(res);
            }
            if call.block().is_none() {
                if let Some(res) = self.try_ext_bare_call(call, &name, env)? {
                    return Ok(res);
                }
            }
            if self.config.helpers.contains_key(&name) {
                return self.lower_helper_call(call, &name, env);
            }
            if self.config.externs.contains_key(&name) {
                return self.lower_extern_call(call, &name, env);
            }
            if !has_args && call.block().is_none() {
                if let Some(const_name) = self.config.embedded_files.get(&name) {
                    return Ok(LoweredExpr::new(format!("{const_name}.to_string()"), Type::string(), true));
                }
            }
            let mut candidates: Vec<&str> = Vec::new();
            if !has_args {
                candidates.extend(env.keys().map(String::as_str));
                candidates.extend(self.config.embedded_files.keys().map(String::as_str));
            }
            candidates.extend(self.config.helpers.keys().map(String::as_str));
            candidates.extend(self.config.externs.keys().map(String::as_str));
            return Err(self.bad_suggest(
                &loc,
                format!("unknown variable or helper `{name}`"),
                &name,
                candidates,
            ));
        }

        if call.is_safe_navigation() {
            return self.lower_safe_nav(call, &name, env);
        }

        if let Some(res) = self.try_lower_iter_pipeline(call, &name, env)? {
            return Ok(res);
        }

        let recv_node = call.receiver().expect("receiver checked");
        if let Some(res) = self.try_lower_hash_new(call, &name, &recv_node, expected)? {
            return Ok(res);
        }
        if let Some(res) = self.try_lower_set_new(call, &name, &recv_node, env, expected)? {
            return Ok(res);
        }
        if let Some(res) = self.try_lower_const_call(call, &name, &recv_node, env)? {
            return Ok(res);
        }
        if recv_node.as_self_node().is_some() {
            if let Some(res) = self.try_lower_self_receiver_call(call, &name, env)? {
                return Ok(res);
            }
        }
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if call.block().is_none() {
            if raw_args.is_empty() && matches!(name.as_str(), "to_f" | "to_i") {
                if let Some(borrowed) = self.try_lower_nth_field_borrowed(&recv_node, env)? {
                    let (code, ty) = if name == "to_f" {
                        (format!("{borrowed}.trim().parse::<f64>().unwrap_or(0.0)"), Type::f64())
                    } else {
                        (format!("{borrowed}.trim().parse::<i64>().unwrap_or(0)"), Type::i64())
                    };
                    return Ok(LoweredExpr::new(code, ty, true));
                }
            }
            if raw_args.len() == 1 && matches!(name.as_str(), "==" | "!=") {
                if let Some(borrowed) = self.try_lower_nth_field_borrowed(&recv_node, env)? {
                    let rhs = self.lower_expr(&raw_args[0], env, Some(&Type::string()))?;
                    if rhs.ty == Type::string() || matches!(rhs.ty, Type::Enum { scalar: ScalarType::String, .. }) {
                        return Ok(LoweredExpr::new(format!("{borrowed} {name} {}", rhs.as_str_ref()), Type::bool(), false));
                    }
                }
            }
        }
        let recv = self.lower_expr(&recv_node, env, None)?;

        // Unary operators
        if raw_args.is_empty() && call.block().is_none() {
            match name.as_str() {
                "-@" => return self.lower_unary_neg(&loc, recv),
                "+@" => {
                    if !recv.ty.is_numeric() {
                        return Err(self.bad(&loc, "unary `+` requires a numeric operand"));
                    }
                    return Ok(recv);
                }
                "~" => return self.lower_unary_bitnot(&loc, recv),
                "!" => {
                    self.check_secret_cond(&loc, &recv.ty, "!")?;
                    if recv.ty != Type::bool() {
                        return Err(self.bad(
                            &loc,
                            format!("`!` requires bool, got `{}`", recv.ty.rust_type()),
                        ));
                    }
                    return Ok(LoweredExpr::new(format!("(!{})", recv.wrap()), Type::bool(), true));
                }
                _ => {}
            }
        }

        // Binary operators
        if raw_args.len() == 1 && call.block().is_none() && !(name == "<<" && matches!(recv.ty, Type::Set(_))) {
            if matches!(
                name.as_str(),
                "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>"
                    | "==" | "!=" | "<" | "<=" | ">" | ">="
            ) {
                let rhs_expected = if matches!(name.as_str(), "<<" | ">>") {
                    None
                } else {
                    Some(&recv.ty)
                };
                if matches!(name.as_str(), "==" | "!=") && (recv.ty == Type::string() || matches!(recv.ty, Type::Enum { scalar: ScalarType::String, .. })) {
                    if let Some(borrowed) = self.try_lower_nth_field_borrowed(&raw_args[0], env)? {
                        return Ok(LoweredExpr::new(format!("{} {name} {borrowed}", recv.as_str_ref()), Type::bool(), false));
                    }
                }
                let rhs = self.lower_expr(&raw_args[0], env, rhs_expected)?;
                return self.lower_binary_op(&loc, &name, recv, rhs);
            }
        }

        // Domain receiver extension seam (before built-in dispatch).
        if call.block().is_none() {
            if let Some(res) = self.try_ext_receiver_call(call, &name, &recv, &raw_args, env)? {
                return Ok(res);
            }
        }

        self.lower_receiver_builtin(call, &name, recv, &raw_args, env)
    }

    fn lower_embed_call(&self, call: &ruby_prism::CallNode<'a>) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "`embed` does not accept a block"));
        }
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() || pos_nodes.len() != 1 {
            return Err(self.bad(&loc, "`embed` expects one symbol literal argument, e.g. `embed(:schema)`"));
        }
        let Some(sym) = prism_util::as_symbol(&pos_nodes[0]) else {
            return Err(self.bad(&pos_nodes[0].location(), "`embed` expects a symbol literal, e.g. `embed(:schema)`"));
        };
        let Some(const_name) = self.config.embedded_files.get(&sym) else {
            return Err(self.bad_suggest(
                &pos_nodes[0].location(),
                format!("unknown embedded file `:{sym}`"),
                &sym,
                self.config.embedded_files.keys().map(String::as_str),
            ));
        };
        Ok(LoweredExpr::new(format!("{const_name}.to_string()"), Type::string(), true))
    }

    fn lower_raise(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), "`raise` does not accept a block"));
        }
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&loc, "`raise` does not accept keyword arguments"));
        }
        if pos_nodes.len() != 1 {
            return Err(self.bad(
                &loc,
                format!("`raise` expects 1 string argument, got {}", pos_nodes.len()),
            ));
        }
        let msg = self.lower_expr(&pos_nodes[0], env, Some(&Type::string()))?;
        let coerced = self.coerce_expr(&pos_nodes[0].location(), msg, &Type::string())?;
        let err_expr = if coerced.str_lit.is_some()
            || coerced.code.starts_with("format!(")
            || coerced.code.ends_with(".to_string()")
        {
            coerced.code
        } else {
            format!("{}.to_string()", coerced.wrap())
        };
        self.fallible = true;
        self.escape_count += 1;
        Ok(LoweredExpr::never(format!("return Err({err_expr})")))
    }

    fn lower_helper_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("helper `{name}` does not accept a block")));
        }
        let sig = self.config.helpers.get(name).expect("helper exists").clone();
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if pos_nodes.len() != sig.args.len() {
            return Err(self.bad(
                &loc,
                format!(
                    "helper `{name}` expects {} argument(s), got {}",
                    sig.args.len(),
                    pos_nodes.len()
                ),
            ));
        }

        let mut parts = Vec::with_capacity(sig.args.len() + sig.kw.len());
        for (arg_node, expected_ty) in pos_nodes.iter().zip(sig.args.iter()) {
            if *expected_ty == Type::string() { if let Some(s) = self.try_lower_fs_entry_str_ref(arg_node, env)? { parts.push(s); continue; } }
            let expr = self.lower_expr(arg_node, env, Some(expected_ty))?;
            let coerced = self.coerce_expr(&arg_node.location(), expr, expected_ty)?;
            parts.push(pass_param_expr(&coerced, expected_ty));
        }

        let mut given_kw: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
        let kw_names: Vec<&str> = sig.kw.iter().map(|k| k.name.as_str()).collect();
        for (kname, kloc, kval) in kw_nodes {
            if !sig.kw.iter().any(|k| k.name == kname) {
                return Err(self.bad_suggest(
                    &kloc,
                    format!("helper `{name}` has no keyword argument `{kname}:`"),
                    &kname,
                    kw_names.iter().copied(),
                ));
            }
            if given_kw.insert(kname.clone(), kval).is_some() {
                return Err(self.bad(&kloc, format!("duplicate keyword argument `{kname}:`")));
            }
        }
        for kw_spec in &sig.kw {
            if let Some(val_node) = given_kw.get(&kw_spec.name) {
                let expr = self.lower_expr(val_node, env, Some(&kw_spec.ty))?;
                let coerced = self.coerce_expr(&val_node.location(), expr, &kw_spec.ty)?;
                parts.push(pass_param_expr(&coerced, &kw_spec.ty));
            } else if let Some(ref def_rust) = kw_spec.default_rust {
                parts.push(def_rust.clone());
            } else {
                return Err(self.bad(
                    &loc,
                    format!("helper `{name}` is missing required keyword `{}:`", kw_spec.name),
                ));
            }
        }

        self.used_helpers.insert(name.to_string());
        let mut code = format!("helper_{}({})", crate::types::helper_rust_ident(name), parts.join(", "));
        if sig.is_async {
            self.uses_async = true;
            self.escape_count += 1;
            if self.async_reason.is_none() {
                self.async_reason = sig
                    .async_reason
                    .clone()
                    .or_else(|| Some(format!("calls async helper `{name}`")));
            }
            code.push_str(".await");
        }
        if sig.fallible {
            self.fallible = true;
            self.escape_count += 1;
            code.push('?');
        }
        Ok(LoweredExpr::new(code, sig.returns, true))
    }

    fn lower_extern_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("extern `{name}` does not accept a block")));
        }
        let sig = self.config.externs.get(name).expect("extern exists").clone();
        let (pos_nodes, kw_nodes) = split_call_args(self, call)?;
        if !kw_nodes.is_empty() {
            return Err(self.bad(&loc, format!("extern `{name}` does not accept keyword arguments")));
        }
        if pos_nodes.len() != sig.args.len() {
            return Err(self.bad(
                &loc,
                format!(
                    "extern `{name}` expects {} argument(s), got {}",
                    sig.args.len(),
                    pos_nodes.len()
                ),
            ));
        }
        let mut parts = Vec::with_capacity(sig.args.len());
        for (arg_node, expected_ty) in pos_nodes.iter().zip(sig.args.iter()) {
            if *expected_ty == Type::string() { if let Some(s) = self.try_lower_fs_entry_str_ref(arg_node, env)? { parts.push(s); continue; } }
            let expr = self.lower_expr(arg_node, env, Some(expected_ty))?;
            let coerced = self.coerce_expr(&arg_node.location(), expr, expected_ty)?;
            parts.push(pass_param_expr(&coerced, expected_ty));
        }
        self.used_externs.insert(name.to_string());
        let mut code = format!("{name}({})", parts.join(", "));
        if sig.is_async {
            self.uses_async = true;
            self.escape_count += 1;
            if self.async_reason.is_none() {
                self.async_reason = Some(format!("calls async extern `{name}`"));
            }
            code.push_str(".await");
        }
        if sig.fallible {
            self.fallible = true;
            self.escape_count += 1;
            code.push('?');
        }
        Ok(LoweredExpr::new(code, sig.returns, true))
    }

    fn build_ext_call_owned(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        pos_nodes: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<(Vec<(String, Type)>, Vec<(String, String, Type)>, usize, usize), CompileError> {
        let mut args = Vec::new();
        let mut kw = Vec::new();
        for n in pos_nodes {
            if let Some(kwh) = n.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    let Some(assoc) = el.as_assoc_node() else {
                        return Err(self.bad(&el.location(), "splat keyword arguments are not supported"));
                    };
                    let Some(kname) = prism_util::as_symbol_or_string(&assoc.key()) else {
                        return Err(self.bad(&assoc.key().location(), "keyword key must be a symbol or string"));
                    };
                    let e = self.lower_expr(&assoc.value(), env, None)?;
                    kw.push((kname, e.code, e.ty));
                }
            } else {
                let e = self.lower_expr(n, env, None)?;
                args.push((e.code, e.ty));
            }
        }
        let (byte_start, byte_end) = prism_util::loc_byte_range(self.config.source, &call.location());
        Ok((args, kw, byte_start, byte_end))
    }

    fn sync_from_ext(&mut self, ctx: &BodyExtCtx<'_>) {
        if ctx.fallible {
            self.fallible = true;
            self.escape_count += 1;
        }
        if ctx.uses_async {
            self.uses_async = true;
            self.escape_count += 1;
            if self.async_reason.is_none() {
                self.async_reason = ctx.async_reason.clone();
            }
        }
        self.uses_context |= ctx.uses_context;
    }

    pub(crate) fn try_ext_stmt(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<String>, CompileError> {
        if !self.config.extension.handles_stmt(name)
            || self.bare_call_is_known(name)
            || self.config.helpers.contains_key(name)
            || self.config.externs.contains_key(name)
        {
            return Ok(None);
        }
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let (args, kw, byte_start, byte_end) = self.build_ext_call_owned(call, &raw_args, env)?;
        let span = self.index.span(self.config.source, byte_start, byte_end);
        let ext_call = ExtCall {
            name,
            args,
            kw,
            span,
            byte_start,
            byte_end,
        };
        let mut ctx = BodyExtCtx::new(self.config.path, self.config.source, env);
        let res = self.config.extension.lower_stmt(&mut ctx, &ext_call)?;
        self.sync_from_ext(&ctx);
        Ok(res)
    }

    fn try_ext_bare_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if !self.config.extension.handles_bare_call(name)
            || self.bare_call_is_known(name)
            || self.config.helpers.contains_key(name)
            || self.config.externs.contains_key(name)
        {
            return Ok(None);
        }
        let raw_args: Vec<_> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        let (args, kw, byte_start, byte_end) = self.build_ext_call_owned(call, &raw_args, env)?;
        let span = self.index.span(self.config.source, byte_start, byte_end);
        let ext_call = ExtCall {
            name,
            args,
            kw,
            span,
            byte_start,
            byte_end,
        };
        let mut ctx = BodyExtCtx::new(self.config.path, self.config.source, env);
        let res = self.config.extension.lower_bare_call(&mut ctx, &ext_call)?;
        self.sync_from_ext(&ctx);
        Ok(res.map(|(code, ty)| LoweredExpr::new(code, ty, true)))
    }

    pub(crate) fn try_ext_receiver_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &LoweredExpr,
        raw_args: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if !self.config.extension.handles_receiver_call(name)
            || raw_args
                .iter()
                .any(|a| a.as_regular_expression_node().is_some() || a.as_symbol_node().is_some())
        {
            return Ok(None);
        }
        let (args, kw, byte_start, byte_end) = self.build_ext_call_owned(call, raw_args, env)?;
        let span = self.index.span(self.config.source, byte_start, byte_end);
        let ext_call = ExtCall {
            name,
            args,
            kw,
            span,
            byte_start,
            byte_end,
        };
        let mut ctx = BodyExtCtx::new(self.config.path, self.config.source, env);
        let res = self
            .config
            .extension
            .lower_receiver_call(&mut ctx, &recv.code, &recv.ty, &ext_call)?;
        self.sync_from_ext(&ctx);
        Ok(res.map(|(code, ty)| LoweredExpr::new(code, ty, true)))
    }
}

pub(super) fn pass_param_expr(expr: &LoweredExpr, param_ty: &Type) -> String {
    match param_ty {
        Type::Scalar(ScalarType::String)
        | Type::Enum {
            scalar: ScalarType::String,
            ..
        } => expr.as_str_ref(),
        Type::List(_) => format!("&*{}", expr.wrap()),
        Type::Opaque(n) if n == "Vec<u8>" => format!("&*{}", expr.wrap()),
        Type::Map(_)
        | Type::Set(_)
        | Type::Struct(_)
        | Type::Opaque(_)
        | Type::Result(_, _)
        | Type::TaggedEnum(_)
        | Type::Newtype { inner: ScalarType::String, .. }
        | Type::Secret(_) => format!("&{}", expr.wrap()),
        Type::Opt(inner) => match inner.as_ref() {
            Type::Scalar(ScalarType::String) | Type::List(_) => format!("{}.as_deref()", expr.wrap()),
            Type::Opaque(n) if n == "Vec<u8>" => format!("{}.as_deref()", expr.wrap()),
            Type::Map(_)
            | Type::Set(_)
            | Type::Struct(_)
            | Type::Opaque(_)
            | Type::Result(_, _)
            | Type::TaggedEnum(_)
            | Type::Newtype { inner: ScalarType::String, .. }
            | Type::Secret(_) => format!("{}.as_ref()", expr.wrap()),
            _ => expr.code.clone(),
        },
        _ => expr.code.clone(),
    }
}

pub(super) fn split_call_args<'a, E: BodyExtension>(
    compiler: &BodyCompiler<'a, E>,
    call: &ruby_prism::CallNode<'a>,
) -> Result<
    (
        Vec<ruby_prism::Node<'a>>,
        Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>,
    ),
    CompileError,
> {
    let mut pos = Vec::new();
    let mut kw = Vec::new();
    if let Some(args) = call.arguments() {
        for arg in args.arguments().iter() {
            if let Some(kwh) = arg.as_keyword_hash_node() {
                for el in kwh.elements().iter() {
                    let Some(assoc) = el.as_assoc_node() else {
                        return Err(compiler.bad(
                            &el.location(),
                            "splat keyword arguments are not supported",
                        ));
                    };
                    let Some(kname) = prism_util::as_symbol_or_string(&assoc.key()) else {
                        return Err(compiler.bad(
                            &assoc.key().location(),
                            "keyword argument key must be a symbol or string",
                        ));
                    };
                    kw.push((kname, assoc.key().location(), assoc.value()));
                }
            } else {
                pos.push(arg);
            }
        }
    }
    Ok((pos, kw))
}
