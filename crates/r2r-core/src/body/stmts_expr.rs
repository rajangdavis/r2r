use crate::body::methods::escape_format_literal;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::{ScalarType, Type};
use std::collections::BTreeMap;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn lower_stmts_in_scope(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<(Vec<String>, LoweredExpr), CompileError> {
        let saved = std::mem::take(&mut self.mut_locals);
        let recv_mut = self.config.method_ctx.receiver_mutating();
        let arg_mut = self.config.method_ctx.mutating_arg_positions();
        self.mut_locals = crate::body::ruby_ergonomics::scan_mut_locals_with_methods(
            stmts, &std::collections::BTreeSet::new(), &recv_mut, &arg_mut);
        let out = self.lower_stmts_scoped(stmts, env, expected);
        self.mut_locals = saved;
        out
    }

    fn lower_stmts_scoped(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<(Vec<String>, LoweredExpr), CompileError> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        if nodes.is_empty() { return Err(self.bad(&stmts.location(), "empty body")); }
        let mut lets = Vec::new();
        for (i, node) in nodes[..nodes.len() - 1].iter().enumerate() {
            let rest = &nodes[i + 1..];
            match self.lower_stmt_in_seq(node, rest, env, expected) {
                Ok(stmt) => {
                    lets.push(stmt);
                    if let Some(bind) = self.try_guard_narrow(node, rest, env) { lets.push(bind); }
                }
                Err(e) if self.is_pending_infer(&e) => { self.method_state.pending = true; }
                Err(e) => return Err(e),
            }
        }
        let last = &nodes[nodes.len() - 1];
        let res = self.lower_tail(last, env, expected, &mut lets);
        if let Err(e) = &res {
            if self.is_pending_infer(e) { self.method_state.pending = true; }
        }
        Ok((lets, res?))
    }

    fn lower_tail(
        &mut self,
        last: &ruby_prism::Node<'a>,
        env: &mut BTreeMap<String, Type>,
        expected: Option<&Type>,
        lets: &mut Vec<String>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(assign) = last.as_local_variable_write_node() {
            let (stmt, val) = self.lower_local_write(&assign, env, expected)?;
            lets.push(stmt);
            return Ok(val);
        }
        if last.as_local_variable_operator_write_node().is_some() {
            lets.push(self.lower_stmt(last, env)?);
            return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
        }
        if let Some(op_call) = last.as_call_operator_write_node() {
            if let Some(stmt) = self.try_lower_struct_op_write(&op_call, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
        }
        if let Some(idx_op) = last.as_index_operator_write_node() {
            if let Some(stmt) = self.try_lower_hash_index_op_write(&idx_op, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
        }
        if let Some(call) = last.as_call_node() {
            if let Some(stmt) = self.try_lower_struct_field_write(&call, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
            if let Some(stmt) = self.try_lower_list_push_stmt(&call, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
            if let Some(stmt) = self.try_lower_set_add_stmt(&call, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
            if let Some(stmt) = self.try_lower_hash_index_write(&call, env)? {
                lets.push(stmt);
                return Ok(LoweredExpr::new("()".to_string(), Type::Unit, true));
            }
        }
        if last.as_break_node().is_some() || last.as_next_node().is_some() {
            let stmt = self.lower_stmt(last, env)?;
            return Ok(LoweredExpr::never(stmt.trim_end_matches(';').to_string()));
        }
        if !matches!(self.config.method_ctx.kind, crate::body::struct_methods::MethodKind::None) {
            if let Some(lvar) = last.as_local_variable_read_node() {
                let name = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
                if let Some(ty) = env.get(&name) {
                    if !ty.is_copy_value() && self.config.params.iter().any(|(p, _)| p == &name) {
                        self.read_vars.insert(name.clone());
                        return Ok(LoweredExpr::new(format!("{}.clone()", crate::types::rust_local_ident(&name)), ty.clone(), true).with_source_var(name));
                    }
                }
            }
        }
        if expected == Some(&Type::Unit) {
            if let Some(cm) = last.as_case_match_node() {
                return Ok(LoweredExpr::new(self.lower_case_match_stmt(&cm, env)?, Type::Unit, true));
            }
        }
        self.lower_expr(last, env, expected)
    }

    pub(crate) fn lower_void_block_stmts(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let saved = std::mem::take(&mut self.mut_locals);
        let recv_mut = self.config.method_ctx.receiver_mutating();
        let arg_mut = self.config.method_ctx.mutating_arg_positions();
        self.mut_locals = crate::body::ruby_ergonomics::scan_mut_locals_with_methods(
            stmts, &std::collections::BTreeSet::new(), &recv_mut, &arg_mut);
        let out = self.lower_void_block_scoped(stmts, env);
        self.mut_locals = saved;
        out
    }

    fn lower_void_block_scoped(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let nodes: Vec<_> = stmts.body().iter().collect();
        let mut out = Vec::new();
        for (i, node) in nodes.iter().enumerate() {
            let rest = &nodes[i + 1..];
            match self.lower_stmt_in_seq(node, rest, env, None) {
                Ok(stmt) => {
                    out.push(stmt);
                    if let Some(bind) = self.try_guard_narrow(node, rest, env) { out.push(bind); }
                }
                Err(e) if self.is_pending_infer(&e) => { self.method_state.pending = true; }
                Err(e) => return Err(e),
            }
        }
        Ok(out.join(" "))
    }

    fn lower_stmt_in_seq(
        &mut self,
        node: &ruby_prism::Node<'a>,
        rest: &[ruby_prism::Node<'a>],
        env: &mut BTreeMap<String, Type>,
        tail_expected: Option<&Type>,
    ) -> Result<String, CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let raw = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            if let Some(hint) = self.try_infer_empty_collection_hint(&assign, &raw, rest, env, tail_expected)? {
                let (stmt, _) = self.lower_local_write(&assign, env, hint.as_ref())?;
                return Ok(stmt);
            }
        }
        self.lower_stmt(node, env)
    }

    fn lower_stmt(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let (stmt, _) = self.lower_local_write(&assign, env, None)?;
            return Ok(stmt);
        }

        if let Some(op_write) = node.as_local_variable_operator_write_node() {
            let var_name = String::from_utf8_lossy(op_write.name().as_slice()).into_owned();
            let ident = crate::types::rust_local_ident(&var_name);
            let Some(var_ty) = env.get(&var_name).cloned() else {
                return Err(self.bad_suggest(
                    &op_write.location(),
                    format!("unknown variable `{var_name}`"),
                    &var_name,
                    env.keys().map(String::as_str),
                ));
            };
            self.read_vars.insert(var_name.clone());
            let op = String::from_utf8_lossy(op_write.binary_operator().as_slice()).into_owned();
            let is_local = self.declared_locals.contains(&var_name);
            let rhs = self.lower_expr(&op_write.value(), env, None)?;
            if is_local && var_ty == Type::string() && op == "+" {
                return Ok(format!("{ident}.push_str({});", rhs.as_str_ref()));
            }
            let lhs = LoweredExpr::new(ident.clone(), var_ty, true);
            let res = self.lower_binary_op(&op_write.location(), &op, lhs, rhs)?;
            return Ok(if is_local { format!("{ident} = {};", res.code) } else { format!("let {ident} = {};", res.code) });
        }

        if let Some(ret) = node.as_return_node() {
            let expr = self.lower_return(&ret, env)?;
            return Ok(format!("{};", expr.code));
        }

        if let Some(brk) = node.as_break_node() {
            if self.loop_depth == 0 {
                return Err(self.bad(&brk.location(), "`break` is only supported inside `each`"));
            }
            return Ok("break;".to_string());
        }

        if let Some(nxt) = node.as_next_node() {
            if self.loop_depth == 0 {
                return Err(self.bad(&nxt.location(), "`next` is only supported inside `each`"));
            }
            return Ok("continue;".to_string());
        }

        if let Some(call) = node.as_call_node() {
            if let Some(stmt) = self.try_lower_struct_field_write(&call, env)? {
                return Ok(stmt);
            }
            if let Some(stmt) = self.try_lower_list_push_stmt(&call, env)? {
                return Ok(stmt);
            }
            if let Some(stmt) = self.try_lower_set_add_stmt(&call, env)? {
                return Ok(stmt);
            }
            if let Some(stmt) = self.try_lower_hash_index_write(&call, env)? {
                return Ok(stmt);
            }
        }

        if let Some(op_call) = node.as_call_operator_write_node() {
            if let Some(stmt) = self.try_lower_struct_op_write(&op_call, env)? {
                return Ok(stmt);
            }
        }
        if let Some(idx_op) = node.as_index_operator_write_node() {
            if let Some(stmt) = self.try_lower_hash_index_op_write(&idx_op, env)? {
                return Ok(stmt);
            }
        }

        if let Some(if_node) = node.as_if_node() {
            return self.lower_if_stmt(&if_node, env);
        }

        if let Some(unless_node) = node.as_unless_node() {
            return self.lower_unless_stmt(&unless_node, env);
        }
        if let Some(while_node) = node.as_while_node() {
            return self.lower_while_stmt(&while_node, env);
        }
        if let Some(until_node) = node.as_until_node() {
            return self.lower_until_stmt(&until_node, env);
        }
        if let Some(case_node) = node.as_case_node() {
            return self.lower_case_stmt(&case_node, env);
        }
        if let Some(cm) = node.as_case_match_node() {
            return self.lower_case_match_stmt(&cm, env);
        }

        if let Some(call) = node.as_call_node() {
            let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if call.receiver().is_none() {
                if let Some(reason) = self.config.extension.refused_builtin(&name) {
                    return Err(self.bad(&call.location(), reason));
                }
                self.check_bare_log_secret_leak(&call, &name, env)?;
                if call.block().is_none() {
                    if let Some(ext_stmt) = self.try_ext_stmt(&call, &name, env)? {
                        return Ok(ext_stmt);
                    }
                }
            }
        }

        let expr = self.lower_expr(node, env, None)?;
        if expr.ty == Type::Unit && (expr.code.starts_with("for ") || expr.code.starts_with("if let ") || (expr.code.starts_with('{') && expr.code.ends_with('}'))) {
            Ok(expr.code)
        } else {
            Ok(format!("{};", expr.code))
        }
    }

    fn lower_local_write(
        &mut self,
        assign: &ruby_prism::LocalVariableWriteNode<'a>,
        env: &mut BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<(String, LoweredExpr), CompileError> {
        let raw = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
        let ident = crate::types::rust_local_ident(&raw);
        let is_local = env.contains_key(&raw);
        let existing = env.get(&raw).cloned();
        let want = existing.clone().or_else(|| expected.cloned());
        let rhs_node = assign.value();
        let mut val = self.lower_expr(&rhs_node, env, want.as_ref())?;
        val.ty = default_int_lit(val.ty);
        let rhs_ty = val.ty.clone();
        let rhs_src = val.source_var.clone();
        if let Some(ref ty) = existing {
            val = self.coerce_expr(&rhs_node.location(), val, ty)?;
        }
        self.track_write_nil_origin(&raw, &assign.location(), &rhs_node, &rhs_ty, rhs_src.as_deref());
        let code = self.own_value(&val);
        let ty = val.ty.clone();
        self.declared_locals.insert(raw.clone());
        self.read_vars.insert(raw.clone());
        env.insert(raw.clone(), ty.clone());
        let stmt = if is_local {
            format!("{ident} = {code};")
        } else if self.mut_locals.contains(&raw) {
            format!("let mut {ident} = {code};")
        } else {
            format!("let {ident} = {code};")
        };
        Ok((stmt, LoweredExpr::new(ident, ty, true).with_source_var(raw)))
    }


    fn lower_return(
        &mut self,
        node: &ruby_prism::ReturnNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let args: Vec<_> = node
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if args.len() != 1 {
            return Err(self.bad(
                &node.location(),
                format!("`return` expects exactly 1 value, got {}", args.len()),
            ));
        }
        let expected = self.config.expected_return.clone();
        if expected.is_none() && self.config.method_ctx.infer_probe {
            if args[0].as_array_node().is_some_and(|a| a.elements().is_empty()) {
                self.escape_count += 1;
                return Ok(LoweredExpr::never("return __R2R_RET_OPEN__Vec::new()__R2R_RET_CLOSE__".to_string()));
            }
            if crate::body::hash_ops::is_empty_hash_node(&args[0]) {
                self.escape_count += 1;
                return Ok(LoweredExpr::never("return __R2R_RET_OPEN__std::collections::BTreeMap::new()__R2R_RET_CLOSE__".to_string()));
            }
            if crate::body::set_ops::is_empty_set_node(&args[0]) {
                self.escape_count += 1;
                return Ok(LoweredExpr::never("return __R2R_RET_OPEN__std::collections::BTreeSet::new()__R2R_RET_CLOSE__".to_string()));
            }
        }
        let mut val = self.lower_expr(&args[0], env, expected.as_ref())?;
        if let Some(ref want) = expected {
            val = self.coerce_expr(&args[0].location(), val, want)?;
        }
        self.method_state.return_types.push(val.ty.clone());
        self.escape_count += 1;
        Ok(LoweredExpr::never(format!("return __R2R_RET_OPEN__{}__R2R_RET_CLOSE__", val.code)))
    }

    pub(crate) fn lower_expr(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(n) = prism_util::as_i64(node) {
            let code = if n < 0 { format!("({n})") } else { n.to_string() };
            return Ok(LoweredExpr::int_lit(code, i128::from(n)));
        }
        if node.as_integer_node().is_some() {
            return Err(self.bad(&node.location(), "integer literal overflows i64"));
        }
        if let Some(f) = prism_util::as_f64(node) {
            if !f.is_finite() {
                return Err(self.bad(&node.location(), "float literal overflows f64"));
            }
            let mut s = f.to_string();
            if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                s.push_str(".0");
            }
            let code = if f < 0.0 { format!("({s})") } else { s };
            return Ok(LoweredExpr::new(code, Type::f64(), true));
        }
        if let Some(s) = prism_util::as_string(node) {
            return Ok(LoweredExpr::str_lit(s));
        }
        if let Some(b) = prism_util::as_bool(node) {
            return Ok(LoweredExpr::new(b.to_string(), Type::bool(), true));
        }
        if node.as_nil_node().is_some() {
            return Ok(LoweredExpr::new("None".to_string(), Type::Nil, true));
        }
        if let Some(sym) = prism_util::as_symbol(node) {
            if let Some(Type::Enum { values, .. }) = expected {
                if !values.iter().any(|v| v == &sym) {
                    return Err(self.bad_suggest(
                        &node.location(),
                        format!("unknown enum value `{sym}`"),
                        &sym,
                        values.iter().map(String::as_str),
                    ));
                }
                return Ok(LoweredExpr::str_lit(sym));
            }
            return Err(self.bad(
                &node.location(),
                format!("symbol `:{sym}` is only allowed in an enum context"),
            ));
        }
        if let Some(arr) = node.as_array_node() {
            return self.lower_array(&arr, env, expected);
        }
        if let Some(hash) = node.as_hash_node() {
            return self.lower_hash(&hash, env, expected);
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            return self.lower_interp(&interp, env);
        }
        if let Some(lvar) = node.as_local_variable_read_node() {
            let name = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
            return self.lower_var_read(&lvar.location(), &name, env);
        }
        if let Some(parens) = node.as_parentheses_node() {
            let Some(body) = parens.body() else {
                return Err(self.bad(&parens.location(), "empty parentheses"));
            };
            let Some(stmts) = body.as_statements_node() else {
                return Err(self.bad(&body.location(), "unsupported parenthesized expression"));
            };
            let nodes: Vec<_> = stmts.body().iter().collect();
            if nodes.len() != 1 {
                return Err(self.bad(
                    &parens.location(),
                    "parentheses must wrap a single expression",
                ));
            }
            let inner = self.lower_expr(&nodes[0], env, expected)?;
            return Ok(LoweredExpr {
                code: format!("({})", inner.code),
                ty: inner.ty,
                atomic: true,
                str_lit: inner.str_lit,
                int_lit: inner.int_lit,
                is_never: inner.is_never,
                source_var: inner.source_var,
            });
        }
        if let Some(and_node) = node.as_and_node() {
            return self.lower_and(&and_node, env);
        }
        if let Some(or_node) = node.as_or_node() {
            return self.lower_or(&or_node, env, expected);
        }
        if let Some(if_node) = node.as_if_node() {
            return self.lower_if_expr(&if_node, env, expected);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.lower_unless_expr(&unless_node, env, expected);
        }
        if let Some(case_node) = node.as_case_node() {
            return self.lower_case_expr(&case_node, env, expected);
        }
        if let Some(case_match) = node.as_case_match_node() {
            return self.lower_case_match_expr(&case_match, env, expected);
        }
        if let Some(range) = node.as_range_node() {
            return self.lower_range_value(&range, env);
        }
        if let Some(ret_node) = node.as_return_node() {
            return self.lower_return(&ret_node, env);
        }
        if let Some(cp) = node.as_constant_path_node() {
            return self.lower_tagged_enum_unit(&cp);
        }
        if node.as_self_node().is_some() {
            return self.lower_self_value(&node.location(), env);
        }
        if let Some(call) = node.as_call_node() {
            return self.lower_call(&call, env, expected);
        }

        Err(self.bad(&node.location(), "unsupported expression in body"))
    }

    fn track_write_nil_origin(
        &mut self,
        name: &str,
        write_loc: &ruby_prism::Location<'_>,
        rhs_node: &ruby_prism::Node<'a>,
        rhs_ty: &Type,
        rhs_source_var: Option<&str>,
    ) {
        if *rhs_ty == Type::Nil {
            self.record_nil_origin(name, write_loc, format!("`{name}` assigned `nil` here"));
        } else if matches!(rhs_ty, Type::Opt(_)) {
            if let Some(origin) = rhs_source_var.and_then(|v| self.nil_origins.get(v).cloned()) {
                self.nil_origins.insert(name.to_string(), origin);
                return;
            }
            let unwrapped = crate::body::narrow::unwrap_parens(rhs_node);
            let node = unwrapped.as_ref().unwrap_or(rhs_node);
            let reason = if node.as_if_node().is_some()
                || node.as_unless_node().is_some()
                || node.as_case_node().is_some()
                || node.as_case_match_node().is_some()
            {
                "branch can evaluate to `nil` here".to_string()
            } else if let Some(call) = node.as_call_node() {
                let call_name = String::from_utf8_lossy(call.name().as_slice());
                format!("nullable result from `{call_name}` assigned to `{name}` here")
            } else {
                format!("nullable value assigned to `{name}` here")
            };
            self.record_nil_origin(name, write_loc, reason);
        } else {
            self.clear_nil_origin(name);
        }
    }

    pub(crate) fn lower_var_read(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(ty) = env.get(name) {
            self.read_vars.insert(name.to_string());
            Ok(LoweredExpr::new(crate::types::rust_local_ident(name), ty.clone(), true).with_source_var(name))
        } else if let Some(expr) = self.try_lower_bare_self_field(name) {
            Ok(expr)
        } else {
            Err(self.bad_suggest(
                loc,
                format!("unknown variable `{name}`"),
                name,
                env.keys().map(String::as_str),
            ))
        }
    }

    fn lower_array(
        &mut self,
        arr: &ruby_prism::ArrayNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let elems: Vec<_> = arr.elements().iter().collect();
        let expected_elem = expected.and_then(Type::elem_type);
        if elems.is_empty() {
            if let Some(et) = expected_elem {
                return Ok(LoweredExpr::new(
                    format!("Vec::<{}>::new()", et.rust_type()),
                    Type::list(et.clone()),
                    true,
                ));
            }
            return Err(self.bad(
                &arr.location(),
                "empty array literal requires an expected list type",
            ));
        }
        let mut lowered = Vec::with_capacity(elems.len());
        for el in &elems {
            lowered.push((el.location(), self.lower_expr(el, env, expected_elem)?));
        }
        let has_int_elem = lowered
            .iter()
            .any(|(_, e)| e.ty.unwrap_opt().unwrap_or(&e.ty).is_int());
        let has_float_elem = lowered
            .iter()
            .any(|(_, e)| matches!(e.ty.unwrap_opt().unwrap_or(&e.ty), Type::Scalar(ScalarType::F64)));
        if has_int_elem && has_float_elem {
            return Err(self.bad(
                &arr.location(),
                "mixed integer and float elements in array literal are not allowed; use float literals like `[1.0, 2.5]` or explicit `.to_f`",
            ));
        }
        let mut elem_ty = expected_elem
            .cloned()
            .unwrap_or_else(|| lowered[0].1.ty.clone());
        for (el_loc, expr) in &lowered {
            elem_ty = self.unify_types(el_loc, &elem_ty, &expr.ty)?;
        }
        if elem_ty == Type::IntLit {
            elem_ty = Type::i64();
        }
        let mut parts = Vec::with_capacity(lowered.len());
        for (el_loc, expr) in lowered {
            let coerced = self.coerce_expr(&el_loc, expr, &elem_ty)?; parts.push(self.own_value(&coerced));
        }
        Ok(LoweredExpr::new(
            format!("vec![{}]", parts.join(", ")),
            Type::list(elem_ty),
            true,
        ))
    }

    fn lower_interp(
        &mut self,
        interp: &ruby_prism::InterpolatedStringNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let mut fmt = String::new();
        let mut args = Vec::new();
        for part in interp.parts().iter() {
            if let Some(s) = prism_util::as_string(&part) {
                fmt.push_str(&escape_format_literal(&s));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                let Some(stmts) = emb.statements() else {
                    return Err(self.bad(&part.location(), "empty string interpolation"));
                };
                let body: Vec<_> = stmts.body().iter().collect();
                if body.len() != 1 {
                    return Err(self.bad(
                        &part.location(),
                        "interpolation must contain exactly one expression",
                    ));
                }
                let val = self.lower_expr(&body[0], env, None)?;
                self.check_secret_interp(&part.location(), &val.ty)?;
                match &val.ty {
                    Type::Scalar(_) | Type::IntLit | Type::Enum { .. } | Type::Newtype { .. } => {
                        fmt.push_str("{}");
                        args.push(val.code);
                    }
                    Type::Opt(_) => {
                        return Err(self.bad(
                            &part.location(),
                            "optional value cannot be interpolated directly; use `|| default` or `.to_s`",
                        ));
                    }
                    Type::List(_) => {
                        return Err(self.bad(
                            &part.location(),
                            "list cannot be interpolated directly; use `.join`",
                        ));
                    }
                    other => {
                        return Err(self.bad(
                            &part.location(),
                            format!("cannot interpolate value of type `{}`", other.rust_type()),
                        ));
                    }
                }
            } else {
                return Err(self.bad(&part.location(), "unsupported part in interpolated string"));
            }
        }
        let mut code = format!("format!(\"{fmt}\"");
        for arg in args {
            code.push_str(", ");
            code.push_str(&arg);
        }
        code.push(')');
        Ok(LoweredExpr::new(code, Type::string(), true))
    }
}
