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
        let nodes: Vec<_> = stmts.body().iter().collect();
        if nodes.is_empty() {
            return Err(self.bad(&stmts.location(), "empty body"));
        }
        let mut lets = Vec::new();
        for node in &nodes[..nodes.len() - 1] {
            lets.push(self.lower_stmt(node, env)?);
        }
        let last = &nodes[nodes.len() - 1];
        if let Some(assign) = last.as_local_variable_write_node() {
            let var_name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let mut val = self.lower_expr(&assign.value(), env, expected)?;
            val.ty = default_int_lit(val.ty);
            lets.push(format!("let {var_name} = {};", val.code));
            self.declared_locals.insert(var_name.clone());
            self.read_vars.insert(var_name.clone());
            env.insert(var_name.clone(), val.ty.clone());
            return Ok((lets, LoweredExpr::new(var_name, val.ty, true)));
        }
        let tail = self.lower_expr(last, env, expected)?;
        Ok((lets, tail))
    }

    pub(crate) fn lower_void_block_stmts(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let mut out = Vec::new();
        for node in stmts.body().iter() {
            out.push(self.lower_stmt(&node, env)?);
        }
        Ok(out.join(" "))
    }

    fn lower_stmt(
        &mut self,
        node: &ruby_prism::Node<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        if let Some(assign) = node.as_local_variable_write_node() {
            let var_name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let mut val = self.lower_expr(&assign.value(), env, None)?;
            val.ty = default_int_lit(val.ty);
            self.declared_locals.insert(var_name.clone());
            env.insert(var_name.clone(), val.ty);
            return Ok(format!("let {var_name} = {};", val.code));
        }

        if let Some(op_write) = node.as_local_variable_operator_write_node() {
            let var_name = String::from_utf8_lossy(op_write.name().as_slice()).into_owned();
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
            let lhs = LoweredExpr::new(var_name.clone(), var_ty, true);
            let rhs = self.lower_expr(&op_write.value(), env, None)?;
            let res = self.lower_binary_op(&op_write.location(), &op, lhs, rhs)?;
            env.insert(var_name.clone(), res.ty);
            return Ok(format!("let {var_name} = {};", res.code));
        }

        if let Some(ret) = node.as_return_node() {
            let expr = self.lower_return(&ret, env)?;
            return Ok(format!("{};", expr.code));
        }

        if let Some(if_node) = node.as_if_node() {
            if if_node.subsequent().is_none() {
                return self.lower_if_stmt(&if_node, env);
            }
        }

        if let Some(unless_node) = node.as_unless_node() {
            if unless_node.else_clause().is_none() {
                return self.lower_unless_stmt(&unless_node, env);
            }
        }

        if let Some(call) = node.as_call_node() {
            let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if call.receiver().is_none() {
                if let Some(reason) = self.config.extension.refused_builtin(&name) {
                    return Err(self.bad(&call.location(), reason));
                }
                if call.block().is_none() {
                    if let Some(ext_stmt) = self.try_ext_stmt(&call, &name, env)? {
                        return Ok(ext_stmt);
                    }
                }
            }
        }

        let expr = self.lower_expr(node, env, None)?;
        if expr.ty == Type::Unit && expr.code.starts_with("for ") {
            Ok(expr.code)
        } else {
            Ok(format!("{};", expr.code))
        }
    }

    fn lower_if_stmt(
        &mut self,
        node: &ruby_prism::IfNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `if` body"));
        };
        let mut inner = env.clone();
        let body = self.lower_void_block_stmts(&stmts, &mut inner)?;
        Ok(format!("if {} {{ {body} }}", pred.code))
    }

    fn lower_unless_stmt(
        &mut self,
        node: &ruby_prism::UnlessNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `unless` body"));
        };
        let mut inner = env.clone();
        let body = self.lower_void_block_stmts(&stmts, &mut inner)?;
        Ok(format!("if !({}) {{ {body} }}", pred.code))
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
        let mut val = self.lower_expr(&args[0], env, expected.as_ref())?;
        if let Some(ref want) = expected {
            val = self.coerce_expr(&args[0].location(), val, want)?;
        }
        self.escape_count += 1;
        Ok(LoweredExpr::never(format!("return {}", val.code)))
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
            });
        }
        if let Some(and_node) = node.as_and_node() {
            let l = self.lower_expr(&and_node.left(), env, Some(&Type::bool()))?;
            let r = self.lower_expr(&and_node.right(), env, Some(&Type::bool()))?;
            if l.ty != Type::bool() {
                return Err(self.bad(
                    &and_node.left().location(),
                    format!("`&&` left operand must be bool, got `{}`", l.ty.rust_type()),
                ));
            }
            if r.ty != Type::bool() {
                return Err(self.bad(
                    &and_node.right().location(),
                    format!("`&&` right operand must be bool, got `{}`", r.ty.rust_type()),
                ));
            }
            return Ok(LoweredExpr::new(
                format!("({} && {})", l.wrap(), r.wrap()),
                Type::bool(),
                true,
            ));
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
        if let Some(call) = node.as_call_node() {
            return self.lower_call(&call, env, expected);
        }

        Err(self.bad(&node.location(), "unsupported expression in body"))
    }

    pub(crate) fn lower_var_read(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(ty) = env.get(name) {
            self.read_vars.insert(name.to_string());
            Ok(LoweredExpr::new(name.to_string(), ty.clone(), true))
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
            let coerced = self.coerce_expr(&el_loc, expr, &elem_ty)?;
            parts.push(coerced.code);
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
