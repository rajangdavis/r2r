use crate::reader::body_ext::escape_fmt;
use crate::reader::secret_check::contains_secret_type;
use crate::reader::body_lower::{format_braced, normalize_int, LExpr, McpBodyLowerer, UNRESOLVED_BINDING_TY};
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use r2r_core::types::Type;
use std::collections::BTreeMap;

impl<'a> McpBodyLowerer<'a> {
    pub(super) fn lower_or(
        &mut self,
        node: &ruby_prism::OrNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let l = self.lower_expr(&node.left(), env, None)?;
        if let Type::Opt(inner) = l.ty.clone() {
            let r = self.lower_expr(&node.right(), env, Some(&inner))?;
            if inner.is_secret() && r.ty == Type::bool() {
                self.reject_secret_cond(&node.left().location(), &l.ty, "||")?;
            }
            if r.is_never {
                return Ok(LExpr::new(
                    format!("match {} {{ Some(__v) => __v, None => {} }}", l.code, r.code),
                    *inner,
                    false,
                ));
            }
            if r.ty == Type::Opt(inner.clone()) {
                return Ok(LExpr::new(
                    format!("match {} {{ Some(__v) => Some(__v), None => {} }}", l.code, r.code),
                    Type::Opt(inner),
                    false,
                ));
            }
            let code = if *inner == Type::string() {
                format!("{}.clone().unwrap_or_else(|| {})", l.wrap(), r.as_owned_string())
            } else if !inner.is_copy_value() {
                format!("{}.clone().unwrap_or_else(|| {})", l.wrap(), r.code)
            } else {
                format!("{}.unwrap_or({})", l.wrap(), r.code)
            };
            return Ok(LExpr::new(code, *inner, true));
        }
        if matches!(&l.ty, Type::Opaque(n) if n == UNRESOLVED_BINDING_TY) {
            let r = self.lower_expr(&node.right(), env, None)?;
            if r.is_never {
                return Ok(LExpr::new(
                    format!("match {} {{ Some(__v) => __v, None => {} }}", l.code, r.code),
                    Type::Opaque(UNRESOLVED_BINDING_TY.to_string()),
                    false,
                ));
            }
            return Ok(LExpr::new(format!("{}.unwrap_or({})", l.wrap(), r.code), r.ty, true));
        }
        self.reject_secret_cond(&node.left().location(), &l.ty, "||")?;
        let r = self.lower_expr(&node.right(), env, expected.or(Some(&Type::bool())))?;
        self.reject_secret_cond(&node.right().location(), &r.ty, "||")?;
        Ok(LExpr::new(
            format!("({} || {})", l.wrap(), r.wrap()),
            Type::bool(),
            true,
        ))
    }

    pub(super) fn lower_if_expr(
        &mut self,
        node: &ruby_prism::IfNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.reject_secret_cond(&node.predicate().location(), &pred.ty, "if")?;
        let Some(then_stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "E-BODY", "empty `if` branch"));
        };
        let mut then_env = env.clone();
        let (then_lets, then_val) = self.lower_stmts(&then_stmts, &mut then_env, expected)?;
        let Some(sub) = node.subsequent() else {
            return Ok(LExpr::new(
                format!("if {} {}", pred.code, format_braced(&then_lets, &then_val.code)),
                Type::Unit,
                false,
            ));
        };
        let (else_code, else_ty) = if let Some(elsif) = sub.as_if_node() {
            let e = self.lower_if_expr(&elsif, env, expected)?;
            (e.code, e.ty)
        } else if let Some(else_node) = sub.as_else_node() {
            let Some(else_stmts) = else_node.statements() else {
                return Err(self.bad(&else_node.location(), "E-BODY", "empty `else` branch"));
            };
            let mut else_env = env.clone();
            let (l, v) = self.lower_stmts(&else_stmts, &mut else_env, expected)?;
            (format_braced(&l, &v.code), v.ty)
        } else {
            return Err(self.bad(&sub.location(), "E-BODY", "unsupported `if` branch"));
        };
        let ty = if then_val.is_never { else_ty } else { normalize_int(then_val.ty) };
        Ok(LExpr::new(
            format!("if {} {} else {else_code}", pred.code, format_braced(&then_lets, &then_val.code)),
            ty,
            false,
        ))
    }

    pub(super) fn lower_unless_expr(
        &mut self,
        node: &ruby_prism::UnlessNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        self.reject_secret_cond(&node.predicate().location(), &pred.ty, "unless")?;
        let Some(then_stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "E-BODY", "empty `unless` branch"));
        };
        let mut then_env = env.clone();
        let (then_lets, then_val) = self.lower_stmts(&then_stmts, &mut then_env, expected)?;
        let Some(else_node) = node.else_clause() else {
            return Ok(LExpr::new(
                format!("if !({}) {}", pred.code, format_braced(&then_lets, &then_val.code)),
                Type::Unit,
                false,
            ));
        };
        let Some(else_stmts) = else_node.statements() else {
            return Err(self.bad(&else_node.location(), "E-BODY", "empty `else` branch"));
        };
        let mut else_env = env.clone();
        let (else_lets, else_val) = self.lower_stmts(&else_stmts, &mut else_env, expected)?;
        let ty = if then_val.is_never { normalize_int(else_val.ty) } else { normalize_int(then_val.ty) };
        Ok(LExpr::new(
            format!(
                "if !({}) {} else {}",
                pred.code,
                format_braced(&then_lets, &then_val.code),
                format_braced(&else_lets, &else_val.code)
            ),
            ty,
            false,
        ))
    }

    pub(super) fn lower_case_expr(
        &mut self,
        node: &ruby_prism::CaseNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let Some(pred_node) = node.predicate() else {
            return Err(self.bad(&node.location(), "E-BODY", "`case` requires a subject expression"));
        };
        let Some(else_node) = node.else_clause() else {
            return Err(self.bad(&node.location(), "E-BODY", "`case` requires an `else` branch"));
        };
        let subj = self.lower_expr(&pred_node, env, None)?;
        self.reject_secret_expr(&pred_node.location(), &subj.ty, "case")?;
        let is_str = subj.ty == Type::string();
        let is_int = subj.ty.is_int();
        let is_bool = subj.ty == Type::bool();
        if !is_str && !is_int && !is_bool {
            return Err(self.bad(
                &pred_node.location(),
                "E-BODY",
                format!(
                    "`case` subject must be string, integer, or bool, got `{}`",
                    subj.ty.rust_type()
                ),
            ));
        }
        let mut arms: Vec<String> = Vec::new();
        let mut unified: Option<Type> = None;
        for cond in node.conditions().iter() {
            let Some(when_node) = cond.as_when_node() else {
                return Err(self.bad(&cond.location(), "E-BODY", "expected `when` clause in `case`"));
            };
            let mut pats = Vec::new();
            for c in when_node.conditions().iter() {
                let pat = if is_str {
                    let s = prism_util::as_string(&c).ok_or_else(|| {
                        self.bad(&c.location(), "E-BODY", "`when` string branch must be a string literal")
                    })?;
                    rust_string_literal(&s)
                } else if is_int {
                    let n = prism_util::as_i64(&c).ok_or_else(|| {
                        self.bad(&c.location(), "E-BODY", "`when` integer branch must be an integer literal")
                    })?;
                    if n < 0 { format!("({n})") } else { n.to_string() }
                } else {
                    let b = prism_util::as_bool(&c).ok_or_else(|| {
                        self.bad(&c.location(), "E-BODY", "`when` bool branch must be `true` or `false`")
                    })?;
                    b.to_string()
                };
                pats.push(pat);
            }
            let Some(wst) = when_node.statements() else {
                return Err(self.bad(&when_node.location(), "E-BODY", "empty `when` branch"));
            };
            let mut arm_env = env.clone();
            let (lets, val) = self.lower_stmts(&wst, &mut arm_env, expected)?;
            if !val.is_never {
                let t = normalize_int(val.ty.clone());
                unified = Some(self.unify_case_type(&when_node.location(), unified.take(), t)?);
            }
            arms.push(format!("{} => {}", pats.join(" | "), format_braced(&lets, &val.code)));
        }
        let Some(est) = else_node.statements() else {
            return Err(self.bad(&else_node.location(), "E-BODY", "empty `else` branch in `case`"));
        };
        let mut else_env = env.clone();
        let (else_lets, else_val) = self.lower_stmts(&est, &mut else_env, expected)?;
        if !else_val.is_never {
            let t = normalize_int(else_val.ty.clone());
            unified = Some(self.unify_case_type(&else_node.location(), unified.take(), t)?);
        }
        let Some(final_ty) = unified else {
            return Err(self.bad(&node.location(), "E-BODY", "all `case` branches diverge"));
        };
        let subject_code = if is_str { subj.as_str_ref() } else { subj.wrap() };
        let body = arms
            .into_iter()
            .chain(std::iter::once(format!("_ => {}", format_braced(&else_lets, &else_val.code))))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(LExpr::new(format!("match {subject_code} {{ {body} }}"), final_ty, false))
    }

    fn unify_case_type(
        &self,
        loc: &ruby_prism::Location<'_>,
        acc: Option<Type>,
        next: Type,
    ) -> Result<Type, CompileError> {
        match acc {
            None => Ok(next),
            Some(prev) if prev == next => Ok(prev),
            Some(prev) if prev.is_int() && next.is_int() => Ok(Type::i64()),
            Some(prev) => Err(self.bad(
                loc,
                "E-BODY",
                format!(
                    "`case` branch type `{}` is incompatible with `{}`",
                    next.rust_type(),
                    prev.rust_type()
                ),
            )),
        }
    }

    pub(super) fn lower_array(
        &mut self,
        arr: &ruby_prism::ArrayNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LExpr, CompileError> {
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.is_empty() {
            let elem_ty = expected
                .and_then(Type::elem_type)
                .cloned()
                .unwrap_or_else(Type::string);
            return Ok(LExpr::new(
                format!("Vec::<{}>::new()", elem_ty.rust_type()),
                Type::list(elem_ty),
                true,
            ));
        }
        let mut parts = Vec::with_capacity(elems.len());
        let mut elem_ty = Type::string();
        for (i, el) in elems.iter().enumerate() {
            let e = self.lower_expr(el, env, expected.and_then(Type::elem_type))?;
            if i == 0 {
                elem_ty = normalize_int(e.ty.clone());
            }
            let needs_clone = el.as_local_variable_read_node().is_some()
                && !matches!(e.ty, Type::Scalar(r2r_core::types::ScalarType::I32 | r2r_core::types::ScalarType::I64 | r2r_core::types::ScalarType::F64 | r2r_core::types::ScalarType::Bool) | Type::IntLit | Type::Unit);
            parts.push(if needs_clone { format!("({}).clone()", e.code) } else { e.code });
        }
        Ok(LExpr::new(
            format!("vec![{}]", parts.join(", ")),
            Type::list(elem_ty),
            true,
        ))
    }

    pub(super) fn lower_interp(
        &mut self,
        interp: &ruby_prism::InterpolatedStringNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LExpr, CompileError> {
        let mut fmt = String::new();
        let mut args = Vec::new();
        for part in interp.parts().iter() {
            if let Some(s) = prism_util::as_string(&part) {
                fmt.push_str(&escape_fmt(&s));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                if let Some(first) = emb.statements().and_then(|s| s.body().iter().next()) {
                    let val = self.lower_expr(&first, env, None)?;
                    if contains_secret_type(&val.ty) {
                        return Err(self.secret_leak_err(&first.location(), "cannot interpolate secret value into a string"));
                    }
                    fmt.push_str("{}");
                    args.push(val.code);
                }
            }
        }
        let mut code = format!("format!(\"{fmt}\"");
        for arg in args {
            code.push_str(", ");
            code.push_str(&arg);
        }
        code.push(')');
        Ok(LExpr::new(code, Type::string(), true))
    }
}
