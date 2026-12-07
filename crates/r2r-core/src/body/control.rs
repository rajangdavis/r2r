use crate::body::types::is_string_like;
use crate::body::{rust_string_literal, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::prism_util;
use crate::types::Type;
use std::collections::BTreeMap;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn lower_or(
        &mut self,
        node: &ruby_prism::OrNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let l = self.lower_expr(&node.left(), env, None)?;
        if let Type::Opt(inner) = l.ty.clone() {
            let r = self.lower_expr(&node.right(), env, Some(&inner))?;
            if r.is_never {
                return Ok(LoweredExpr::new(
                    format!("match {} {{ Some(__v) => __v, None => {} }}", l.code, r.code),
                    *inner,
                    false,
                ));
            }
            if r.ty == Type::Opt(inner.clone()) {
                return Ok(LoweredExpr::new(
                    format!("match {} {{ Some(__v) => Some(__v), None => {} }}", l.code, r.code),
                    Type::Opt(inner),
                    false,
                ));
            }
            let coerced = self.coerce_expr(&node.right().location(), r, &inner)?;
            let is_simple = node.right().as_string_node().is_some()
                || prism_util::as_i64(&node.right()).is_some()
                || prism_util::as_f64(&node.right()).is_some()
                || prism_util::as_bool(&node.right()).is_some()
                || node.right().as_local_variable_read_node().is_some();
            let code = if is_simple {
                let def_code = if *inner == Type::f64() {
                    strip_single_outer_parens(&coerced.code)
                } else {
                    coerced.code.as_str()
                };
                format!("{}.unwrap_or({def_code})", l.wrap())
            } else {
                format!(
                    "match {} {{ Some(__v) => __v, None => {} }}",
                    l.code, coerced.code
                )
            };
            return Ok(LoweredExpr::new(code, *inner, is_simple));
        }

        let r = self.lower_expr(&node.right(), env, expected.or(Some(&Type::bool())))?;
        if l.ty != Type::bool() {
            return Err(self.bad(
                &node.left().location(),
                format!("`||` left operand must be bool or optional, got `{}`", l.ty.rust_type()),
            ));
        }
        if r.ty != Type::bool() {
            return Err(self.bad(
                &node.right().location(),
                format!("`||` right operand must be bool, got `{}`", r.ty.rust_type()),
            ));
        }
        Ok(LoweredExpr::new(
            format!("({} || {})", l.wrap(), r.wrap()),
            Type::bool(),
            true,
        ))
    }

    pub(crate) fn lower_if_expr(
        &mut self,
        node: &ruby_prism::IfNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(then_stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `if` branch"));
        };
        let mut then_env = env.clone();
        let (then_lets, then_val) =
            self.lower_stmts_in_scope(&then_stmts, &mut then_env, expected)?;

        let Some(sub) = node.subsequent() else {
            return Err(self.bad(&node.location(), "`if` expression requires an `else` branch"));
        };
        let (else_lets, else_val, is_elsif) = if let Some(elsif) = sub.as_if_node() {
            (Vec::new(), self.lower_if_expr(&elsif, env, expected)?, true)
        } else if let Some(else_node) = sub.as_else_node() {
            let Some(else_stmts) = else_node.statements() else {
                return Err(self.bad(&else_node.location(), "empty `else` branch"));
            };
            let mut else_env = env.clone();
            let (l, v) = self.lower_stmts_in_scope(&else_stmts, &mut else_env, expected)?;
            (l, v, false)
        } else {
            return Err(self.bad(&sub.location(), "unsupported `if` subsequent clause"));
        };

        let (ty, then_c, else_c, both_never) =
            self.unify_branches(&node.location(), then_val, else_val)?;
        let then_block = format_branch_braced(&then_lets, &then_c.code);
        let else_part = if is_elsif && else_c.code.starts_with("if ") {
            else_c.code
        } else {
            format_branch_braced(&else_lets, &else_c.code)
        };
        let code = format!("if {} {then_block} else {else_part}", pred.code);
        if both_never {
            Ok(LoweredExpr::never(code))
        } else {
            Ok(LoweredExpr::new(code, ty, false))
        }
    }

    pub(crate) fn lower_unless_expr(
        &mut self,
        node: &ruby_prism::UnlessNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let pred = self.lower_expr(&node.predicate(), env, Some(&Type::bool()))?;
        if pred.ty != Type::bool() {
            return Err(self.bad(
                &node.predicate().location(),
                format!("condition must be bool, got `{}`", pred.ty.rust_type()),
            ));
        }
        let Some(then_stmts) = node.statements() else {
            return Err(self.bad(&node.location(), "empty `unless` branch"));
        };
        let Some(else_node) = node.else_clause() else {
            return Err(self.bad(
                &node.location(),
                "`unless` expression requires an `else` branch",
            ));
        };
        let Some(else_stmts) = else_node.statements() else {
            return Err(self.bad(&else_node.location(), "empty `else` branch"));
        };
        let mut then_env = env.clone();
        let (then_lets, then_val) =
            self.lower_stmts_in_scope(&then_stmts, &mut then_env, expected)?;
        let mut else_env = env.clone();
        let (else_lets, else_val) =
            self.lower_stmts_in_scope(&else_stmts, &mut else_env, expected)?;
        let (ty, then_c, else_c, both_never) =
            self.unify_branches(&node.location(), then_val, else_val)?;
        let code = format!(
            "if !({}) {} else {}",
            pred.code,
            format_branch_braced(&then_lets, &then_c.code),
            format_branch_braced(&else_lets, &else_c.code)
        );
        if both_never {
            Ok(LoweredExpr::never(code))
        } else {
            Ok(LoweredExpr::new(code, ty, false))
        }
    }

    pub(crate) fn lower_case_expr(
        &mut self,
        node: &ruby_prism::CaseNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let Some(pred_node) = node.predicate() else {
            return Err(self.bad(&node.location(), "`case` requires a subject expression"));
        };
        let Some(else_node) = node.else_clause() else {
            return Err(self.bad(&node.location(), "`case` expression requires an `else` branch"));
        };
        let subj = self.lower_expr(&pred_node, env, None)?;
        let is_str = is_string_like(&subj.ty);
        if !is_str && !subj.ty.is_int() && subj.ty != Type::bool() {
            return Err(self.bad(
                &pred_node.location(),
                format!(
                    "`case` subject must be string, integer, or bool, got `{}`",
                    subj.ty.rust_type()
                ),
            ));
        }

        let mut arms: Vec<(String, Vec<String>, LoweredExpr, ruby_prism::Location<'a>)> = Vec::new();
        for cond_node in node.conditions().iter() {
            let Some(when_node) = cond_node.as_when_node() else {
                return Err(self.bad(&cond_node.location(), "expected `when` clause in `case`"));
            };
            let mut tests = Vec::new();
            for c in when_node.conditions().iter() {
                tests.push(self.lower_when_condition(&c, &subj.ty)?);
            }
            let Some(wst) = when_node.statements() else {
                return Err(self.bad(&when_node.location(), "empty `when` branch"));
            };
            let mut arm_env = env.clone();
            let (lets, val) = self.lower_stmts_in_scope(&wst, &mut arm_env, expected)?;
            arms.push((tests.join(" || "), lets, val, when_node.location()));
        }

        let Some(est) = else_node.statements() else {
            return Err(self.bad(&else_node.location(), "empty `else` branch in `case`"));
        };
        let mut else_env = env.clone();
        let (else_lets, else_val) = self.lower_stmts_in_scope(&est, &mut else_env, expected)?;

        let mut unified: Option<Type> = if else_val.is_never {
            None
        } else {
            Some(else_val.ty.clone())
        };
        for (_, _, val, arm_loc) in &arms {
            if !val.is_never {
                unified = match unified {
                    None => Some(val.ty.clone()),
                    Some(acc) => Some(self.unify_types(arm_loc, &acc, &val.ty)?),
                };
            }
        }
        let Some(final_ty) = unified else {
            return Err(self.bad(&node.location(), "all `case` branches diverge"));
        };

        let mut chain = Vec::with_capacity(arms.len());
        for (test, lets, val, arm_loc) in arms {
            let coerced = if val.is_never {
                val
            } else {
                self.coerce_expr(&arm_loc, val, &final_ty)?
            };
            chain.push(format!("if {test} {}", format_branch_braced(&lets, &coerced.code)));
        }
        let else_c = if else_val.is_never {
            else_val
        } else {
            self.coerce_expr(&else_node.location(), else_val, &final_ty)?
        };
        let bind_subj = if is_str {
            if subj.str_lit.is_some() {
                format!("let __k: &str = {};", subj.as_str_ref())
            } else {
                format!("let __k_owned = {}; let __k: &str = &*__k_owned;", subj.code)
            }
        } else {
            format!("let __k = {};", subj.code)
        };
        let code = format!(
            "{{ {bind_subj} {} else {} }}",
            chain.join(" else "),
            format_branch_braced(&else_lets, &else_c.code)
        );
        Ok(LoweredExpr::new(code, final_ty, true))
    }

    fn lower_when_condition(
        &mut self,
        cond: &ruby_prism::Node<'a>,
        subj_ty: &Type,
    ) -> Result<String, CompileError> {
        let loc = cond.location();
        let is_str = is_string_like(subj_ty);
        let is_int = subj_ty.is_int();
        let is_bool = *subj_ty == Type::bool();

        if let Some(s) = prism_util::as_string(cond) {
            if !is_str {
                return Err(self.bad(&loc, "`when` string literal does not match non-string `case` subject"));
            }
            return Ok(format!("__k == {}", rust_string_literal(&s)));
        }
        if let Some(sym) = prism_util::as_symbol(cond) {
            if let Type::Enum { values, .. } = subj_ty {
                if !values.iter().any(|v| v == &sym) {
                    return Err(self.bad_suggest(
                        &loc,
                        format!("unknown enum value `{sym}` in `when`"),
                        &sym,
                        values.iter().map(String::as_str),
                    ));
                }
                return Ok(format!("__k == {}", rust_string_literal(&sym)));
            }
            if is_str {
                return Ok(format!("__k == {}", rust_string_literal(&sym)));
            }
            return Err(self.bad(&loc, "`when` symbol does not match `case` subject"));
        }
        if let Some(n) = prism_util::as_i64(cond) {
            if !is_int {
                return Err(self.bad(&loc, "`when` integer literal does not match non-integer `case` subject"));
            }
            return Ok(format!("__k == {n}"));
        }
        if let Some(b) = prism_util::as_bool(cond) {
            if !is_bool {
                return Err(self.bad(&loc, "`when` boolean literal does not match non-bool `case` subject"));
            }
            return Ok(format!("__k == {b}"));
        }
        if let Some(re) = cond.as_regular_expression_node() {
            if !is_str {
                return Err(self.bad(&loc, "regex `when` requires a string `case` subject"));
            }
            let re_id = self.register_regex(&re)?;
            return Ok(format!("{re_id}.is_match(__k)"));
        }
        Err(self.bad(
            &loc,
            "`when` supports string, symbol, integer, boolean, or regex literals",
        ))
    }
}

pub(crate) fn is_single_parenthesized(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
        return false;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && i < bytes.len() - 1 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

pub(crate) fn strip_single_outer_parens(s: &str) -> &str {
    if is_single_parenthesized(s) {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_simple_postfix_expr(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => paren += 1,
            b')' => {
                paren -= 1;
                if paren < 0 {
                    return false;
                }
            }
            b'[' => bracket += 1,
            b']' => {
                bracket -= 1;
                if bracket < 0 {
                    return false;
                }
            }
            _ if paren > 0 || bracket > 0 => {}
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b':' | b'?' => {}
            _ => return false,
        }
    }
    !in_str && paren == 0 && bracket == 0
}

pub(crate) fn negate_bool_expr(expr: &str) -> String {
    if is_single_parenthesized(expr) || is_simple_postfix_expr(expr) {
        format!("!{expr}")
    } else {
        format!("!({expr})")
    }
}

pub(super) fn format_branch_braced(lets: &[String], tail: &str) -> String {
    if lets.is_empty() {
        format!("{{ {tail} }}")
    } else {
        format!("{{ {} {tail} }}", lets.join(" "))
    }
}
