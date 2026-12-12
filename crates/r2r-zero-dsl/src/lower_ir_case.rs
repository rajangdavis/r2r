//! `case`/`when` lowering from Ruby Prism into `r2r-ir`: statement-position
//! `match` arms and expression-position `if`/`else` chains.

use std::collections::BTreeSet;

use r2r_core::prism_util::as_bool;
use r2r_core::CompileError;
use r2r_ir::{BinOp, IrExpr, IrLit, IrPattern, IrStmt, IrType, MatchArm};

use crate::body::parse_i128_node;
use crate::ir::to_pascal_case;
use crate::lower_ir::{bin_expr, int_lit_for_type, stmts_into_expr};
use crate::lower_ir_expr::ExprLowerer;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CaseClass {
    Int,
    Bool,
    Enum(String),
}

struct PlannedWhen<'a> {
    when: ruby_prism::WhenNode<'a>,
    patterns: Vec<IrPattern>,
    tests: Vec<IrExpr>,
}

impl<'a> ExprLowerer<'a> {
    pub(crate) fn lower_case_stmt(
        &mut self,
        node: &ruby_prism::CaseNode<'_>,
    ) -> Result<IrStmt, CompileError> {
        let (scrutinee, _ty, plan, _exhaustive) = self.plan_case(node)?;
        let mut arms = Vec::new();
        for pw in plan {
            let Some(stmts) = pw.when.statements() else {
                return Err(self.err(&pw.when.location(), "empty `when` branch in `case`"));
            };
            let body = self.lower_scoped_stmts(&stmts)?;
            for pattern in pw.patterns {
                arms.push(MatchArm { pattern, body: body.clone() });
            }
        }
        if let Some(else_node) = node.else_clause() {
            let Some(stmts) = else_node.statements() else {
                return Err(self.err(&else_node.location(), "empty `else` branch in `case`"));
            };
            let body = self.lower_scoped_stmts(&stmts)?;
            arms.push(MatchArm { pattern: IrPattern::Wildcard, body });
        }
        Ok(IrStmt::Match { scrutinee, arms })
    }

    pub(crate) fn lower_case_expr(
        &mut self,
        node: &ruby_prism::CaseNode<'_>,
        expected: Option<&IrType>,
    ) -> Result<(IrExpr, Option<IrType>), CompileError> {
        let (_scrutinee, _ty, plan, _exhaustive) = self.plan_case(node)?;
        let saved = (self.var_types.clone(), self.declared.clone());
        let mut branches: Vec<(IrExpr, IrExpr)> = Vec::with_capacity(plan.len());
        for pw in plan {
            let Some(stmts) = pw.when.statements() else {
                return Err(self.err(&pw.when.location(), "empty `when` branch in `case`"));
            };
            let body_stmts = self.lower_stmts(&stmts, expected)?;
            self.var_types = saved.0.clone();
            self.declared = saved.1.clone();
            branches.push((or_join(pw.tests), stmts_into_expr(body_stmts)));
        }
        let (mut tail, mut tail_ty) = if let Some(else_node) = node.else_clause() {
            let Some(stmts) = else_node.statements() else {
                return Err(self.err(&else_node.location(), "empty `else` branch in `case`"));
            };
            let body_stmts = self.lower_stmts(&stmts, expected)?;
            let ty = self.peek_stmts_tail_type(&stmts);
            self.var_types = saved.0.clone();
            self.declared = saved.1.clone();
            (stmts_into_expr(body_stmts), ty)
        } else {
            let (_cond, body) = branches.pop().expect("plan_case guarantees at least one arm");
            (body, None)
        };
        self.var_types = saved.0;
        self.declared = saved.1;
        if tail_ty.is_none() {
            tail_ty = expected.cloned();
        }
        for (cond, body) in branches.into_iter().rev() {
            tail = IrExpr::IfExpr {
                cond: Box::new(cond),
                then_expr: Box::new(body),
                else_expr: Box::new(tail),
            };
        }
        Ok((tail, tail_ty))
    }

    fn plan_case<'b>(
        &mut self,
        node: &ruby_prism::CaseNode<'b>,
    ) -> Result<(IrExpr, Option<IrType>, Vec<PlannedWhen<'b>>, bool), CompileError> {
        let pred = node
            .predicate()
            .ok_or_else(|| self.err(&node.location(), "`case` requires a subject expression"))?;
        let (scrutinee, subj_ty) = self.lower_expr(&pred, None)?;
        let cond_nodes: Vec<_> = node.conditions().iter().collect();
        if cond_nodes.is_empty() {
            return Err(self.err(&node.location(), "`case` requires at least one `when` clause"));
        }

        let mut class: Option<CaseClass> = None;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut covered: BTreeSet<String> = BTreeSet::new();
        let (mut saw_true, mut saw_false) = (false, false);
        let mut plan = Vec::with_capacity(cond_nodes.len());

        for cond_node in cond_nodes {
            let Some(when_node) = cond_node.as_when_node() else {
                return Err(self.err(&cond_node.location(), "expected `when` clause in `case`"));
            };
            let mut patterns = Vec::new();
            let mut tests = Vec::new();
            for cond in when_node.conditions().iter() {
                let (pattern, test, pclass, key) =
                    self.lower_case_pattern(&cond, subj_ty.as_ref(), &scrutinee)?;
                if !seen.insert(key) {
                    return Err(self.err(&cond.location(), "duplicate `when` pattern in `case`"));
                }
                match &class {
                    None => class = Some(pclass.clone()),
                    Some(existing) if *existing != pclass => {
                        return Err(self.err(
                            &cond.location(),
                            "`when` patterns mix integer, boolean, and enum literals",
                        ));
                    }
                    Some(_) => {}
                }
                match &pclass {
                    CaseClass::Bool => {
                        if let IrPattern::Lit(IrLit::Bool(b)) = &pattern {
                            if *b {
                                saw_true = true;
                            } else {
                                saw_false = true;
                            }
                        }
                    }
                    CaseClass::Enum(_) => {
                        if let IrPattern::EnumVariant { variant, .. } = &pattern {
                            covered.insert(variant.clone());
                        }
                    }
                    CaseClass::Int => {}
                }
                patterns.push(pattern);
                tests.push(test);
            }
            if patterns.is_empty() {
                return Err(self.err(&when_node.location(), "`when` clause requires at least one pattern"));
            }
            plan.push(PlannedWhen { when: when_node, patterns, tests });
        }

        let exhaustive = match &class {
            Some(CaseClass::Int) => false,
            Some(CaseClass::Bool) => saw_true && saw_false,
            Some(CaseClass::Enum(name)) => {
                let Some(en) = self.ir.enums.iter().find(|e| e.name == *name) else {
                    return Err(self.err(&node.location(), format!("unknown enum `{name}` in `case`")));
                };
                en.variants.iter().all(|v| covered.contains(&to_pascal_case(v)))
            }
            None => false,
        };

        let has_else = node.else_clause().is_some();
        if exhaustive && has_else {
            return Err(self.err(
                &node.location(),
                "unreachable `else` branch: `when` patterns cover every case",
            ));
        }
        if !exhaustive && !has_else {
            let detail = match &class {
                Some(CaseClass::Enum(name)) => format!(
                    "on enum `{name}` is non-exhaustive; add the missing variants or an `else` branch"
                ),
                Some(CaseClass::Bool) => {
                    "on bool is non-exhaustive; add the missing `when` value or an `else` branch".to_string()
                }
                _ => "on an integer subject requires an `else` branch".to_string(),
            };
            return Err(self.err(&node.location(), format!("`case` {detail}")));
        }
        if let Some(else_node) = node.else_clause() {
            if else_node.statements().is_none() {
                return Err(self.err(&else_node.location(), "empty `else` branch in `case`"));
            }
        }
        Ok((scrutinee, subj_ty, plan, exhaustive))
    }

    fn lower_case_pattern(
        &self,
        node: &ruby_prism::Node<'_>,
        subj_ty: Option<&IrType>,
        subj: &IrExpr,
    ) -> Result<(IrPattern, IrExpr, CaseClass, String), CompileError> {
        if let Some(n) = parse_i128_node(node) {
            let lit = match subj_ty.and_then(|t| int_lit_for_type(n, t)) {
                Some(lit) => lit,
                None => {
                    if let Ok(v) = i64::try_from(n) {
                        IrLit::I64(v)
                    } else if let Ok(v) = u64::try_from(n) {
                        IrLit::U64(v)
                    } else {
                        return Err(self.err(&node.location(), format!("integer literal {n} exceeds 64-bit range")));
                    }
                }
            };
            let test = bin_expr(BinOp::Eq, subj.clone(), IrExpr::Lit(lit.clone()));
            return Ok((IrPattern::Lit(lit), test, CaseClass::Int, format!("int:{n}")));
        }
        if let Some(b) = as_bool(node) {
            let lit = IrLit::Bool(b);
            let test = bin_expr(BinOp::Eq, subj.clone(), IrExpr::Lit(lit.clone()));
            return Ok((IrPattern::Lit(lit), test, CaseClass::Bool, format!("bool:{b}")));
        }
        if let Some(cp) = node.as_constant_path_node() {
            let Some(parent) = cp.parent().and_then(|p| p.as_constant_read_node()) else {
                return Err(self.err(
                    &cp.location(),
                    "`when` supports only flat `EnumName::Variant` patterns",
                ));
            };
            let Some(cname) = cp.name() else {
                return Err(self.err(&cp.location(), "missing enum variant name in `when` pattern"));
            };
            let enum_name = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
            let variant_raw = String::from_utf8_lossy(cname.as_slice()).into_owned();
            if let Some(IrType::Named(st)) = subj_ty {
                if *st != enum_name {
                    return Err(self.err(
                        &cp.location(),
                        format!("`when` pattern `{enum_name}::{variant_raw}` does not match subject type `{st}`"),
                    ));
                }
            }
            let Some(en) = self.ir.enums.iter().find(|e| e.name == enum_name) else {
                return Err(self.err(&cp.location(), format!("unknown enum `{enum_name}` in `when` pattern")));
            };
            let variant = to_pascal_case(&variant_raw);
            if !en.variants.iter().any(|v| to_pascal_case(v) == variant) {
                return Err(self.err(
                    &cp.location(),
                    format!("unknown variant `{variant_raw}` on enum `{enum_name}`"),
                ));
            }
            let lit = IrExpr::EnumLit {
                enum_name: enum_name.clone(),
                variant: variant.clone(),
                args: Vec::new(),
            };
            let test = bin_expr(BinOp::Eq, subj.clone(), lit);
            let key = format!("enum:{enum_name}::{variant}");
            return Ok((
                IrPattern::EnumVariant { enum_name: enum_name.clone(), variant, bindings: Vec::new() },
                test,
                CaseClass::Enum(enum_name),
                key,
            ));
        }
        Err(self.err(
            &node.location(),
            "`when` supports only integer, boolean, or `EnumName::Variant` literal patterns",
        ))
    }
}

fn or_join(mut tests: Vec<IrExpr>) -> IrExpr {
    let mut acc = tests.remove(0);
    for test in tests {
        acc = bin_expr(BinOp::Or, acc, test);
    }
    acc
}
