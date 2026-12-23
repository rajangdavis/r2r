//! `case`/`when` expression lowering for Zero-Core bodies (`CaseNode` -> Rust `match`).

use crate::body::{body_err_code, parse_i128_node, strip_outer_parens, Lowerer};
use crate::body_expr::ExprOut;
use crate::ir::to_pascal_case;
use crate::secret_check::{check_secret_cond, BodyEnv};
use r2r_core::prism_util::as_bool;
use r2r_core::CompileError;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CaseClass {
    Int,
    Bool,
    Enum(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternKind {
    Int,
    Bool(bool),
    Enum { name: String, variant: String },
}

impl PatternKind {
    fn class(&self) -> CaseClass {
        match self {
            PatternKind::Int => CaseClass::Int,
            PatternKind::Bool(_) => CaseClass::Bool,
            PatternKind::Enum { name, .. } => CaseClass::Enum(name.clone()),
        }
    }
}

impl<'a> Lowerer<'a> {
    pub(crate) fn lower_case_expr(
        &mut self,
        node: &ruby_prism::CaseNode<'_>,
        env: &BodyEnv,
    ) -> Result<ExprOut, CompileError> {
        let Some(pred_node) = node.predicate() else {
            return Err(self.case_err(&node.location(), "`case` requires a subject expression"));
        };
        let subj = self.lower_expr(&pred_node, env)?;
        check_secret_cond(self.ctx, &pred_node.location(), subj.is_secret, "case")?;
        let cond_nodes: Vec<_> = node.conditions().iter().collect();
        if cond_nodes.is_empty() {
            return Err(self.case_err(&node.location(), "`case` requires at least one `when` clause"));
        }

        let saved_locals = self.declared_locals.clone();
        let mut class: Option<CaseClass> = None;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut covered: BTreeSet<String> = BTreeSet::new();
        let (mut saw_true, mut saw_false) = (false, false);
        let mut kinds: BTreeSet<bool> = BTreeSet::new();
        let mut arms: Vec<(Vec<String>, String)> = Vec::with_capacity(cond_nodes.len());
        let mut any_secret = false;
        let mut out_len: Option<usize> = None;

        for cond_node in &cond_nodes {
            let Some(when_node) = cond_node.as_when_node() else {
                return Err(self.case_err(&cond_node.location(), "expected `when` clause in `case`"));
            };
            let mut patterns = Vec::new();
            for cond in when_node.conditions().iter() {
                let (code, pkind) = self.lower_case_pattern(&cond)?;
                if let Some(existing) = &class {
                    if *existing != pkind.class() {
                        return Err(self.case_err(
                            &cond.location(),
                            "`when` patterns mix integer, boolean, and enum literals",
                        ));
                    }
                } else {
                    class = Some(pkind.class());
                }
                let key = match &pkind {
                    PatternKind::Int => format!("int:{code}"),
                    PatternKind::Bool(b) => format!("bool:{b}"),
                    PatternKind::Enum { name, variant } => format!("enum:{name}::{variant}"),
                };
                if !seen.insert(key) {
                    return Err(self.case_err(&cond.location(), "duplicate `when` pattern in `case`"));
                }
                match &pkind {
                    PatternKind::Bool(b) => {
                        if *b {
                            saw_true = true;
                        } else {
                            saw_false = true;
                        }
                    }
                    PatternKind::Enum { variant, .. } => {
                        covered.insert(variant.clone());
                    }
                    PatternKind::Int => {}
                }
                patterns.push(code);
            }
            if patterns.is_empty() {
                return Err(self.case_err(&when_node.location(), "`when` clause requires at least one pattern"));
            }
            let Some(stmts) = when_node.statements() else {
                return Err(self.case_err(&when_node.location(), "empty `when` branch"));
            };
            self.declared_locals = saved_locals.clone();
            let mut arm_env = env.clone();
            let (body, arm_sec, arm_len) = self.lower_stmts_value_meta(&stmts, &mut arm_env)?;
            any_secret |= arm_sec;
            out_len = out_len.or(arm_len);
            kinds.extend(tail_kind(&stmts));
            arms.push((patterns, format!("{{ {body} }}")));
        }

        let exhaustive = match &class {
            Some(CaseClass::Int) => false,
            Some(CaseClass::Bool) => saw_true && saw_false,
            Some(CaseClass::Enum(name)) => {
                let en = self
                    .ctx
                    .ir
                    .enums
                    .iter()
                    .find(|e| e.name == *name)
                    .expect("enum validated while lowering patterns");
                en.variants.iter().all(|v| covered.contains(&to_pascal_case(v)))
            }
            None => false,
        };

        let else_body = if let Some(else_node) = node.else_clause() {
            if exhaustive {
                return Err(self.case_err(
                    &else_node.location(),
                    "unreachable `else` branch: `when` patterns cover every case",
                ));
            }
            let Some(stmts) = else_node.statements() else {
                return Err(self.case_err(&else_node.location(), "empty `else` branch in `case`"));
            };
            self.declared_locals = saved_locals.clone();
            let mut else_env = env.clone();
            let (body, else_sec, else_len) = self.lower_stmts_value_meta(&stmts, &mut else_env)?;
            any_secret |= else_sec;
            out_len = out_len.or(else_len);
            kinds.extend(tail_kind(&stmts));
            Some(format!("{{ {body} }}"))
        } else {
            if !exhaustive {
                let detail = match &class {
                    Some(CaseClass::Enum(name)) => format!(
                        "on enum `{name}` is non-exhaustive; add the missing variants or an `else` branch"
                    ),
                    Some(CaseClass::Bool) => {
                        "on bool is non-exhaustive; add the missing `when` value or an `else` branch".to_string()
                    }
                    _ => "on an integer subject requires an `else` branch".to_string(),
                };
                return Err(self.case_err(&node.location(), format!("`case` {detail}")));
            }
            None
        };

        self.declared_locals = saved_locals;
        if kinds.contains(&true) && kinds.contains(&false) {
            return Err(self.case_err(
                &node.location(),
                "`case` branches produce mismatched types (mixed boolean and integer results)",
            ));
        }

        let mut rendered: Vec<String> = Vec::with_capacity(arms.len() + 1);
        for (patterns, body) in arms {
            rendered.push(format!("{} => {body}", patterns.join(" | ")));
        }
        if let Some(body) = else_body {
            rendered.push(format!("_ => {body}"));
        }
        let scrutinee = strip_outer_parens(&subj.code).to_string();
        Ok(ExprOut { code: format!("match {scrutinee} {{ {} }}", rendered.join(", ")), state_ty: None, is_option: false, atomic: false, is_secret: any_secret, bytes_len: out_len })
    }

    fn lower_case_pattern(
        &self,
        node: &ruby_prism::Node<'_>,
    ) -> Result<(String, PatternKind), CompileError> {
        if let Some(n) = parse_i128_node(node) {
            return Ok((n.to_string(), PatternKind::Int));
        }
        if let Some(b) = as_bool(node) {
            return Ok((b.to_string(), PatternKind::Bool(b)));
        }
        if let Some(cp) = node.as_constant_path_node() {
            let Some(parent) = cp.parent().and_then(|p| p.as_constant_read_node()) else {
                return Err(self.case_err(
                    &cp.location(),
                    "`when` supports only flat `EnumName::Variant` patterns",
                ));
            };
            let Some(cname) = cp.name() else {
                return Err(self.case_err(&cp.location(), "missing enum variant name in `when` pattern"));
            };
            let enum_name = String::from_utf8_lossy(parent.name().as_slice()).into_owned();
            let variant_raw = String::from_utf8_lossy(cname.as_slice()).into_owned();
            let Some(en) = self.ctx.ir.enums.iter().find(|e| e.name == enum_name) else {
                return Err(self.case_err(&cp.location(), format!("unknown enum `{enum_name}` in `when` pattern")));
            };
            let variant = to_pascal_case(&variant_raw);
            if !en.variants.iter().any(|v| to_pascal_case(v) == variant) {
                return Err(self.case_err(
                    &cp.location(),
                    format!("unknown variant `{variant_raw}` on enum `{enum_name}`"),
                ));
            }
            return Ok((format!("{enum_name}::{variant}"), PatternKind::Enum { name: enum_name, variant }));
        }
        Err(self.case_err(
            &node.location(),
            "`when` supports only integer, boolean, or `EnumName::Variant` literal patterns",
        ))
    }

    fn case_err(&self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
        body_err_code(self.ctx.path, self.ctx.source, self.ctx.index, loc, "E-ZERO-CASE", msg)
    }
}

fn tail_kind(stmts: &ruby_prism::StatementsNode<'_>) -> Option<bool> {
    let nodes: Vec<_> = stmts.body().iter().collect();
    let last = nodes.last()?;
    if as_bool(last).is_some() {
        Some(true)
    } else if parse_i128_node(last).is_some() {
        Some(false)
    } else {
        None
    }
}
