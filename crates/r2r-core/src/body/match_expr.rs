use crate::body::control::{format_branch_braced, negate_bool_expr, strip_single_outer_parens};
use crate::body::types::is_string_like;
use crate::body::{default_int_lit, BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

struct PreparedInArm<'a> {
    pat_head: String,
    arm_env: BTreeMap<String, Type>,
    preamble: Vec<String>,
    in_node: ruby_prism::InNode<'a>,
}

struct PreparedCaseMatch<'a> {
    subj: LoweredExpr,
    subj_ty: Type,
    mode: MatchScrutineeMode,
    arms: Vec<PreparedInArm<'a>>,
    needs_unreachable: bool,
}

fn scrutinee_mode(subj_ty: &Type) -> Option<MatchScrutineeMode> {
    match subj_ty {
        ty if is_string_like(ty) => Some(MatchScrutineeMode::StrRef),
        Type::Opt(inner) if is_string_like(inner) => Some(MatchScrutineeMode::OptStrRef),
        Type::Opt(inner) if is_copy_type(inner) => Some(MatchScrutineeMode::Direct),
        Type::Opt(_) | Type::Struct(_) | Type::Result(_, _) | Type::TaggedEnum(_)
        | Type::Newtype { inner: ScalarType::String, .. } => Some(MatchScrutineeMode::OwnedClone),
        ty if is_copy_type(ty) => Some(MatchScrutineeMode::Direct),
        _ => None,
    }
}

fn wrap_match_scrutinee(mode: MatchScrutineeMode, subj: &LoweredExpr, rust_arms: &[String]) -> String {
    let arms_joined = rust_arms.join(", ");
    let subj_clean = strip_single_outer_parens(&subj.code);
    match mode {
        MatchScrutineeMode::Direct => format!("match {subj_clean} {{ {arms_joined} }}"),
        MatchScrutineeMode::StrRef => format!("{{ let __m_ref = &{}; let __m: &str = __m_ref; match __m {{ {arms_joined} }} }}", subj.wrap()),
        MatchScrutineeMode::OptStrRef => format!("{{ let __m_ref = &{}; match __m_ref.as_deref() {{ {arms_joined} }} }}", subj.wrap()),
        MatchScrutineeMode::OwnedClone => format!("match {}.clone() {{ {arms_joined} }}", subj.wrap()),
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn prepare_case_match(
        &mut self,
        node: &ruby_prism::CaseMatchNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<PreparedCaseMatch<'a>, CompileError> {
        let Some(pred_node) = node.predicate() else {
            return Err(self.bad(&node.location(), "`case/in` requires a subject expression"));
        };
        let subj = self.lower_expr(&pred_node, env, None)?;
        let subj_ty = default_int_lit(subj.ty.clone());
        let Some(mode) = scrutinee_mode(&subj_ty) else {
            return Err(self.bad(&pred_node.location(), format!("`case/in` does not support matching on type `{}`", subj_ty.rust_type())));
        };
        let cond_nodes: Vec<_> = node.conditions().iter().collect();
        if cond_nodes.is_empty() {
            return Err(self.bad(&node.location(), "`case/in` requires at least one `in` arm"));
        }
        let mut arms = Vec::with_capacity(cond_nodes.len());
        let mut coverage = MatchCoverage::default();
        for cond_node in &cond_nodes {
            let Some(in_node) = cond_node.as_in_node() else {
                return Err(self.bad(&cond_node.location(), "expected `in` clause in `case/in`"));
            };
            let (raw_pat, user_guard) = self.split_in_pattern_guard(in_node.pattern())?;
            let has_user_guard = user_guard.is_some();
            let mut seen_bindings = BTreeSet::new();
            let mut field_counter = 0usize;
            let lowered_pat = self.lower_match_pattern(&raw_pat, &subj_ty, mode, false, false, &mut seen_bindings, &mut field_counter)?;
            if !has_user_guard { coverage.merge(&lowered_pat.coverage); }
            let mut arm_env = env.clone();
            for (bname, bty, _) in &lowered_pat.bindings { arm_env.insert(bname.clone(), bty.clone()); }
            let mut all_guards = lowered_pat.extra_guards;
            if let Some((guard_expr_node, negated)) = user_guard {
                let saved_reads = std::mem::take(&mut self.read_vars);
                let guard_res = self.lower_expr(&guard_expr_node, &arm_env, Some(&Type::bool()));
                let guard_reads = std::mem::replace(&mut self.read_vars, saved_reads);
                self.read_vars.extend(guard_reads.iter().cloned());
                let guard = guard_res?;
                if guard.ty != Type::bool() {
                    return Err(self.bad(&guard_expr_node.location(), format!("`in` guard must be bool, got `{}`", guard.ty.rust_type())));
                }
                let guard_preamble: Vec<String> = lowered_pat.bindings.iter()
                    .filter(|(bname, _, needs)| *needs && guard_reads.contains(bname))
                    .map(|(bname, _, _)| format!("let {bname} = {bname}.to_string();"))
                    .collect();
                let guard_expr = if negated { negate_bool_expr(&guard.code) } else { strip_single_outer_parens(&guard.code).to_string() };
                if guard_preamble.is_empty() { all_guards.push(guard_expr); }
                else { all_guards.push(format!("{{ {} {guard_expr} }}", guard_preamble.join(" "))); }
            }
            let preamble = lowered_pat.bindings.iter()
                .filter(|(_, _, needs)| *needs)
                .map(|(bname, _, _)| format!("let {bname} = {bname}.to_string();"))
                .collect();
            let pat_head = if all_guards.is_empty() { lowered_pat.rust_pat } else { format!("{} if {}", lowered_pat.rust_pat, all_guards.join(" && ")) };
            arms.push(PreparedInArm { pat_head, arm_env, preamble, in_node });
        }
        let (_, needs_unreachable) = self.check_match_exhaustiveness(&node.location(), &subj_ty, &coverage, node.else_clause().is_some())?;
        Ok(PreparedCaseMatch { subj, subj_ty, mode, arms, needs_unreachable })
    }

    pub(crate) fn lower_case_match_expr(
        &mut self,
        node: &ruby_prism::CaseMatchNode<'a>,
        env: &BTreeMap<String, Type>,
        expected: Option<&Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let prep = self.prepare_case_match(node, env)?;
        let mut arms = Vec::with_capacity(prep.arms.len());
        for mut arm in prep.arms {
            let Some(in_stmts) = arm.in_node.statements() else {
                return Err(self.bad(&arm.in_node.location(), "empty `in` branch"));
            };
            let (mut lets, val) = self.lower_stmts_in_scope(&in_stmts, &mut arm.arm_env, expected)?;
            if !arm.preamble.is_empty() {
                arm.preamble.append(&mut lets);
                lets = arm.preamble;
            }
            arms.push((arm.pat_head, lets, val, arm.in_node.location()));
        }
        let else_arm = if let Some(else_node) = node.else_clause() {
            let Some(est) = else_node.statements() else {
                return Err(self.bad(&else_node.location(), "empty `else` branch in `case/in`"));
            };
            let mut else_env = env.clone();
            let (else_lets, else_val) = self.lower_stmts_in_scope(&est, &mut else_env, expected)?;
            Some((else_lets, else_val, else_node.location()))
        } else { None };
        let mut unified: Option<Type> = None;
        for (_, _, val, arm_loc) in &arms {
            if !val.is_never {
                unified = Some(match unified { None => val.ty.clone(), Some(acc) => self.unify_types(arm_loc, &acc, &val.ty)? });
            }
        }
        if let Some((_, ref else_val, ref else_loc)) = else_arm {
            if !else_val.is_never {
                unified = Some(match unified { None => else_val.ty.clone(), Some(acc) => self.unify_types(else_loc, &acc, &else_val.ty)? });
            }
        }
        let all_diverge = unified.is_none();
        let final_ty = unified.unwrap_or(Type::Unit);
        let mut rust_arms = Vec::with_capacity(arms.len() + 1);
        for (pat_head, lets, val, arm_loc) in arms {
            let coerced = if val.is_never { val } else { self.coerce_expr(&arm_loc, val, &final_ty)? };
            let clean = strip_single_outer_parens(&coerced.code);
            let body = if lets.is_empty() { clean.to_string() } else { format_branch_braced(&lets, clean) };
            rust_arms.push(format!("{pat_head} => {body}"));
        }
        if let Some((else_lets, else_val, else_loc)) = else_arm {
            let else_c = if else_val.is_never { else_val } else { self.coerce_expr(&else_loc, else_val, &final_ty)? };
            let clean = strip_single_outer_parens(&else_c.code);
            let body = if else_lets.is_empty() { clean.to_string() } else { format_branch_braced(&else_lets, clean) };
            rust_arms.push(format!("_ => {body}"));
        } else if prep.needs_unreachable {
            rust_arms.push("_ => unreachable!()".to_string());
        }
        let _ = prep.subj_ty;
        let code = wrap_match_scrutinee(prep.mode, &prep.subj, &rust_arms);
        if all_diverge { Ok(LoweredExpr::never(code)) } else { Ok(LoweredExpr::new(code, final_ty, true)) }
    }

    pub(crate) fn lower_case_match_stmt(
        &mut self,
        node: &ruby_prism::CaseMatchNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<String, CompileError> {
        let prep = self.prepare_case_match(node, env)?;
        let mut rust_arms = Vec::with_capacity(prep.arms.len() + 1);
        for mut arm in prep.arms {
            let body = match arm.in_node.statements() {
                Some(in_stmts) => self.lower_void_block_stmts(&in_stmts, &mut arm.arm_env)?,
                None => String::new(),
            };
            if !body.is_empty() { arm.preamble.push(body); }
            let arm_block = if arm.preamble.is_empty() { "{}".to_string() } else { format!("{{ {} }}", arm.preamble.join(" ")) };
            rust_arms.push(format!("{} => {arm_block}", arm.pat_head));
        }
        if let Some(else_node) = node.else_clause() {
            let mut else_env = env.clone();
            let else_body = match else_node.statements() {
                Some(est) => self.lower_void_block_stmts(&est, &mut else_env)?,
                None => String::new(),
            };
            let arm_block = if else_body.is_empty() { "{}".to_string() } else { format!("{{ {else_body} }}") };
            rust_arms.push(format!("_ => {arm_block}"));
        } else if prep.needs_unreachable {
            rust_arms.push("_ => unreachable!(\"r2r exhaustive match\")".to_string());
        }
        let _ = prep.subj_ty;
        Ok(wrap_match_scrutinee(prep.mode, &prep.subj, &rust_arms))
    }

    pub(super) fn probe_in_arm_env(&self, subj_ty: &Type, pat: ruby_prism::Node<'a>, env: &BTreeMap<String, Type>) -> BTreeMap<String, Type> {
        let mut arm_env = env.clone();
        let Some(mode) = scrutinee_mode(subj_ty) else { return arm_env };
        if let Ok((raw_pat, _)) = self.split_in_pattern_guard(pat) {
            let (mut seen, mut fc) = (BTreeSet::new(), 0usize);
            if let Ok(lp) = self.lower_match_pattern(&raw_pat, subj_ty, mode, false, false, &mut seen, &mut fc) {
                for (bname, bty, _) in lp.bindings { arm_env.insert(bname, bty); }
            }
        }
        arm_env
    }

    fn split_in_pattern_guard(
        &self,
        pat: ruby_prism::Node<'a>,
    ) -> Result<(ruby_prism::Node<'a>, Option<(ruby_prism::Node<'a>, bool)>), CompileError> {
        if let Some(if_node) = pat.as_if_node() {
            if if_node.subsequent().is_some() {
                return Err(self.bad(&if_node.location(), "unsupported `if` pattern guard"));
            }
            let Some(stmts) = if_node.statements() else {
                return Err(self.bad(&if_node.location(), "missing pattern before `if` guard"));
            };
            let mut body = stmts.body().iter();
            let Some(inner) = body.next() else {
                return Err(self.bad(&if_node.location(), "missing pattern before `if` guard"));
            };
            if body.next().is_some() {
                return Err(self.bad(&if_node.location(), "unsupported multi-node pattern guard"));
            }
            return Ok((inner, Some((if_node.predicate(), false))));
        }
        if let Some(unless_node) = pat.as_unless_node() {
            if unless_node.else_clause().is_some() {
                return Err(self.bad(&unless_node.location(), "unsupported `unless` pattern guard"));
            }
            let Some(stmts) = unless_node.statements() else {
                return Err(self.bad(&unless_node.location(), "missing pattern before `unless` guard"));
            };
            let mut body = stmts.body().iter();
            let Some(inner) = body.next() else {
                return Err(self.bad(&unless_node.location(), "missing pattern before `unless` guard"));
            };
            if body.next().is_some() {
                return Err(self.bad(&unless_node.location(), "unsupported multi-node pattern guard"));
            }
            return Ok((inner, Some((unless_node.predicate(), true))));
        }
        Ok((pat, None))
    }

    fn check_match_exhaustiveness(
        &self,
        loc: &ruby_prism::Location<'_>,
        subj_ty: &Type,
        cov: &MatchCoverage,
        has_else: bool,
    ) -> Result<(bool, bool), CompileError> {
        if has_else {
            if self.is_rust_exhaustive(subj_ty, cov) {
                return Err(self.bad(
                    loc,
                    "unreachable `else` branch in `case/in`: previous `in` arms already cover all cases",
                ));
            }
            return Ok((true, false));
        }
        if cov.wildcard {
            return Ok((true, false));
        }
        if let Some(res) = self.check_sum_exhaustiveness(loc, subj_ty, cov) {
            return res;
        }
        match subj_ty {
            Type::Scalar(ScalarType::Bool) => {
                if cov.bool_true && cov.bool_false {
                    return Ok((true, false));
                }
                let missing = match (cov.bool_true, cov.bool_false) {
                    (false, false) => "`in true` and `in false`",
                    (false, true) => "`in true`",
                    (true, false) => "`in false`",
                    (true, true) => unreachable!(),
                };
                Err(self.bad(
                    loc,
                    format!("non-exhaustive `case/in` on bool: missing {missing} (or an `else` branch)"),
                ))
            }
            Type::Enum { name, values, .. } => {
                let missing: Vec<String> = values
                    .iter()
                    .filter(|v| !cov.enum_variants.contains(*v))
                    .map(|v| format!("`:{v}`"))
                    .collect();
                if missing.is_empty() {
                    return Ok((true, true));
                }
                Err(self.bad(
                    loc,
                    format!(
                        "non-exhaustive `case/in` on enum `{name}`: missing variant(s) {} (or an `else` branch)",
                        missing.join(", ")
                    ),
                ))
            }
            Type::Opt(inner) => {
                let (some_ok, needs_unreachable, some_missing_desc) = if cov.opt_some_irrefutable {
                    (true, false, String::new())
                } else if **inner == Type::bool() {
                    if cov.bool_true && cov.bool_false {
                        (true, false, String::new())
                    } else if !cov.bool_true && !cov.bool_false {
                        (false, false, "`Some(...)` arm (e.g. `in true`/`in false` or `in v`)".to_string())
                    } else if !cov.bool_true {
                        (false, false, "`in true` arm".to_string())
                    } else {
                        (false, false, "`in false` arm".to_string())
                    }
                } else if let Type::Enum { name, values, .. } = &**inner {
                    let missing: Vec<String> = values
                        .iter()
                        .filter(|v| !cov.enum_variants.contains(*v))
                        .map(|v| format!("`:{v}`"))
                        .collect();
                    if missing.is_empty() {
                        (true, true, String::new())
                    } else {
                        (
                            false,
                            false,
                            format!("enum `{name}` variant(s) {}", missing.join(", ")),
                        )
                    }
                } else {
                    (false, false, "`Some(...)` arm (e.g. `in v` or `in _`)".to_string())
                };

                if cov.opt_none && some_ok {
                    return Ok((true, needs_unreachable));
                }
                let msg = match (cov.opt_none, some_ok) {
                    (false, false) => format!(
                        "non-exhaustive `case/in` on Option: missing `in nil` and {some_missing_desc} (or an `else` branch)"
                    ),
                    (false, true) => {
                        "non-exhaustive `case/in` on Option: missing `in nil` arm (or an `else` branch)"
                            .to_string()
                    }
                    (true, false) => format!(
                        "non-exhaustive `case/in` on Option: missing {some_missing_desc} (or an `else` branch)"
                    ),
                    (true, true) => unreachable!(),
                };
                Err(self.bad(loc, msg))
            }
            other => Err(self.bad(
                loc,
                format!(
                    "non-exhaustive `case/in` on `{}`: add a catch-all `in _` / variable arm or an `else` branch",
                    other.rust_type()
                ),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MatchScrutineeMode {
    Direct,
    StrRef,
    OptStrRef,
    OwnedClone,
}

#[derive(Debug, Default, Clone)]
pub(super) struct MatchCoverage {
    pub(super) wildcard: bool,
    pub(super) opt_none: bool,
    pub(super) opt_some_irrefutable: bool,
    pub(super) bool_true: bool,
    pub(super) bool_false: bool,
    pub(super) res_ok_irrefutable: bool,
    pub(super) res_err_irrefutable: bool,
    pub(super) enum_variants: BTreeSet<String>,
}

impl MatchCoverage {
    pub(super) fn wildcard() -> Self {
        Self {
            wildcard: true,
            ..Self::default()
        }
    }

    pub(super) fn opt_none() -> Self {
        Self {
            opt_none: true,
            ..Self::default()
        }
    }

    pub(super) fn opt_some_irrefutable() -> Self {
        Self {
            opt_some_irrefutable: true,
            ..Self::default()
        }
    }

    pub(super) fn bool_true() -> Self {
        Self {
            bool_true: true,
            ..Self::default()
        }
    }

    pub(super) fn bool_false() -> Self {
        Self {
            bool_false: true,
            ..Self::default()
        }
    }

    pub(super) fn merge(&mut self, other: &Self) {
        self.wildcard |= other.wildcard;
        self.opt_none |= other.opt_none;
        self.opt_some_irrefutable |= other.opt_some_irrefutable;
        self.bool_true |= other.bool_true;
        self.bool_false |= other.bool_false;
        self.res_ok_irrefutable |= other.res_ok_irrefutable;
        self.res_err_irrefutable |= other.res_err_irrefutable;
        self.enum_variants.extend(other.enum_variants.iter().cloned());
    }
}

pub(super) struct LoweredPattern {
    pub(super) rust_pat: String,
    pub(super) bindings: Vec<(String, Type, bool)>,
    pub(super) extra_guards: Vec<String>,
    pub(super) coverage: MatchCoverage,
    pub(super) irrefutable: bool,
}

pub(super) fn is_copy_type(ty: &Type) -> bool {
    ty.is_copy_value()
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn is_rust_exhaustive(&self, subj_ty: &Type, cov: &MatchCoverage) -> bool {
        if cov.wildcard {
            return true;
        }
        if self.is_sum_rust_exhaustive(subj_ty, cov) {
            return true;
        }
        match subj_ty {
            Type::Scalar(ScalarType::Bool) => cov.bool_true && cov.bool_false,
            Type::Opt(inner) => {
                cov.opt_none
                    && (cov.opt_some_irrefutable
                        || (**inner == Type::bool() && cov.bool_true && cov.bool_false))
            }
            _ => false,
        }
    }
}
