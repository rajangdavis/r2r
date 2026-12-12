//! Whole-module IR container and closed-world static validation pass.

use std::collections::{BTreeMap, BTreeSet};

use r2r_zero::{propagate_masks, propagate_masks_slice};
use serde::{Deserialize, Serialize};

use crate::cap::{
    check_effect_containment, effect_mask_serde, index_capabilities, validate_cap_call,
    CapabilityDecl, EffectMask, IrError, ERR_NAME_DUP, ERR_NEWTYPE_BOUNDS, ERR_NONEXHAUSTIVE,
    ERR_UNBOUNDED_LOOP,
};
use crate::expr::{IrExpr, IrLit, IrPattern, IrStmt, MatchArm};
use crate::types::{IrEnum, IrField, IrNewtype, IrStruct, IrType};

/// Compile-time module constant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IrConst {
    pub name: String,
    pub ty: IrType,
    pub value: IrLit,
}

fn default_law_cases() -> u32 { 64 }

/// Typed function or law parameter, with optional inclusive integer bounds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IrParam {
    pub name: String,
    pub ty: IrType,
    #[serde(default)]
    pub min: Option<i128>,
    #[serde(default)]
    pub max: Option<i128>,
}

impl IrParam {
    pub fn new(name: impl Into<String>, ty: IrType) -> Self {
        Self { name: name.into(), ty, min: None, max: None }
    }
    pub fn bounded(name: impl Into<String>, ty: IrType, min: Option<i128>, max: Option<i128>) -> Self {
        Self { name: name.into(), ty, min, max }
    }
}

/// Typed, effect-annotated module function.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IrFn {
    pub name: String,
    pub public: bool,
    pub params: Vec<IrParam>,
    pub ret: IrType,
    #[serde(with = "effect_mask_serde")]
    pub effects: EffectMask,
    pub body: Vec<IrStmt>,
    pub doc: Option<String>,
    #[serde(default)]
    pub mut_self_state: Option<String>,
}

/// Named state container declaration with optional field defaults and invariant fn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IrState {
    pub name: String,
    pub fields: Vec<IrField>,
    #[serde(default)]
    pub field_defaults: Vec<(String, IrExpr)>,
    #[serde(default)]
    pub invariant_fn: Option<String>,
}

impl IrState {
    pub fn new(name: impl Into<String>, fields: Vec<IrField>) -> Self {
        Self { name: name.into(), fields, field_defaults: Vec::new(), invariant_fn: None }
    }
}

/// Deterministic behavioral law verified across execution tiers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IrLaw {
    pub name: String,
    pub params: Vec<IrParam>,
    pub body: Vec<IrStmt>,
    pub doc: Option<String>,
    #[serde(default = "default_law_cases")]
    pub cases: u32,
}

/// Complete narrow-waist IR module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IrModule {
    pub name: String,
    pub domain: String,
    pub no_std: bool,
    pub consts: Vec<IrConst>,
    pub newtypes: Vec<IrNewtype>,
    pub structs: Vec<IrStruct>,
    pub enums: Vec<IrEnum>,
    pub states: Vec<IrState>,
    pub capabilities: Vec<CapabilityDecl>,
    pub functions: Vec<IrFn>,
    pub laws: Vec<IrLaw>,
}

impl IrModule {
    /// Creates an empty module with `no_std: false`.
    pub fn new(name: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            domain: domain.into(),
            no_std: false,
            consts: Vec::new(),
            newtypes: Vec::new(),
            structs: Vec::new(),
            enums: Vec::new(),
            states: Vec::new(),
            capabilities: Vec::new(),
            functions: Vec::new(),
            laws: Vec::new(),
        }
    }
}

struct WalkCtx<'a> {
    location: String,
    cap_index: &'a BTreeMap<&'a str, &'a CapabilityDecl>,
    enum_variants: &'a BTreeMap<&'a str, BTreeSet<&'a str>>,
    fn_index: &'a BTreeMap<&'a str, usize>,
    caller_idx: Option<usize>,
    direct_cap_effects: &'a mut [EffectMask],
    edges: &'a mut Vec<(usize, usize)>,
    errors: &'a mut Vec<IrError>,
}

/// Validates a complete [`IrModule`] fail-closed, returning all diagnostics found.
pub fn validate_module(module: &IrModule) -> Result<(), Vec<IrError>> {
    let mut errors = Vec::new();

    check_unique_names(module, &mut errors);
    let cap_index = index_capabilities(&module.capabilities, &mut errors);

    let mut enum_variants: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for en in &module.enums {
        let mut variants = BTreeSet::new();
        for v in &en.variants {
            if !variants.insert(v.name.as_str()) {
                errors.push(IrError::new(
                    ERR_NAME_DUP,
                    format!("enum `{}`", en.name),
                    format!("duplicate variant `{}` in enum `{}`", v.name, en.name),
                ));
            }
        }
        enum_variants.insert(en.name.as_str(), variants);
    }

    let mut fn_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, func) in module.functions.iter().enumerate() {
        fn_index.entry(func.name.as_str()).or_insert(idx);
    }

    let fn_count = module.functions.len();
    let mut direct_cap_effects = vec![EffectMask::EMPTY; fn_count];
    let mut edges: Vec<(usize, usize)> = Vec::new();

    for (idx, func) in module.functions.iter().enumerate() {
        let mut ctx = WalkCtx {
            location: format!("fn `{}`", func.name),
            cap_index: &cap_index,
            enum_variants: &enum_variants,
            fn_index: &fn_index,
            caller_idx: Some(idx),
            direct_cap_effects: &mut direct_cap_effects,
            edges: &mut edges,
            errors: &mut errors,
        };
        walk_stmts(&func.body, &mut ctx);
    }

    for law in &module.laws {
        let mut ctx = WalkCtx {
            location: format!("law `{}`", law.name),
            cap_index: &cap_index,
            enum_variants: &enum_variants,
            fn_index: &fn_index,
            caller_idx: None,
            direct_cap_effects: &mut direct_cap_effects,
            edges: &mut edges,
            errors: &mut errors,
        };
        walk_stmts(&law.body, &mut ctx);
    }

    validate_transitive_effects(module, &direct_cap_effects, &edges, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn check_unique_names(module: &IrModule, errors: &mut Vec<IrError>) {
    let mut const_names = BTreeSet::new();
    for c in &module.consts {
        if !const_names.insert(c.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("const `{}`", c.name),
                format!("duplicate const declaration `{}`", c.name),
            ));
        }
    }

    let mut type_names = BTreeSet::new();
    for nt in &module.newtypes {
        if !type_names.insert(nt.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("newtype `{}`", nt.name),
                format!("duplicate type declaration `{}`", nt.name),
            ));
        }
        validate_newtype_bounds(nt, errors);
    }
    for st in &module.structs {
        if !type_names.insert(st.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("struct `{}`", st.name),
                format!("duplicate type declaration `{}`", st.name),
            ));
        }
    }
    for en in &module.enums {
        if !type_names.insert(en.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("enum `{}`", en.name),
                format!("duplicate type declaration `{}`", en.name),
            ));
        }
    }
    for state in &module.states {
        if !type_names.insert(state.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("state `{}`", state.name),
                format!("duplicate type declaration `{}`", state.name),
            ));
        }
    }

    let mut fn_names = BTreeSet::new();
    for func in &module.functions {
        if !fn_names.insert(func.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("fn `{}`", func.name),
                format!("duplicate function declaration `{}`", func.name),
            ));
        }
    }

    let mut law_names = BTreeSet::new();
    for law in &module.laws {
        if !law_names.insert(law.name.as_str()) {
            errors.push(IrError::new(
                ERR_NAME_DUP,
                format!("law `{}`", law.name),
                format!("duplicate law declaration `{}`", law.name),
            ));
        }
    }
}

fn validate_newtype_bounds(nt: &IrNewtype, errors: &mut Vec<IrError>) {
    if nt.min.is_none() && nt.max.is_none() { return; }
    let loc = format!("newtype `{}`", nt.name);
    let (Some(ty_min), Some(ty_max)) = (nt.inner.min_i128(), nt.inner.max_i128()) else {
        errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc, format!("newtype `{}` sets bounds on non-integer type `{}`", nt.name, nt.inner.canonical_tag())));
        return;
    };
    if let Some(min) = nt.min {
        if nt.inner.is_unsigned() && min < 0 {
            errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc.clone(), format!("newtype `{}` has negative min ({min}) on unsigned type `{}`", nt.name, nt.inner.canonical_tag())));
        } else if i128::from(min) < ty_min || i128::from(min) > ty_max {
            errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc.clone(), format!("newtype `{}` min ({min}) out of range for `{}`", nt.name, nt.inner.canonical_tag())));
        }
    }
    if let Some(max) = nt.max {
        if nt.inner.is_unsigned() && max < 0 {
            errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc.clone(), format!("newtype `{}` has negative max ({max}) on unsigned type `{}`", nt.name, nt.inner.canonical_tag())));
        } else if i128::from(max) < ty_min || i128::from(max) > ty_max {
            errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc.clone(), format!("newtype `{}` max ({max}) out of range for `{}`", nt.name, nt.inner.canonical_tag())));
        }
    }
    if let (Some(min), Some(max)) = (nt.min, nt.max) {
        if min > max {
            errors.push(IrError::new(ERR_NEWTYPE_BOUNDS, loc, format!("newtype `{}` has min ({min}) > max ({max})", nt.name)));
        }
    }
}

fn walk_stmts(stmts: &[IrStmt], ctx: &mut WalkCtx<'_>) {
    for stmt in stmts {
        match stmt {
            IrStmt::Let { value, .. }
            | IrStmt::Assign { value, .. }
            | IrStmt::AssignField { value, .. }
            | IrStmt::Expr(value) => walk_expr(value, ctx),
            IrStmt::AssignIndex { index, value, .. } => {
                walk_expr(index, ctx);
                walk_expr(value, ctx);
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                walk_expr(cond, ctx);
                walk_stmts(then_body, ctx);
                walk_stmts(else_body, ctx);
            }
            IrStmt::Match { scrutinee, arms } => {
                walk_expr(scrutinee, ctx);
                validate_match_exhaustiveness(arms, ctx);
                for arm in arms {
                    walk_stmts(&arm.body, ctx);
                }
            }
            IrStmt::ForBounded {
                start,
                end_exclusive,
                max_iters,
                body,
                ..
            } => {
                if *max_iters == 0 {
                    ctx.errors.push(IrError::new(
                        ERR_UNBOUNDED_LOOP,
                        ctx.location.clone(),
                        "for_bounded loop requires max_iters > 0",
                    ));
                } else if *end_exclusive < *start {
                    ctx.errors.push(IrError::new(
                        ERR_UNBOUNDED_LOOP,
                        ctx.location.clone(),
                        format!(
                            "for_bounded loop has end_exclusive ({}) < start ({})",
                            end_exclusive, start
                        ),
                    ));
                } else {
                    let span = end_exclusive.abs_diff(*start);
                    if span > *max_iters {
                        ctx.errors.push(IrError::new(
                            ERR_UNBOUNDED_LOOP,
                            ctx.location.clone(),
                            format!(
                                "for_bounded loop span ({}) exceeds max_iters ({})",
                                span, max_iters
                            ),
                        ));
                    }
                }
                walk_stmts(body, ctx);
            }
            IrStmt::Return(Some(expr)) => walk_expr(expr, ctx),
            IrStmt::Return(None) => {}
        }
    }
}

fn walk_expr(expr: &IrExpr, ctx: &mut WalkCtx<'_>) {
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { expr, .. }
        | IrExpr::Field { base: expr, .. }
        | IrExpr::Try(expr)
        | IrExpr::Cast { expr, .. }
        | IrExpr::ArrayRepeat { value: expr, .. } => walk_expr(expr, ctx),
        IrExpr::OptionLit(inner) => {
            if let Some(e) = inner { walk_expr(e, ctx); }
        }
        IrExpr::MethodCall { receiver, args, .. } => {
            walk_expr(receiver, ctx);
            for arg in args { walk_expr(arg, ctx); }
        }
        IrExpr::Fold { start, end, max_iters, init, body, .. } => {
            if *max_iters == 0 {
                ctx.errors.push(IrError::new(ERR_UNBOUNDED_LOOP, ctx.location.clone(), "fold expression requires max_iters > 0"));
            }
            walk_expr(start, ctx);
            walk_expr(end, ctx);
            walk_expr(init, ctx);
            walk_stmts(body, ctx);
        }
        IrExpr::Block(stmts) => walk_stmts(stmts, ctx),
        IrExpr::Binary { lhs, rhs, .. }
        | IrExpr::Index {
            base: lhs,
            index: rhs,
        } => {
            walk_expr(lhs, ctx);
            walk_expr(rhs, ctx);
        }
        IrExpr::Call { func, args } => {
            if let (Some(caller), Some(&callee)) = (ctx.caller_idx, ctx.fn_index.get(func.as_str()))
            {
                ctx.edges.push((caller, callee));
            }
            for arg in args {
                walk_expr(arg, ctx);
            }
        }
        IrExpr::CapCall { cap, args } => {
            if let Some(mask) =
                validate_cap_call(cap, args.len(), &ctx.location, ctx.cap_index, ctx.errors)
            {
                if let Some(caller) = ctx.caller_idx {
                    ctx.direct_cap_effects[caller] = ctx.direct_cap_effects[caller].union(mask);
                }
            }
            for arg in args {
                walk_expr(arg, ctx);
            }
        }
        IrExpr::StructLit { fields, .. } => {
            for (_, val) in fields {
                walk_expr(val, ctx);
            }
        }
        IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => {
            for arg in args {
                walk_expr(arg, ctx);
            }
        }
        IrExpr::IfExpr {
            cond,
            then_expr,
            else_expr,
        } => {
            walk_expr(cond, ctx);
            walk_expr(then_expr, ctx);
            walk_expr(else_expr, ctx);
        }
    }
}

fn validate_match_exhaustiveness(arms: &[MatchArm], ctx: &mut WalkCtx<'_>) {
    if arms.is_empty() {
        ctx.errors.push(IrError::new(
            ERR_NONEXHAUSTIVE,
            ctx.location.clone(),
            "match statement must have at least one arm",
        ));
        return;
    }
    let has_fallback = arms
        .iter()
        .any(|a| matches!(a.pattern, IrPattern::Wildcard | IrPattern::Binding(_)));
    if has_fallback {
        return;
    }

    let mut covered_enums: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut saw_true = false;
    let mut saw_false = false;
    let mut saw_non_bool_lit = false;

    for arm in arms {
        match &arm.pattern {
            IrPattern::EnumVariant {
                enum_name, variant, ..
            } => {
                covered_enums
                    .entry(enum_name.as_str())
                    .or_default()
                    .insert(variant.as_str());
            }
            IrPattern::Lit(IrLit::Bool(true)) => saw_true = true,
            IrPattern::Lit(IrLit::Bool(false)) => saw_false = true,
            IrPattern::Lit(_) => saw_non_bool_lit = true,
            IrPattern::Wildcard | IrPattern::Binding(_) => {}
        }
    }

    if !covered_enums.is_empty() {
        for (enum_name, covered) in covered_enums {
            let Some(expected) = ctx.enum_variants.get(enum_name) else {
                ctx.errors.push(IrError::new(
                    ERR_NONEXHAUSTIVE,
                    ctx.location.clone(),
                    format!("match references undeclared enum `{}`", enum_name),
                ));
                continue;
            };
            let missing: Vec<&str> = expected.difference(&covered).copied().collect();
            if !missing.is_empty() {
                ctx.errors.push(IrError::new(
                    ERR_NONEXHAUSTIVE,
                    ctx.location.clone(),
                    format!(
                        "non-exhaustive match on enum `{}`: missing variant(s) {}",
                        enum_name,
                        missing.join(", ")
                    ),
                ));
            }
        }
        return;
    }

    if saw_non_bool_lit || !(saw_true && saw_false) {
        ctx.errors.push(IrError::new(
            ERR_NONEXHAUSTIVE,
            ctx.location.clone(),
            "match on literal domain requires wildcard or binding fallback arm",
        ));
    }
}

fn validate_transitive_effects(
    module: &IrModule,
    direct_cap_effects: &[EffectMask],
    edges: &[(usize, usize)],
    errors: &mut Vec<IrError>,
) {
    let n = module.functions.len();
    if n == 0 {
        return;
    }

    let effective: Vec<EffectMask> = if n <= 64 {
        let mut direct = [EffectMask::EMPTY; 64];
        for (i, func) in module.functions.iter().enumerate() {
            direct[i] = direct_cap_effects[i].union(func.effects);
        }
        let mut adj = [[false; 64]; 64];
        for &(caller, callee) in edges {
            if caller < n && callee < n {
                adj[caller][callee] = true;
            }
        }
        let closed = propagate_masks(&direct, &adj);
        closed[..n].to_vec()
    } else {
        let mut masks: Vec<EffectMask> = module
            .functions
            .iter()
            .enumerate()
            .map(|(i, func)| direct_cap_effects[i].union(func.effects))
            .collect();
        propagate_masks_slice(&mut masks, edges);
        masks
    };

    for (i, func) in module.functions.iter().enumerate() {
        check_effect_containment(
            func.effects,
            effective[i],
            &format!("function `{}`", func.name),
            &format!("fn `{}`", func.name),
            errors,
        );
    }
}
