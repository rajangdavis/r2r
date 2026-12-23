//! Inert lowering from validated `r2r-zero-dsl` specifications to `r2r_ir::IrModule`.
//!
//! Runs the existing `r2r-zero-dsl` parser and semantic analyzer unchanged, then lowers
//! all constants, enums, states (with defaults and invariants), steps, pure functions,
//! and laws into a validated `r2r_ir::IrModule` suitable for deterministic Tier-0 evaluation.

use std::collections::{BTreeMap, BTreeSet};

use r2r_core::prism_util::{block_children, ParsedFile};
use r2r_core::{CompileError, Diagnostic, Span};
use r2r_ir::{
    validate_module, ArithMode, BinOp, EffectMask, IrConst, IrEnum, IrExpr, IrField, IrFn, IrLaw,
    IrLit, IrModule, IrParam, IrState, IrStmt, IrStruct, IrType, IrVariant, UnaryOp, VariantPayload,
};

use crate::body::{parse_f64_node, parse_i128_node};
use crate::ir::{
    to_pascal_case, to_screaming_snake_case, ZeroBitflags, ZeroConst, ZeroCoreIr, ZeroEnum,
    ZeroParam, ZeroState, ZeroType, ZeroValue,
};
use crate::lower_ir_expr::ExprLowerer;

const STATE_INV_PARAM: &str = "__state";

/// Parse, validate, and lower a Zero-Core (`.rbst`) specification into a validated `IrModule`.
pub fn lower_to_ir(path: &str, source: &str) -> Result<IrModule, CompileError> {
    let zero_ir = crate::compile(path, source)?;
    lower_ir_from_parts(&zero_ir, path, source)
}

/// Lower an already-compiled `ZeroCoreIr` together with its original source into a validated `IrModule`.
pub fn lower_ir_from_parts(
    zero_ir: &ZeroCoreIr,
    path: &str,
    source: &str,
) -> Result<IrModule, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let blocks = collect_prism_blocks(&parsed, path)?;

    let total_inv: usize = zero_ir.states.iter().map(|s| s.invariants.len()).sum();
    if blocks.inv_blocks.len() != total_inv
        || blocks.step_blocks.len() != zero_ir.steps.len()
        || blocks.fn_blocks.len() != zero_ir.fns.len()
        || blocks.law_blocks.len() != zero_ir.laws.len()
    {
        return Err(ir_lower_err(path, zero_ir.span, "source declaration count does not match ZeroCoreIr"));
    }

    let mut module = IrModule::new(zero_ir.name.clone(), "core");
    module.no_std = true;

    for c in &zero_ir.consts {
        if let Some(ir_const) = zero_const_to_ir(c) {
            module.consts.push(ir_const);
        }
    }
    for en in &zero_ir.enums {
        module.enums.push(IrEnum {
            name: en.name.clone(),
            variants: en
                .variants
                .iter()
                .map(|v| IrVariant { name: to_pascal_case(v), payload: VariantPayload::Unit })
                .collect(),
        });
    }
    for bf in &zero_ir.bitflags {
        module.structs.push(IrStruct {
            name: bf.name.clone(),
            repr_c: false,
            fields: vec![IrField { name: "bits".to_string(), ty: IrType::U64 }],
        });
        module.consts.push(IrConst { name: format!("{}__EMPTY", bf.name), ty: IrType::U64, value: IrLit::U64(0) });
        module.consts.push(IrConst { name: format!("{}__ALL", bf.name), ty: IrType::U64, value: IrLit::U64(bitflags_all_mask(bf)) });
        for fl in &bf.flags {
            module.consts.push(IrConst {
                name: format!("{}__{}", bf.name, to_screaming_snake_case(&fl.name)),
                ty: IrType::U64,
                value: IrLit::U64(1u64 << fl.bit),
            });
        }
    }

    let inv_map: BTreeMap<(usize, usize), ruby_prism::BlockNode<'_>> =
        blocks.inv_blocks.into_iter().map(|(s, i, b)| ((s, i), b)).collect();

    for (st_idx, st) in zero_ir.states.iter().enumerate() {
        let inv_fn_name = format!("{}__check_invariants", st.name);
        let fields = st
            .fields
            .iter()
            .map(|f| IrField { name: f.name.clone(), ty: zero_type_to_ir(&f.ty) })
            .collect();
        let field_defaults = st
            .fields
            .iter()
            .map(|f| {
                let expr = match &f.default {
                    Some(v) => zero_value_to_ir_expr(v, &f.ty, &zero_ir.bitflags),
                    None => default_expr_for_type(&f.ty, &zero_ir.enums, &zero_ir.bitflags),
                };
                (f.name.clone(), expr)
            })
            .collect();
        module.states.push(IrState {
            name: st.name.clone(),
            fields,
            field_defaults,
            invariant_fn: Some(inv_fn_name.clone()),
        });
        module.functions.push(build_invariant_fn(
            zero_ir, st_idx, st, &inv_fn_name, &inv_map, &parsed, path, source,
        )?);
    }

    for (step_idx, step) in zero_ir.steps.iter().enumerate() {
        let state_param = if step.state_param_name.is_empty() { "state" } else { &step.state_param_name };
        let (mut params, mut var_types, mut declared) = build_param_env(&step.params);
        let state_ty = IrType::Named(step.state.clone());
        params.insert(0, IrParam::new(state_param, state_ty.clone()));
        var_types.insert(state_param.to_string(), state_ty);
        declared.insert(state_param.to_string());
        let ret_opt = step.returns.as_ref().map(zero_type_to_ir);
        let mut lowerer = ExprLowerer::new(
            path, source, &parsed.index, zero_ir, None, ret_opt.clone(), var_types, declared,
        );
        let body = lowerer.lower_block_stmts(&blocks.step_blocks[step_idx], ret_opt.as_ref())?;
        module.functions.push(IrFn {
            name: format!("{}__{}", step.state, step.name),
            public: true,
            params,
            ret: ret_opt.unwrap_or(IrType::Unit),
            effects: EffectMask::EMPTY,
            body,
            doc: None,
            mut_self_state: Some(step.state.clone()),
        });
    }

    for (fn_idx, func) in zero_ir.fns.iter().enumerate() {
        let (params, var_types, declared) = build_param_env(&func.params);
        let ret_opt = func.returns.as_ref().map(zero_type_to_ir);
        let mut lowerer = ExprLowerer::new(
            path, source, &parsed.index, zero_ir, None, ret_opt.clone(), var_types, declared,
        );
        let body = lowerer.lower_block_stmts(&blocks.fn_blocks[fn_idx], ret_opt.as_ref())?;
        module.functions.push(IrFn {
            name: func.name.clone(),
            public: true,
            params,
            ret: ret_opt.unwrap_or(IrType::Unit),
            effects: EffectMask::EMPTY,
            body,
            doc: None,
            mut_self_state: None,
        });
    }

    for (law_idx, law) in zero_ir.laws.iter().enumerate() {
        let mut params = Vec::with_capacity(law.forall.len());
        let mut var_types = BTreeMap::new();
        let mut declared = BTreeSet::new();
        for f in &law.forall {
            let ty = zero_type_to_ir(&f.ty);
            params.push(IrParam::bounded(&f.name, ty.clone(), f.min, f.max));
            var_types.insert(f.name.clone(), ty);
            declared.insert(f.name.clone());
        }
        let mut lowerer = ExprLowerer::new(
            path, source, &parsed.index, zero_ir, None, Some(IrType::Bool), var_types, declared,
        );
        let body = lowerer.lower_block_stmts(&blocks.law_blocks[law_idx], Some(&IrType::Bool))?;
        module.laws.push(IrLaw { name: law.name.clone(), params, body, doc: None, cases: law.cases });
    }

    if let Err(errs) = validate_module(&module) {
        let detail = errs
            .iter()
            .map(|e| format!("{}: {} ({})", e.code, e.message, e.location))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ir_lower_err(path, zero_ir.span, format!("lowered IrModule failed validation: {detail}")));
    }

    Ok(module)
}

fn build_param_env(zero_params: &[ZeroParam]) -> (Vec<IrParam>, BTreeMap<String, IrType>, BTreeSet<String>) {
    let mut params = Vec::with_capacity(zero_params.len());
    let mut var_types = BTreeMap::new();
    let mut declared = BTreeSet::new();
    for p in zero_params {
        let ty = zero_type_to_ir(&p.ty);
        params.push(IrParam::bounded(&p.name, ty.clone(), p.min, p.max));
        var_types.insert(p.name.clone(), ty);
        declared.insert(p.name.clone());
    }
    (params, var_types, declared)
}

#[allow(clippy::too_many_arguments)]
fn build_invariant_fn(
    zero_ir: &ZeroCoreIr,
    st_idx: usize,
    st: &ZeroState,
    inv_fn_name: &str,
    inv_map: &BTreeMap<(usize, usize), ruby_prism::BlockNode<'_>>,
    parsed: &ParsedFile<'_>,
    path: &str,
    source: &str,
) -> Result<IrFn, CompileError> {
    let mut conds: Vec<IrExpr> = Vec::new();
    let state_ty = IrType::Named(st.name.clone());

    for f in &st.fields {
        let field_ty = zero_type_to_ir(&f.ty);
        if let Some(lo) = f.min.filter(|&lo| f.ty.min_i128().map_or(true, |tlo| lo > tlo)) {
            if let Some(lit) = int_lit_for_type(lo, &field_ty) {
                conds.push(field_cmp(BinOp::Ge, &f.name, lit));
            }
        }
        if let Some(hi) = f.max.filter(|&hi| f.ty.max_i128().map_or(true, |thi| hi < thi)) {
            if let Some(lit) = int_lit_for_type(hi, &field_ty) {
                conds.push(field_cmp(BinOp::Le, &f.name, lit));
            }
        }
    }

    for (inv_idx, inv) in st.invariants.iter().enumerate() {
        let blk = inv_map.get(&(st_idx, inv_idx)).ok_or_else(|| {
            ir_lower_err(path, inv.span, format!("missing Prism block for invariant `{}`", inv.name))
        })?;
        let param_alias = if inv.param_name.is_empty() { "self".to_string() } else { inv.param_name.clone() };
        let var_types = BTreeMap::from([(STATE_INV_PARAM.to_string(), state_ty.clone())]);
        let declared = BTreeSet::from([STATE_INV_PARAM.to_string()]);
        let mut lowerer = ExprLowerer::new(
            path, source, &parsed.index, zero_ir,
            Some((param_alias, STATE_INV_PARAM.to_string())),
            Some(IrType::Bool), var_types, declared,
        );
        let stmts = lowerer.lower_block_stmts(blk, Some(&IrType::Bool))?;
        conds.push(stmts_into_expr(stmts));
    }

    let combined = conds
        .into_iter()
        .reduce(|acc, next| bin_expr(BinOp::And, acc, next))
        .unwrap_or(IrExpr::Lit(IrLit::Bool(true)));

    Ok(IrFn {
        name: inv_fn_name.to_string(),
        public: true,
        params: vec![IrParam::new(STATE_INV_PARAM, state_ty)],
        ret: IrType::Bool,
        effects: EffectMask::EMPTY,
        body: vec![IrStmt::Expr(combined)],
        doc: None,
        mut_self_state: None,
    })
}

fn field_cmp(op: BinOp, field: &str, lit: IrLit) -> IrExpr {
    bin_expr(
        op,
        IrExpr::Field { base: Box::new(IrExpr::Var(STATE_INV_PARAM.to_string())), field: field.to_string() },
        IrExpr::Lit(lit),
    )
}

fn zero_const_to_ir(c: &ZeroConst) -> Option<IrConst> {
    let ir_ty = zero_type_to_ir(&c.ty);
    let lit = match (&c.ty, &c.value) {
        (ZeroType::Bool, ZeroValue::Bool(b)) => IrLit::Bool(*b),
        (_, ZeroValue::Int(n)) => int_lit_for_type(*n, &ir_ty)?,
        (ZeroType::F32, ZeroValue::FloatBits(bits)) => IrLit::F32(f64::from_bits(*bits) as f32),
        (ZeroType::F64, ZeroValue::FloatBits(bits)) => IrLit::F64(f64::from_bits(*bits)),
        (ZeroType::Bytes(_) | ZeroType::SecretBytes(_), ZeroValue::ZeroBytes(n)) => IrLit::Bytes(vec![0u8; *n]),
        (ZeroType::Bytes(_) | ZeroType::SecretBytes(_), ZeroValue::Array(items)) => {
            let bytes = items.iter().map(|it| match it {
                ZeroValue::Int(v) => u8::try_from(*v).ok(),
                _ => None,
            }).collect::<Option<Vec<u8>>>()?;
            IrLit::Bytes(bytes)
        }
        _ => return None,
    };
    Some(IrConst { name: c.name.clone(), ty: ir_ty, value: lit })
}

struct CollectedBlocks<'a> {
    inv_blocks: Vec<(usize, usize, ruby_prism::BlockNode<'a>)>,
    step_blocks: Vec<ruby_prism::BlockNode<'a>>,
    fn_blocks: Vec<ruby_prism::BlockNode<'a>>,
    law_blocks: Vec<ruby_prism::BlockNode<'a>>,
}

fn collect_prism_blocks<'a>(parsed: &'a ParsedFile<'a>, path: &str) -> Result<CollectedBlocks<'a>, CompileError> {
    let top = parsed.top_level_calls()?;
    let root = top.first().ok_or_else(|| {
        ir_lower_err(path, Span { line: 1, col: 1, end_line: 1, end_col: 1 }, "missing root `core` block")
    })?;
    let root_blk = root.block.as_ref().ok_or_else(|| ir_lower_err(path, parsed.span(&root.loc), "missing `core` block"))?;
    let mut out = CollectedBlocks { inv_blocks: Vec::new(), step_blocks: Vec::new(), fn_blocks: Vec::new(), law_blocks: Vec::new() };
    let mut state_idx = 0usize;
    for child in block_children(root_blk, &parsed.index, &parsed.path, parsed.source)? {
        let Some(blk) = child.block.as_ref() else { continue };
        match child.name.as_str() {
            "state" => {
                let mut inv_idx = 0usize;
                for sc in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
                    if sc.name == "invariant" {
                        if let Some(iblk) = sc.block {
                            out.inv_blocks.push((state_idx, inv_idx, iblk));
                            inv_idx += 1;
                        }
                    }
                }
                state_idx += 1;
            }
            "step" | "fn" | "law" => {
                for sc in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
                    if sc.name == "body" {
                        if let Some(bblk) = sc.block {
                            match child.name.as_str() {
                                "step" => out.step_blocks.push(bblk),
                                "fn" => out.fn_blocks.push(bblk),
                                _ => out.law_blocks.push(bblk),
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(crate) fn bin_expr(op: BinOp, lhs: IrExpr, rhs: IrExpr) -> IrExpr {
    IrExpr::Binary { op, lhs: Box::new(lhs), rhs: Box::new(rhs) }
}
pub(crate) fn un_expr(op: UnaryOp, expr: IrExpr) -> IrExpr {
    IrExpr::Unary { op, expr: Box::new(expr) }
}
pub(crate) fn mcall_expr(receiver: IrExpr, method: impl Into<String>, args: Vec<IrExpr>) -> IrExpr {
    IrExpr::MethodCall { receiver: Box::new(receiver), method: method.into(), args }
}

pub(crate) fn zero_type_to_ir(ty: &ZeroType) -> IrType {
    match ty {
        ZeroType::Bool => IrType::Bool,
        ZeroType::U8 => IrType::U8,
        ZeroType::U16 => IrType::U16,
        ZeroType::U32 => IrType::U32,
        ZeroType::U64 => IrType::U64,
        ZeroType::I32 => IrType::I32,
        ZeroType::I64 => IrType::I64,
        ZeroType::Usize => IrType::Usize,
        ZeroType::F32 => IrType::F32,
        ZeroType::F64 => IrType::F64,
        ZeroType::Bytes(n) | ZeroType::SecretBytes(n) => IrType::FixedArray(Box::new(IrType::U8), *n),
        ZeroType::Array(elem, n) => IrType::FixedArray(Box::new(zero_type_to_ir(elem)), *n),
        ZeroType::Named(name) => IrType::Named(name.clone()),
    }
}

pub(crate) fn int_lit_for_type(val: i128, ty: &IrType) -> Option<IrLit> {
    match ty {
        IrType::U8 => u8::try_from(val).ok().map(IrLit::U8),
        IrType::U16 => u16::try_from(val).ok().map(IrLit::U16),
        IrType::U32 => u32::try_from(val).ok().map(IrLit::U32),
        IrType::U64 => u64::try_from(val).ok().map(IrLit::U64),
        IrType::Usize => usize::try_from(val).ok().map(IrLit::Usize),
        IrType::I32 => i32::try_from(val).ok().map(IrLit::I32),
        IrType::I64 => i64::try_from(val).ok().map(IrLit::I64),
        _ => None,
    }
}

pub(crate) fn bitflags_all_mask(bf: &ZeroBitflags) -> u64 {
    bf.flags.iter().fold(0u64, |acc, f| acc | (1u64 << f.bit))
}

pub(crate) fn bitflags_flag_mask(bf: &ZeroBitflags, raw: &str) -> Option<u64> {
    let upper = to_screaming_snake_case(raw);
    match upper.as_str() {
        "EMPTY" => Some(0),
        "ALL" => Some(bitflags_all_mask(bf)),
        _ => bf.flags.iter().find(|f| to_screaming_snake_case(&f.name) == upper).map(|f| 1u64 << f.bit),
    }
}

pub(crate) fn bitflags_lit(name: &str, bits: IrExpr) -> IrExpr {
    IrExpr::StructLit { name: name.to_string(), fields: vec![("bits".to_string(), bits)] }
}

fn bf_bits(expr: IrExpr) -> IrExpr {
    IrExpr::Field { base: Box::new(expr), field: "bits".to_string() }
}

pub(crate) fn lower_bitflags_method(
    bf_name: &str, recv: IrExpr, method: &str, arg: Option<IrExpr>,
) -> Option<(IrExpr, Option<IrType>)> {
    let ty = Some(IrType::Named(bf_name.to_string()));
    match (method, arg) {
        ("bits", None) => Some((bf_bits(recv), Some(IrType::U64))),
        ("union", Some(rhs)) => Some((bitflags_lit(bf_name, bin_expr(BinOp::BitOr, bf_bits(recv), bf_bits(rhs))), ty)),
        ("intersect", Some(rhs)) => Some((bitflags_lit(bf_name, bin_expr(BinOp::BitAnd, bf_bits(recv), bf_bits(rhs))), ty)),
        ("contains", Some(rhs)) => {
            let rbits = bf_bits(rhs);
            Some((bin_expr(BinOp::Eq, bin_expr(BinOp::BitAnd, bf_bits(recv), rbits.clone()), rbits), Some(IrType::Bool)))
        }
        ("intersects", Some(rhs)) => Some((bin_expr(BinOp::Ne, bin_expr(BinOp::BitAnd, bf_bits(recv), bf_bits(rhs)), IrExpr::Lit(IrLit::U64(0))), Some(IrType::Bool))),
        _ => None,
    }
}

pub(crate) fn default_expr_for_type(ty: &ZeroType, enums: &[ZeroEnum], bitflags: &[ZeroBitflags]) -> IrExpr {
    match ty {
        ZeroType::Bool => IrExpr::Lit(IrLit::Bool(false)),
        ZeroType::U8 => IrExpr::Lit(IrLit::U8(0)),
        ZeroType::U16 => IrExpr::Lit(IrLit::U16(0)),
        ZeroType::U32 => IrExpr::Lit(IrLit::U32(0)),
        ZeroType::U64 => IrExpr::Lit(IrLit::U64(0)),
        ZeroType::I32 => IrExpr::Lit(IrLit::I32(0)),
        ZeroType::I64 => IrExpr::Lit(IrLit::I64(0)),
        ZeroType::Usize => IrExpr::Lit(IrLit::Usize(0)),
        ZeroType::F32 => IrExpr::Lit(IrLit::F32(0.0)),
        ZeroType::F64 => IrExpr::Lit(IrLit::F64(0.0)),
        ZeroType::Bytes(n) | ZeroType::SecretBytes(n) => IrExpr::ArrayRepeat { value: Box::new(IrExpr::Lit(IrLit::U8(0))), len: *n },
        ZeroType::Array(elem, n) => IrExpr::ArrayRepeat { value: Box::new(default_expr_for_type(elem, enums, bitflags)), len: *n },
        ZeroType::Named(name) => {
            if let Some(first) = enums.iter().find(|e| e.name == *name).and_then(|e| e.variants.first()) {
                return IrExpr::EnumLit { enum_name: name.clone(), variant: to_pascal_case(first), args: Vec::new() };
            }
            if bitflags.iter().any(|b| b.name == *name) {
                return bitflags_lit(name, IrExpr::Lit(IrLit::U64(0)));
            }
            IrExpr::Call { func: format!("{name}::new"), args: Vec::new() }
        }
    }
}

pub(crate) fn zero_value_to_ir_expr(val: &ZeroValue, ty: &ZeroType, bitflags: &[ZeroBitflags]) -> IrExpr {
    let ir_ty = zero_type_to_ir(ty);
    match val {
        ZeroValue::Bool(b) => IrExpr::Lit(IrLit::Bool(*b)),
        ZeroValue::Int(n) => int_lit_for_type(*n, &ir_ty)
            .map(IrExpr::Lit)
            .unwrap_or_else(|| IrExpr::Lit(IrLit::I64(*n as i64))),
        ZeroValue::FloatBits(bits) => match ty {
            ZeroType::F32 => IrExpr::Lit(IrLit::F32(f64::from_bits(*bits) as f32)),
            _ => IrExpr::Lit(IrLit::F64(f64::from_bits(*bits))),
        },
        ZeroValue::ZeroBytes(n) => IrExpr::ArrayRepeat { value: Box::new(IrExpr::Lit(IrLit::U8(0))), len: *n },
        ZeroValue::Array(items) => {
            let elem_ty = match ty {
                ZeroType::Array(et, _) => et.as_ref(),
                ZeroType::Bytes(_) | ZeroType::SecretBytes(_) => &ZeroType::U8,
                _ => ty,
            };
            IrExpr::ArrayLit(items.iter().map(|it| zero_value_to_ir_expr(it, elem_ty, bitflags)).collect())
        }
        ZeroValue::EnumVariant { enum_name, variant } => {
            if let Some(bf) = bitflags.iter().find(|b| b.name == *enum_name) {
                let mask = bitflags_flag_mask(bf, variant).unwrap_or(0);
                return bitflags_lit(enum_name, IrExpr::Lit(IrLit::U64(mask)));
            }
            IrExpr::EnumLit { enum_name: enum_name.clone(), variant: to_pascal_case(variant), args: Vec::new() }
        }
    }
}

pub(crate) fn stmts_into_expr(mut stmts: Vec<IrStmt>) -> IrExpr {
    if stmts.len() == 1 && matches!(stmts.first(), Some(IrStmt::Expr(_))) {
        if let Some(IrStmt::Expr(e)) = stmts.pop() { return e; }
    }
    IrExpr::Block(stmts)
}

pub(crate) fn index_elem_type(ty: &IrType) -> Option<IrType> {
    match ty { IrType::FixedArray(inner, _) => Some(inner.as_ref().clone()), IrType::Bytes => Some(IrType::U8), _ => None }
}

pub(crate) fn cast_target_type(name: &str) -> Option<IrType> {
    match name {
        "to_u8" | "as_u8" => Some(IrType::U8), "to_u16" | "as_u16" => Some(IrType::U16),
        "to_u32" | "as_u32" => Some(IrType::U32), "to_u64" | "as_u64" => Some(IrType::U64),
        "to_i32" | "as_i32" => Some(IrType::I32), "to_i64" | "as_i64" => Some(IrType::I64),
        "to_usize" | "as_usize" => Some(IrType::Usize),
        "to_f32" | "as_f32" => Some(IrType::F32), "to_f64" | "as_f64" => Some(IrType::F64),
        _ => None,
    }
}

pub(crate) fn map_bin_op(name: &str) -> Option<BinOp> {
    match name {
        "+" => Some(BinOp::Add(ArithMode::Checked)), "-" => Some(BinOp::Sub(ArithMode::Checked)),
        "*" => Some(BinOp::Mul(ArithMode::Checked)), "/" => Some(BinOp::Div(ArithMode::Checked)),
        "%" => Some(BinOp::Rem(ArithMode::Checked)), "==" => Some(BinOp::Eq), "!=" => Some(BinOp::Ne),
        "<" => Some(BinOp::Lt), "<=" => Some(BinOp::Le), ">" => Some(BinOp::Gt), ">=" => Some(BinOp::Ge),
        "&" => Some(BinOp::BitAnd), "|" => Some(BinOp::BitOr), "^" => Some(BinOp::BitXor),
        "<<" => Some(BinOp::Shl(ArithMode::Checked)), ">>" => Some(BinOp::Shr(ArithMode::Checked)),
        _ => None,
    }
}

pub(crate) fn map_mode_arith_method(name: &str) -> Option<BinOp> {
    match name {
        "saturating_add" => Some(BinOp::Add(ArithMode::Saturating)), "saturating_sub" => Some(BinOp::Sub(ArithMode::Saturating)),
        "saturating_mul" => Some(BinOp::Mul(ArithMode::Saturating)), "saturating_div" => Some(BinOp::Div(ArithMode::Saturating)),
        "wrapping_add" => Some(BinOp::Add(ArithMode::Wrapping)), "wrapping_sub" => Some(BinOp::Sub(ArithMode::Wrapping)),
        "wrapping_mul" => Some(BinOp::Mul(ArithMode::Wrapping)),
        _ => None,
    }
}

pub(crate) fn is_statement_only(node: &ruby_prism::Node<'_>) -> bool {
    if node.as_local_variable_write_node().is_some()
        || node.as_local_variable_operator_write_node().is_some()
        || node.as_return_node().is_some()
    {
        return true;
    }
    if let Some(if_n) = node.as_if_node() { return if_n.subsequent().is_none(); }
    if let Some(un_n) = node.as_unless_node() { return un_n.else_clause().is_none(); }
    if let Some(call) = node.as_call_node() {
        let name = String::from_utf8_lossy(call.name().as_slice());
        return name == "[]=" || (name.ends_with('=') && !matches!(name.as_ref(), "==" | "!=" | "<=" | ">="));
    }
    false
}

pub(crate) fn is_untyped_literal(node: &ruby_prism::Node<'_>) -> bool {
    parse_i128_node(node).is_some() || parse_f64_node(node).is_some()
}

pub(crate) fn unwrap_range_node<'a>(node: &ruby_prism::Node<'a>) -> Option<ruby_prism::RangeNode<'a>> {
    if let Some(r) = node.as_range_node() { return Some(r); }
    if let Some(parens) = node.as_parentheses_node() {
        let items: Vec<_> = parens.body()?.as_statements_node()?.body().iter().collect();
        if items.len() == 1 { return unwrap_range_node(&items[0]); }
    }
    None
}

fn ir_lower_err(path: &str, span: Span, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, span, "E-IR-LOWER", msg))
}
