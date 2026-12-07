use super::*;
use crate::ir::{BinOp, CallKind, Expr, ExprKind, UnaryOp};
use crate::reader::RawExpr;

pub(super) fn map_binary_op(name: &str) -> Option<BinOp> {
    match name {
        "+" => Some(BinOp::Add),
        "-" => Some(BinOp::Sub),
        "*" => Some(BinOp::Mul),
        "/" => Some(BinOp::Div),
        "%" => Some(BinOp::Rem),
        "&" => Some(BinOp::BitAnd),
        "|" => Some(BinOp::BitOr),
        "^" => Some(BinOp::BitXor),
        "<<" => Some(BinOp::Shl),
        ">>" => Some(BinOp::Shr),
        "<" => Some(BinOp::Lt),
        "<=" => Some(BinOp::Le),
        ">" => Some(BinOp::Gt),
        ">=" => Some(BinOp::Ge),
        "==" => Some(BinOp::Eq),
        "!=" => Some(BinOp::Ne),
        _ => None,
    }
}

pub(super) fn eval_const_unary(op: UnaryOp, v: ConstVal) -> Option<ConstVal> {
    match (op, v) {
        (UnaryOp::Neg, ConstVal::Float(f)) => Some(ConstVal::Float(-f)),
        (UnaryOp::Neg, ConstVal::Int(i)) => i.checked_neg().map(ConstVal::Int),
        (UnaryOp::Neg, ConstVal::VecFloat(vf)) => {
            Some(ConstVal::VecFloat(vf.into_iter().map(|f| -f).collect()))
        }
        (UnaryOp::Neg, ConstVal::VecInt(vi)) => vi
            .into_iter()
            .map(i64::checked_neg)
            .collect::<Option<Vec<_>>>()
            .map(ConstVal::VecInt),
        (UnaryOp::Not, ConstVal::Bool(b)) => Some(ConstVal::Bool(!b)),
        (UnaryOp::BitNot, ConstVal::Int(i)) => Some(ConstVal::Int(i64::from(!(i as i32)))),
        (UnaryOp::BitNot, ConstVal::Uint(u)) => Some(ConstVal::Uint(u64::from(!(u as u32)))),
        (UnaryOp::BitNot, ConstVal::VecInt(vi)) => Some(ConstVal::VecInt(
            vi.into_iter().map(|i| i64::from(!(i as i32))).collect(),
        )),
        (UnaryOp::BitNot, ConstVal::VecUint(vu)) => Some(ConstVal::VecUint(
            vu.into_iter().map(|u| u64::from(!(u as u32))).collect(),
        )),
        _ => None,
    }
}

pub(super) fn eval_const_scalar_cast(name: &str, v: ConstVal) -> Option<ConstVal> {
    match (name, v) {
        ("float", ConstVal::Float(f)) => Some(ConstVal::Float(f)),
        ("float", ConstVal::Int(i)) => Some(ConstVal::Float(i as f64)),
        ("float", ConstVal::Uint(u)) => Some(ConstVal::Float(u as f64)),
        ("float", ConstVal::Bool(b)) => Some(ConstVal::Float(if b { 1.0 } else { 0.0 })),
        ("int", ConstVal::Float(f)) => Some(ConstVal::Int(f as i64)),
        ("int", ConstVal::Int(i)) => Some(ConstVal::Int(i)),
        ("int", ConstVal::Uint(u)) => Some(ConstVal::Int(i64::from(u as u32 as i32))),
        ("int", ConstVal::Bool(b)) => Some(ConstVal::Int(if b { 1 } else { 0 })),
        ("uint", ConstVal::Float(f)) => Some(ConstVal::Uint(u64::from(f as u32))),
        ("uint", ConstVal::Int(i)) => Some(ConstVal::Uint(u64::from(i as i32 as u32))),
        ("uint", ConstVal::Uint(u)) => Some(ConstVal::Uint(u64::from(u as u32))),
        ("uint", ConstVal::Bool(b)) => Some(ConstVal::Uint(if b { 1 } else { 0 })),
        ("bool", ConstVal::Float(f)) => Some(ConstVal::Bool(f != 0.0)),
        ("bool", ConstVal::Int(i)) => Some(ConstVal::Bool(i != 0)),
        ("bool", ConstVal::Uint(u)) => Some(ConstVal::Bool(u != 0)),
        ("bool", ConstVal::Bool(b)) => Some(ConstVal::Bool(b)),
        _ => None,
    }
}

pub(super) fn eval_const_uvec_ctor(vals: Vec<ConstVal>, dim: usize) -> Option<ConstVal> {
    if vals.len() == 1 {
        match vals[0] {
            ConstVal::Uint(u) => return Some(ConstVal::VecUint(vec![u; dim])),
            ConstVal::Int(i) => {
                return Some(ConstVal::VecUint(vec![u64::from(i as i32 as u32); dim]));
            }
            _ => {}
        }
    }
    let mut flat = Vec::with_capacity(dim);
    for v in vals {
        match v {
            ConstVal::Uint(u) => flat.push(u),
            ConstVal::VecUint(vu) => flat.extend(vu),
            ConstVal::Int(i) => flat.push(u64::from(i as i32 as u32)),
            ConstVal::VecInt(vi) => flat.extend(vi.into_iter().map(|i| u64::from(i as i32 as u32))),
            _ => return None,
        }
    }
    (flat.len() == dim).then_some(ConstVal::VecUint(flat))
}

fn shift_i64(b: i64) -> Option<u32> {
    (0..32).contains(&b).then_some(b as u32)
}

fn shift_u64(b: u64) -> Option<u32> {
    (b < 32).then_some(b as u32)
}

pub(super) fn eval_const_int_bitwise(op: BinOp, a: i64, b: i64) -> Option<i64> {
    let (a32, b32) = (a as i32, b as i32);
    match op {
        BinOp::BitAnd => Some(i64::from(a32 & b32)),
        BinOp::BitOr => Some(i64::from(a32 | b32)),
        BinOp::BitXor => Some(i64::from(a32 ^ b32)),
        BinOp::Shl => shift_i64(b).map(|s| i64::from(a32.wrapping_shl(s))),
        BinOp::Shr => shift_i64(b).map(|s| i64::from(a32.wrapping_shr(s))),
        _ => None,
    }
}

pub(super) fn eval_const_uint_op(op: BinOp, a: u64, b: u64) -> Option<u64> {
    let (a32, b32) = (a as u32, b as u32);
    match op {
        BinOp::Add => a32.checked_add(b32).map(u64::from),
        BinOp::Sub => a32.checked_sub(b32).map(u64::from),
        BinOp::Mul => a32.checked_mul(b32).map(u64::from),
        BinOp::Div => (b32 != 0).then(|| u64::from(a32 / b32)),
        BinOp::Rem => (b32 != 0).then(|| u64::from(a32 % b32)),
        BinOp::BitAnd => Some(u64::from(a32 & b32)),
        BinOp::BitOr => Some(u64::from(a32 | b32)),
        BinOp::BitXor => Some(u64::from(a32 ^ b32)),
        BinOp::Shl => shift_u64(b).map(|s| u64::from(a32.wrapping_shl(s))),
        BinOp::Shr => shift_u64(b).map(|s| u64::from(a32.wrapping_shr(s))),
        _ => None,
    }
}

pub(super) fn eval_const_bitwise_binary(op: BinOp, l: ConstVal, r: ConstVal) -> Option<ConstVal> {
    let is_shift = matches!(op, BinOp::Shl | BinOp::Shr);
    match (l, r) {
        (ConstVal::Uint(a), ConstVal::Uint(b)) => eval_const_uint_op(op, a, b).map(ConstVal::Uint),
        (ConstVal::VecUint(a), ConstVal::VecUint(b)) if a.len() == b.len() => a
            .into_iter().zip(b).map(|(x, y)| eval_const_uint_op(op, x, y))
            .collect::<Option<Vec<_>>>().map(ConstVal::VecUint),
        (ConstVal::VecUint(a), ConstVal::Uint(b)) => a
            .into_iter().map(|x| eval_const_uint_op(op, x, b))
            .collect::<Option<Vec<_>>>().map(ConstVal::VecUint),
        (ConstVal::Uint(a), ConstVal::VecUint(b)) if !is_shift => b
            .into_iter().map(|y| eval_const_uint_op(op, a, y))
            .collect::<Option<Vec<_>>>().map(ConstVal::VecUint),
        (ConstVal::Uint(a), ConstVal::Int(b)) if is_shift => {
            shift_i64(b).and_then(|s| eval_const_uint_op(op, a, u64::from(s))).map(ConstVal::Uint)
        }
        (ConstVal::Int(a), ConstVal::Uint(b)) if is_shift => {
            shift_u64(b).and_then(|s| eval_const_int_bitwise(op, a, i64::from(s))).map(ConstVal::Int)
        }
        (ConstVal::VecUint(a), ConstVal::Int(b)) if is_shift => {
            let s = u64::from(shift_i64(b)?);
            a.into_iter().map(|x| eval_const_uint_op(op, x, s))
                .collect::<Option<Vec<_>>>().map(ConstVal::VecUint)
        }
        (ConstVal::VecUint(a), ConstVal::VecInt(b)) if is_shift && a.len() == b.len() => a
            .into_iter().zip(b)
            .map(|(x, y)| shift_i64(y).and_then(|s| eval_const_uint_op(op, x, u64::from(s))))
            .collect::<Option<Vec<_>>>().map(ConstVal::VecUint),
        (ConstVal::VecInt(a), ConstVal::Uint(b)) if is_shift => {
            let s = i64::from(shift_u64(b)?);
            a.into_iter().map(|x| eval_const_int_bitwise(op, x, s))
                .collect::<Option<Vec<_>>>().map(ConstVal::VecInt)
        }
        (ConstVal::VecInt(a), ConstVal::VecUint(b)) if is_shift && a.len() == b.len() => a
            .into_iter().zip(b)
            .map(|(x, y)| shift_u64(y).and_then(|s| eval_const_int_bitwise(op, x, i64::from(s))))
            .collect::<Option<Vec<_>>>().map(ConstVal::VecInt),
        _ => None,
    }
}

pub(super) fn eval_const_bit_count(v: ConstVal) -> Option<ConstVal> {
    match v {
        ConstVal::Int(i) => Some(ConstVal::Int(i64::from((i as i32).count_ones()))),
        ConstVal::Uint(u) => Some(ConstVal::Int(i64::from((u as u32).count_ones()))),
        ConstVal::VecInt(vi) => Some(ConstVal::VecInt(
            vi.into_iter().map(|i| i64::from((i as i32).count_ones())).collect(),
        )),
        ConstVal::VecUint(vu) => Some(ConstVal::VecInt(
            vu.into_iter().map(|u| i64::from((u as u32).count_ones())).collect(),
        )),
        _ => None,
    }
}

impl<'a> Analyzer<'a> {
    pub(super) fn analyze_bit_not(&self, loc: &RawLoc, operand: Expr) -> Result<Expr, CompileError> {
        self.reject_sksl_bitwise(loc, "bitwise operator `~`")?;
        if !operand.ty.is_int_like() && !operand.ty.is_uint_like() {
            return Err(self.raw.bad(loc, "E-GLSL-TYPE-MISMATCH", format!("unary `~` requires integer scalar or vector, got `{}`", operand.ty)));
        }
        let ty = operand.ty.clone();
        Ok(Expr::new(ty, ExprKind::Unary { op: UnaryOp::BitNot, operand: Box::new(operand) }))
    }

    pub(super) fn check_bitwise_binary(&self, loc: &RawLoc, op: BinOp, left: &Expr, right: &Expr) -> Result<GlslType, CompileError> {
        let (lt, rt, op_s) = (&left.ty, &right.ty, op.as_str());
        self.reject_sksl_bitwise(loc, &format!("bitwise operator `{op_s}`"))?;
        let l_int = lt.is_int_like() || lt.is_uint_like();
        let r_int = rt.is_int_like() || rt.is_uint_like();
        if matches!(op, BinOp::Shl | BinOp::Shr) {
            if !l_int || !r_int {
                return Err(self.raw.bad(loc, "E-GLSL-TYPE-MISMATCH", format!("shift operator `{op_s}` requires integer operands, got `{lt}` and `{rt}`")));
            }
            if (lt.is_scalar() && rt.is_scalar()) || (lt.is_vector() && (rt.is_scalar() || lt.vec_dim() == rt.vec_dim())) {
                return Ok(lt.clone());
            }
            return Err(self.raw.bad(loc, "E-GLSL-TYPE-MISMATCH", format!("incompatible shift operands `{lt}` and `{rt}` for `{op_s}`")));
        }
        if !((lt.is_int_like() && rt.is_int_like()) || (lt.is_uint_like() && rt.is_uint_like())) {
            return Err(self.raw.bad(loc, "E-GLSL-TYPE-MISMATCH", format!("bitwise operator `{op_s}` requires matching-signedness integer operands, got `{lt}` and `{rt}`")));
        }
        if lt == rt || (lt.is_vector() && lt.vec_elem().as_ref() == Some(rt)) {
            return Ok(lt.clone());
        }
        if rt.is_vector() && rt.vec_elem().as_ref() == Some(lt) {
            return Ok(rt.clone());
        }
        Err(self.raw.bad(loc, "E-GLSL-TYPE-MISMATCH", format!("incompatible operands `{lt}` and `{rt}` for `{op_s}`")))
    }

    pub(super) fn analyze_bit_count(&self, loc: &RawLoc, args: &[RawExpr], args_ir: Vec<Expr>) -> Result<Expr, CompileError> {
        self.reject_sksl_bitwise(loc, "builtin `bitCount`")?;
        self.expect_arity(loc, "bitCount", args.len(), 1)?;
        let ret_ty = match &args_ir[0].ty {
            GlslType::Int | GlslType::Uint => GlslType::Int,
            GlslType::IVec2 | GlslType::UVec2 => GlslType::IVec2,
            GlslType::IVec3 | GlslType::UVec3 => GlslType::IVec3,
            GlslType::IVec4 | GlslType::UVec4 => GlslType::IVec4,
            other => return Err(self.raw.bad(args[0].loc(), "E-GLSL-TYPE-MISMATCH", format!("`bitCount` expects integer scalar or vector, got `{other}`"))),
        };
        Ok(Expr::new(ret_ty, ExprKind::Call { name: "bitCount".to_string(), args: args_ir, kind: CallKind::Builtin }))
    }
}
