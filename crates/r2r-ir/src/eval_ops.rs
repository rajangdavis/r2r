//! Runtime values, errors, and exact-semantics scalar/method operations for Tier-0 IR evaluation.

use std::collections::BTreeMap;
use std::fmt;

use crate::expr::{BinOp, IrLit, UnaryOp};
use crate::types::{ArithMode, IrType};

/// Concrete runtime value in the deterministic Tier-0 IR evaluator.
#[derive(Debug, Clone, PartialEq)]
pub enum IrValue {
    Unit,
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    Usize(usize),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Str(String),
    Bytes(Vec<u8>),
    Array(Vec<IrValue>),
    Struct {
        name: String,
        fields: BTreeMap<String, IrValue>,
    },
    Enum {
        enum_name: String,
        variant: String,
        fields: Vec<IrValue>,
    },
    Option(Option<Box<IrValue>>),
    Result(Result<Box<IrValue>, Box<IrValue>>),
}

impl IrValue {
    pub fn from_lit(lit: &IrLit) -> Self {
        match lit {
            IrLit::Unit => Self::Unit,
            IrLit::Bool(b) => Self::Bool(*b),
            IrLit::U8(v) => Self::U8(*v),
            IrLit::U16(v) => Self::U16(*v),
            IrLit::U32(v) => Self::U32(*v),
            IrLit::U64(v) => Self::U64(*v),
            IrLit::Usize(v) => Self::Usize(*v),
            IrLit::I32(v) => Self::I32(*v),
            IrLit::I64(v) => Self::I64(*v),
            IrLit::F32(v) => Self::F32(*v),
            IrLit::F64(v) => Self::F64(*v),
            IrLit::Str(s) => Self::Str(s.clone()),
            IrLit::Bytes(b) => Self::Bytes(b.clone()),
        }
    }

    pub fn as_bool(&self) -> Result<bool, EvalError> {
        match self {
            Self::Bool(b) => Ok(*b),
            other => Err(EvalError::TypeMismatch(format!("expected bool, got {other}"))),
        }
    }

    pub fn as_i128(&self) -> Result<i128, EvalError> {
        match self {
            Self::U8(v) => Ok(i128::from(*v)),
            Self::U16(v) => Ok(i128::from(*v)),
            Self::U32(v) => Ok(i128::from(*v)),
            Self::U64(v) => Ok(i128::from(*v)),
            Self::Usize(v) => Ok(*v as i128),
            Self::I32(v) => Ok(i128::from(*v)),
            Self::I64(v) => Ok(i128::from(*v)),
            other => Err(EvalError::TypeMismatch(format!("expected integer, got {other}"))),
        }
    }

    pub fn from_i128_like(&self, v: i128) -> Result<Self, EvalError> {
        match self {
            Self::U8(_) => u8::try_from(v).map(Self::U8).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::U16(_) => u16::try_from(v).map(Self::U16).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::U32(_) => u32::try_from(v).map(Self::U32).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::U64(_) => u64::try_from(v).map(Self::U64).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::Usize(_) => usize::try_from(v).map(Self::Usize).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::I32(_) => i32::try_from(v).map(Self::I32).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            Self::I64(_) => i64::try_from(v).map(Self::I64).map_err(|_| EvalError::ArithmeticOverflow { op: "range" }),
            other => Err(EvalError::TypeMismatch(format!("expected integer template, got {other}"))),
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool(_) => "bool",
            Self::U8(_) => "u8",
            Self::U16(_) => "u16",
            Self::U32(_) => "u32",
            Self::U64(_) => "u64",
            Self::Usize(_) => "usize",
            Self::I32(_) => "i32",
            Self::I64(_) => "i64",
            Self::F32(_) => "f32",
            Self::F64(_) => "f64",
            Self::Str(_) => "str",
            Self::Bytes(_) => "bytes",
            Self::Array(_) => "array",
            Self::Struct { .. } => "struct",
            Self::Enum { .. } => "enum",
            Self::Option(_) => "option",
            Self::Result(_) => "result",
        }
    }
}

impl fmt::Display for IrValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unit => write!(f, "()"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::U8(v) => write!(f, "{v}u8"),
            Self::U16(v) => write!(f, "{v}u16"),
            Self::U32(v) => write!(f, "{v}u32"),
            Self::U64(v) => write!(f, "{v}u64"),
            Self::Usize(v) => write!(f, "{v}usize"),
            Self::I32(v) => write!(f, "{v}i32"),
            Self::I64(v) => write!(f, "{v}i64"),
            Self::F32(v) => write!(f, "{v}f32"),
            Self::F64(v) => write!(f, "{v}f64"),
            Self::Str(s) => write!(f, "{s:?}"),
            Self::Bytes(b) => write!(f, "{b:?}"),
            Self::Array(items) => {
                write!(f, "[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 { write!(f, ", ")?; }
                    write!(f, "{item}")?;
                }
                write!(f, "]")
            }
            Self::Struct { name, fields } => {
                write!(f, "{name} {{ ")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 { write!(f, ", ")?; }
                    write!(f, "{k}: {v}")?;
                }
                write!(f, " }}")
            }
            Self::Enum { enum_name, variant, fields } => {
                write!(f, "{enum_name}::{variant}")?;
                if !fields.is_empty() {
                    write!(f, "(")?;
                    for (i, v) in fields.iter().enumerate() {
                        if i > 0 { write!(f, ", ")?; }
                        write!(f, "{v}")?;
                    }
                    write!(f, ")")?;
                }
                Ok(())
            }
            Self::Option(None) => write!(f, "None"),
            Self::Option(Some(v)) => write!(f, "Some({v})"),
            Self::Result(Ok(v)) => write!(f, "Ok({v})"),
            Self::Result(Err(e)) => write!(f, "Err({e})"),
        }
    }
}

/// Deterministic failure modes of the Tier-0 IR evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    FuelExhausted { limit: u64 },
    CallDepthExceeded { limit: usize },
    ArithmeticOverflow { op: &'static str },
    DivisionByZero,
    ShiftOverflow,
    IndexOutOfBounds { index: i128, len: usize },
    UnknownFunction(String),
    UnknownVariable(String),
    UnknownField { struct_name: String, field: String },
    TypeMismatch(String),
    NonExhaustiveMatch,
    CapabilityUnsupported(String),
    InvalidOperation(String),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FuelExhausted { limit } => write!(f, "evaluation fuel exhausted (limit={limit})"),
            Self::CallDepthExceeded { limit } => write!(f, "call depth exceeded (limit={limit})"),
            Self::ArithmeticOverflow { op } => write!(f, "checked arithmetic overflow in `{op}`"),
            Self::DivisionByZero => write!(f, "division or remainder by zero"),
            Self::ShiftOverflow => write!(f, "checked shift overflow"),
            Self::IndexOutOfBounds { index, len } => write!(f, "index {index} out of bounds for len {len}"),
            Self::UnknownFunction(n) => write!(f, "unknown function `{n}`"),
            Self::UnknownVariable(n) => write!(f, "unknown variable `{n}`"),
            Self::UnknownField { struct_name, field } => write!(f, "unknown field `{field}` on `{struct_name}`"),
            Self::TypeMismatch(m) => write!(f, "type mismatch: {m}"),
            Self::NonExhaustiveMatch => write!(f, "non-exhaustive match at runtime"),
            Self::CapabilityUnsupported(c) => write!(f, "capability `{c}` unsupported in pure Tier-0 evaluator"),
            Self::InvalidOperation(m) => write!(f, "invalid operation: {m}"),
        }
    }
}

impl std::error::Error for EvalError {}

pub fn eval_unary(op: UnaryOp, val: IrValue) -> Result<IrValue, EvalError> {
    match (op, val) {
        (UnaryOp::Not, IrValue::Bool(b)) => Ok(IrValue::Bool(!b)),
        (UnaryOp::BitNot, IrValue::U8(v)) => Ok(IrValue::U8(!v)),
        (UnaryOp::BitNot, IrValue::U16(v)) => Ok(IrValue::U16(!v)),
        (UnaryOp::BitNot, IrValue::U32(v)) => Ok(IrValue::U32(!v)),
        (UnaryOp::BitNot, IrValue::U64(v)) => Ok(IrValue::U64(!v)),
        (UnaryOp::BitNot, IrValue::Usize(v)) => Ok(IrValue::Usize(!v)),
        (UnaryOp::BitNot, IrValue::I32(v)) => Ok(IrValue::I32(!v)),
        (UnaryOp::BitNot, IrValue::I64(v)) => Ok(IrValue::I64(!v)),
        (UnaryOp::Neg(mode), IrValue::I32(v)) => match mode {
            ArithMode::Checked => v.checked_neg().map(IrValue::I32).ok_or(EvalError::ArithmeticOverflow { op: "neg" }),
            ArithMode::Saturating => Ok(IrValue::I32(v.saturating_neg())),
            ArithMode::Wrapping => Ok(IrValue::I32(v.wrapping_neg())),
        },
        (UnaryOp::Neg(mode), IrValue::I64(v)) => match mode {
            ArithMode::Checked => v.checked_neg().map(IrValue::I64).ok_or(EvalError::ArithmeticOverflow { op: "neg" }),
            ArithMode::Saturating => Ok(IrValue::I64(v.saturating_neg())),
            ArithMode::Wrapping => Ok(IrValue::I64(v.wrapping_neg())),
        },
        (UnaryOp::Neg(_), IrValue::F32(v)) => Ok(IrValue::F32(-v)),
        (UnaryOp::Neg(_), IrValue::F64(v)) => Ok(IrValue::F64(-v)),
        (op, other) => Err(EvalError::TypeMismatch(format!("cannot apply {op:?} to {other}"))),
    }
}

macro_rules! eval_int_bin {
    ($op:expr, $a:expr, $b:expr, $ctor:path) => {{
        let (a, b) = ($a, $b);
        match $op {
            BinOp::Add(ArithMode::Checked) => a.checked_add(b).map($ctor).ok_or(EvalError::ArithmeticOverflow { op: "add" }),
            BinOp::Add(ArithMode::Saturating) => Ok($ctor(a.saturating_add(b))),
            BinOp::Add(ArithMode::Wrapping) => Ok($ctor(a.wrapping_add(b))),
            BinOp::Sub(ArithMode::Checked) => a.checked_sub(b).map($ctor).ok_or(EvalError::ArithmeticOverflow { op: "sub" }),
            BinOp::Sub(ArithMode::Saturating) => Ok($ctor(a.saturating_sub(b))),
            BinOp::Sub(ArithMode::Wrapping) => Ok($ctor(a.wrapping_sub(b))),
            BinOp::Mul(ArithMode::Checked) => a.checked_mul(b).map($ctor).ok_or(EvalError::ArithmeticOverflow { op: "mul" }),
            BinOp::Mul(ArithMode::Saturating) => Ok($ctor(a.saturating_mul(b))),
            BinOp::Mul(ArithMode::Wrapping) => Ok($ctor(a.wrapping_mul(b))),
            BinOp::Div(_) if b == 0 => Err(EvalError::DivisionByZero),
            BinOp::Div(ArithMode::Checked) => a.checked_div(b).map($ctor).ok_or(EvalError::ArithmeticOverflow { op: "div" }),
            BinOp::Div(ArithMode::Saturating) => Ok($ctor(a.saturating_div(b))),
            BinOp::Div(ArithMode::Wrapping) => Ok($ctor(a.wrapping_div(b))),
            BinOp::Rem(_) if b == 0 => Err(EvalError::DivisionByZero),
            BinOp::Rem(ArithMode::Checked | ArithMode::Saturating) => a.checked_rem(b).map($ctor).ok_or(EvalError::ArithmeticOverflow { op: "rem" }),
            BinOp::Rem(ArithMode::Wrapping) => Ok($ctor(a.wrapping_rem(b))),
            BinOp::BitAnd => Ok($ctor(a & b)),
            BinOp::BitOr => Ok($ctor(a | b)),
            BinOp::BitXor => Ok($ctor(a ^ b)),
            BinOp::Eq => Ok(IrValue::Bool(a == b)),
            BinOp::Ne => Ok(IrValue::Bool(a != b)),
            BinOp::Lt => Ok(IrValue::Bool(a < b)),
            BinOp::Le => Ok(IrValue::Bool(a <= b)),
            BinOp::Gt => Ok(IrValue::Bool(a > b)),
            BinOp::Ge => Ok(IrValue::Bool(a >= b)),
            other => Err(EvalError::TypeMismatch(format!("unsupported integer op {other:?}"))),
        }
    }};
}

macro_rules! eval_int_shift {
    ($op:expr, $a:expr, $rhs_i128:expr, $ctor:path) => {{
        let a = $a;
        match $op {
            BinOp::Shl(ArithMode::Checked) => u32::try_from($rhs_i128).ok().and_then(|s| a.checked_shl(s)).map($ctor).ok_or(EvalError::ShiftOverflow),
            BinOp::Shl(ArithMode::Saturating | ArithMode::Wrapping) => Ok($ctor(a.wrapping_shl($rhs_i128 as u32))),
            BinOp::Shr(ArithMode::Checked) => u32::try_from($rhs_i128).ok().and_then(|s| a.checked_shr(s)).map($ctor).ok_or(EvalError::ShiftOverflow),
            BinOp::Shr(ArithMode::Saturating | ArithMode::Wrapping) => Ok($ctor(a.wrapping_shr($rhs_i128 as u32))),
            _ => unreachable!(),
        }
    }};
}

pub fn eval_binary(op: BinOp, lhs: IrValue, rhs: IrValue) -> Result<IrValue, EvalError> {
    if matches!(op, BinOp::Shl(_) | BinOp::Shr(_)) {
        let r = rhs.as_i128()?;
        return match lhs {
            IrValue::U8(a) => eval_int_shift!(op, a, r, IrValue::U8),
            IrValue::U16(a) => eval_int_shift!(op, a, r, IrValue::U16),
            IrValue::U32(a) => eval_int_shift!(op, a, r, IrValue::U32),
            IrValue::U64(a) => eval_int_shift!(op, a, r, IrValue::U64),
            IrValue::Usize(a) => eval_int_shift!(op, a, r, IrValue::Usize),
            IrValue::I32(a) => eval_int_shift!(op, a, r, IrValue::I32),
            IrValue::I64(a) => eval_int_shift!(op, a, r, IrValue::I64),
            other => Err(EvalError::TypeMismatch(format!("cannot shift {other}"))),
        };
    }
    match (lhs, rhs) {
        (IrValue::U8(a), IrValue::U8(b)) => eval_int_bin!(op, a, b, IrValue::U8),
        (IrValue::U16(a), IrValue::U16(b)) => eval_int_bin!(op, a, b, IrValue::U16),
        (IrValue::U32(a), IrValue::U32(b)) => eval_int_bin!(op, a, b, IrValue::U32),
        (IrValue::U64(a), IrValue::U64(b)) => eval_int_bin!(op, a, b, IrValue::U64),
        (IrValue::Usize(a), IrValue::Usize(b)) => eval_int_bin!(op, a, b, IrValue::Usize),
        (IrValue::I32(a), IrValue::I32(b)) => eval_int_bin!(op, a, b, IrValue::I32),
        (IrValue::I64(a), IrValue::I64(b)) => eval_int_bin!(op, a, b, IrValue::I64),
        (IrValue::F32(a), IrValue::F32(b)) => eval_float_bin(op, f64::from(a), f64::from(b), true),
        (IrValue::F64(a), IrValue::F64(b)) => eval_float_bin(op, a, b, false),
        (IrValue::Bool(a), IrValue::Bool(b)) => match op {
            BinOp::And => Ok(IrValue::Bool(a && b)),
            BinOp::Or => Ok(IrValue::Bool(a || b)),
            BinOp::Eq => Ok(IrValue::Bool(a == b)),
            BinOp::Ne => Ok(IrValue::Bool(a != b)),
            BinOp::BitAnd => Ok(IrValue::Bool(a & b)),
            BinOp::BitOr => Ok(IrValue::Bool(a | b)),
            BinOp::BitXor => Ok(IrValue::Bool(a ^ b)),
            _ => Err(EvalError::TypeMismatch(format!("unsupported bool op {op:?}"))),
        },
        (IrValue::Str(a), IrValue::Str(b)) => match op {
            BinOp::Eq => Ok(IrValue::Bool(a == b)),
            BinOp::Ne => Ok(IrValue::Bool(a != b)),
            BinOp::Lt => Ok(IrValue::Bool(a < b)),
            BinOp::Le => Ok(IrValue::Bool(a <= b)),
            BinOp::Gt => Ok(IrValue::Bool(a > b)),
            BinOp::Ge => Ok(IrValue::Bool(a >= b)),
            _ => Err(EvalError::TypeMismatch(format!("unsupported str op {op:?}"))),
        },
        (l, r) if matches!(op, BinOp::Eq | BinOp::Ne) => {
            if l.type_name() != r.type_name() {
                return Err(EvalError::TypeMismatch(format!("cannot compare {} and {}", l.type_name(), r.type_name())));
            }
            Ok(IrValue::Bool(if matches!(op, BinOp::Eq) { l == r } else { l != r }))
        }
        (l, r) => Err(EvalError::TypeMismatch(format!("cannot apply {op:?} to {} and {}", l.type_name(), r.type_name()))),
    }
}

fn eval_float_bin(op: BinOp, a: f64, b: f64, is_f32: bool) -> Result<IrValue, EvalError> {
    let wrap = |v: f64| if is_f32 { IrValue::F32(v as f32) } else { IrValue::F64(v) };
    let (a32, b32) = (a as f32, b as f32);
    match op {
        BinOp::Add(_) => Ok(if is_f32 { IrValue::F32(a32 + b32) } else { wrap(a + b) }),
        BinOp::Sub(_) => Ok(if is_f32 { IrValue::F32(a32 - b32) } else { wrap(a - b) }),
        BinOp::Mul(_) => Ok(if is_f32 { IrValue::F32(a32 * b32) } else { wrap(a * b) }),
        BinOp::Div(_) => Ok(if is_f32 { IrValue::F32(a32 / b32) } else { wrap(a / b) }),
        BinOp::Rem(_) => Ok(if is_f32 { IrValue::F32(a32 % b32) } else { wrap(a % b) }),
        BinOp::Eq => Ok(IrValue::Bool(if is_f32 { a32 == b32 } else { a == b })),
        BinOp::Ne => Ok(IrValue::Bool(if is_f32 { a32 != b32 } else { a != b })),
        BinOp::Lt => Ok(IrValue::Bool(if is_f32 { a32 < b32 } else { a < b })),
        BinOp::Le => Ok(IrValue::Bool(if is_f32 { a32 <= b32 } else { a <= b })),
        BinOp::Gt => Ok(IrValue::Bool(if is_f32 { a32 > b32 } else { a > b })),
        BinOp::Ge => Ok(IrValue::Bool(if is_f32 { a32 >= b32 } else { a >= b })),
        _ => Err(EvalError::TypeMismatch(format!("unsupported float op {op:?}"))),
    }
}

pub fn eval_cast(val: IrValue, target: &IrType) -> Result<IrValue, EvalError> {
    macro_rules! cast_num {
        ($x:expr, $t:expr) => {
            match $t {
                IrType::U8 => Ok(IrValue::U8($x as u8)),
                IrType::U16 => Ok(IrValue::U16($x as u16)),
                IrType::U32 => Ok(IrValue::U32($x as u32)),
                IrType::U64 => Ok(IrValue::U64($x as u64)),
                IrType::Usize => Ok(IrValue::Usize($x as usize)),
                IrType::I32 => Ok(IrValue::I32($x as i32)),
                IrType::I64 => Ok(IrValue::I64($x as i64)),
                IrType::F32 => Ok(IrValue::F32($x as f32)),
                IrType::F64 => Ok(IrValue::F64($x as f64)),
                other => Err(EvalError::TypeMismatch(format!("cannot cast to {}", other.canonical_tag()))),
            }
        };
    }
    match val {
        IrValue::Bool(b) => match target {
            IrType::Bool => Ok(IrValue::Bool(b)),
            _ => cast_num!(u8::from(b), target),
        },
        IrValue::U8(v) => cast_num!(v, target),
        IrValue::U16(v) => cast_num!(v, target),
        IrValue::U32(v) => cast_num!(v, target),
        IrValue::U64(v) => cast_num!(v, target),
        IrValue::Usize(v) => cast_num!(v, target),
        IrValue::I32(v) => cast_num!(v, target),
        IrValue::I64(v) => cast_num!(v, target),
        IrValue::F32(v) => cast_num!(v, target),
        IrValue::F64(v) => cast_num!(v, target),
        other => Err(EvalError::TypeMismatch(format!("cannot cast {other} to {}", target.canonical_tag()))),
    }
}

macro_rules! int_method {
    ($v:expr, $method:expr, $args:expr, $ctor:path, $pat:path, $signed:expr) => {{
        let v = $v;
        let expect1 = || -> Result<_, EvalError> {
            match $args {
                [$pat(b)] => Ok(*b),
                _ => Err(EvalError::TypeMismatch(format!("method `{}` expects 1 matching arg", $method))),
            }
        };
        let expect2 = || -> Result<_, EvalError> {
            match $args {
                [$pat(lo), $pat(hi)] => Ok((*lo, *hi)),
                _ => Err(EvalError::TypeMismatch(format!("method `{}` expects 2 matching args", $method))),
            }
        };
        let opt = |o: Option<_>| IrValue::Option(o.map(|x| Box::new($ctor(x))));
        match $method {
            "checked_add" => Some(expect1().map(|b| opt(v.checked_add(b)))),
            "checked_sub" => Some(expect1().map(|b| opt(v.checked_sub(b)))),
            "checked_mul" => Some(expect1().map(|b| opt(v.checked_mul(b)))),
            "checked_div" => Some(expect1().map(|b| opt(v.checked_div(b)))),
            "checked_rem" => Some(expect1().map(|b| opt(v.checked_rem(b)))),
            "saturating_add" => Some(expect1().map(|b| $ctor(v.saturating_add(b)))),
            "saturating_sub" => Some(expect1().map(|b| $ctor(v.saturating_sub(b)))),
            "saturating_mul" => Some(expect1().map(|b| $ctor(v.saturating_mul(b)))),
            "wrapping_add" => Some(expect1().map(|b| $ctor(v.wrapping_add(b)))),
            "wrapping_sub" => Some(expect1().map(|b| $ctor(v.wrapping_sub(b)))),
            "wrapping_mul" => Some(expect1().map(|b| $ctor(v.wrapping_mul(b)))),
            "min" => Some(expect1().map(|b| $ctor(v.min(b)))),
            "max" => Some(expect1().map(|b| $ctor(v.max(b)))),
            "clamp" => Some(expect2().and_then(|(lo, hi)| {
                if lo > hi { Err(EvalError::InvalidOperation("clamp requires min <= max".into())) }
                else { Ok($ctor(v.clamp(lo, hi))) }
            })),
            "count_ones" if $args.is_empty() => Some(Ok(IrValue::U32(v.count_ones()))),
            "leading_zeros" if $args.is_empty() => Some(Ok(IrValue::U32(v.leading_zeros()))),
            "trailing_zeros" if $args.is_empty() => Some(Ok(IrValue::U32(v.trailing_zeros()))),
            _ => None,
        }
    }};
}

macro_rules! float_method {
    ($v:expr, $method:expr, $args:expr, $ctor:path, $pat:path) => {{
        let v = $v;
        match $method {
            "abs" if $args.is_empty() => Some(Ok($ctor(v.abs()))),
            "sqrt" if $args.is_empty() => Some(Ok($ctor(v.sqrt()))),
            "sin" if $args.is_empty() => Some(Ok($ctor(v.sin()))),
            "cos" if $args.is_empty() => Some(Ok($ctor(v.cos()))),
            "tan" if $args.is_empty() => Some(Ok($ctor(v.tan()))),
            "floor" if $args.is_empty() => Some(Ok($ctor(v.floor()))),
            "ceil" if $args.is_empty() => Some(Ok($ctor(v.ceil()))),
            "round" if $args.is_empty() => Some(Ok($ctor(v.round()))),
            "trunc" if $args.is_empty() => Some(Ok($ctor(v.trunc()))),
            "ln" if $args.is_empty() => Some(Ok($ctor(v.ln()))),
            "exp" if $args.is_empty() => Some(Ok($ctor(v.exp()))),
            "is_finite" if $args.is_empty() => Some(Ok(IrValue::Bool(v.is_finite()))),
            "is_nan" if $args.is_empty() => Some(Ok(IrValue::Bool(v.is_nan()))),
            "powf" => Some(match $args { [$pat(p)] => Ok($ctor(v.powf(*p))), _ => Err(EvalError::TypeMismatch("powf arg".into())) }),
            "powi" => Some(match $args { [IrValue::I32(p)] => Ok($ctor(v.powi(*p))), _ => Err(EvalError::TypeMismatch("powi expects i32".into())) }),
            "min" => Some(match $args { [$pat(b)] => Ok($ctor(v.min(*b))), _ => Err(EvalError::TypeMismatch("min arg".into())) }),
            "max" => Some(match $args { [$pat(b)] => Ok($ctor(v.max(*b))), _ => Err(EvalError::TypeMismatch("max arg".into())) }),
            "clamp" => Some(match $args {
                [$pat(lo), $pat(hi)] if lo <= hi => Ok($ctor(v.clamp(*lo, *hi))),
                [$pat(_), $pat(_)] => Err(EvalError::InvalidOperation("clamp requires min <= max".into())),
                _ => Err(EvalError::TypeMismatch("clamp args".into())),
            }),
            _ => None,
        }
    }};
}

/// Evaluates built-in methods on scalars, Option, Result, floats, arrays, bytes, and strings.
pub fn eval_builtin_method(receiver: &IrValue, method: &str, args: &[IrValue]) -> Option<Result<IrValue, EvalError>> {
    match receiver {
        IrValue::U8(v) => int_method!(*v, method, args, IrValue::U8, IrValue::U8, false),
        IrValue::U16(v) => int_method!(*v, method, args, IrValue::U16, IrValue::U16, false),
        IrValue::U32(v) => int_method!(*v, method, args, IrValue::U32, IrValue::U32, false),
        IrValue::U64(v) => int_method!(*v, method, args, IrValue::U64, IrValue::U64, false),
        IrValue::Usize(v) => int_method!(*v, method, args, IrValue::Usize, IrValue::Usize, false),
        IrValue::I32(v) => {
            if method == "abs" && args.is_empty() {
                return Some(v.checked_abs().map(IrValue::I32).ok_or(EvalError::ArithmeticOverflow { op: "abs" }));
            }
            int_method!(*v, method, args, IrValue::I32, IrValue::I32, true)
        }
        IrValue::I64(v) => {
            if method == "abs" && args.is_empty() {
                return Some(v.checked_abs().map(IrValue::I64).ok_or(EvalError::ArithmeticOverflow { op: "abs" }));
            }
            int_method!(*v, method, args, IrValue::I64, IrValue::I64, true)
        }
        IrValue::F32(v) => float_method!(*v, method, args, IrValue::F32, IrValue::F32),
        IrValue::F64(v) => float_method!(*v, method, args, IrValue::F64, IrValue::F64),
        IrValue::Option(opt) => match method {
            "is_some" if args.is_empty() => Some(Ok(IrValue::Bool(opt.is_some()))),
            "is_none" if args.is_empty() => Some(Ok(IrValue::Bool(opt.is_none()))),
            "unwrap_or" if args.len() == 1 => Some(Ok(opt.as_deref().cloned().unwrap_or_else(|| args[0].clone()))),
            "unwrap" if args.is_empty() => Some(opt.as_deref().cloned().ok_or_else(|| EvalError::InvalidOperation("called unwrap() on None".into()))),
            _ => None,
        },
        IrValue::Result(res) => match method {
            "is_ok" if args.is_empty() => Some(Ok(IrValue::Bool(res.is_ok()))),
            "is_err" if args.is_empty() => Some(Ok(IrValue::Bool(res.is_err()))),
            "unwrap_or" if args.len() == 1 => Some(Ok(match res { Ok(v) => (**v).clone(), Err(_) => args[0].clone() })),
            "unwrap" if args.is_empty() => Some(match res { Ok(v) => Ok((**v).clone()), Err(e) => Err(EvalError::InvalidOperation(format!("called unwrap() on Err({e})"))) }),
            _ => None,
        },
        IrValue::Array(items) => match method {
            "len" if args.is_empty() => Some(Ok(IrValue::Usize(items.len()))),
            "is_empty" if args.is_empty() => Some(Ok(IrValue::Bool(items.is_empty()))),
            _ => None,
        },
        IrValue::Bytes(bytes) => match method {
            "len" if args.is_empty() => Some(Ok(IrValue::Usize(bytes.len()))),
            "is_empty" if args.is_empty() => Some(Ok(IrValue::Bool(bytes.is_empty()))),
            _ => None,
        },
        IrValue::Str(s) => match method {
            "len" if args.is_empty() => Some(Ok(IrValue::Usize(s.len()))),
            "is_empty" if args.is_empty() => Some(Ok(IrValue::Bool(s.is_empty()))),
            _ => None,
        },
        _ => None,
    }
}
