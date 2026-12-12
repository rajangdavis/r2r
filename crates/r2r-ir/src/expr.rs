//! Structured narrow-waist IR expressions, patterns, and statements.

use serde::{Deserialize, Serialize};

use crate::cap::CapabilityId;
use crate::types::{ArithMode, IrType};

/// Literal values representable directly in `r2r-ir`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrLit {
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
}

/// Unary operators with explicit overflow semantics for negation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnaryOp {
    Neg(ArithMode),
    Not,
    BitNot,
}

/// Binary operators with explicit overflow semantics on arithmetic and shifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    Add(ArithMode),
    Sub(ArithMode),
    Mul(ArithMode),
    Div(ArithMode),
    Rem(ArithMode),
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl(ArithMode),
    Shr(ArithMode),
}

/// Typed narrow-waist expression node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrExpr {
    Lit(IrLit),
    Var(String),
    Unary {
        op: UnaryOp,
        expr: Box<IrExpr>,
    },
    Binary {
        op: BinOp,
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
    },
    Call {
        func: String,
        args: Vec<IrExpr>,
    },
    CapCall {
        cap: CapabilityId,
        args: Vec<IrExpr>,
    },
    Field {
        base: Box<IrExpr>,
        field: String,
    },
    Index {
        base: Box<IrExpr>,
        index: Box<IrExpr>,
    },
    StructLit {
        name: String,
        fields: Vec<(String, IrExpr)>,
    },
    EnumLit {
        enum_name: String,
        variant: String,
        args: Vec<IrExpr>,
    },
    ArrayLit(Vec<IrExpr>),
    IfExpr {
        cond: Box<IrExpr>,
        then_expr: Box<IrExpr>,
        else_expr: Box<IrExpr>,
    },
    Try(Box<IrExpr>),
    Cast {
        expr: Box<IrExpr>,
        ty: IrType,
    },
    MethodCall {
        receiver: Box<IrExpr>,
        method: String,
        args: Vec<IrExpr>,
    },
    OptionLit(Option<Box<IrExpr>>),
    ArrayRepeat {
        value: Box<IrExpr>,
        len: usize,
    },
    Fold {
        start: Box<IrExpr>,
        end: Box<IrExpr>,
        inclusive: bool,
        max_iters: u64,
        init: Box<IrExpr>,
        acc_var: String,
        item_var: String,
        body: Vec<IrStmt>,
    },
    Block(Vec<IrStmt>),
}

/// Pattern in a [`MatchArm`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrPattern {
    Wildcard,
    Lit(IrLit),
    Binding(String),
    EnumVariant {
        enum_name: String,
        variant: String,
        bindings: Vec<String>,
    },
}

/// Single branch of an [`IrStmt::Match`] statement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchArm {
    pub pattern: IrPattern,
    pub body: Vec<IrStmt>,
}

/// Structured statement with bounded iteration and exhaustive matching.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrStmt {
    Let {
        name: String,
        mutable: bool,
        ty: Option<IrType>,
        value: IrExpr,
    },
    Assign {
        target: String,
        value: IrExpr,
    },
    AssignField {
        target: String,
        field: String,
        value: IrExpr,
    },
    AssignIndex {
        target: String,
        index: IrExpr,
        value: IrExpr,
    },
    If {
        cond: IrExpr,
        then_body: Vec<IrStmt>,
        else_body: Vec<IrStmt>,
    },
    Match {
        scrutinee: IrExpr,
        arms: Vec<MatchArm>,
    },
    ForBounded {
        var: String,
        start: i64,
        end_exclusive: i64,
        max_iters: u64,
        body: Vec<IrStmt>,
    },
    Return(Option<IrExpr>),
    Expr(IrExpr),
}
