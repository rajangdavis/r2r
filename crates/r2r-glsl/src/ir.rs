use crate::types::{GlslType, Precision, Target};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Static default value attached to a `uniform` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UniformValue {
    Float(f64),
    Int(i64),
    Uint(u64),
    Bool(bool),
    Array(Vec<UniformValue>),
}

/// Static numeric range attached to a `uniform` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UniformRange {
    Float { lo: f64, hi: f64, exclude_end: bool },
    Int { lo: i64, hi: i64, exclude_end: bool },
    Uint { lo: u64, hi: u64, exclude_end: bool },
}

impl UniformRange {
    pub fn covers_value(&self, val: &UniformValue) -> bool {
        match val {
            UniformValue::Array(items) => items.iter().all(|v| self.covers_value(v)),
            UniformValue::Float(v) => match *self {
                UniformRange::Float {
                    lo,
                    hi,
                    exclude_end,
                } => *v >= lo && if exclude_end { *v < hi } else { *v <= hi },
                _ => false,
            },
            UniformValue::Int(v) => match *self {
                UniformRange::Int {
                    lo,
                    hi,
                    exclude_end,
                } => *v >= lo && if exclude_end { *v < hi } else { *v <= hi },
                _ => false,
            },
            UniformValue::Uint(v) => match *self {
                UniformRange::Uint {
                    lo,
                    hi,
                    exclude_end,
                } => *v >= lo && if exclude_end { *v < hi } else { *v <= hi },
                _ => false,
            },
            UniformValue::Bool(_) => false,
        }
    }

    pub fn format_bounds(&self) -> (String, String) {
        match *self {
            UniformRange::Float { lo, hi, .. } => (lo.to_string(), hi.to_string()),
            UniformRange::Int { lo, hi, .. } => (lo.to_string(), hi.to_string()),
            UniformRange::Uint { lo, hi, .. } => (lo.to_string(), hi.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UniformSpec {
    pub name: String,
    pub ty: GlslType,
    pub default: Option<UniformValue>,
    pub range: Option<UniformRange>,
    pub label: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaryingSpec {
    pub name: String,
    pub ty: GlslType,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub ty: GlslType,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructSpec {
    pub name: String,
    pub fields: Vec<FieldSpec>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub ty: GlslType,
    pub inout: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstSpec {
    pub name: String,
    pub ty: GlslType,
    pub expr: Expr,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FnSpec {
    pub name: String,
    pub params: Vec<ParamSpec>,
    pub return_type: GlslType,
    pub body: Vec<Stmt>,
    pub line: usize,
}

/// Access mode for a compute storage buffer (`SSBO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageAccess {
    Read,
    ReadWrite,
}

impl StorageAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            StorageAccess::Read => "read",
            StorageAccess::ReadWrite => "read_write",
        }
    }
}

/// Storage buffer (`SSBO`) declaration for a compute shader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpec {
    pub name: String,
    pub ty: GlslType,
    pub access: StorageAccess,
    pub group: u32,
    pub binding: u32,
    pub line: usize,
}

/// Workgroup-shared variable (`var<workgroup>` / `threadgroup`) declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkgroupSpec {
    pub name: String,
    pub ty: GlslType,
    pub line: usize,
}

/// Compute shader stage specification (`@compute @workgroup_size(x, y, z)`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComputeSpec {
    pub workgroup_size: [u32; 3],
    pub body: Vec<Stmt>,
    pub line: usize,
}

/// Fully type-checked, safety-linted shader IR consumed by GLSL, WGSL, MSL, and manifest emitters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShaderIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub is_fragment: bool,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub precision: Precision,
    pub targets: Vec<Target>,
    pub uniforms: Vec<UniformSpec>,
    pub storages: Vec<StorageSpec>,
    pub workgroups: Vec<WorkgroupSpec>,
    pub consts: Vec<ConstSpec>,
    pub varyings: Vec<VaryingSpec>,
    pub structs: Vec<StructSpec>,
    pub fns: Vec<FnSpec>,
    pub vertex_body: Option<Vec<Stmt>>,
    pub vertex_line: usize,
    pub fragment_body: Option<Vec<Stmt>>,
    pub fragment_line: usize,
    pub compute: Option<ComputeSpec>,
    pub default_vertex: bool,
    pub uses_safe_pow: bool,
    pub uses_safe_atan: bool,
}

impl ShaderIr {
    pub fn struct_map(&self) -> BTreeMap<String, StructSpec> {
        self.structs
            .iter()
            .map(|s| (s.name.clone(), s.clone()))
            .collect()
    }

    pub fn is_compute(&self) -> bool {
        self.compute.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    RemAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
}

impl AssignOp {
    pub fn as_str(self) -> &'static str {
        match self {
            AssignOp::Assign => "=",
            AssignOp::AddAssign => "+=",
            AssignOp::SubAssign => "-=",
            AssignOp::MulAssign => "*=",
            AssignOp::DivAssign => "/=",
            AssignOp::RemAssign => "%=",
            AssignOp::BitAndAssign => "&=",
            AssignOp::BitOrAssign => "|=",
            AssignOp::BitXorAssign => "^=",
            AssignOp::ShlAssign => "<<=",
            AssignOp::ShrAssign => ">>=",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

impl UnaryOp {
    pub fn as_str(self) -> &'static str {
        match self {
            UnaryOp::Neg => "-",
            UnaryOp::Not => "!",
            UnaryOp::BitNot => "~",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

impl BinOp {
    pub const UNARY_PREC: u8 = 11;

    pub fn as_str(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Rem => "%",
            BinOp::BitAnd => "&",
            BinOp::BitOr => "|",
            BinOp::BitXor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::And => "&&",
            BinOp::Or => "||",
        }
    }

    pub fn is_bitwise(self) -> bool {
        matches!(
            self,
            BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor | BinOp::Shl | BinOp::Shr
        )
    }

    pub fn precedence(self) -> u8 {
        match self {
            BinOp::Or => 1,
            BinOp::And => 2,
            BinOp::BitOr => 3,
            BinOp::BitXor => 4,
            BinOp::BitAnd => 5,
            BinOp::Eq | BinOp::Ne => 6,
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 7,
            BinOp::Shl | BinOp::Shr => 8,
            BinOp::Add | BinOp::Sub => 9,
            BinOp::Mul | BinOp::Div | BinOp::Rem => 10,
        }
    }

    pub fn from_compound_str(op: &str) -> Option<(BinOp, AssignOp)> {
        match op {
            "+" => Some((BinOp::Add, AssignOp::AddAssign)),
            "-" => Some((BinOp::Sub, AssignOp::SubAssign)),
            "*" => Some((BinOp::Mul, AssignOp::MulAssign)),
            "/" => Some((BinOp::Div, AssignOp::DivAssign)),
            "%" => Some((BinOp::Rem, AssignOp::RemAssign)),
            "&" => Some((BinOp::BitAnd, AssignOp::BitAndAssign)),
            "|" => Some((BinOp::BitOr, AssignOp::BitOrAssign)),
            "^" => Some((BinOp::BitXor, AssignOp::BitXorAssign)),
            "<<" => Some((BinOp::Shl, AssignOp::ShlAssign)),
            ">>" => Some((BinOp::Shr, AssignOp::ShrAssign)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Stmt {
    VarDecl {
        name: String,
        ty: GlslType,
        init: Expr,
    },
    Assign {
        target: Expr,
        op: AssignOp,
        value: Expr,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
    For {
        var: String,
        start_int: i64,
        stop_int: i64,
        inclusive: bool,
        step: i64,
        body: Vec<Stmt>,
    },
    Return {
        expr: Option<Expr>,
    },
    ExprStmt {
        expr: Expr,
    },
    Break,
    Continue,
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VarKind {
    Local,
    Param,
    InoutParam,
    Uniform,
    Varying,
    Const,
    Builtin,
    Storage,
    Workgroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallKind {
    Builtin,
    UserFn,
    Ctor,
    StructCtor,
    SafePow,
    SafeAtan,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LiteralVal {
    Float(f64),
    Int(i64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expr {
    pub ty: GlslType,
    pub kind: ExprKind,
}

impl Expr {
    pub fn new(ty: GlslType, kind: ExprKind) -> Self {
        Self { ty, kind }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ExprKind {
    Literal(LiteralVal),
    Var {
        name: String,
        kind: VarKind,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        kind: CallKind,
    },
    Swizzle {
        receiver: Box<Expr>,
        components: String,
    },
    FieldAccess {
        receiver: Box<Expr>,
        field: String,
    },
    Index {
        receiver: Box<Expr>,
        index: Box<Expr>,
    },
    ArrayLiteral {
        elements: Vec<Expr>,
    },
}
