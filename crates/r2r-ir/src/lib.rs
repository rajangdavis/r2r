#![forbid(unsafe_code)]

//! Typed, effect-annotated, deterministic narrow-waist core IR and shared
//! Tier-1 Rust emitter for `r2r`.

pub mod cap;
pub mod emit_rust;
pub mod expr;
pub mod hash;
pub mod module;
pub mod opt;
pub mod types;

pub use cap::{
    check_effect_containment, format_effect_mask, index_capabilities, validate_cap_call,
    CapabilityDecl, CapabilityId, EffectMask, IrError, ERR_CAP_DUP, ERR_CAP_SHAPE,
    ERR_CAP_UNKNOWN, ERR_EFFECT_ESCAPE, ERR_NAME_DUP, ERR_NEWTYPE_BOUNDS, ERR_NONEXHAUSTIVE,
    ERR_UNBOUNDED_LOOP,
};
pub use emit_rust::{emit_rust_module, EmitOptions};
pub use expr::{BinOp, IrExpr, IrLit, IrPattern, IrStmt, MatchArm, UnaryOp};
pub use hash::{canonical_encode, canonical_r2r1_frame, ir_digest, IrDigest};
pub use module::{validate_module, IrConst, IrFn, IrLaw, IrModule, IrParam, IrState};
pub use opt::{optimize_module, OptStats};
pub use types::{
    ArithMode, IrEnum, IrField, IrNewtype, IrStruct, IrType, IrVariant, VariantPayload,
};
