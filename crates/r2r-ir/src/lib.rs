#![forbid(unsafe_code)]

//! Typed, effect-annotated, deterministic narrow-waist core IR and shared
//! Tier-1 Rust emitter for `r2r`.

pub mod cap;
pub mod emit_rust;
pub mod eval;
pub mod eval_gen;
pub mod eval_ops;
pub mod expr;
pub mod hash;
pub mod module;
pub mod opt;
pub mod perf;
pub mod sim;
pub mod sim_web;
pub mod types;

pub use cap::{
    check_effect_containment, format_effect_mask, index_capabilities, validate_cap_call,
    CapabilityDecl, CapabilityId, EffectMask, IrError, ERR_CAP_DUP, ERR_CAP_SHAPE,
    ERR_CAP_UNKNOWN, ERR_EFFECT_ESCAPE, ERR_NAME_DUP, ERR_NEWTYPE_BOUNDS, ERR_NONEXHAUSTIVE,
    ERR_UNBOUNDED_LOOP,
};
pub use emit_rust::{emit_rust_module, EmitOptions};
pub use eval::{
    eval_fn, eval_state_invariants, eval_state_new, eval_state_step, EvalConfig,
};
pub use eval_gen::{
    eval_module_laws, eval_module_states, eval_single_law, gen_value, LawFailure, LawResult,
    ModuleLawReport, SplitMix64,
    StateCheckResult, DEFAULT_LAW_SEED,
};
pub use eval_ops::{EvalError, IrValue};
pub use expr::{BinOp, IrExpr, IrLit, IrPattern, IrStmt, MatchArm, UnaryOp};
pub use hash::{canonical_encode, canonical_r2r1_frame, ir_digest, law_digest, IrDigest};
pub use module::{validate_module, IrConst, IrFn, IrLaw, IrModule, IrParam, IrState};
pub use opt::{optimize_and_analyze, optimize_module, OptStats};
pub use perf::{
    analyze_ir_perf, IrNoticeSeverity, IrPerfNotice, LARGE_FN_NODE_THRESHOLD, NOTICE_CONST_FOLD,
    NOTICE_DEAD_CODE, NOTICE_LARGE_FN, NOTICE_REDUNDANT_ALLOC, NOTICE_UNBOUNDED_LOOP,
    NOTICE_UNUSED_CAP,
};
pub use sim::{
    eval_fn_with_host, eval_state_step_with_host, run_module_sim, CapHost, FaultKind,
    FaultProfile, ReplayEvent, ReplayTrace, SimClock, SimConfig, SimFailure, SimHost, SimReport,
    SimRng, SimStore,
};
pub use sim_web::{
    html_escape, run_mcp_tool, run_web_request, SimHtmlDoc, SimMcpResult, SimPrincipal, SimRequest,
    SimResponse, SimWebContext, CAP_HTML_ASSET_PATH, CAP_HTML_CONCAT, CAP_HTML_CSRF_TOKEN,
    CAP_HTML_ESCAPE, CAP_HTML_RENDER, CAP_HTML_TRANSLATE, CAP_HTTP_AUTH_AUTHENTICATED,
    CAP_HTTP_AUTH_HAS_ROLE, CAP_HTTP_AUTH_HAS_SCOPE_BIT, CAP_HTTP_AUTH_IN_PACK, CAP_HTTP_BODY,
    CAP_HTTP_FILE_TEXT, CAP_HTTP_HEADER, CAP_HTTP_METHOD, CAP_HTTP_PARAM, CAP_HTTP_PATH,
    CAP_HTTP_QUERY, CAP_HTTP_REDIRECT, CAP_HTTP_RESPOND, CAP_MCP_ERROR, CAP_MCP_RESPOND,
};
pub use types::{
    ArithMode, IrEnum, IrField, IrNewtype, IrStruct, IrType, IrVariant, VariantPayload,
};
