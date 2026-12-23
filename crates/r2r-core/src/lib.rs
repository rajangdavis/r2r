pub mod anneal_emit;
pub mod anneal_v2;
pub mod bindings;
pub mod bindings_decls;
pub mod bindings_parse;
pub mod bindings_ty;
pub mod body;
pub mod connected;
pub mod diagnostic;
pub mod domain;
pub mod duration;
pub mod effects;
pub mod embed;
pub mod emit_rust;
pub mod emit_util;
pub mod fips;
pub mod fmt;
pub mod fragments;
pub mod fs_util;
pub mod gbnf;
pub mod invariants;
pub mod kani_emit;
pub mod laws_domain;
pub mod manifest;
pub mod packs;
pub mod pqc;
pub mod prism_dsl;
pub mod prism_util;
pub mod profile;
pub mod provenance;
pub mod receipt_html;
pub mod reflect;
pub mod regex_translate;
pub mod runtime_check;
pub mod sandbox;
pub mod schema_diff;
pub mod suggest;
pub mod type_def_reader;
pub mod type_defs;
pub mod types;

pub use anneal_emit::{
    emit_request_json, emit_scalar_proof_lean, emit_scalar_spec_lean,
    parse_and_audit_receipt_v3, preflight_bundle, skip_live_anneal_requested,
    verify_bundle_with_cargo_anneal, AnnealBundle, AnnealProfile, AnnealRunResult,
    AnnealRunStatus, ReceiptAudit, ReceiptV3,
};
pub use anneal_v2::{
    audit_receipt_v3_for_profile, emit_v2_proof_lean, emit_v2_spec_lean,
    estimate_mir_branch_budget, preflight_v2_lean, preflight_v2_rust, MAX_LEAN_REC_BRANCHES,
};
pub use body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, ExternSig, HelperSig, KwParam, LoweredBody};
pub use diagnostic::{CompileError, Diagnostic, Fix, LineIndex, Related, Severity, Span};
pub use domain::{
    BodyExtCtx, BodyExtension, CompiledUnit, Domain, DomainRegistry, ExtCall, NoopExtension,
};
pub use duration::{
    parse_duration_node, parse_duration_secs, DurationError, DurationLiteral, DurationUnit,
    DURATION_TYPE, DURATION_UNIT_METHODS,
};
pub use fmt::{check_formatted, format_rbst};
pub use effects::{
    crypto_capability_symbols, infer_transitive_effects, mask_to_effects, normalize_effects,
    summarize_unit_effects, EffectPolicyPass,
};
pub use fips::{
    audit_cargo_lock_runtime, run_fips_self_test, sha256_hex, CargoLockGraph, FipsCryptoAudit,
    FipsMode, FipsSelfTestReport,
};
pub use r2r_laws;
pub use r2r_laws::{AnnealLedger, KaniLedger, LawsWitness, PccLedger, Tier0Ledger};
pub use r2r_zero;
pub use fs_util::{prune_stale_emitted_files, read_manifest_artifact_paths, write_emitted_bytes, write_emitted_files, WriteReport};
pub use gbnf::{emit_core_gbnf, emit_reflection_gbnf, validate_gbnf_syntax};
pub use embed::{
    emit_embedded_file_consts, embedded_file_const, load_embedded_file_with_fallback, load_embedded_files, parse_embed_file_call,
    EmbeddedFileSpec, MAX_EMBEDDED_FILE_BYTES,
};
pub use invariants::{
    parse_rust_policy_value, CompilePolicy, FipsStrictPass, InvariantPass, InvariantSuite,
    PqcStrictPass, RustEscapePolicy,
};
pub use laws_domain::LawsDomain;
pub use kani_emit::{
    emit_kani_from_reflection, emit_kani_harnesses, is_kani_eligible, KaniProofSpec,
};
pub use manifest::BuildManifest;
pub use packs::{
    format_violations, infer_pack_from_path, topological_order, validate_pack_accesses,
    validate_pack_graph, PackAccess, PackManifest, PackRefKind, PackSymbol, PackViolation,
};
pub use pqc::{
    audit_cargo_lock_pqc_runtime, run_pqc_self_test, sha384_hex, PqcCryptoAudit, PqcMode,
    PqcSelfTestReport,
};
pub use profile::{PhaseRecord, ProfileReport, Profiler};
pub use provenance::{check_stale_eval, CausalProvenance, IrNoticeSeverity, IrPerfNotice};
pub use reflect::{Effect, ReflectionTable, ResourceBudget};
pub use regex_translate::{RegexError, RegexFlags};
pub use sandbox::{generate_sandbox, generate_sandbox_for_manifest, SandboxArtifacts};
pub use schema_diff::{check_evolution, ChangeSeverity, EvolutionChange, EvolutionReport};
pub use type_def_reader::{
    parse_effects_value, parse_newtype_call, parse_resource_budget_call, parse_struct_call,
    parse_tagged_enum_call,
};
pub use type_defs::{
    emit_newtype_rust, emit_struct_rust, emit_tagged_enum_rust, EnumPayload, EnumVariantSpec,
    NewtypeSpec, StructSpec, TaggedEnumSpec,
};
pub use emit_rust::{
    rewrite_crate_imports, rewrite_crate_root_imports, rewrite_crate_to_self, RustEnum, RustField,
    RustFn, RustMatch, RustModule, RustStruct, RustVariant, RustWriter,
};
pub use prism_dsl::{SettingDirective, SettingValue};
pub use runtime_check::{
    check_composed_module_with_stubs, check_crate_with_stubs, run_tests_with_stubs,
    RuntimeCheckResult, StubCrate,
};
pub use types::{HelperType, ScalarType, Type};
