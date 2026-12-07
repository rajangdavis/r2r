pub mod body;
pub mod diagnostic;
pub mod domain;
pub mod effects;
pub mod emit_rust;
pub mod emit_util;
pub mod fips;
pub mod fs_util;
pub mod gbnf;
pub mod invariants;
pub mod kani_emit;
pub mod manifest;
pub mod pqc;
pub mod prism_dsl;
pub mod prism_util;
pub mod profile;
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

pub use body::{BodyCompiler, BodyConfig, ExternSig, HelperSig, KwParam, LoweredBody};
pub use diagnostic::{CompileError, Diagnostic, Fix, LineIndex, Related, Severity, Span};
pub use domain::{
    BodyExtCtx, BodyExtension, CompiledUnit, Domain, DomainRegistry, ExtCall, NoopExtension,
};
pub use effects::{
    crypto_capability_symbols, infer_transitive_effects, mask_to_effects, normalize_effects,
    summarize_unit_effects, EffectPolicyPass,
};
pub use fips::{
    audit_cargo_lock_runtime, run_fips_self_test, sha256_hex, CargoLockGraph, FipsCryptoAudit,
    FipsMode, FipsSelfTestReport,
};
pub use r2r_zero;
pub use fs_util::{write_emitted_bytes, write_emitted_files, WriteReport};
pub use gbnf::{emit_core_gbnf, emit_reflection_gbnf, validate_gbnf_syntax};
pub use invariants::{CompilePolicy, FipsStrictPass, InvariantPass, InvariantSuite, PqcStrictPass};
pub use kani_emit::{
    emit_kani_from_reflection, emit_kani_harnesses, is_kani_eligible, KaniProofSpec,
};
pub use manifest::BuildManifest;
pub use pqc::{
    audit_cargo_lock_pqc_runtime, run_pqc_self_test, sha384_hex, PqcCryptoAudit, PqcMode,
    PqcSelfTestReport,
};
pub use profile::{PhaseRecord, ProfileReport, Profiler};
pub use reflect::{Effect, ReflectionTable, ResourceBudget};
pub use regex_translate::{RegexError, RegexFlags};
pub use sandbox::{generate_sandbox, generate_sandbox_for_manifest, SandboxArtifacts};
pub use schema_diff::{check_evolution, ChangeSeverity, EvolutionChange, EvolutionReport};
pub use type_def_reader::{
    parse_effects_value, parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
pub use type_defs::{
    emit_newtype_rust, emit_tagged_enum_rust, EnumPayload, EnumVariantSpec, NewtypeSpec,
    TaggedEnumSpec,
};
pub use emit_rust::{
    RustEnum, RustField, RustFn, RustMatch, RustModule, RustStruct, RustVariant, RustWriter,
};
pub use prism_dsl::{SettingDirective, SettingValue};
pub use runtime_check::{
    check_composed_module_with_stubs, check_crate_with_stubs, run_tests_with_stubs,
    RuntimeCheckResult, StubCrate,
};
pub use types::{HelperType, ScalarType, Type};
