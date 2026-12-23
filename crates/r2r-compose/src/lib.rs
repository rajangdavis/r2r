#![forbid(unsafe_code)]

//! Native Rust composition domain (`compose :name do ... end`) for `r2r`.
//!
//! Enforces multi-part transport invariants, `K14` typed direct capability boundaries
//! (`over: :direct`), and deterministic `boundary.lock` conservation checks.

pub mod analyzer;
pub mod boundary;
mod boundary_verify;
pub mod emit;
mod emit_direct;
mod emit_main;
mod emit_mcp;
pub mod ir;
mod laws;
mod laws_emit;
pub mod lower_ir;
pub mod packs;
pub mod reader;
mod reader_shapes;

pub use analyzer::{
    analyze, analyze_with_policy, AnalyzedCompose, AnalyzedLink, AnalyzedOp, ExposedOp,
    PartAnalysis,
};
pub use boundary::{
    build_boundary_lock, build_boundary_lock_with_context, discover_lock_context,
    extract_vetted_ct_primitives, render_boundary_lock, verify_against_lock, verify_self_digest,
    BoundaryDigests, BoundaryEntry, BoundaryField, BoundaryLock, BoundaryLockContext,
    BoundaryOp, BoundaryPack, BOUNDARY_LOCK_SCHEMA_VERSION,
};
pub use emit::{build_reflection, emit_crate};
pub use ir::{
    is_valid_crate_name, is_valid_ident, is_valid_shape_name, normalize_dsl, to_pascal_case,
    to_upper_snake,
    ComposeIr, ComposePackSpec, ConnectSpec, ContractOp, ContractType, LawAssertion,
    LawAssertionKind, LawForall, LawRange, LawScalar, LawSpec, McpClientArtifact,
    NoopPartProvider, PropertyLaw,
    OutputSpec, PartArtifact, PartKind, PartProvider, PartSpec, ResolveAction, ResolveSpec,
    ServeFlag, ShapeField, ShapeSpec, TakesCheck, Transport,
};
pub use lower_ir::{lower_contract_type, lower_direct_capabilities};
pub use reader::read;

use r2r_core::{CompileError, CompilePolicy, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Enforces transitive `set :rust, :none` across every composed part via `PartProvider::part_reflection`.
pub fn check_pure_dsl_parts(
    ir: &ComposeIr,
    analyzed: &AnalyzedCompose,
    provider: &dyn PartProvider,
) -> Result<(), CompileError> {
    if !ir.pure_dsl {
        return Ok(());
    }
    for part in &ir.parts {
        let PartKind::DomainFile { resolved_path, .. } = &part.kind else { continue };
        let src = analyzed.parts.get(&part.name).and_then(|p| p.source.as_deref()).unwrap_or("");
        let Some(table) = provider.part_reflection(part, resolved_path, src)? else { continue };
        let (items, externs, crates) = (table.rust_items_count, table.externs.len(), table.crates.len());
        if items > 0 || externs > 0 || crates > 0 {
            return Err(CompileError::from_diagnostic(r2r_core::Diagnostic::at(
                &ir.path,
                r2r_core::Span { line: part.line.max(1), col: 1, end_line: part.line.max(1), end_col: 1 },
                "E-INV-RUST-ESCAPE",
                format!("pure-DSL mode (`set :rust, :none`) forbids Rust escape hatches in part '{}': found {items} rust_item(s), {externs} rust_fn extern(s), and {crates} rust_crate(s)", part.name),
            )));
        }
    }
    Ok(())
}

/// Parse and semantically validate a `compose :name do ... end` specification.
pub fn compile(path: &str, source: &str) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    compile_with_policy(path, source, &CompilePolicy::default())
}

/// Parse and semantically validate a `compose :name do ... end` specification under `policy`.
pub fn compile_with_policy(
    path: &str,
    source: &str,
    policy: &CompilePolicy,
) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    let ir = reader::read(path, source)?;
    let analyzed = analyzer::analyze_with_policy(&ir, policy)?;
    Ok((ir, analyzed))
}

/// Parse and validate a compose specification while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    compile_profiled_with_policy(path, source, &CompilePolicy::default(), profiler)
}

/// Parse and validate a compose specification under `policy` while recording profiler phases.
pub fn compile_profiled_with_policy(
    path: &str,
    source: &str,
    policy: &CompilePolicy,
    profiler: &mut Profiler,
) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    let ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    let analyzed = profiler.time("analyze", || analyzer::analyze_with_policy(&ir, policy))?;
    Ok((ir, analyzed))
}

/// Native Rust `compose` compiler domain with pluggable `PartProvider`.
#[derive(Clone)]
pub struct ComposeDomain {
    provider: Arc<dyn PartProvider>,
}

impl ComposeDomain {
    /// Construct a standalone `ComposeDomain` backed by `NoopPartProvider`.
    pub fn standalone() -> Self {
        Self {
            provider: Arc::new(NoopPartProvider),
        }
    }

    /// Construct a `ComposeDomain` delegating part compilation to a custom `PartProvider`.
    pub fn with_provider(provider: Arc<dyn PartProvider>) -> Self {
        Self { provider }
    }
}

impl Default for ComposeDomain {
    fn default() -> Self {
        Self::standalone()
    }
}

impl Domain for ComposeDomain {
    fn root_keyword(&self) -> &'static str {
        "compose"
    }

    fn domain(&self) -> &'static str {
        "compose"
    }

    fn name(&self) -> &'static str {
        "r2r-compose"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        let (ir, analyzed) = compile(path, source)?;
        check_pure_dsl_parts(&ir, &analyzed, self.provider.as_ref())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let (ir, analyzed) = compile(path, source)?;
        emit::emit_crate(&ir, &analyzed, self.provider.as_ref())
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        self.compile_check_with_policy(path, source, &CompilePolicy::default(), profiler)
    }

    fn compile_check_with_policy(
        &self,
        path: &str,
        source: &str,
        policy: &CompilePolicy,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let (ir, analyzed) = compile_profiled_with_policy(path, source, policy, profiler)?;
        check_pure_dsl_parts(&ir, &analyzed, self.provider.as_ref())?;
        let mut table = profiler.time("reflect", || emit::build_reflection(&ir, &analyzed));
        if policy.fips_strict || policy.pqc_strict {
            table.fips_strict |= policy.fips_strict;
            table.pqc_strict |= policy.pqc_strict;
            table = table.with_computed_fp();
        }
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let (table, files, _) = self.compile_emit_with_binaries(path, source, profiler)?;
        Ok((table, files))
    }

    fn compile_emit_with_binaries(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
        self.compile_emit_with_binaries_and_policy(path, source, &CompilePolicy::default(), profiler)
    }

    fn compile_emit_with_binaries_and_policy(
        &self,
        path: &str,
        source: &str,
        policy: &CompilePolicy,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
        let (ir, analyzed) = compile_profiled_with_policy(path, source, policy, profiler)?;
        check_pure_dsl_parts(&ir, &analyzed, self.provider.as_ref())?;
        let mut table = profiler.time("reflect", || emit::build_reflection(&ir, &analyzed));
        if policy.fips_strict || policy.pqc_strict {
            table.fips_strict |= policy.fips_strict;
            table.pqc_strict |= policy.pqc_strict;
            table = table.with_computed_fp();
        }
        let (files, binaries) = profiler.time("emit_code", || {
            emit::emit_crate_with_binaries(&ir, &analyzed, self.provider.as_ref())
        })?;
        Ok((table, files, binaries))
    }
}
