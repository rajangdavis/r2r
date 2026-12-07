#![forbid(unsafe_code)]

//! Native Rust composition domain (`compose :name do ... end`) for `r2r`.
//!
//! Enforces multi-part transport invariants, `K14` typed direct capability boundaries
//! (`over: :direct`), and deterministic `boundary.lock` conservation checks.

pub mod analyzer;
pub mod boundary;
pub mod emit;
mod emit_direct;
mod emit_main;
mod emit_mcp;
pub mod ir;
pub mod reader;
mod reader_shapes;

pub use analyzer::{analyze, AnalyzedCompose, AnalyzedLink, AnalyzedOp, ExposedOp, PartAnalysis};
pub use boundary::{
    build_boundary_lock, render_boundary_lock, verify_against_lock, BoundaryDigests,
    BoundaryEntry, BoundaryField, BoundaryLock, BoundaryOp, BOUNDARY_LOCK_SCHEMA_VERSION,
};
pub use emit::{build_reflection, emit_crate};
pub use ir::{
    is_valid_crate_name, is_valid_ident, is_valid_shape_name, to_pascal_case, to_upper_snake,
    ComposeIr, ConnectSpec, ContractOp, ContractType, McpClientArtifact, NoopPartProvider,
    OutputSpec, PartArtifact, PartKind, PartProvider, PartSpec, ResolveAction, ResolveSpec,
    ServeFlag, ShapeField, ShapeSpec, TakesCheck, Transport,
};
pub use reader::read;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Parse and semantically validate a `compose :name do ... end` specification.
pub fn compile(path: &str, source: &str) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    let ir = reader::read(path, source)?;
    let analyzed = analyzer::analyze(&ir)?;
    Ok((ir, analyzed))
}

/// Parse and validate a compose specification while recording compiler profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<(ComposeIr, AnalyzedCompose), CompileError> {
    let ir = profiler.time("parse_and_read", || reader::read(path, source))?;
    let analyzed = profiler.time("analyze", || analyzer::analyze(&ir))?;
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
        compile(path, source).map(|_| ())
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
        let (ir, analyzed) = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || emit::build_reflection(&ir, &analyzed));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let (ir, analyzed) = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || emit::build_reflection(&ir, &analyzed));
        let files = profiler.time("emit_code", || {
            emit::emit_crate(&ir, &analyzed, self.provider.as_ref())
        })?;
        Ok((table, files))
    }
}
