//! Idiomatic Ruby `laws "unit" do ... end` verification domain.
//!
//! Compiles pure typed Ruby functions (`def` with RBS `# : (...) -> ...` or Sorbet `sig`),
//! `struct` / `enum` / `newtype` declarations, and property/example `law` blocks through
//! `r2r_core::BodyCompiler` into `#![forbid(unsafe_code)]` Rust crates with:
//! - deterministic `proptest` suites (`r2r_laws::emit_proptest_suite`),
//! - bounded `#[cfg(kani)]` harnesses (`r2r_laws::emit_kani_harnesses_from_specs`),
//! - zero-`unsafe` C-ABI scalar shims + zero-gem Ruby stdlib `Fiddle` wrappers, and
//! - honest, fail-closed Lean 4 / `cargo-anneal` Profile v1 & Profile v2 bundles.

pub mod anneal;
pub mod emit;
pub mod ir;
pub mod reader;

pub use anneal::{
    classify_fn, emit_laws_anneal_bundle, has_v1_lean_roots, has_v2_memory_constructs,
    v1_root_name, v2_root_name,
};
pub use emit::{build_reflection, emit_laws_files};
pub use ir::{
    crate_ident, fn_rust_ident, is_c_abi_scalar_type, is_scalar_only_struct, to_camel_case,
    AnnealEligibility, LawParamIr, LawsFnIr, LawsLawIr, LawsUnitIr,
};

use crate::diagnostic::CompileError;
use crate::domain::Domain;
use crate::profile::Profiler;
use crate::reflect::ReflectionTable;
use std::collections::BTreeMap;

/// Compile a `laws "unit" do ... end` Ruby source into a validated [`LawsUnitIr`].
pub fn compile(path: &str, source: &str) -> Result<LawsUnitIr, CompileError> {
    reader::read_laws_unit(path, source)
}

/// Unified compiler [`Domain`] for `laws "name" do ... end` verification units.
#[derive(Debug, Default, Clone, Copy)]
pub struct LawsDomain;

impl Domain for LawsDomain {
    fn root_keyword(&self) -> &'static str {
        "laws"
    }

    fn domain(&self) -> &'static str {
        "laws"
    }

    fn name(&self) -> &'static str {
        "r2r-laws"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        compile(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = compile(path, source)?;
        Ok(emit_laws_files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = profiler.time("laws_compile", || compile(path, source))?;
        Ok(profiler.time("laws_reflect", || build_reflection(&ir)))
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = profiler.time("laws_compile", || compile(path, source))?;
        let reflection = profiler.time("laws_reflect", || build_reflection(&ir));
        let files = profiler.time("laws_emit", || emit_laws_files(&ir));
        Ok((reflection, files))
    }
}
