#![forbid(unsafe_code)]

pub mod emit;
pub mod ir;
pub mod ir_assets;
mod ir_body_scan;
pub mod lint;
pub mod ir_port;
pub mod ir_controllers;
pub mod ir_cp5c;
pub mod ir_routing;
pub mod ir_auth;
pub mod ir_cable;
pub mod ir_packs;
pub mod ir_sanitizer;
pub mod ir_t6;
pub mod ir_t7c;
pub mod lockfile;
pub mod lower_ir;
mod lower_ir_expr;
pub mod propshaft;
mod propshaft_emit;
pub mod reader;
pub mod reflect;

pub use emit::files as emit_files;
pub use lower_ir::{lower_axum_ir, lower_to_ir, match_route, AxumLoweredIr, LoweredRouteMeta};
pub use ir::{
    AxumIr, CmdFnSpec, CookieFormat, EmbeddedFileSpec, HttpMethod, ParamFieldSpec, ParamSource,
    ParamsSpec, RouteSpec, RustCrateSpec, RustFileSpec, ServeFileSpec,
    StaticAssetEntry, StaticSpec,
};
pub use ir_cable::{
    action_cable_channel_name, ir_needs_cable_broadcasts, ir_uses_bcrypt, ir_uses_cable,
    ir_uses_rails_cookies, ir_uses_rails_crypto, ir_uses_rails_signed_ids, CableChannelSpec,
    CablePerformSpec, CableSpec,
};
pub use ir_auth::{
    AuthSpec, ControllerAuthGuard, CredentialsSpec, KeyEpochSpec, OAuth2Spec, PasskeySpec,
    PrincipalSpec, RateLimitSpec, RoleSpec, RouteAuthGuard, ScopeSpec,
};
pub use ir_packs::{
    PackMountSpec, PacksConfig, ServiceFieldSpec, ServiceKind, ServiceSpec, ServiceType,
};
pub use ir_sanitizer::{SanitizerSpec, SoundAsset};
pub use ir_t6::{
    CacheBackend, CacheConfig, MailInboxMode, StorageBackend, StorageConfig, T6Config,
    TelemetryConfig,
};
pub use ir_t7c::{
    ChannelSpec, InboundWebhookSpec, OutboundWebhookSpec, T7cConfig, WebPushSpec,
};
pub use reader::read;
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate an Axum web application specification
/// (`application "..." do ... end` or `server "..." ...`).
pub fn compile(path: &str, source: &str) -> Result<AxumIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate an Axum specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<AxumIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

fn domain_check(path: &str, source: &str) -> Result<(), CompileError> {
    compile(path, source).map(|_| ())
}

fn domain_emit(path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
    let ir = compile(path, source)?;
    Ok(emit::files(&ir))
}

fn domain_compile_check(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<ReflectionTable, CompileError> {
    let ir = compile_profiled(path, source, profiler)?;
    let table = profiler.time("reflect", || reflect::build_reflection(&ir));
    Ok(table)
}

fn domain_compile_emit(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
    let (table, files, _binaries) = domain_compile_emit_with_binaries(path, source, profiler)?;
    Ok((table, files))
}

fn domain_compile_emit_with_binaries(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
    let ir = compile_profiled(path, source, profiler)?;
    let table = profiler.time("reflect", || reflect::build_reflection(&ir));
    let files = profiler.time("emit_code", || emit::files(&ir));
    Ok((table, files, ir.emitted_binaries))
}

/// Native Rust Axum web application domain for the `application` root keyword.
#[derive(Debug, Default, Clone, Copy)]
pub struct AxumDomain;

impl Domain for AxumDomain {
    fn root_keyword(&self) -> &'static str { "application" }
    fn domain(&self) -> &'static str { "web" }
    fn name(&self) -> &'static str { "r2r-axum" }
    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        domain_check(path, source)
    }
    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        domain_emit(path, source)
    }
    fn lint(&self, path: &str, source: &str) -> Vec<r2r_core::diagnostic::Diagnostic> {
        lint::lint_application(path, source)
    }
    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        domain_compile_check(path, source, profiler)
    }
    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        domain_compile_emit(path, source, profiler)
    }
    fn compile_emit_with_binaries(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
        domain_compile_emit_with_binaries(path, source, profiler)
    }
}

/// Native Rust Axum web application domain for the `server` root keyword.
#[derive(Debug, Default, Clone, Copy)]
pub struct AxumServerDomain;

impl Domain for AxumServerDomain {
    fn root_keyword(&self) -> &'static str { "server" }
    fn domain(&self) -> &'static str { "web" }
    fn name(&self) -> &'static str { "r2r-axum" }
    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        domain_check(path, source)
    }
    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        domain_emit(path, source)
    }
    fn lint(&self, path: &str, source: &str) -> Vec<r2r_core::diagnostic::Diagnostic> {
        lint::lint_application(path, source)
    }
    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        domain_compile_check(path, source, profiler)
    }
    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        domain_compile_emit(path, source, profiler)
    }
    fn compile_emit_with_binaries(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
        domain_compile_emit_with_binaries(path, source, profiler)
    }
}
