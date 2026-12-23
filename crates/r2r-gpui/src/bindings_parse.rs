#[cfg(test)]
use crate::bindings::BindingSpec;
use r2r_core::bindings_parse::{self, BindingParseConfig};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::ParsedFile;

pub const GPUI_BINDING_CONFIG: BindingParseConfig = BindingParseConfig {
    err_code: "E-GPUI-BINDING",
    extend_allowed: &["T::Sig", "R2rCore::BindingDsl", "GpuiDsl::BindingDsl"],
    extend_err_msg: "only `extend T::Sig`, `extend GpuiDsl::BindingDsl` and `extend R2rCore::BindingDsl` are allowed",
    module_name_example: "`module Hex`",
    allow_rust_crate_alias: true,
    allow_effects: true,
    allow_const_writes: true,
    nilable_hint: "; there is no nil in GPUI bindings",
    allow_async: false,
    allow_state: false,
    allow_rich_types: false,
};

/// Parse a GPUI binding Ruby source file using Prism into a validated `BindingSpec`.
#[cfg(test)]
pub fn parse_binding_source(
    name: &str,
    path: &str,
    source: &str,
) -> Result<BindingSpec, CompileError> {
    bindings_parse::parse_binding_source(name, path, source, &GPUI_BINDING_CONFIG)
        .map(BindingSpec::from)
}

pub(crate) fn bad_at(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    msg: impl Into<String>,
) -> CompileError {
    bindings_parse::bad_at(parsed, loc, "E-GPUI-BINDING", msg)
}
