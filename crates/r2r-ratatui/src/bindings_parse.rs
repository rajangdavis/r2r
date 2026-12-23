use crate::bindings::{BindingFn, BindingParam, BindingSpec};
use crate::ir::Ty;
use r2r_core::bindings::BindingTy;
use r2r_core::bindings_parse::{self, BindingParseConfig};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::ParsedFile;
use std::collections::BTreeMap;

pub const TUI_BINDING_CONFIG: BindingParseConfig = BindingParseConfig {
    err_code: "E-TUI-BINDING",
    extend_allowed: &["T::Sig", "R2rCore::BindingDsl", "RatatuiDsl::BindingDsl"],
    extend_err_msg: "only extend T::Sig, extend R2rCore::BindingDsl and extend RatatuiDsl::BindingDsl are allowed",
    module_name_example: "module Calc",
    allow_rust_crate_alias: false,
    allow_effects: false,
    allow_const_writes: false,
    nilable_hint: "; there is no nil in ratatui_dsl",
    allow_async: false,
    allow_state: false,
    allow_rich_types: false,
};

fn binding_ty_to_tui(ty: BindingTy) -> Ty {
    match ty {
        BindingTy::I64 => Ty::I64,
        BindingTy::F64 => Ty::F64,
        BindingTy::Bool => Ty::Bool,
        _ => Ty::String,
    }
}

/// Parse a binding Ruby source file using Prism into a validated BindingSpec.
pub fn parse_binding_source(
    name: &str,
    path: &str,
    source: &str,
) -> Result<BindingSpec, CompileError> {
    let core = bindings_parse::parse_binding_source(name, path, source, &TUI_BINDING_CONFIG)?;
    let mut fns = BTreeMap::new();
    for (k, f) in core.fns {
        let params = f
            .params
            .into_iter()
            .map(|p| BindingParam { name: p.name, ty: binding_ty_to_tui(p.ty) })
            .collect();
        let returns = binding_ty_to_tui(f.returns.expect("TUI bindings are non-void"));
        fns.insert(k, BindingFn { name: f.name, params, returns, rust: f.rust });
    }
    Ok(BindingSpec {
        name: core.name,
        module_name: core.module_name,
        path: core.path.unwrap_or_else(|| path.to_string()),
        crates: core.crates,
        rust_files: core.rust_files,
        fns,
        examples: core.examples,
    })
}

pub(crate) fn bad_at(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    msg: impl Into<String>,
) -> CompileError {
    bindings_parse::bad_at(parsed, loc, "E-TUI-BINDING", msg)
}
