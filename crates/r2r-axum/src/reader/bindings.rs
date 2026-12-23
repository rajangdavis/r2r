use crate::ir::AxumIr;
use crate::reader::decl::bad_loc;
use r2r_core::bindings::{check_rust_files_and_crates_collisions, load_binding};
use r2r_core::bindings_parse::BindingParseConfig;
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_dsl::parse_use_bindings_call;
use r2r_core::prism_util::{DslCall, ParsedFile};

/// Binding parse rules for `r2r-axum` web applications.
pub const AXUM_BINDING_CONFIG: BindingParseConfig = BindingParseConfig {
    err_code: "E-AXUM-BINDING",
    extend_allowed: &["T::Sig", "R2rCore::BindingDsl"],
    extend_err_msg: "only `extend T::Sig` or `extend R2rCore::BindingDsl` is allowed in a binding",
    module_name_example: "`module Onebox`",
    allow_rust_crate_alias: true,
    allow_effects: false,
    allow_const_writes: true,
    nilable_hint: "",
    allow_async: true,
    allow_state: true,
    allow_rich_types: true,
};

/// Parse and load `use_bindings :name` into `ir.cp5c.bindings`.
pub(crate) fn parse_use_bindings_decl(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    parsed: &ParsedFile<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    let (name, _span) = parse_use_bindings_call(path, source, call)?;
    if ir.cp5c.bindings.iter().any(|b| b.name == name) {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-AXUM-BINDING",
            format!("duplicate `use_bindings :{name}` declaration"),
        ));
    }
    let line = r2r_core::prism_util::node_span(index, source, &call.loc).line;
    let hint = format!("`use_bindings :{name}` loads bindings/{name}.rbst or bindings/{name}.rb");
    let spec = load_binding(
        &name,
        path,
        &ir.source,
        parsed,
        &call.loc,
        line,
        &AXUM_BINDING_CONFIG,
        &hint,
    )?;
    if ir.cp5c.bindings.iter().any(|b| b.module_name == spec.module_name) {
        return Err(bad_loc(
            path,
            source,
            &call.loc,
            "E-AXUM-BINDING",
            format!("duplicate binding module `{}`", spec.module_name),
        ));
    }
    let existing = ir
        .cp5c
        .bindings
        .iter()
        .map(|b| (b.name.as_str(), b.rust_files.as_slice(), b.crates.as_slice()));
    check_rust_files_and_crates_collisions(
        existing,
        &spec.name,
        &spec.module_name,
        &spec.rust_files,
        &spec.crates,
        parsed,
        &call.loc,
        "E-AXUM-BINDING",
    )?;
    ir.cp5c.bindings.push(spec);
    Ok(())
}

/// Enforce `set :rust, :none` over `use_bindings` declarations.
pub(crate) fn validate_pure_dsl_bindings(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if let Some(b) = ir.cp5c.bindings.first() {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            Span { line: b.line, col: 1, end_line: b.line, end_col: 1 },
            "E-PURE",
            format!("`set :rust, :none` forbids `use_bindings :{}` escape", b.name),
        )));
    }
    Ok(())
}
