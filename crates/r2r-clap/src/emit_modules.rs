//! Emission of lowered Ruby `struct` methods and `module` functions.

use crate::schema::{CliIr, CommandSpec};
use r2r_core::body::rust_string_literal;
use r2r_core::type_defs::{emit_module_rust, emit_struct_impl_rust};

/// Emit every `impl StructName { ... }` block followed by every Rust module.
pub fn emit_all(o: &mut Vec<String>, ir: &CliIr) {
    for spec in &ir.struct_impls {
        o.push(emit_struct_impl_rust(spec));
        o.push(String::new());
    }
    for spec in &ir.modules {
        o.push(emit_module_rust(spec));
        o.push(String::new());
    }
}

/// Emit clap `#[command(...)]` attributes for custom `as:` CLI names and `aliases:`.
pub fn push_command_attrs(o: &mut Vec<String>, c: &CommandSpec) {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref name) = c.cli_name {
        parts.push(format!("name = {}", rust_string_literal(name)));
    }
    for alias in &c.aliases {
        parts.push(format!("visible_alias = {}", rust_string_literal(alias)));
    }
    if !parts.is_empty() {
        o.push(format!("    #[command({})]", parts.join(", ")));
    }
}
