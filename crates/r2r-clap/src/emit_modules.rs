//! Emission of lowered Ruby `struct` methods and `module` functions.

use crate::schema::CliIr;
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
