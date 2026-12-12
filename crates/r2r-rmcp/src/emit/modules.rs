//! Emission of declared struct implementations and module function blocks.

use crate::ir::McpIr;
use r2r_core::type_defs::{emit_module_rust, emit_struct_impl_rust};

/// Emit struct impls and module function blocks for every declared struct/module.
pub fn emit_all(ir: &McpIr) -> String {
    let mut out = String::new();
    for spec in &ir.struct_impls {
        if spec.methods.is_empty() {
            continue;
        }
        out.push_str(&emit_struct_impl_rust(spec));
        out.push('\n');
        out.push('\n');
    }
    for module in &ir.modules {
        out.push_str(&emit_module_rust(module));
        out.push('\n');
        out.push('\n');
    }
    out
}
