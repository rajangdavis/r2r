use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/simd.tpl");

/// Emits the generated crate src/simd.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
