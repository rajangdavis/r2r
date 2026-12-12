use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/kernels.tpl");

/// Emits the generated crate src/kernels.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
