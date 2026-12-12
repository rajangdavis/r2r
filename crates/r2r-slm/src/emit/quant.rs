use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/quant.tpl");

/// Emits the generated crate src/quant.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
