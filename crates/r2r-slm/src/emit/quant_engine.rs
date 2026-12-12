use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/quant_engine.tpl");

/// Emits the generated crate src/quant_engine.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
