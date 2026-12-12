use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/parity.tpl");

/// Emits the generated crate src/parity.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
