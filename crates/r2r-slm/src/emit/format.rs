use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/format.tpl");

/// Emits the generated crate src/format.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
