use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/engine.tpl");

/// Emits the generated crate src/engine.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
