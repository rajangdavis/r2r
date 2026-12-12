use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/engram.tpl");

/// Emits the generated crate src/engram.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
