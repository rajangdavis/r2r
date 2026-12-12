use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/parallel.tpl");

/// Emits the generated crate src/parallel.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
