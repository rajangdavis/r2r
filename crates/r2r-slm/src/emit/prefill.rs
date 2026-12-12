use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/prefill.tpl");

/// Emits the generated crate src/prefill.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
