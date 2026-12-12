use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/bpe.tpl");

/// Emits the generated crate src/bpe.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
