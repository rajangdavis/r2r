use crate::ir::SlmIr;

const TEMPLATE: &str = include_str!("templates/sampler.tpl");

/// Emits the generated crate src/sampler.rs.
pub fn emit(_ir: &SlmIr) -> String {
    TEMPLATE.to_string()
}
