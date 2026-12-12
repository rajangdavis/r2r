use crate::ir::SlmIr;

/// Emits the generated crate `src/director.rs`: the `#![no_std]` Director
/// closed loop (`SLM -> JEPA -> r2r -> SLM`) plus its D9 guards.
pub fn emit(_ir: &SlmIr) -> String {
    include_str!("templates/director.tpl").to_string()
}
