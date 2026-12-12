use crate::ir::SlmIr;

/// Emits the generated crate `src/jepa.rs`: the `#![no_std]` JEPA predictor
/// runtime (canonical state encoding, MPC rollout, prediction surprise).
pub fn emit(_ir: &SlmIr) -> String {
    include_str!("templates/jepa.tpl").to_string()
}
