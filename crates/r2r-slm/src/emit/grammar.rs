use crate::ir::{GrammarMode, SlmIr};

const TEMPLATE: &str = include_str!("templates/grammar.tpl");

/// Emits the generated crate src/grammar.rs, prefixed with the decoding grammar constant.
pub fn emit(ir: &SlmIr) -> String {
    let mut out = String::new();
    match ir.decoding.grammar {
        GrammarMode::Gbnf => {
            let gbnf = r2r_core::gbnf::emit_core_gbnf(Some("slm"));
            out.push_str("/// Compiler-exported GBNF grammar for constrained decoding.\n");
            out.push_str("pub const DEFAULT_GBNF_GRAMMAR: &str = r####\"");
            out.push_str(&gbnf);
            out.push_str("\"####;\n\n");
        }
        GrammarMode::None => {
            out.push_str("/// No grammar constraint is compiled in.\n");
            out.push_str("pub const DEFAULT_GBNF_GRAMMAR: &str = \"\";\n\n");
        }
    }
    out.push_str(TEMPLATE);
    out
}
