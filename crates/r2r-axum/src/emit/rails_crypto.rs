//! Emitter for Rails 7 wire-compatible cookie signing, signed IDs, GlobalIDs, Turbo streams, and bcrypt.

use crate::emit::rails_crypto_tpl::{
    RAILS_BCRYPT_TPL, RAILS_CRYPTO_COMMON_TPL, RAILS_CRYPTO_SIGN_TPL,
};
use crate::ir::AxumIr;
use crate::ir_cable::{ir_uses_bcrypt, ir_uses_rails_crypto};

/// Emit `src/rails_crypto.rs` tailored strictly to the primitives used by `ir`.
pub fn emit_rails_crypto_rs(ir: &AxumIr) -> String {
    let mut out = String::new();
    out.push_str("//! Rails 7 compatible message verification, signed IDs, GlobalIDs, Turbo streams, and bcrypt.\n");
    out.push_str("#![allow(dead_code)]\n\n");
    out.push_str(RAILS_CRYPTO_COMMON_TPL);
    if ir_uses_rails_crypto(ir) {
        out.push('\n');
        out.push_str(RAILS_CRYPTO_SIGN_TPL);
    }
    if ir_uses_bcrypt(ir) {
        out.push('\n');
        out.push_str(RAILS_BCRYPT_TPL);
    }
    out
}
