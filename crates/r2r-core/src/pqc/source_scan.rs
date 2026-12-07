use super::policy::{BannedPqcAlgoToken, BANNED_PQC_ALGO_TOKENS, HYBRID_PQ_ALLOWLIST};
use crate::fips::source_scan::scan_rust_source_for_tokens;

/// Scans emitted Rust source in a single zero-allocation pass (ignoring comments,
/// strings, char literals, and [`HYBRID_PQ_ALLOWLIST`]) for references to banned
/// non-PQC or Grover-weakened algorithm tokens.
pub fn scan_rust_source_for_banned_pqc_algos(
    source: &str,
) -> Vec<(usize, &'static BannedPqcAlgoToken)> {
    scan_rust_source_for_tokens(
        source,
        BANNED_PQC_ALGO_TOKENS,
        |t| t.token,
        HYBRID_PQ_ALLOWLIST,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_x25519mlkem768_is_allowlisted_while_standalone_x25519_is_flagged() {
        let clean_hybrid = r#"
use aws_lc_rs::aead::AES_256_GCM;
use aws_lc_rs::digest::SHA384;
fn tls_kx() {
    let _kx = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    let _alt = X25519MLKEM768;
    let _sig = MlDsa87::sign(msg);
    let _slh = SlhDsa::verify(sig);
    let _ = (AES_256_GCM, SHA384);
}
"#;
        let clean_hits = scan_rust_source_for_banned_pqc_algos(clean_hybrid);
        assert!(
            clean_hits.is_empty(),
            "hybrid X25519MLKEM768, MlDsa87, SlhDsa, AES_256_GCM, SHA384 must not be flagged: {clean_hits:?}"
        );

        let mixed = r#"
fn mixed_kx() {
    let _ok = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768; let _bad = X25519;
}
"#;
        let mixed_hits: Vec<(usize, &str)> = scan_rust_source_for_banned_pqc_algos(mixed)
            .into_iter()
            .map(|(l, t)| (l, t.token))
            .collect();
        assert_eq!(mixed_hits, vec![(3, "X25519")]);
    }

    #[test]
    fn pqc_scanner_detects_shor_and_grover_weakened_tokens() {
        let src = r#"
fn weak_crypto() {
    let _a = RsaPrivateKey::new();
    let _b = rsa::Pkcs1v15Sign::new_unprefixed();
    let _c = EcdsaKeyPair::from_pkcs8();
    let _d = Ed25519KeyPair::generate();
    let _e = X25519::diffie_hellman();
    let _f = Secp256k1::new();
    let _g = P256::generator();
    let _h = P384::generator();
    let _i = DsaKeyPair::new();
    let _j = AES_128_GCM;
    let _k = Aes128Gcm::new();
    let _l = digest::SHA256;
    let _m = Sha256::digest(b"x");
    let _n = ChaCha20Poly1305::new();
    let _o = md5::compute(b"x");
    let _p = sha1::Sha1::new();
}
"#;
        let tokens: Vec<&str> = scan_rust_source_for_banned_pqc_algos(src)
            .into_iter()
            .map(|(_, t)| t.token)
            .collect();
        for expected in [
            "Rsa",
            "rsa::",
            "Ecdsa",
            "Ed25519",
            "X25519",
            "Secp256k1",
            "P256",
            "P384",
            "Dsa",
            "AES_128_GCM",
            "Aes128",
            "SHA256",
            "Sha256",
            "ChaCha20",
            "md5::",
            "sha1::",
            "Sha1",
        ] {
            assert!(
                tokens.contains(&expected),
                "expected banned PQC token {expected} in {tokens:?}"
            );
        }
    }

    #[test]
    fn pqc_scanner_handles_lexer_edge_cases_strings_comments_and_lifetimes() {
        let src = concat!(
            "// RsaPrivateKey and Sha256::digest in line comment\n",
            "/* outer comment /* nested X25519 and AES_128_GCM */ still comment P256 */\n",
            "fn demo<'a, 'static>(x: &'a str, ch: char) -> &'a str {\n",
            "    let _ch = '\\''; let _c2 = 'x'; let _q = '\"'; let _u = 'é';\n",
            "    let _multi = \"line 1 Rsa\n",
            "line 2 Sha256 \\\"escaped\\\" still string\"; let _ = AES_128_GCM;\n",
            "    let _raw = r#\"\n",
            "Ecdsa and Ed25519 and P384 inside raw string\n",
            "escaped \\\" does not end raw string\n",
            "\"#;\n",
            "    let _b = b\"Md5 and Sha1\";\n",
            "    let _c = c\"ChaCha20 and Secp256k1\";\n",
            "    let _br = br##\"\n",
            "X25519 \"# still inside br##\n",
            "\"##; let _ = Sha256::digest(x.as_bytes());\n",
            "    let _cr = cr#\"Dsa and rsa::Pkcs1\"#;\n",
            "    let _cont = \"hello \\\n",
            "P256 still in continued string\"; let _ = X25519;\n",
            "    let _ = (_ch, _c2, _q, _u, _multi, _raw, _b, _c, _br, _cr, _cont, ch);\n",
            "    x\n",
            "}\n",
        );
        let hits: Vec<(usize, &str)> = scan_rust_source_for_banned_pqc_algos(src)
            .into_iter()
            .map(|(l, t)| (l, t.token))
            .collect();
        assert_eq!(hits, vec![(6, "AES_128_GCM"), (15, "Sha256"), (18, "X25519")]);
    }

    #[test]
    fn pqc_scanner_catches_spaced_and_commented_double_colon_paths() {
        let src = concat!(
            "fn bypass() {\n",
            "    let _ok = X25519MLKEM768; let _bad = X25519;\n",
            "    let _a = md5 :: compute(b\"x\");\n",
            "    let _b = md5\n",
            "        ::compute(b\"x\");\n",
            "    let _c = rsa /* comment */ ::Pkcs1v15Sign::new();\n",
            "    let _d = sha1\n",
            "        ::Sha1::new();\n",
            "}\n",
        );
        let hits: Vec<(usize, &str)> = scan_rust_source_for_banned_pqc_algos(src)
            .into_iter()
            .map(|(l, t)| (l, t.token))
            .collect();
        assert_eq!(
            hits,
            vec![
                (2, "X25519"),
                (3, "md5::"),
                (4, "md5::"),
                (6, "rsa::"),
                (7, "sha1::"),
                (8, "Sha1"),
            ]
        );
    }
}
