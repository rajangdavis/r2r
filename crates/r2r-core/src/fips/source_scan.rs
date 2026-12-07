use super::policy::{BannedAlgoToken, BANNED_ALGO_TOKENS};

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn skip_char_literal(source: &str, bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let len = bytes.len();
    if quote_pos >= len || bytes[quote_pos] != b'\'' || quote_pos + 1 >= len {
        return None;
    }
    let next = bytes[quote_pos + 1];
    if next == b'\\' {
        let mut j = quote_pos + 2;
        if j >= len {
            return None;
        }
        j += 1; // consume the escaped byte (handles \', \\, \x.., \u{..})
        while j < len && bytes[j] != b'\'' && bytes[j] != b'\n' && bytes[j] != b'\r' {
            j += 1;
        }
        if j < len && bytes[j] == b'\'' {
            return Some(j + 1);
        }
        return None;
    }
    if next == b'\'' || next == b'\n' || next == b'\r' {
        return None;
    }
    let ch = source[quote_pos + 1..].chars().next()?;
    let after = quote_pos + 1 + ch.len_utf8();
    if after < len && bytes[after] == b'\'' {
        Some(after + 1)
    } else {
        None
    }
}

fn is_followed_by_double_colon(bytes: &[u8], mut p: usize) -> bool {
    let len = bytes.len();
    while p < len {
        match bytes[p] {
            b' ' | b'\t' | b'\r' | b'\n' => p += 1,
            b'/' if p + 1 < len && bytes[p + 1] == b'/' => {
                p += 2;
                while p < len && bytes[p] != b'\n' {
                    p += 1;
                }
            }
            b'/' if p + 1 < len && bytes[p + 1] == b'*' => {
                p += 2;
                let mut depth = 1usize;
                while p < len && depth > 0 {
                    if p + 1 < len && bytes[p] == b'/' && bytes[p + 1] == b'*' {
                        depth += 1;
                        p += 2;
                    } else if p + 1 < len && bytes[p] == b'*' && bytes[p + 1] == b'/' {
                        depth -= 1;
                        p += 2;
                    } else {
                        p += 1;
                    }
                }
            }
            _ => break,
        }
    }
    p + 1 < len && bytes[p] == b':' && bytes[p + 1] == b':'
}

fn ident_matches_token(ident: &str, followed_by_double_colon: bool, token: &str) -> bool {
    if let Some(prefix) = token.strip_suffix("::") {
        return followed_by_double_colon && ident == prefix;
    }
    if !ident.starts_with(token) {
        return false;
    }
    if ident.len() == token.len() {
        return true;
    }
    let next = ident.as_bytes()[token.len()];
    let last = token.as_bytes()[token.len() - 1];
    next.is_ascii_uppercase() || (last.is_ascii_digit() && next.is_ascii_alphabetic())
}

fn flush_line_matches<T: 'static>(
    findings: &mut Vec<(usize, &'static T)>,
    tokens: &'static [T],
    line_no: usize,
    seen: &mut [u64; 2],
) {
    for (word_idx, word) in seen.iter_mut().enumerate() {
        let mut bits = *word;
        while bits != 0 {
            let bit = bits.trailing_zeros() as usize;
            let idx = word_idx * 64 + bit;
            if idx < tokens.len() {
                findings.push((line_no, &tokens[idx]));
            }
            bits &= bits - 1;
        }
        *word = 0;
    }
}

/// Single-pass, zero-allocation Rust source scanner that skips line comments,
/// nested block comments, normal/byte/C/raw strings, and char/byte-char literals
/// (without misclassifying Rust lifetimes), then matches identifiers and
/// trivia-tolerant `ident :: ...` path prefixes against `tokens`.
pub(crate) fn scan_rust_source_for_tokens<T: 'static>(
    source: &str,
    tokens: &'static [T],
    token_str: fn(&T) -> &'static str,
    allowlist: &[&str],
) -> Vec<(usize, &'static T)> {
    debug_assert!(tokens.len() <= 128);
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut findings = Vec::new();
    let mut seen_on_line = [0u64; 2];
    let mut cur_line: usize = 1;
    let mut line_no: usize = 1;
    let mut i: usize = 0;

    while i < len {
        let b = bytes[i];

        if b == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }

        // Line comment: // ...
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment: /* /* ... */ */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line_no += 1;
                    i += 1;
                } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        let preceded_by_non_ident = i == 0 || !is_ident_byte(bytes[i - 1]);

        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        // (must not treat raw identifiers like `r#md5` as raw strings).
        if preceded_by_non_ident {
            let raw_r_pos = if b == b'r' {
                Some(i)
            } else if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
                Some(i + 1)
            } else {
                None
            };
            if let Some(start_r) = raw_r_pos {
                let mut j = start_r + 1;
                let mut hashes = 0usize;
                while j < len && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < len && bytes[j] == b'"' {
                    i = j + 1;
                    while i < len {
                        if bytes[i] == b'\n' {
                            line_no += 1;
                            i += 1;
                        } else if bytes[i] == b'"' {
                            let mut h = 0usize;
                            let mut k = i + 1;
                            while h < hashes && k < len && bytes[k] == b'#' {
                                h += 1;
                                k += 1;
                            }
                            if h == hashes {
                                i = k;
                                break;
                            }
                            i += 1;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                // Raw identifier: r#ident -> strip `r#` prefix and scan `ident`
                if b == b'r' && hashes == 1 && j < len && is_ident_start(bytes[j]) {
                    i = j;
                    continue;
                }
            }

            // Byte or C normal string literal: b"..." / c"..."
            if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
                i += 2;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        if bytes[i + 1] == b'\n' {
                            line_no += 1;
                        }
                        i += 2;
                    } else if bytes[i] == b'\n' {
                        line_no += 1;
                        i += 1;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }

            // Byte-char literal: b'a', b'"', b'\'', b'\x22'
            if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
                if let Some(next_i) = skip_char_literal(source, bytes, i + 1) {
                    i = next_i;
                    continue;
                }
            }
        }

        // Regular string literal: "..."
        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line_no += 1;
                    }
                    i += 2;
                } else if bytes[i] == b'\n' {
                    line_no += 1;
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Char literal (without confusing Rust lifetimes like 'a or 'static)
        if b == b'\'' {
            if let Some(next_i) = skip_char_literal(source, bytes, i) {
                i = next_i;
                continue;
            }
            i += 1;
            continue;
        }

        // Skip numeric literals (e.g. 0x25519, 128_u64) so suffixes are not scanned as idents
        if b.is_ascii_digit() {
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // Identifier token
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &source[start..i];
            if !allowlist.contains(&ident) {
                let followed_by_dc = is_followed_by_double_colon(bytes, i);
                if line_no != cur_line {
                    flush_line_matches(&mut findings, tokens, cur_line, &mut seen_on_line);
                    cur_line = line_no;
                }
                for (idx, entry) in tokens.iter().enumerate() {
                    let word = idx / 64;
                    let mask = 1u64 << (idx % 64);
                    if seen_on_line[word] & mask == 0
                        && ident_matches_token(ident, followed_by_dc, token_str(entry))
                    {
                        seen_on_line[word] |= mask;
                    }
                }
            }
            continue;
        }

        i += 1;
    }

    flush_line_matches(&mut findings, tokens, cur_line, &mut seen_on_line);
    findings
}

/// Scans emitted Rust source in a single zero-allocation pass (ignoring comments,
/// strings, and char literals) for references to banned non-FIPS algorithm or PRNG tokens.
pub fn scan_rust_source_for_banned_algos(source: &str) -> Vec<(usize, &'static BannedAlgoToken)> {
    scan_rust_source_for_tokens(source, BANNED_ALGO_TOKENS, |t| t.token, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algo_scanner_detects_code_tokens_and_ignores_comments_and_strings() {
        let src = r##"
// md5::compute should be ignored in line comment
/* SmallRng::from_entropy() in block comment */
fn demo<'a>(x: &'a str) {
    let msg = "ChaCha20Poly1305 and Md5 and fastrand::u64()";
    let raw = r#"Blake3::hash(b"ok")"#;
    let _wrapper = MyMd5Wrapper::new(x);
    let _a = md5::compute(x.as_bytes());
    let _b = SmallRng::from_entropy();
    let _c = ChaCha20Poly1305::new(k);
    let _d = XChaCha20Poly1305::new(k);
    let _e = Blake2b512::digest(x);
    let _ = (msg, raw);
}
"##;
        let hits = scan_rust_source_for_banned_algos(src);
        let tokens: Vec<(usize, &str)> = hits.iter().map(|(l, t)| (*l, t.token)).collect();
        assert_eq!(
            tokens,
            vec![
                (8, "md5::"),
                (9, "SmallRng"),
                (10, "ChaCha20"),
                (11, "XChaCha20"),
                (12, "Blake2"),
            ]
        );
    }

    #[test]
    fn algo_scanner_tracks_multiline_normal_and_raw_strings() {
        let src = concat!(
            "fn demo() {\n",
            "    let _s = \"line 1\n",
            "line 2\"; let _ = SmallRng::from_entropy();\n",
            "    let _r = r#\"\n",
            "Md5::new() and SmallRng::from_entropy()\n",
            "escaped quote \\\" stays inside raw string\n",
            "\"#;\n",
            "    let _br = br##\"\n",
            "ChaCha20Poly1305 \"# still inside\n",
            "\"##; let _ = md5::compute(b\"x\");\n",
            "    let _c = c\"Sha1\"; let _cr = cr#\"Blake3\"#;\n",
            "    let _cont = \"hello \\\n",
            "Md5 still in string\"; let _ = Blake3::new();\n",
            "}\n",
        );
        let hits = scan_rust_source_for_banned_algos(src);
        let tokens: Vec<(usize, &str)> = hits.iter().map(|(l, t)| (*l, t.token)).collect();
        assert_eq!(
            tokens,
            vec![(3, "SmallRng"), (10, "md5::"), (13, "Blake3")]
        );
    }

    #[test]
    fn algo_scanner_catches_spaced_multiline_commented_double_colon_and_utf8_chars() {
        let src = concat!(
            "fn bypass_attempts<'a>(_: &'a str) {\n",
            "    let _q = '\"'; let _u = 'é'; let _bq = b'\"'; let _esc = '\\x22'; let _uni = '\\u{22}';\n",
            "    let _a = md5 :: compute(b\"x\");\n",
            "    let _b = md5\n",
            "        ::compute(b\"x\");\n",
            "    let _c = sha1 /* comment */ ::Sha1::new();\n",
            "    let _d = r#md5::compute(b\"y\");\n",
            "}\n",
        );
        let hits = scan_rust_source_for_banned_algos(src);
        let tokens: Vec<(usize, &str)> = hits.iter().map(|(l, t)| (*l, t.token)).collect();
        assert_eq!(
            tokens,
            vec![
                (3, "md5::"),
                (4, "md5::"),
                (6, "sha1::"),
                (6, "Sha1"),
                (7, "md5::"),
            ]
        );
    }
}
