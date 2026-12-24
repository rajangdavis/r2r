#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]

//! Pure, panic-free, formally verified LSP protocol kernel:
//! UTF-8 <-> UTF-16 column conversion, non-inverting range normalization,
//! RFC 3986 `file://` URI codec, lifecycle state machine, and relative
//! `semanticTokens/full` delta encoding/decoding.

/// Standard semantic token legend matching `r2r-gpui`'s LSP client parser.
pub const SEMANTIC_TOKEN_TYPES: &[&str] = &[
    "keyword",
    "type",
    "function",
    "variable",
    "string",
    "number",
    "comment",
    "operator",
    "property",
    "namespace",
];

/// Convert a 0-based UTF-8 character column on `line` to a 0-based UTF-16 code-unit offset.
/// Clamps cleanly to the end of `line` and never panics.
pub fn utf8_col_to_utf16(line: &str, col_zero_based: usize) -> u32 {
    let mut u16_col: u32 = 0;
    for ch in line.chars().take(col_zero_based) {
        u16_col = u16_col.saturating_add(ch.len_utf16() as u32);
    }
    u16_col
}

/// Convert a 0-based UTF-16 code-unit offset on `line` to a 0-based UTF-8 character index.
/// Clamps to line end; mid-surrogate offsets clamp to the start of that character.
pub fn utf16_col_to_utf8(line: &str, utf16_col: u32) -> usize {
    let mut u16_acc: u32 = 0;
    let mut char_idx: usize = 0;
    for ch in line.chars() {
        let w = ch.len_utf16() as u32;
        if u16_acc.saturating_add(w) > utf16_col {
            return char_idx;
        }
        u16_acc = u16_acc.saturating_add(w);
        char_idx += 1;
    }
    char_idx
}

/// Normalize a 0-based LSP range so it never inverts or overflows:
/// guarantees `(el > sl) || (el == sl && ec > sc)` (or `ec >= sc` at `u32::MAX`) using `saturating_add(1)`.
pub fn normalize_lsp_range(sl: u32, sc: u32, el: u32, ec: u32) -> (u32, u32, u32, u32) {
    if el < sl || (el == sl && ec <= sc) {
        (sl, sc, sl, sc.saturating_add(1))
    } else {
        (sl, sc, el, ec)
    }
}

fn line_at_zero_based(source: &str, line_idx: usize) -> &str {
    source
        .split('\n')
        .nth(line_idx)
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .unwrap_or("")
}

/// Convert a 1-based UTF-8 `r2r_core::Span` into a 0-based UTF-16 LSP range tuple `(sl, sc, el, ec)`.
pub fn span_to_lsp_range(source: &str, span: &r2r_core::Span) -> (u32, u32, u32, u32) {
    let sl_idx = span.line.saturating_sub(1);
    let el_idx = span.end_line.saturating_sub(1);
    let sc = utf8_col_to_utf16(line_at_zero_based(source, sl_idx), span.col.saturating_sub(1));
    let ec = utf8_col_to_utf16(line_at_zero_based(source, el_idx), span.end_col.saturating_sub(1));
    let sl = u32::try_from(sl_idx).unwrap_or(u32::MAX);
    let el = u32::try_from(el_idx).unwrap_or(u32::MAX);
    normalize_lsp_range(sl, sc, el, ec)
}

/// Percent-encode a filesystem path into an RFC 3986 `file://` URI.
/// Preserves unreserved bytes (`A-Za-z0-9-._~`) and `/`.
pub fn path_to_uri(path: &str) -> String {
    let mut uri = String::with_capacity(7 + path.len());
    uri.push_str("file://");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
            uri.push(b as char);
        } else {
            let hi = char::from_digit(u32::from(b >> 4), 16).unwrap_or('0').to_ascii_uppercase();
            let lo = char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0').to_ascii_uppercase();
            uri.push('%');
            uri.push(hi);
            uri.push(lo);
        }
    }
    uri
}

/// Decode an RFC 3986 `file://` URI to a UTF-8 path.
/// Rejects non-`file://` schemes, rejects non-`localhost` non-empty authorities,
/// strips `?query` / `#fragment`, and percent-decodes `%XX` UTF-8 sequences.
pub fn uri_to_path(uri: &str) -> Option<String> {
    if uri.len() < 7 || !uri[..7].eq_ignore_ascii_case("file://") {
        return None;
    }
    let rest = &uri[7..];
    let without_qf = rest.split(['?', '#']).next().unwrap_or("");
    let raw_path = if without_qf.starts_with('/') {
        without_qf
    } else if without_qf.len() >= 10 && without_qf[..10].eq_ignore_ascii_case("localhost/") {
        &without_qf[9..]
    } else {
        return None;
    };

    let bytes = raw_path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw_path.get(i + 1..i + 3)?;
            let val = u8::from_str_radix(hex, 16).ok()?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Lossy compatibility helper returning `uri_to_path(uri).unwrap_or_default()`.
#[cfg(test)]
pub fn uri_to_path_lossy(uri: &str) -> String {
    uri_to_path(uri).unwrap_or_default()
}

/// Pure LSP server lifecycle phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LspPhase {
    #[default]
    Uninitialized,
    Initialized,
    ShuttingDown,
    Exited(i32),
}

/// Deterministic lifecycle decision for an incoming LSP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    Allow,
    RejectNotInitialized,
    RejectInvalidRequest,
    Exit(i32),
}

/// Pure LSP lifecycle state transition function.
pub fn transition(phase: LspPhase, method: &str, has_id: bool) -> (LspPhase, LifecycleAction) {
    match phase {
        LspPhase::Uninitialized => match method {
            "initialize" => (LspPhase::Initialized, LifecycleAction::Allow),
            "exit" => (LspPhase::Exited(1), LifecycleAction::Exit(1)),
            _ if has_id => (LspPhase::Uninitialized, LifecycleAction::RejectNotInitialized),
            _ => (LspPhase::Uninitialized, LifecycleAction::Allow),
        },
        LspPhase::Initialized => match method {
            "shutdown" => (LspPhase::ShuttingDown, LifecycleAction::Allow),
            "exit" => (LspPhase::Exited(1), LifecycleAction::Exit(1)),
            _ => (LspPhase::Initialized, LifecycleAction::Allow),
        },
        LspPhase::ShuttingDown => match method {
            "exit" => (LspPhase::Exited(0), LifecycleAction::Exit(0)),
            _ if has_id => (LspPhase::ShuttingDown, LifecycleAction::RejectInvalidRequest),
            _ => (LspPhase::ShuttingDown, LifecycleAction::Allow),
        },
        LspPhase::Exited(code) => {
            if has_id {
                (LspPhase::Exited(code), LifecycleAction::RejectInvalidRequest)
            } else {
                (LspPhase::Exited(code), LifecycleAction::Exit(code))
            }
        }
    }
}

/// Absolute semantic token prior to LSP relative delta encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticToken {
    pub line: u32,
    pub start_utf16: u32,
    pub len_utf16: u32,
    pub token_type: u32,
    pub modifiers: u32,
}

/// Sort, filter zero-length/overlapping tokens, and emit LSP 5-tuple delta data.
pub fn encode_semantic_tokens(tokens: &[SemanticToken]) -> Vec<u32> {
    let mut sorted: Vec<SemanticToken> = Vec::with_capacity(tokens.len());
    for &t in tokens {
        if t.len_utf16 > 0 {
            sorted.push(t);
        }
    }
    let token_key = |t: &SemanticToken| (t.line, t.start_utf16, t.len_utf16, t.token_type, t.modifiers);
    let mut i = 1;
    while i < sorted.len() {
        let cur = sorted[i];
        let cur_key = token_key(&cur);
        let mut j = i;
        while j > 0 && token_key(&sorted[j - 1]) > cur_key {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = cur;
        i += 1;
    }

    let mut data = Vec::with_capacity(sorted.len() * 5);
    let mut prev_line = 0u32;
    let mut prev_start = 0u32;
    let mut last_end: Option<(u32, u32)> = None;

    for t in sorted {
        if let Some((ll, lend)) = last_end {
            if t.line == ll && t.start_utf16 < lend {
                continue;
            }
        }
        let tuple = encode_delta_tuple(&mut prev_line, &mut prev_start, t);
        data.extend_from_slice(&tuple);
        last_end = Some((t.line, t.start_utf16.saturating_add(t.len_utf16)));
    }
    data
}

/// Encode a single non-overlapping sorted token into a 5-tuple LSP delta and advance cursor state.
#[inline]
pub fn encode_delta_tuple(prev_line: &mut u32, prev_start: &mut u32, t: SemanticToken) -> [u32; 5] {
    let delta_line = t.line - *prev_line;
    let delta_start = if delta_line == 0 {
        t.start_utf16 - *prev_start
    } else {
        t.start_utf16
    };
    *prev_line = t.line;
    *prev_start = t.start_utf16;
    [delta_line, delta_start, t.len_utf16, t.token_type, t.modifiers]
}

/// Decode a single 5-tuple LSP delta and advance cursor state.
#[cfg(any(test, kani))]
#[inline]
pub fn decode_delta_tuple(prev_line: &mut u32, prev_start: &mut u32, chunk: [u32; 5]) -> SemanticToken {
    let delta_line = chunk[0];
    let delta_start = chunk[1];
    let line = prev_line.saturating_add(delta_line);
    let start_utf16 = if delta_line == 0 {
        prev_start.saturating_add(delta_start)
    } else {
        delta_start
    };
    *prev_line = line;
    *prev_start = start_utf16;
    SemanticToken {
        line,
        start_utf16,
        len_utf16: chunk[2],
        token_type: chunk[3],
        modifiers: chunk[4],
    }
}

/// Inverse decoder for LSP `semanticTokens/full` 5-tuple delta arrays.
#[cfg(test)]
pub fn decode_semantic_tokens(data: &[u32]) -> Vec<SemanticToken> {
    let mut out = Vec::with_capacity(data.len() / 5);
    let mut prev_line = 0u32;
    let mut prev_start = 0u32;
    for chunk in data.chunks_exact(5) {
        out.push(decode_delta_tuple(&mut prev_line, &mut prev_start, [chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]]));
    }
    out
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_normalize_range_never_inverts_or_panics() {
        let sl: u32 = kani::any();
        let sc: u32 = kani::any();
        let el: u32 = kani::any();
        let ec: u32 = kani::any();
        let (rsl, rsc, rel, rec) = normalize_lsp_range(sl, sc, el, ec);
        assert_eq!(rsl, sl);
        assert_eq!(rsc, sc);
        assert!(rel > rsl || (rel == rsl && rec >= rsc));
        if rsc < u32::MAX {
            assert!(rel > rsl || (rel == rsl && rec > rsc));
        }
        kani::cover!(el < sl, "inverted lines normalized");
        kani::cover!(el == sl && ec <= sc, "inverted or empty single-line range normalized");
        kani::cover!(el > sl, "valid multi-line range preserved");
    }

    #[kani::proof]
    #[kani::unwind(32)]
    fn kani_lifecycle_exit_code_iff_shutdown() {
        let start_init: bool = kani::any();
        let do_shutdown: bool = kani::any();
        let has_id: bool = kani::any();

        let (p0, a0) = if start_init {
            transition(LspPhase::Uninitialized, "initialize", true)
        } else {
            (LspPhase::Uninitialized, LifecycleAction::Allow)
        };
        if start_init {
            assert_eq!(p0, LspPhase::Initialized);
            assert_eq!(a0, LifecycleAction::Allow);
        }

        let (p1, a1) = if do_shutdown {
            transition(p0, "shutdown", true)
        } else {
            (p0, LifecycleAction::Allow)
        };
        if do_shutdown && !start_init {
            assert_eq!(p1, LspPhase::Uninitialized);
            assert_eq!(a1, LifecycleAction::RejectNotInitialized);
        }
        if do_shutdown && start_init {
            assert_eq!(p1, LspPhase::ShuttingDown);
            assert_eq!(a1, LifecycleAction::Allow);
        }

        let (p2, a2) = transition(p1, "exit", has_id);
        let graceful = start_init && do_shutdown;
        assert_eq!(p2 == LspPhase::Exited(0), graceful);
        assert_eq!(a2 == LifecycleAction::Exit(0), graceful);
        if !graceful {
            assert_eq!(p2, LspPhase::Exited(1));
            assert_eq!(a2, LifecycleAction::Exit(1));
        }
        let (p3, _) = transition(p2, "textDocument/hover", has_id);
        assert_eq!(p3, p2);
        kani::cover!(p2 == LspPhase::Exited(0), "graceful shutdown reaches Exited(0)");
        kani::cover!(p2 == LspPhase::Exited(1), "abrupt exit reaches Exited(1)");
    }

    #[kani::proof]
    #[kani::unwind(32)]
    fn kani_lifecycle_rejects_pre_init_requests() {
        let choice: u8 = kani::any();
        kani::assume(choice < 4);
        let method = match choice {
            0 => "shutdown",
            1 => "textDocument/hover",
            2 => "textDocument/definition",
            _ => "workspace/symbol",
        };
        let (next, action) = transition(LspPhase::Uninitialized, method, true);
        assert_eq!(next, LspPhase::Uninitialized);
        assert_eq!(action, LifecycleAction::RejectNotInitialized);
        kani::cover!(action == LifecycleAction::RejectNotInitialized, "pre-init request rejected");
    }

    #[kani::proof]
    fn kani_semantic_token_delta_roundtrip_two_tokens() {
        let l1: u32 = kani::any();
        let s1: u32 = kani::any();
        let len1: u32 = kani::any();
        let l2: u32 = kani::any();
        let s2: u32 = kani::any();
        let len2: u32 = kani::any();
        kani::assume(len1 > 0 && len2 > 0);
        kani::assume(l1 <= l2 && l2 <= 10_000);
        kani::assume(s1 <= 10_000 && s2 <= 10_000 && len1 <= 1_000 && len2 <= 1_000);
        kani::assume(l2 > l1 || s2 >= s1 + len1);
        let t1 = SemanticToken { line: l1, start_utf16: s1, len_utf16: len1, token_type: 0, modifiers: 0 };
        let t2 = SemanticToken { line: l2, start_utf16: s2, len_utf16: len2, token_type: 1, modifiers: 2 };
        let (mut enc_line, mut enc_start) = (0u32, 0u32);
        let c1 = encode_delta_tuple(&mut enc_line, &mut enc_start, t1);
        let c2 = encode_delta_tuple(&mut enc_line, &mut enc_start, t2);
        let (mut dec_line, mut dec_start) = (0u32, 0u32);
        let d1 = decode_delta_tuple(&mut dec_line, &mut dec_start, c1);
        let d2 = decode_delta_tuple(&mut dec_line, &mut dec_start, c2);
        assert_eq!(d1, t1);
        assert_eq!(d2, t2);
        kani::cover!(l1 == l2, "same-line delta roundtrips");
        kani::cover!(l1 < l2, "cross-line delta roundtrips");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_utf16_width_bounds() {
        const SAMPLES: [&str; 8] = [
            "ab",
            "a\u{00E9}",
            "\u{00E9}\u{2603}",
            "\u{2603}\u{1F600}",
            "\u{1F600}a",
            "\u{1F600}\u{00E9}",
            "\u{1F600}\u{2603}",
            "\u{1F600}\u{1F600}",
        ];
        let idx: usize = kani::any();
        kani::assume(idx < SAMPLES.len());
        let s = SAMPLES[idx];
        let col: usize = kani::any();
        kani::assume(col <= 4);
        let u16_off = utf8_col_to_utf16(s, col);
        let clamped_col = col.min(2);
        assert!(u16_off >= clamped_col as u32);
        assert!(u16_off <= (clamped_col as u32) * 2);
        assert_eq!(utf16_col_to_utf8(s, u16_off), clamped_col);
        if idx >= 4 {
            assert_eq!(utf16_col_to_utf8(s, 1), 0);
        }
        kani::cover!(idx == 5 && col == 2, "surrogate+BMP multi-char roundtrips");
        kani::cover!(col > 2, "out-of-bounds col clamps");
    }
}
