use crate::diagnostic::{CompileError, Diagnostic, Span};
use std::fmt;

/// Flags parsed from a Ruby regular expression literal (`/pattern/mix`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegexFlags {
    /// Ruby `/m` ("dot matches newline"), mapped to Rust `(?s)`.
    pub multi_line: bool,
    /// Ruby `/i`, mapped to Rust `(?i)`.
    pub ignore_case: bool,
    /// Ruby `/x`, mapped to Rust `(?x)`.
    pub extended: bool,
}

impl RegexFlags {
    /// Parse flag characters (such as the closing delimiter slice `"/mi"` or `"mi"`).
    pub fn from_closing_slice(slice: &[u8]) -> Self {
        let mut flags = Self::default();
        for &b in slice {
            match b {
                b'm' => flags.multi_line = true,
                b'i' => flags.ignore_case = true,
                b'x' => flags.extended = true,
                _ => {}
            }
        }
        flags
    }
}

/// Error returned when a Ruby regex uses syntax unsupported by Rust's `regex` crate
/// or with incompatible semantics between Onigmo and Rust `regex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexError {
    pub message: String,
}

impl RegexError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn into_compile_error(self, path: &str, span: Span) -> CompileError {
        CompileError::from_diagnostic(Diagnostic::at(path, span, "E-REGEX", self.message))
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RegexError {}

const POSIX_WORD: &str = r"\p{Alphabetic}\p{M}\p{Nd}\p{Pc}";

fn short_class(ch: char) -> Option<&'static str> {
    match ch {
        'd' => Some("0-9"),
        'w' => Some("0-9A-Za-z_"),
        's' => Some(r" \t\r\n\f\x0B"),
        _ => None,
    }
}

fn is_ascii_punct(ch: char) -> bool {
    matches!(ch as u32, 0x21..=0x2F | 0x3A..=0x40 | 0x5B..=0x60 | 0x7B..=0x7E)
}

fn translate_property(name: &str) -> Result<String, RegexError> {
    let rust = match name {
        "Space" => "White_Space",
        "Emoji_Presentation" => "Emoji_Presentation",
        "Extended_Pictographic" => "Extended_Pictographic",
        _ => {
            return Err(RegexError::new(format!(
                "\\p{{{name}}} is not supported (only \\p{{Space}}, \\p{{Emoji_Presentation}}, \\p{{Extended_Pictographic}})"
            )));
        }
    };
    Ok(format!("\\p{{{rust}}}"))
}

fn translate_posix(caret: &str, name: &str) -> Result<&'static str, RegexError> {
    if name == "word" && caret.is_empty() {
        Ok(POSIX_WORD)
    } else {
        Err(RegexError::new(format!(
            "POSIX class [:{caret}{name}:] is not supported (only [:word:])"
        )))
    }
}

fn translate_escape(nxt: char, in_class: bool) -> Result<String, RegexError> {
    match nxt {
        'A' | 'z' | 'b' | 'B' => {
            if in_class {
                return Err(RegexError::new(format!(
                    "\\{nxt} inside a character class is not supported"
                )));
            }
            Ok(format!("\\{nxt}"))
        }
        'Z' => Err(RegexError::new(
            "escape \\Z is not supported (Ruby and Rust differ; use \\z for end of string)",
        )),
        '1'..='9' => Err(RegexError::new(format!(
            "backreference \\{nxt} is not supported"
        ))),
        'n' | 't' | 'r' | 'f' | 'v' | 'x' => Ok(format!("\\{nxt}")),
        'd' | 'w' | 's' => {
            let expanded = short_class(nxt).expect("d/w/s handled");
            if in_class {
                Ok(expanded.to_string())
            } else {
                Ok(format!("[{expanded}]"))
            }
        }
        'D' | 'W' | 'S' => {
            if in_class {
                return Err(RegexError::new(format!(
                    "negated shorthand \\{nxt} inside a character class is not supported"
                )));
            }
            let lower = nxt.to_ascii_lowercase();
            let expanded = short_class(lower).expect("D/W/S handled");
            Ok(format!("[^{expanded}]"))
        }
        '<' | '>' => Err(RegexError::new(format!(
            "\\{nxt} is a word boundary in Rust, not an escape"
        ))),
        c if is_ascii_punct(c) => Ok(format!("\\{c}")),
        other => Err(RegexError::new(format!(
            "escape \\{other} is not supported (Ruby and Rust differ, or Rust lacks it)"
        ))),
    }
}

fn match_property(rest: &str) -> Option<(&str, usize)> {
    let after = rest.strip_prefix(r"\p{")?;
    let end = after.find('}')?;
    let name = &after[..end];
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some((name, 3 + end + 1))
    } else {
        None
    }
}

fn match_unicode4(rest: &str) -> Option<(&str, usize)> {
    let after = rest.strip_prefix(r"\u")?;
    if after.len() >= 4 && after.as_bytes()[..4].iter().all(u8::is_ascii_hexdigit) {
        Some((&after[..4], 6))
    } else {
        None
    }
}

fn match_posix(rest: &str) -> Option<(&str, &str, usize)> {
    let after = rest.strip_prefix("[:")?;
    let (caret, after_caret) = if let Some(s) = after.strip_prefix('^') {
        ("^", s)
    } else {
        ("", after)
    };
    let end = after_caret.find(":]")?;
    let name = &after_caret[..end];
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some((caret, name, 2 + caret.len() + end + 2))
    } else {
        None
    }
}

/// Translate the body of a Ruby (Onigmo) regex into Rust `regex` syntax without flag prefix.
pub fn translate_body(src: &str) -> Result<String, RegexError> {
    let mut out = String::with_capacity(src.len() + 8);
    let mut in_class = false;
    let mut quant = false;
    let mut i = 0;
    let bytes = src.as_bytes();

    while i < bytes.len() {
        let rest = &src[i..];
        let ch = rest.chars().next().expect("i < bytes.len()");

        if ch == '\\' {
            if let Some((prop_name, consumed)) = match_property(rest) {
                out.push_str(&translate_property(prop_name)?);
                quant = false;
                i += consumed;
                continue;
            }
            if let Some((hex, consumed)) = match_unicode4(rest) {
                out.push_str(&format!("\\x{{{hex}}}"));
                quant = false;
                i += consumed;
                continue;
            }
            let after_bs = &rest[1..];
            let Some(nxt) = after_bs.chars().next() else {
                return Err(RegexError::new("pattern ends with a lone backslash"));
            };
            out.push_str(&translate_escape(nxt, in_class)?);
            quant = false;
            i += 1 + nxt.len_utf8();
        } else if in_class && ch == '[' {
            if let Some((caret, name, consumed)) = match_posix(rest) {
                out.push_str(translate_posix(caret, name)?);
                i += consumed;
            } else {
                return Err(RegexError::new(
                    "nested or POSIX character classes are not supported",
                ));
            }
        } else if in_class {
            if ch == ']' {
                in_class = false;
                quant = false;
            }
            out.push(ch);
            i += ch.len_utf8();
        } else if ch == '[' {
            in_class = true;
            out.push('[');
            i += 1;
            if src[i..].starts_with('^') {
                out.push('^');
                i += 1;
            }
            if src[i..].starts_with(']') {
                return Err(RegexError::new(
                    "a literal ] at the start of a class is not supported",
                ));
            }
        } else if ch == '(' {
            if src[i + 1..].starts_with('?') {
                let after_q = &src[i + 2..];
                if after_q.starts_with('=') || after_q.starts_with('!') {
                    return Err(RegexError::new("lookahead is not supported"));
                }
                if after_q.starts_with("<=") || after_q.starts_with("<!") {
                    return Err(RegexError::new("lookbehind is not supported"));
                }
                if after_q.starts_with('>') {
                    return Err(RegexError::new("atomic groups are not supported"));
                }
                out.push_str("(?");
                i += 2;
            } else {
                out.push('(');
                i += 1;
            }
            quant = false;
        } else if matches!(ch, '+' | '*' | '?' | '}') {
            if quant && ch == '+' {
                return Err(RegexError::new("possessive quantifiers are not supported"));
            }
            quant = !(quant && ch == '?');
            out.push(ch);
            i += 1;
        } else {
            quant = false;
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    if in_class {
        return Err(RegexError::new("unterminated character class"));
    }

    Ok(out)
}

/// Translate a Ruby regex source and flags into a Rust `regex` crate pattern string.
///
/// Ruby `^` and `$` are always line anchors, hence the unconditional `(?m)`.
/// Ruby `/m` means "dot matches newline", which is `(?s)` in Rust.
pub fn translate(src: &str, flags: RegexFlags) -> Result<String, RegexError> {
    let mut flag_str = String::from("m");
    if flags.multi_line {
        flag_str.push('s');
    }
    if flags.ignore_case {
        flag_str.push('i');
    }
    if flags.extended {
        flag_str.push('x');
    }
    let body = translate_body(src)?;
    Ok(format!("(?{flag_str}){body}"))
}

/// Translate a Ruby regex, converting any error into an `E-REGEX` `CompileError`.
pub fn translate_with_span(
    src: &str,
    flags: RegexFlags,
    path: &str,
    span: Span,
) -> Result<String, CompileError> {
    translate(src, flags).map_err(|e| e.into_compile_error(path, span))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_and_anchors() {
        assert_eq!(
            translate(r"\Ahello\z", RegexFlags::default()).unwrap(),
            r"(?m)\Ahello\z"
        );
        assert_eq!(
            translate(
                "foo.bar",
                RegexFlags {
                    multi_line: true,
                    ignore_case: true,
                    extended: true,
                }
            )
            .unwrap(),
            "(?msix)foo.bar"
        );
        assert_eq!(
            RegexFlags::from_closing_slice(b"/mi"),
            RegexFlags {
                multi_line: true,
                ignore_case: true,
                extended: false,
            }
        );
    }

    #[test]
    fn shorthand_and_class_expansions() {
        assert_eq!(
            translate_body(r"\d+\w*\s?").unwrap(),
            r"[0-9]+[0-9A-Za-z_]*[ \t\r\n\f\x0B]?"
        );
        assert_eq!(
            translate_body(r"[\d_]+").unwrap(),
            "[0-9_]+"
        );
        assert_eq!(
            translate_body(r"\D\W\S").unwrap(),
            r"[^0-9][^0-9A-Za-z_][^ \t\r\n\f\x0B]"
        );
        assert_eq!(
            translate_body(r"[[:word:]]+").unwrap(),
            r"[\p{Alphabetic}\p{M}\p{Nd}\p{Pc}]+"
        );
        assert_eq!(
            translate_body(r"\p{Space}\u00A0").unwrap(),
            r"\p{White_Space}\x{00A0}"
        );
        assert_eq!(
            translate_body(r"a+?b*?c??d{1,3}?").unwrap(),
            "a+?b*?c??d{1,3}?"
        );
        assert_eq!(
            translate_body(r"café\.\-").unwrap(),
            r"café\.\-"
        );
    }

    #[test]
    fn rejects_unsupported_ruby_features() {
        let bad_cases = [
            (r"(a)\1", "backreference"),
            (r"foo(?=bar)", "lookahead"),
            (r"foo(?!bar)", "lookahead"),
            (r"(?<=foo)bar", "lookbehind"),
            (r"(?<!foo)bar", "lookbehind"),
            (r"(?>abc)", "atomic"),
            (r"a++", "possessive"),
            (r"a*+", "possessive"),
            (r"a?+", "possessive"),
            (r"a{1,2}+", "possessive"),
            (r"abc\Z", "\\Z"),
            (r"[\D]", "negated shorthand"),
            (r"[\A]", "character class"),
            (r"[[:digit:]]", "POSIX"),
            (r"[[:^word:]]", "POSIX"),
            (r"\p{Letter}", "\\p{Letter}"),
            (r"[abc", "unterminated"),
            (r"[]a]", "literal ]"),
            (r"[^]a]", "literal ]"),
            (r"[[a]]", "nested"),
            (r"abc\", "lone backslash"),
            (r"\<word\>", "word boundary"),
        ];
        for (pat, expected_substr) in bad_cases {
            let err = translate(pat, RegexFlags::default())
                .expect_err(&format!("expected error for pattern: {pat}"));
            assert!(
                err.message.contains(expected_substr),
                "pattern {pat:?}: expected {expected_substr:?} in {:?}",
                err.message
            );
        }
    }

    #[test]
    fn converts_error_to_compile_error() {
        let span = Span {
            line: 3,
            col: 5,
            end_line: 3,
            end_col: 15,
        };
        let err = translate_with_span("(?=foo)", RegexFlags::default(), "app.rbst", span)
            .expect_err("lookahead should fail");
        assert_eq!(err.diagnostics.len(), 1);
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-REGEX"));
        assert_eq!(err.diagnostics[0].path.as_deref(), Some("app.rbst"));
        assert_eq!(err.diagnostics[0].span, Some(span));
    }
}
