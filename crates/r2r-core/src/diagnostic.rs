use crate::suggest;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_FIXES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Notice,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Notice => "notice",
        };
        f.write_str(s)
    }
}

/// 1-based line and 1-based UTF-8 character column span with half-open `end_col`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Span {
    pub line: usize,
    pub col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fix {
    pub span: Span,
    pub replacement: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Related {
    pub path: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub path: Option<String>,
    pub span: Option<Span>,
    pub severity: Severity,
    pub code: Option<String>,
    pub message: String,
    #[serde(default)]
    pub fixes: Vec<Fix>,
    #[serde(default)]
    pub related: Vec<Related>,
}

impl Diagnostic {
    pub fn format_short(&self, fallback_path: &str) -> String {
        let code = self.code.as_deref().unwrap_or("W-LINT");
        let path = self.path.as_deref().unwrap_or(fallback_path);
        match self.span {
            Some(s) => format!("{}[{code}] {path}:{}:{}: {}", self.severity, s.line, s.col, self.message),
            None => format!("{}[{code}] {path}: {}", self.severity, self.message),
        }
    }
}

/// Maps byte offsets in a UTF-8 source buffer to 1-based lines and 1-based character columns.
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<usize>,
    source_len: usize,
}

impl LineIndex {
    pub fn new(source: &str) -> Self {
        let mut line_starts = vec![0];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self {
            line_starts,
            source_len: source.len(),
        }
    }

    /// Converts a byte offset to 1-based `(line, char_col)`.
    ///
    /// When `source` ends with a trailing newline (`\n`), an EOF offset equal to
    /// `source.len()` is clamped onto the end of the final line before the trailing
    /// newline so `line_text(source, line)` and `token_span` stay consistent.
    pub fn line_col(&self, source: &str, byte_offset: usize) -> (usize, usize) {
        let mut off = byte_offset.min(source.len());
        let mut line_idx = match self.line_starts.binary_search(&off) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        if line_idx > 0 && self.line_starts[line_idx] == self.source_len && off == self.source_len {
            line_idx -= 1;
            let line_start = self.line_starts[line_idx];
            let slice = &source[line_start..self.source_len];
            let trimmed = slice
                .strip_suffix("\r\n")
                .or_else(|| slice.strip_suffix('\n'))
                .unwrap_or(slice);
            let col = trimmed.chars().count() + 1;
            return (line_idx + 1, col);
        }
        let line_start = self.line_starts[line_idx];
        while off > line_start && !source.is_char_boundary(off) {
            off -= 1;
        }
        let col = source[line_start..off].chars().count() + 1;
        (line_idx + 1, col)
    }

    /// Converts a byte range `[byte_start, byte_end)` into a 1-based character `Span`.
    pub fn span(&self, source: &str, byte_start: usize, byte_end: usize) -> Span {
        let (line, col) = self.line_col(source, byte_start);
        let (end_line, end_col) = self.line_col(source, byte_end.max(byte_start));
        Span {
            line,
            col,
            end_line,
            end_col,
        }
    }

    /// Returns the text of 1-based `line` without its trailing newline (`\n` or `\r\n`).
    pub fn line_text<'a>(&self, source: &'a str, line: usize) -> Option<&'a str> {
        if line == 0 || source.is_empty() {
            return None;
        }
        let idx = line - 1;
        let &start = self.line_starts.get(idx)?;
        if start == self.source_len {
            return None;
        }
        let end = self
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(self.source_len);
        let slice = &source[start..end];
        Some(slice.strip_suffix("\r\n").or_else(|| slice.strip_suffix('\n')).unwrap_or(slice))
    }

    /// Span covering the non-empty content of a 1-based line (matching `Diagnostic.whole_line`).
    pub fn whole_line_span(&self, source: &str, line: usize) -> Span {
        let text = self.line_text(source, line).unwrap_or("");
        let first_non_ws = text
            .chars()
            .position(|c| !c.is_whitespace())
            .unwrap_or(0);
        let total_chars = text.chars().count();
        Span {
            line,
            col: first_non_ws + 1,
            end_line: line,
            end_col: total_chars + 1,
        }
    }

    /// Zero-allocation span of the first token starting at `byte_start`
    /// (matching `Diagnostic.token_span`).
    pub fn token_span(&self, source: &str, byte_start: usize) -> Span {
        let (line, col) = self.line_col(source, byte_start);
        let text = self.line_text(source, line).unwrap_or("");
        let byte_pos = text
            .char_indices()
            .nth(col.saturating_sub(1))
            .map(|(i, _)| i)
            .unwrap_or(text.len());
        let rest = &text[byte_pos..];
        let token_len = rest
            .chars()
            .take_while(|&c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '?' | '!' | ':' | '@' | '$' | '.')
            })
            .count();
        let width = if token_len > 0 {
            token_len
        } else {
            rest.trim_end().chars().count().max(1)
        };
        Span {
            line,
            col,
            end_line: line,
            end_col: col + width,
        }
    }
}

/// Span of the first token at `byte_start` in `source` (1-based line and UTF-8 char columns).
pub fn token_span(source: &str, byte_start: usize) -> Span {
    LineIndex::new(source).token_span(source, byte_start)
}

fn is_word_before(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_word_after(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '!')
}

/// Build text-replacement fixes for the first whole-word occurrence of `word` inside
/// `source[node_byte_start..node_byte_end]`.
pub fn word_fixes(
    source: &str,
    node_byte_start: usize,
    node_byte_end: usize,
    word: &str,
    near: &[String],
) -> Vec<Fix> {
    if word.is_empty() || near.is_empty() {
        return Vec::new();
    }
    let start = node_byte_start.min(source.len());
    let end = node_byte_end.max(start).min(source.len());
    if !source.is_char_boundary(start) || !source.is_char_boundary(end) {
        return Vec::new();
    }
    let slice = &source[start..end];
    let mut search_from = 0;
    let found_rel = loop {
        let Some(pos) = slice[search_from..].find(word) else {
            break None;
        };
        let rel = search_from + pos;
        let before_ok = slice[..rel]
            .chars()
            .next_back()
            .map_or(true, |c| !is_word_before(c));
        let after_idx = rel + word.len();
        let after_ok = slice[after_idx..]
            .chars()
            .next()
            .map_or(true, |c| !is_word_after(c));
        if before_ok && after_ok {
            break Some(rel);
        }
        let step = slice[rel..].chars().next().map_or(1, char::len_utf8);
        search_from = rel + step;
        if search_from >= slice.len() {
            break None;
        }
    };
    let Some(rel) = found_rel else {
        return Vec::new();
    };
    let index = LineIndex::new(source);
    let span = index.span(source, start + rel, start + rel + word.len());
    near.iter()
        .take(MAX_FIXES)
        .map(|cand| Fix {
            span,
            replacement: cand.clone(),
            label: format!("rename to `{cand}`"),
        })
        .collect()
}

impl Diagnostic {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            path: None,
            span: None,
            severity: Severity::Error,
            code: None,
            message: message.into(),
            fixes: Vec::new(),
            related: Vec::new(),
        }
    }

    pub fn at(
        path: impl Into<String>,
        span: Span,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path: Some(path.into()),
            span: Some(span),
            severity: Severity::Error,
            code: Some(code.into()),
            message: message.into(),
            fixes: Vec::new(),
            related: Vec::new(),
        }
    }

    /// Build a `CompileError` at `[byte_start, byte_end)` with optional typo suggestions and fixes.
    pub fn bad<I, S>(
        path: impl Into<String>,
        source: &str,
        byte_start: usize,
        byte_end: usize,
        code: impl Into<String>,
        message: impl Into<String>,
        word: Option<&str>,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let near = match word {
            Some(w) => suggest::nearest_n(w, candidates, MAX_FIXES),
            None => Vec::new(),
        };
        let mut msg = message.into();
        if !near.is_empty() {
            let joined = near
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(" or ");
            msg.push_str(&format!("; did you mean {joined}?"));
        }
        let span = token_span(source, byte_start);
        let fixes = match word {
            Some(w) => word_fixes(source, byte_start, byte_end, w, &near),
            None => Vec::new(),
        };
        let diag = Diagnostic {
            path: Some(path.into()),
            span: Some(span),
            severity: Severity::Error,
            code: Some(code.into()),
            message: msg,
            fixes,
            related: Vec::new(),
        };
        CompileError {
            diagnostics: vec![diag],
            suggestions: near,
        }
    }

    /// Render the diagnostic in rustc-style text format (matching `R2rCore::Diagnostic#to_text`).
    pub fn to_text(&self, source: Option<&str>) -> String {
        let header = match &self.code {
            Some(code) => format!("{}[{}]: {}", self.severity, code, self.message),
            None => format!("{}: {}", self.severity, self.message),
        };
        let Some(path) = &self.path else {
            return header;
        };

        let mut out = vec![header];
        let width = self.span.map(|s| s.line.to_string().len()).unwrap_or(1);
        let gutter = " ".repeat(width + 2);
        let arrow_pad = " ".repeat(width + 1);
        let loc_suffix = match self.span {
            Some(s) => format!(":{}:{}", s.line, s.col),
            None => String::new(),
        };
        out.push(format!("{arrow_pad}--> {path}{loc_suffix}"));

        let index = source.map(LineIndex::new);
        if let (Some(span), Some(src), Some(idx)) = (self.span, source, index.as_ref()) {
            if let Some(text) = idx.line_text(src, span.line) {
                let stop = if span.end_line == span.line {
                    span.end_col
                } else {
                    text.chars().count() + 1
                };
                let carets = "^".repeat(stop.saturating_sub(span.col).max(1));
                let spaces = " ".repeat(span.col.saturating_sub(1));
                out.push(format!("{gutter}|"));
                out.push(format!(" {:>width$} | {text}", span.line));
                out.push(format!("{gutter}| {spaces}{carets}"));
            }
        }

        for fix in self.fixes.iter().take(MAX_FIXES) {
            let line = fixed_line(source, index.as_ref(), fix);
            out.push(format!("{gutter}= fix: {line}"));
        }
        for rel in &self.related {
            out.push(format!(
                "{gutter}= note: {} at {}:{}",
                rel.message, rel.path, rel.line
            ));
        }

        out.join("\n")
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

fn fixed_line(source: Option<&str>, index: Option<&LineIndex>, fix: &Fix) -> String {
    if fix.span.end_line != fix.span.line {
        return fix.replacement.trim().to_string();
    }
    let Some((src, idx)) = source.zip(index) else {
        return fix.replacement.trim().to_string();
    };
    let Some(text) = idx.line_text(src, fix.span.line) else {
        return fix.replacement.trim().to_string();
    };
    let mut chars: Vec<char> = text.chars().collect();
    let start = fix.span.col.saturating_sub(1).min(chars.len());
    let end = fix.span.end_col.saturating_sub(1).clamp(start, chars.len());
    chars.splice(start..end, fix.replacement.chars());
    chars.into_iter().collect::<String>().trim().to_string()
}

/// Unified compile error carrying one or more `Diagnostic`s and suggestion names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    pub diagnostics: Vec<Diagnostic>,
    pub suggestions: Vec<String>,
}

impl CompileError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            diagnostics: vec![Diagnostic::error(message)],
            suggestions: Vec::new(),
        }
    }

    pub fn from_diagnostic(diag: Diagnostic) -> Self {
        Self {
            diagnostics: vec![diag],
            suggestions: Vec::new(),
        }
    }

    pub fn from_diagnostics(diagnostics: Vec<Diagnostic>) -> Self {
        Self {
            diagnostics,
            suggestions: Vec::new(),
        }
    }

    pub fn with_suggestions(mut self, suggestions: Vec<String>) -> Self {
        self.suggestions = suggestions;
        self
    }

    pub fn render(&self, source: Option<&str>) -> String {
        self.diagnostics
            .iter()
            .map(|d| d.to_text(source))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(None))
    }
}

impl std::error::Error for CompileError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multibyte_utf8_token_span() {
        let src = "x = \"héé\"; serve :deamon\n";
        let byte_start = src.find(":deamon").unwrap();
        let span = token_span(src, byte_start);
        assert_eq!(
            span,
            Span {
                line: 1,
                col: 18,
                end_line: 1,
                end_col: 25
            }
        );
    }

    #[test]
    fn non_token_falls_back_to_rest_of_line() {
        let src = "(1 + 2)\n";
        let span = token_span(src, 0);
        assert_eq!(
            span,
            Span {
                line: 1,
                col: 1,
                end_line: 1,
                end_col: 8
            }
        );
    }

    #[test]
    fn word_fixes_whole_word_matching() {
        let src = "serve_all :serve\n";
        let fixes = word_fixes(src, 0, src.len(), "serve", &["server".to_string()]);
        assert_eq!(fixes.len(), 1);
        assert_eq!(
            fixes[0],
            Fix {
                span: Span {
                    line: 1,
                    col: 12,
                    end_line: 1,
                    end_col: 17
                },
                replacement: "server".to_string(),
                label: "rename to `server`".to_string(),
            }
        );
    }

    #[test]
    fn rustc_rendering_and_json_roundtrip() {
        let src = "cli \"app\"\n    serve :deamon, :indexer\n";
        let line2_start = src.find("serve").unwrap();
        let line2_end = src.len();
        let mut err = Diagnostic::bad(
            "app.rbst",
            src,
            line2_start,
            line2_end,
            "E-COMPOSE-UNKNOWN-PART",
            "no part `deamon`",
            Some("deamon"),
            ["daemon", "indexer"],
        );
        err.diagnostics[0].related.push(Related {
            path: "app.rbst".to_string(),
            line: 1,
            col: 1,
            message: "`daemon` is declared".to_string(),
        });

        assert_eq!(err.suggestions, vec!["daemon".to_string()]);
        let rendered = err.render(Some(src));
        assert!(rendered.contains("error[E-COMPOSE-UNKNOWN-PART]: no part `deamon`; did you mean `daemon`?"));
        assert!(rendered.contains("--> app.rbst:2:5"));
        assert!(rendered.contains(" 2 |     serve :deamon, :indexer"));
        assert!(rendered.contains("= fix: serve :daemon, :indexer"));
        assert!(rendered.contains("= note: `daemon` is declared at app.rbst:1"));

        let json = err.diagnostics[0].to_json();
        let parsed: Diagnostic = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, err.diagnostics[0]);
    }

    #[test]
    fn line_index_handles_trailing_newline_eof_consistently() {
        let src = "hello\n";
        let idx = LineIndex::new(src);
        let (line, col) = idx.line_col(src, src.len());
        assert_eq!((line, col), (1, 6));
        assert_eq!(idx.line_text(src, line), Some("hello"));
        let eof_span = idx.token_span(src, src.len());
        assert_eq!(
            eof_span,
            Span {
                line: 1,
                col: 6,
                end_line: 1,
                end_col: 7,
            }
        );

        let empty = "";
        let empty_idx = LineIndex::new(empty);
        assert_eq!(empty_idx.line_col(empty, 0), (1, 1));
        assert_eq!(empty_idx.line_text(empty, 1), None);
        assert_eq!(
            empty_idx.token_span(empty, 0),
            Span {
                line: 1,
                col: 1,
                end_line: 1,
                end_col: 2,
            }
        );
    }
}
