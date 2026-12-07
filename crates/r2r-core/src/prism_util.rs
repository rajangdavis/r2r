use crate::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Pure value describing one field on a declaration (mirrors `R2rCore::FieldHeader`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldHeader {
    pub name: String,
    pub kind: String,
    pub ty: String,
    pub line: usize,
}

/// Pure header of one top-level declaration (mirrors `R2rCore::DeclHeader`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclHeader {
    pub kind: String,
    pub name: String,
    pub fields: Vec<FieldHeader>,
    pub refs: BTreeMap<String, String>,
    pub span: Span,
}

/// A parsed DSL call with positional arguments, keyword arguments, and optional block.
#[derive(Debug)]
pub struct DslCall<'a> {
    pub name: String,
    pub loc: ruby_prism::Location<'a>,
    pub pos: Vec<ruby_prism::Node<'a>>,
    pub kw: Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>,
    pub block: Option<ruby_prism::BlockNode<'a>>,
}

impl<'a> DslCall<'a> {
    /// Extract a `DslCall` from a receiverless Prism `CallNode`.
    pub fn from_call(
        call: &ruby_prism::CallNode<'a>,
        index: &LineIndex,
        path: &str,
        source: &str,
    ) -> Result<Self, CompileError> {
        if call.receiver().is_some() {
            let span = node_token_span(index, source, &call.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                span,
                "E-SYNTAX",
                "expected a bare DSL call without a receiver",
            )));
        }
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let mut pos = Vec::new();
        let mut kw = Vec::new();
        let mut seen_keys = HashSet::new();

        if let Some(args) = call.arguments() {
            for arg in args.arguments().iter() {
                if let Some(kw_hash) = arg.as_keyword_hash_node() {
                    for elem in kw_hash.elements().iter() {
                        let Some(assoc) = elem.as_assoc_node() else {
                            let span = node_span(index, source, &elem.location());
                            return Err(CompileError::from_diagnostic(Diagnostic::at(
                                path,
                                span,
                                "E-SYNTAX",
                                "splat keyword arguments are not supported in DSL calls",
                            )));
                        };
                        let key_node = assoc.key();
                        let Some(key_name) = as_symbol_or_string(&key_node) else {
                            let span = node_span(index, source, &key_node.location());
                            return Err(CompileError::from_diagnostic(Diagnostic::at(
                                path,
                                span,
                                "E-SYNTAX",
                                "keyword argument key must be a symbol or string",
                            )));
                        };
                        if !seen_keys.insert(key_name.clone()) {
                            let span = node_span(index, source, &key_node.location());
                            return Err(CompileError::from_diagnostic(Diagnostic::at(
                                path,
                                span,
                                "E-SYNTAX",
                                format!("duplicate keyword argument `{key_name}`"),
                            )));
                        }
                        kw.push((key_name, key_node.location(), assoc.value()));
                    }
                } else {
                    pos.push(arg);
                }
            }
        }

        let block = match call.block() {
            None => None,
            Some(blk) => match blk.as_block_node() {
                Some(b) => Some(b),
                None => {
                    let span = node_span(index, source, &blk.location());
                    return Err(CompileError::from_diagnostic(Diagnostic::at(
                        path,
                        span,
                        "E-SYNTAX",
                        "block argument (&expr) is not supported on DSL calls",
                    )));
                }
            },
        };

        Ok(Self {
            name,
            loc: call.location(),
            pos,
            kw,
            block,
        })
    }

    pub fn kw_get(&self, key: &str) -> Option<&ruby_prism::Node<'a>> {
        self.kw.iter().find(|(k, _, _)| k == key).map(|(_, _, v)| v)
    }

    pub fn kw_entry(
        &self,
        key: &str,
    ) -> Option<(&ruby_prism::Location<'a>, &ruby_prism::Node<'a>)> {
        self.kw
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, loc, v)| (loc, v))
    }
}

/// Wrapper around `ruby_prism::ParseResult` paired with its source text and `LineIndex`.
pub struct ParsedFile<'a> {
    pub path: String,
    pub source: &'a str,
    pub index: LineIndex,
    result: ruby_prism::ParseResult<'a>,
}

impl<'a> ParsedFile<'a> {
    pub fn parse(path: impl Into<String>, source: &'a str) -> Result<Self, CompileError> {
        let path = path.into();
        let (result, index) = parse_source(&path, source)?;
        Ok(Self {
            path,
            source,
            index,
            result,
        })
    }

    pub fn result(&self) -> &ruby_prism::ParseResult<'a> {
        &self.result
    }

    pub fn top_level_calls(&'a self) -> Result<Vec<DslCall<'a>>, CompileError> {
        top_level_calls(&self.result, &self.index, &self.path, self.source)
    }

    pub fn span(&self, loc: &ruby_prism::Location<'_>) -> Span {
        node_span(&self.index, self.source, loc)
    }

    pub fn token_span(&self, loc: &ruby_prism::Location<'_>) -> Span {
        node_token_span(&self.index, self.source, loc)
    }
}

/// Parse Ruby/DSL source with `ruby_prism`, converting syntax errors into `E-SYNTAX` diagnostics.
pub fn parse_source<'a>(
    path: &str,
    source: &'a str,
) -> Result<(ruby_prism::ParseResult<'a>, LineIndex), CompileError> {
    let result = ruby_prism::parse(source.as_bytes());
    let index = LineIndex::new(source);
    let diagnostics: Vec<Diagnostic> = result
        .errors()
        .map(|err| {
            let loc = err.location();
            let span = node_span(&index, source, &loc);
            let msg = String::from_utf8_lossy(err.message()).into_owned();
            Diagnostic::at(path, span, "E-SYNTAX", msg)
        })
        .collect();
    if !diagnostics.is_empty() {
        return Err(CompileError::from_diagnostics(diagnostics));
    }
    Ok((result, index))
}

/// Compute the `(byte_start, byte_end)` offset range of a Prism `Location` within `source`.
pub fn loc_byte_range(source: &str, loc: &ruby_prism::Location<'_>) -> (usize, usize) {
    let src = source.as_bytes();
    let slice = loc.as_slice();
    let base = src.as_ptr() as usize;
    let ptr = slice.as_ptr() as usize;
    if ptr >= base && ptr <= base + src.len() {
        let start = ptr - base;
        let end = (start + slice.len()).min(src.len());
        (start, end)
    } else {
        (0, 0)
    }
}

/// Full 1-based UTF-8 character span of a Prism `Location`.
pub fn node_span(index: &LineIndex, source: &str, loc: &ruby_prism::Location<'_>) -> Span {
    let (start, end) = loc_byte_range(source, loc);
    index.span(source, start, end)
}

/// First-token 1-based UTF-8 character span at the start of a Prism `Location`.
pub fn node_token_span(index: &LineIndex, source: &str, loc: &ruby_prism::Location<'_>) -> Span {
    let (start, _) = loc_byte_range(source, loc);
    index.token_span(source, start)
}

/// Extract every top-level DSL call from a parsed file.
pub fn top_level_calls<'a>(
    result: &'a ruby_prism::ParseResult<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(program) = result.node().as_program_node() else {
        return Ok(Vec::new());
    };
    collect_calls(program.statements().body().iter(), index, path, source)
}

/// Extract every direct child DSL call inside a block (matching `DeclHeader.children`).
pub fn block_children<'a>(
    block: &ruby_prism::BlockNode<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<DslCall<'a>>, CompileError> {
    let Some(body) = block.body() else {
        return Ok(Vec::new());
    };
    let Some(stmts) = body.as_statements_node() else {
        let span = node_token_span(index, source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            span,
            "E-SYNTAX",
            "expected a list of DSL calls inside block",
        )));
    };
    collect_calls(stmts.body().iter(), index, path, source)
}

fn collect_calls<'a>(
    nodes: impl Iterator<Item = ruby_prism::Node<'a>>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<Vec<DslCall<'a>>, CompileError> {
    let mut out = Vec::new();
    for node in nodes {
        let Some(call) = node.as_call_node() else {
            let span = node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                span,
                "E-SYNTAX",
                "expected a DSL call statement",
            )));
        };
        out.push(DslCall::from_call(&call, index, path, source)?);
    }
    Ok(out)
}

pub fn as_string(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = node.as_string_node() {
        return std::str::from_utf8(s.unescaped()).ok().map(str::to_string);
    }
    if let Some(interp) = node.as_interpolated_string_node() {
        let mut out = String::new();
        for part in interp.parts().iter() {
            let s = part.as_string_node()?;
            out.push_str(std::str::from_utf8(s.unescaped()).ok()?);
        }
        return Some(out);
    }
    None
}

pub fn as_symbol(node: &ruby_prism::Node<'_>) -> Option<String> {
    let s = node.as_symbol_node()?;
    std::str::from_utf8(s.unescaped()).ok().map(str::to_string)
}

pub fn as_symbol_or_string(node: &ruby_prism::Node<'_>) -> Option<String> {
    as_symbol(node).or_else(|| as_string(node))
}

fn parse_ruby_int_slice(raw: &str) -> Option<i64> {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    let (neg, rest) = if let Some(r) = cleaned.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = cleaned.strip_prefix('+') {
        (false, r)
    } else {
        (false, cleaned.as_str())
    };
    let (radix, digits) = if let Some(r) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B")) {
        (2, r)
    } else if let Some(r) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O")) {
        (8, r)
    } else if let Some(r) = rest.strip_prefix("0d").or_else(|| rest.strip_prefix("0D")) {
        (10, r)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    if digits.is_empty() {
        return None;
    }
    if neg {
        let mag = u64::from_str_radix(digits, radix).ok()?;
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(mag).ok().map(|v| -v)
        }
    } else {
        i64::from_str_radix(digits, radix).ok()
    }
}

pub fn as_i64(node: &ruby_prism::Node<'_>) -> Option<i64> {
    if let Some(int_node) = node.as_integer_node() {
        let raw = std::str::from_utf8(int_node.location().as_slice()).ok()?;
        return parse_ruby_int_slice(raw);
    }
    if let Some(call) = node.as_call_node() {
        if call.arguments().is_none() && call.block().is_none() {
            let name = call.name().as_slice();
            if let Some(recv) = call.receiver() {
                if name == b"-@" {
                    return as_i64(&recv)?.checked_neg();
                } else if name == b"+@" {
                    return as_i64(&recv);
                }
            }
        }
    }
    None
}

pub fn as_f64(node: &ruby_prism::Node<'_>) -> Option<f64> {
    if let Some(f_node) = node.as_float_node() {
        let raw = std::str::from_utf8(f_node.location().as_slice()).ok()?;
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        return cleaned.parse::<f64>().ok();
    }
    if let Some(call) = node.as_call_node() {
        if call.arguments().is_none() && call.block().is_none() {
            let name = call.name().as_slice();
            if let Some(recv) = call.receiver() {
                if name == b"-@" {
                    return as_f64(&recv).map(|v| -v);
                } else if name == b"+@" {
                    return as_f64(&recv);
                }
            }
        }
    }
    None
}

pub fn as_bool(node: &ruby_prism::Node<'_>) -> Option<bool> {
    if node.as_true_node().is_some() {
        Some(true)
    } else if node.as_false_node().is_some() {
        Some(false)
    } else {
        None
    }
}

/// Extract a list of strings/symbols from `%w[...]`, `%i[...]`, `["a", "b"]`, or `[:a, :b]`.
pub fn as_string_array(node: &ruby_prism::Node<'_>) -> Option<Vec<String>> {
    let arr = node.as_array_node()?;
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        out.push(as_symbol_or_string(&elem)?);
    }
    Some(out)
}

/// Byte-for-byte length-preserving rewrite of standalone `when` calls to `whn_`
/// so Ruby Prism parses NSH `when <cond> do ... end` outside `case` without shifting spans.
pub fn normalize_nsh_when(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut in_comment = false;
    while i < b.len() {
        if in_comment {
            if b[i] == b'\n' { in_comment = false; }
            i += 1;
            continue;
        }
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if b[i] == b'"' { in_dq = false; }
            i += 1;
            continue;
        }
        if in_sq {
            if b[i] == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if b[i] == b'\'' { in_sq = false; }
            i += 1;
            continue;
        }
        match b[i] {
            b'#' => { in_comment = true; i += 1; }
            b'"' => { in_dq = true; i += 1; }
            b'\'' => { in_sq = true; i += 1; }
            _ if i + 4 <= b.len() && &b[i..i + 4] == b"when" => {
                let prev_ok = i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b';');
                let next_ok = i + 4 == b.len() || matches!(b[i + 4], b' ' | b'\t' | b'(');
                if prev_ok && next_ok {
                    out[i..i + 4].copy_from_slice(b"whn_");
                }
                i += 4;
            }
            _ => { i += 1; }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Fast lexical check whether `src` begins with an NSH root (`nsh ...` or `ui ..., crate: :nsh`),
/// handling leading comments/blank lines, multiline headers, and quoted strings.
pub fn looks_like_nsh_source(src: &str) -> bool {
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < b.len() && b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        break;
    }
    if i >= b.len() {
        return false;
    }
    if b[i..].starts_with(b"nsh") {
        let next = b.get(i + 3).copied();
        return next.is_none() || matches!(next, Some(b' ' | b'\t' | b'\r' | b'\n' | b'('));
    }
    if !b[i..].starts_with(b"ui") || !matches!(b.get(i + 2), Some(b' ' | b'\t' | b'(')) {
        return false;
    }
    i += 2;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut in_comment = false;
    let mut paren_depth: usize = 0;
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < b.len() {
        if in_comment {
            if b[i] == b'\n' { in_comment = false; }
            i += 1;
            continue;
        }
        if in_dq {
            if b[i] == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if b[i] == b'"' { in_dq = false; }
            i += 1;
            continue;
        }
        if in_sq {
            if b[i] == b'\\' && i + 1 < b.len() { i += 2; continue; }
            if b[i] == b'\'' { in_sq = false; }
            i += 1;
            continue;
        }
        match b[i] {
            b'#' => { in_comment = true; i += 1; }
            b'"' => { in_dq = true; i += 1; }
            b'\'' => { in_sq = true; i += 1; }
            b'(' => { paren_depth += 1; i += 1; }
            b')' => { paren_depth = paren_depth.saturating_sub(1); i += 1; }
            b'{' if paren_depth == 0 => return false,
            _ if b[i..].starts_with(b"do")
                && (i == 0 || (!is_ident(b[i - 1]) && b[i - 1] != b':'))
                && b.get(i + 2).is_none_or(|&c| !is_ident(c) && c != b':') =>
            {
                return false;
            }
            _ if b[i..].starts_with(b"crate:")
                && (i == 0 || (!is_ident(b[i - 1]) && b[i - 1] != b':')) =>
            {
                let mut j = i + b"crate:".len();
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b[j..].starts_with(b":nsh") && b.get(j + 4).is_none_or(|&c| !is_ident(c)) {
                    return true;
                }
                if b[j..].starts_with(b"\"nsh\"") || b[j..].starts_with(b"'nsh'") {
                    return true;
                }
                i += b"crate:".len();
            }
            _ => { i += 1; }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rbst_dsl_calls_and_literals() {
        let src = r#"
cli "calc", version: "0.1.0" do
  command :add, tags: %i[math basic], limit: 100, ratio: -2.5, enabled: true do
    arg :a, :i64
    arg :b, :i64, default: -7
  end
end
"#;
        let parsed = ParsedFile::parse("calc.rbst", src).unwrap();
        let top = parsed.top_level_calls().unwrap();
        assert_eq!(top.len(), 1);
        let cli = &top[0];
        assert_eq!(cli.name, "cli");
        assert_eq!(as_string(&cli.pos[0]).as_deref(), Some("calc"));
        assert_eq!(
            as_string(cli.kw_get("version").unwrap()).as_deref(),
            Some("0.1.0")
        );

        let cli_children =
            block_children(cli.block.as_ref().unwrap(), &parsed.index, &parsed.path, parsed.source)
                .unwrap();
        assert_eq!(cli_children.len(), 1);
        let cmd = &cli_children[0];
        assert_eq!(cmd.name, "command");
        assert_eq!(as_symbol(&cmd.pos[0]).as_deref(), Some("add"));
        assert_eq!(
            as_string_array(cmd.kw_get("tags").unwrap()),
            Some(vec!["math".to_string(), "basic".to_string()])
        );
        assert_eq!(as_i64(cmd.kw_get("limit").unwrap()), Some(100));
        assert_eq!(as_f64(cmd.kw_get("ratio").unwrap()), Some(-2.5));
        assert_eq!(as_bool(cmd.kw_get("enabled").unwrap()), Some(true));

        let args =
            block_children(cmd.block.as_ref().unwrap(), &parsed.index, &parsed.path, parsed.source)
                .unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(as_i64(args[1].kw_get("default").unwrap()), Some(-7));
    }

    #[test]
    fn refuses_duplicate_keyword_keys() {
        let src = r#"cli "calc", version: "0.1.0", version: "0.2.0""#;
        let parsed = ParsedFile::parse("dup.rbst", src).unwrap();
        let err = parsed.top_level_calls().unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SYNTAX"));
        assert!(err.diagnostics[0].message.contains("duplicate keyword"));
    }

    #[test]
    fn reports_syntax_errors_with_e_syntax() {
        let src = "cli \"calc\" do\n  command :add\n";
        let err = ParsedFile::parse("broken.rbst", src).err().expect("syntax error");
        assert!(!err.diagnostics.is_empty());
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SYNTAX"));
        assert_eq!(err.diagnostics[0].path.as_deref(), Some("broken.rbst"));
    }
}
