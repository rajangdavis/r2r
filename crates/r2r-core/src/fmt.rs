//! Prism-backed canonical `.rbst` formatter with fail-closed AST verification.

use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::prism_util;
use ruby_prism::Visit;
use std::collections::BTreeSet;

/// Format `.rbst` source into canonical 2-space indentation.
///
/// Fails closed with `E-FMT` if the input or formatted output fails `ruby_prism::parse`.
pub fn format_rbst(path: &str, source: &str) -> Result<String, CompileError> {
    let normalized = source.replace("\r\n", "\n");
    let parsed = ruby_prism::parse(normalized.as_bytes());
    if let Some(err) = parsed.errors().next() {
        let index = LineIndex::new(&normalized);
        let span = prism_util::node_span(&index, &normalized, &err.location());
        let msg = String::from_utf8_lossy(err.message()).into_owned();
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path, span, "E-FMT", format!("cannot format invalid syntax: {msg}"),
        )));
    }
    if normalized.trim().is_empty() {
        return Ok(String::new());
    }

    let line_starts = compute_line_starts(&normalized);
    let raw_lines: Vec<&str> = split_lines_preserving(&normalized);
    let line_count = raw_lines.len();

    let mut collector = LayoutCollector::new(&normalized, &line_starts, line_count);
    for comment in parsed.comments() {
        let loc = comment.location();
        if loc.as_slice().starts_with(b"=begin") {
            let (s, e) = prism_util::loc_byte_range(&normalized, &loc);
            let l0 = collector.line_of(s);
            let l1 = collector.line_of(e.saturating_sub(1).max(s));
            collector.protect_lines(l0, l1);
        }
    }
    collector.visit(&parsed.node());

    let mut indents = vec![0usize; line_count];
    let mut seen_spans: BTreeSet<(usize, usize)> = BTreeSet::new();
    for &(open_line, close_line, close_start) in &collector.spans {
        if open_line >= close_line || !seen_spans.insert((open_line, close_line)) {
            continue;
        }
        let close_dedents = line_starts_with_closer(&normalized, line_starts[close_line], close_start);
        let end_excl = if close_dedents { close_line } else { (close_line + 1).min(line_count) };
        for slot in indents.iter_mut().take(end_excl).skip(open_line + 1) {
            *slot += 1;
        }
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(line_count);
    let mut prev_blank = false;
    for (idx, &raw) in raw_lines.iter().enumerate() {
        if collector.protected[idx] {
            out_lines.push(raw.to_string());
            prev_blank = false;
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if out_lines.is_empty() || prev_blank {
                continue;
            }
            out_lines.push(String::new());
            prev_blank = true;
            continue;
        }
        prev_blank = false;
        let depth = indents[idx].saturating_sub(collector.dedents[idx]);
        let mut formatted = String::with_capacity(depth * 2 + trimmed.len());
        for _ in 0..depth {
            formatted.push_str("  ");
        }
        formatted.push_str(trimmed);
        out_lines.push(formatted);
    }

    while out_lines.last().is_some_and(String::is_empty) {
        out_lines.pop();
    }

    let mut output = out_lines.join("\n");
    if !output.is_empty() {
        output.push('\n');
    }

    {
        let verify = ruby_prism::parse(output.as_bytes());
        if let Some(err) = verify.errors().next() {
            let index = LineIndex::new(&output);
            let span = prism_util::node_span(&index, &output, &err.location());
            let msg = String::from_utf8_lossy(err.message()).into_owned();
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path, span, "E-FMT", format!("formatter produced invalid syntax: {msg}"),
            )));
        }
    }

    Ok(output)
}

/// Return `true` when `source` already matches canonical `.rbst` formatting.
pub fn check_formatted(path: &str, source: &str) -> Result<bool, CompileError> {
    Ok(format_rbst(path, source)? == source)
}

fn compute_line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in source.bytes().enumerate() {
        if b == b'\n' && i + 1 < source.len() {
            starts.push(i + 1);
        }
    }
    starts
}

fn split_lines_preserving(source: &str) -> Vec<&str> {
    let trimmed = source.strip_suffix('\n').unwrap_or(source);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed.split('\n').collect()
}

fn line_starts_with_closer(source: &str, line_start: usize, close_start: usize) -> bool {
    if close_start <= line_start {
        return true;
    }
    let mut rest = source[line_start..close_start].trim();
    while !rest.is_empty() {
        if let Some(next) = rest.strip_prefix("end") {
            if next.is_empty() || next.starts_with(|c: char| matches!(c, ')' | ']' | '}' | ' ' | '\t')) {
                rest = next.trim_start();
                continue;
            }
            return false;
        }
        let Some(ch) = rest.chars().next() else { break; };
        if matches!(ch, ')' | ']' | '}') {
            rest = rest[ch.len_utf8()..].trim_start();
            continue;
        }
        return false;
    }
    true
}

struct LayoutCollector<'s> {
    source: &'s str,
    line_starts: &'s [usize],
    line_count: usize,
    spans: Vec<(usize, usize, usize)>,
    dedents: Vec<usize>,
    protected: Vec<bool>,
}

impl<'s> LayoutCollector<'s> {
    fn new(source: &'s str, line_starts: &'s [usize], line_count: usize) -> Self {
        Self {
            source,
            line_starts,
            line_count,
            spans: Vec::new(),
            dedents: vec![0; line_count],
            protected: vec![false; line_count],
        }
    }

    fn line_of(&self, byte_off: usize) -> usize {
        let idx = match self.line_starts.binary_search(&byte_off) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        idx.min(self.line_count.saturating_sub(1))
    }

    fn add_span(&mut self, open: &ruby_prism::Location<'_>, close: &ruby_prism::Location<'_>) {
        let (os, _) = prism_util::loc_byte_range(self.source, open);
        let (cs, _) = prism_util::loc_byte_range(self.source, close);
        let open_line = self.line_of(os);
        let close_line = self.line_of(cs);
        if open_line < close_line {
            self.spans.push((open_line, close_line, cs));
        }
    }

    fn add_kw_block_span(&mut self, loc: &ruby_prism::Location<'_>, open_kw: &[u8]) {
        let slice = loc.as_slice();
        let starts_kw = slice.starts_with(open_kw)
            && slice.get(open_kw.len()).is_some_and(|&b| !b.is_ascii_alphanumeric() && b != b'_');
        let ends_end = slice.ends_with(b"end")
            && slice.len() > 3
            && slice.get(slice.len() - 4).is_some_and(|&b| !b.is_ascii_alphanumeric() && b != b'_');
        if starts_kw && ends_end {
            let (os, oe) = prism_util::loc_byte_range(self.source, loc);
            let cs = oe - 3;
            let open_line = self.line_of(os);
            let close_line = self.line_of(cs);
            if open_line < close_line {
                self.spans.push((open_line, close_line, cs));
            }
        }
    }

    fn add_mid_dedent(&mut self, kw: &ruby_prism::Location<'_>) {
        let (ks, _) = prism_util::loc_byte_range(self.source, kw);
        let line = self.line_of(ks);
        if line >= self.line_count {
            return;
        }
        let line_start = self.line_starts[line];
        if self.source[line_start..ks].bytes().all(|b| b == b' ' || b == b'\t') {
            self.dedents[line] = self.dedents[line].saturating_add(1);
        }
    }

    fn protect_lines(&mut self, first: usize, last: usize) {
        let hi = last.min(self.line_count.saturating_sub(1));
        for line in first..=hi {
            if line < self.line_count {
                self.protected[line] = true;
            }
        }
    }

    fn protect_multiline_literal(
        &mut self,
        open: Option<ruby_prism::Location<'_>>,
        body_start: Option<usize>,
        close: Option<ruby_prism::Location<'_>>,
    ) {
        let (Some(open_loc), Some(close_loc)) = (open, close) else { return; };
        let (os, _) = prism_util::loc_byte_range(self.source, &open_loc);
        let (cs, ce) = prism_util::loc_byte_range(self.source, &close_loc);
        if open_loc.as_slice().starts_with(b"<<") {
            let first_line = self.line_of(body_start.unwrap_or(cs));
            let last_line = self.line_of(cs);
            self.protect_lines(first_line, last_line);
            return;
        }
        let open_line = self.line_of(os);
        let close_line = self.line_of(ce.saturating_sub(1).max(cs));
        if close_line > open_line {
            self.protect_lines(open_line + 1, close_line);
        }
    }
}

impl<'s, 'pr> Visit<'pr> for LayoutCollector<'s> {
    fn visit_def_node(&mut self, node: &ruby_prism::DefNode<'pr>) {
        if let Some(end_loc) = node.end_keyword_loc() { self.add_span(&node.def_keyword_loc(), &end_loc); }
        if let (Some(lp), Some(rp)) = (node.lparen_loc(), node.rparen_loc()) { self.add_span(&lp, &rp); }
        ruby_prism::visit_def_node(self, node);
    }
    fn visit_class_node(&mut self, node: &ruby_prism::ClassNode<'pr>) {
        self.add_span(&node.class_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_class_node(self, node);
    }
    fn visit_module_node(&mut self, node: &ruby_prism::ModuleNode<'pr>) {
        self.add_span(&node.module_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_module_node(self, node);
    }
    fn visit_singleton_class_node(&mut self, node: &ruby_prism::SingletonClassNode<'pr>) {
        self.add_span(&node.class_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_singleton_class_node(self, node);
    }
    fn visit_begin_node(&mut self, node: &ruby_prism::BeginNode<'pr>) {
        if let (Some(o), Some(c)) = (node.begin_keyword_loc(), node.end_keyword_loc()) { self.add_span(&o, &c); }
        ruby_prism::visit_begin_node(self, node);
    }
    fn visit_case_node(&mut self, node: &ruby_prism::CaseNode<'pr>) {
        self.add_span(&node.case_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_case_node(self, node);
    }
    fn visit_case_match_node(&mut self, node: &ruby_prism::CaseMatchNode<'pr>) {
        self.add_span(&node.case_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_case_match_node(self, node);
    }
    fn visit_if_node(&mut self, node: &ruby_prism::IfNode<'pr>) {
        if let Some(kw) = node.if_keyword_loc() {
            if kw.as_slice() == b"elsif" {
                self.add_mid_dedent(&kw);
            } else if let Some(end_loc) = node.end_keyword_loc() {
                self.add_span(&kw, &end_loc);
            }
        }
        ruby_prism::visit_if_node(self, node);
    }
    fn visit_unless_node(&mut self, node: &ruby_prism::UnlessNode<'pr>) {
        if let Some(end_loc) = node.end_keyword_loc() { self.add_span(&node.location(), &end_loc); }
        ruby_prism::visit_unless_node(self, node);
    }
    fn visit_while_node(&mut self, node: &ruby_prism::WhileNode<'pr>) {
        self.add_kw_block_span(&node.location(), b"while");
        ruby_prism::visit_while_node(self, node);
    }
    fn visit_until_node(&mut self, node: &ruby_prism::UntilNode<'pr>) {
        self.add_kw_block_span(&node.location(), b"until");
        ruby_prism::visit_until_node(self, node);
    }
    fn visit_for_node(&mut self, node: &ruby_prism::ForNode<'pr>) {
        self.add_span(&node.for_keyword_loc(), &node.end_keyword_loc());
        ruby_prism::visit_for_node(self, node);
    }
    fn visit_block_node(&mut self, node: &ruby_prism::BlockNode<'pr>) {
        self.add_span(&node.opening_loc(), &node.closing_loc());
        ruby_prism::visit_block_node(self, node);
    }
    fn visit_lambda_node(&mut self, node: &ruby_prism::LambdaNode<'pr>) {
        self.add_span(&node.opening_loc(), &node.closing_loc());
        ruby_prism::visit_lambda_node(self, node);
    }
    fn visit_else_node(&mut self, node: &ruby_prism::ElseNode<'pr>) {
        self.add_mid_dedent(&node.else_keyword_loc());
        ruby_prism::visit_else_node(self, node);
    }
    fn visit_when_node(&mut self, node: &ruby_prism::WhenNode<'pr>) {
        self.add_mid_dedent(&node.location());
        ruby_prism::visit_when_node(self, node);
    }
    fn visit_in_node(&mut self, node: &ruby_prism::InNode<'pr>) {
        self.add_mid_dedent(&node.location());
        ruby_prism::visit_in_node(self, node);
    }
    fn visit_rescue_node(&mut self, node: &ruby_prism::RescueNode<'pr>) {
        self.add_mid_dedent(&node.keyword_loc());
        ruby_prism::visit_rescue_node(self, node);
    }
    fn visit_ensure_node(&mut self, node: &ruby_prism::EnsureNode<'pr>) {
        self.add_mid_dedent(&node.ensure_keyword_loc());
        ruby_prism::visit_ensure_node(self, node);
    }
    fn visit_array_node(&mut self, node: &ruby_prism::ArrayNode<'pr>) {
        if let (Some(o), Some(c)) = (node.opening_loc(), node.closing_loc()) { self.add_span(&o, &c); }
        ruby_prism::visit_array_node(self, node);
    }
    fn visit_hash_node(&mut self, node: &ruby_prism::HashNode<'pr>) {
        self.add_span(&node.opening_loc(), &node.closing_loc());
        ruby_prism::visit_hash_node(self, node);
    }
    fn visit_parentheses_node(&mut self, node: &ruby_prism::ParenthesesNode<'pr>) {
        self.add_span(&node.opening_loc(), &node.closing_loc());
        ruby_prism::visit_parentheses_node(self, node);
    }
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if let (Some(o), Some(c)) = (node.opening_loc(), node.closing_loc()) { self.add_span(&o, &c); }
        ruby_prism::visit_call_node(self, node);
    }
    fn visit_super_node(&mut self, node: &ruby_prism::SuperNode<'pr>) {
        if let (Some(o), Some(c)) = (node.lparen_loc(), node.rparen_loc()) { self.add_span(&o, &c); }
        ruby_prism::visit_super_node(self, node);
    }
    fn visit_yield_node(&mut self, node: &ruby_prism::YieldNode<'pr>) {
        if let (Some(o), Some(c)) = (node.lparen_loc(), node.rparen_loc()) { self.add_span(&o, &c); }
        ruby_prism::visit_yield_node(self, node);
    }
    fn visit_string_node(&mut self, node: &ruby_prism::StringNode<'pr>) {
        let body_start = (!node.content_loc().as_slice().is_empty())
            .then(|| prism_util::loc_byte_range(self.source, &node.content_loc()).0);
        self.protect_multiline_literal(node.opening_loc(), body_start, node.closing_loc());
        ruby_prism::visit_string_node(self, node);
    }
    fn visit_interpolated_string_node(&mut self, node: &ruby_prism::InterpolatedStringNode<'pr>) {
        let body_start = node.parts().iter().next().map(|p| prism_util::loc_byte_range(self.source, &p.location()).0);
        self.protect_multiline_literal(node.opening_loc(), body_start, node.closing_loc());
        ruby_prism::visit_interpolated_string_node(self, node);
    }
    fn visit_x_string_node(&mut self, node: &ruby_prism::XStringNode<'pr>) {
        let body_start = (!node.content_loc().as_slice().is_empty())
            .then(|| prism_util::loc_byte_range(self.source, &node.content_loc()).0);
        self.protect_multiline_literal(Some(node.opening_loc()), body_start, Some(node.closing_loc()));
        ruby_prism::visit_x_string_node(self, node);
    }
    fn visit_interpolated_x_string_node(&mut self, node: &ruby_prism::InterpolatedXStringNode<'pr>) {
        let body_start = node.parts().iter().next().map(|p| prism_util::loc_byte_range(self.source, &p.location()).0);
        self.protect_multiline_literal(Some(node.opening_loc()), body_start, Some(node.closing_loc()));
        ruby_prism::visit_interpolated_x_string_node(self, node);
    }
    fn visit_regular_expression_node(&mut self, node: &ruby_prism::RegularExpressionNode<'pr>) {
        self.protect_multiline_literal(Some(node.opening_loc()), None, Some(node.closing_loc()));
        ruby_prism::visit_regular_expression_node(self, node);
    }
    fn visit_interpolated_regular_expression_node(&mut self, node: &ruby_prism::InterpolatedRegularExpressionNode<'pr>) {
        self.protect_multiline_literal(Some(node.opening_loc()), None, Some(node.closing_loc()));
        ruby_prism::visit_interpolated_regular_expression_node(self, node);
    }
    fn visit_symbol_node(&mut self, node: &ruby_prism::SymbolNode<'pr>) {
        self.protect_multiline_literal(node.opening_loc(), None, node.closing_loc());
        ruby_prism::visit_symbol_node(self, node);
    }
    fn visit_interpolated_symbol_node(&mut self, node: &ruby_prism::InterpolatedSymbolNode<'pr>) {
        self.protect_multiline_literal(node.opening_loc(), None, node.closing_loc());
        ruby_prism::visit_interpolated_symbol_node(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_nested_blocks_modifiers_rescue_and_idempotent() {
        let messy = concat!(
            "\n   module Billing   \r\n\r\n\r\n",
            "      # top comment   \n",
            "  def calculate(x, y)  \n",
            "        return 0 if x < 0\n",
            "        return 1 unless y > 0\n",
            "        x += 1 while x < 1\n",
            "        if x == 1 then 1 else 2 end\n",
            "    if x == 1\n",
            "          tags = %w[alpha beta]\n",
            "    elsif x == 2\n",
            "      case y\n",
            "        when 1\n",
            "            tags = [\n",
            "        \"one\",\n",
            "      \"two\"\n",
            "            ]\n",
            "        else\n",
            "          tags = {\n",
            "              a: 1,\n",
            "            b: 2\n",
            "          }\n",
            "      end\n",
            "    else\n",
            "      while x > 0\n",
            "          x -= 1\n",
            "      end\n",
            "    end\n",
            "  rescue => e\n",
            "      e\n",
            "  ensure\n",
            "      nil\n",
            "  end\n",
            "    end\n\n",
        );
        let expected = concat!(
            "module Billing\n\n",
            "  # top comment\n",
            "  def calculate(x, y)\n",
            "    return 0 if x < 0\n",
            "    return 1 unless y > 0\n",
            "    x += 1 while x < 1\n",
            "    if x == 1 then 1 else 2 end\n",
            "    if x == 1\n",
            "      tags = %w[alpha beta]\n",
            "    elsif x == 2\n",
            "      case y\n",
            "      when 1\n",
            "        tags = [\n",
            "          \"one\",\n",
            "          \"two\"\n",
            "        ]\n",
            "      else\n",
            "        tags = {\n",
            "          a: 1,\n",
            "          b: 2\n",
            "        }\n",
            "      end\n",
            "    else\n",
            "      while x > 0\n",
            "        x -= 1\n",
            "      end\n",
            "    end\n",
            "  rescue => e\n",
            "    e\n",
            "  ensure\n",
            "    nil\n",
            "  end\n",
            "end\n",
        );
        let out = format_rbst("billing.rbst", messy).expect("format");
        assert_eq!(out, expected);
        assert!(!check_formatted("billing.rbst", messy).unwrap());
        assert!(check_formatted("billing.rbst", &out).unwrap());
        assert_eq!(format_rbst("billing.rbst", &out).unwrap(), out);
    }

    #[test]
    fn preserves_heredocs_multiline_strings_and_fails_closed() {
        let src = concat!(
            "  def templates\n",
            "      sql = <<~SQL\n",
            "        SELECT *\n\n\n",
            "        FROM users   \n",
            "      SQL\n",
            "      raw = \"line one\n",
            "   preserved indent\n",
            "end-like line\"\n",
            "      sql\n",
            "  end\n",
        );
        let expected = concat!(
            "def templates\n",
            "  sql = <<~SQL\n",
            "        SELECT *\n\n\n",
            "        FROM users   \n",
            "      SQL\n",
            "  raw = \"line one\n",
            "   preserved indent\n",
            "end-like line\"\n",
            "  sql\n",
            "end\n",
        );
        let out = format_rbst("templates.rbst", src).expect("format");
        assert_eq!(out, expected);
        assert_eq!(format_rbst("templates.rbst", &out).unwrap(), out);
        let err = format_rbst("bad.rbst", "def broken(\n  x = 1\nend\n").unwrap_err();
        assert!(err.to_string().contains("E-FMT"));
    }
}
