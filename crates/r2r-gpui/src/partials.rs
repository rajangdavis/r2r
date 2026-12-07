use crate::ir::{ActionRef, PartialSpec, UiIr, ViewNode};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::ParsedFile;
use std::collections::{BTreeMap, BTreeSet};

struct PartialCall<'a> {
    file_idx: usize,
    line: usize,
    pos_args: &'a [String],
    attrs: &'a BTreeMap<String, String>,
    on_click: Option<&'a ActionRef>,
    on_change: Option<&'a ActionRef>,
}

/// Expand all compile-time `partial` invocations in `ir.views` and `ir.components`.
pub fn expand_partials(files: &[&ParsedFile<'_>], ir: &mut UiIr) -> Result<(), CompileError> {
    if ir.partials.is_empty() { return Ok(()); }
    let partial_map: BTreeMap<String, PartialSpec> =
        ir.partials.iter().map(|p| (p.name.clone(), p.clone())).collect();
    check_partial_cycles(files, &ir.partials, &partial_map)?;

    for view in &mut ir.views {
        let (mut stack, mut extra_reads) = (Vec::new(), BTreeSet::new());
        view.nodes = expand_nodes(files, view.file_idx, &view.nodes, &partial_map, &BTreeMap::new(), &mut stack, &mut extra_reads)?;
        for r in extra_reads {
            if !view.reads.contains(&r) { view.reads.push(r); }
        }
    }
    for comp in &mut ir.components {
        let (mut stack, mut unused) = (Vec::new(), BTreeSet::new());
        comp.nodes = expand_nodes(files, comp.file_idx, &comp.nodes, &partial_map, &BTreeMap::new(), &mut stack, &mut unused)?;
    }
    Ok(())
}

fn partial_err(files: &[&ParsedFile<'_>], file_idx: usize, line: usize, code: &'static str, msg: impl Into<String>) -> CompileError {
    let pf = files.get(file_idx).copied().unwrap_or(files[0]);
    CompileError::from_diagnostic(Diagnostic::at(&pf.path, pf.index.whole_line_span(pf.source, line.max(1)), code, msg))
}

fn check_partial_cycles(files: &[&ParsedFile<'_>], partials: &[PartialSpec], map: &BTreeMap<String, PartialSpec>) -> Result<(), CompileError> {
    let mut visited = BTreeSet::new();
    for p in partials {
        if !visited.contains(&p.name) {
            let mut stack = vec![p.name.clone()];
            dfs_partial_cycle(files, p, map, &mut stack, &mut visited)?;
        }
    }
    Ok(())
}

fn dfs_partial_cycle(
    files: &[&ParsedFile<'_>],
    cur: &PartialSpec,
    map: &BTreeMap<String, PartialSpec>,
    stack: &mut Vec<String>,
    visited: &mut BTreeSet<String>,
) -> Result<(), CompileError> {
    let mut calls = Vec::new();
    collect_partial_calls(&cur.nodes, map, &mut calls);
    for (callee, line) in calls {
        if let Some(pos) = stack.iter().position(|s| s == &callee) {
            let mut chain: Vec<&str> = stack[pos..].iter().map(String::as_str).collect();
            chain.push(&callee);
            return Err(partial_err(files, cur.file_idx, line, "E-PARTIAL-CYCLE", format!("cyclic partial expansion: {}", chain.join(" -> "))));
        }
        if !visited.contains(&callee) {
            stack.push(callee.clone());
            dfs_partial_cycle(files, &map[&callee], map, stack, visited)?;
            stack.pop();
        }
    }
    visited.insert(cur.name.clone());
    Ok(())
}

fn collect_partial_calls(nodes: &[ViewNode], map: &BTreeMap<String, PartialSpec>, out: &mut Vec<(String, usize)>) {
    for n in nodes {
        match n {
            ViewNode::Container { children, .. } | ViewNode::List { children, .. } => collect_partial_calls(children, map, out),
            ViewNode::If { then_nodes, else_nodes, .. } => {
                collect_partial_calls(then_nodes, map, out);
                collect_partial_calls(else_nodes, map, out);
            }
            ViewNode::ComponentCall { name, children, line, .. } => {
                if map.contains_key(name) { out.push((name.clone(), *line)); }
                collect_partial_calls(children, map, out);
            }
            _ => {}
        }
    }
}

fn expand_nodes(
    files: &[&ParsedFile<'_>],
    file_idx: usize,
    nodes: &[ViewNode],
    map: &BTreeMap<String, PartialSpec>,
    bindings: &BTreeMap<String, String>,
    stack: &mut Vec<String>,
    extra_reads: &mut BTreeSet<String>,
) -> Result<Vec<ViewNode>, CompileError> {
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        match node {
            ViewNode::Container { tag, styles, attrs, scroll, on_click, children, line } => {
                let mut sub_attrs = subst_attrs(attrs, bindings);
                let sub_click = promote_action_attr(&mut sub_attrs, "on_click", subst_action_ref(on_click.as_ref(), bindings), file_idx, *line);
                out.push(ViewNode::Container {
                    tag: tag.clone(), styles: styles.clone(), attrs: sub_attrs,
                    scroll: scroll.clone(), on_click: sub_click,
                    children: expand_nodes(files, file_idx, children, map, bindings, stack, extra_reads)?, line: *line,
                });
            }
            ViewNode::Text { expr, attrs, on_click_char, on_secondary_click_char, line } => {
                out.push(ViewNode::Text {
                    expr: subst_expr(expr, bindings), attrs: subst_attrs(attrs, bindings),
                    on_click_char: subst_action_ref(on_click_char.as_ref(), bindings),
                    on_secondary_click_char: subst_action_ref(on_secondary_click_char.as_ref(), bindings), line: *line,
                });
            }
            ViewNode::Button { label, on_click, attrs, line } => {
                let mut sub_attrs = subst_attrs(attrs, bindings);
                let sub_click = promote_action_attr(&mut sub_attrs, "on_click", subst_action_ref(on_click.as_ref(), bindings), file_idx, *line);
                out.push(ViewNode::Button {
                    label: subst_maybe_literal(label, bindings),
                    on_click: sub_click,
                    attrs: sub_attrs, line: *line,
                });
            }
            ViewNode::Input { kind, bind, placeholder, on_submit, on_change, attrs, line } => {
                let mut sub_attrs = subst_attrs(attrs, bindings);
                let sub_submit = promote_action_attr(&mut sub_attrs, "on_submit", subst_action_ref(on_submit.as_ref(), bindings), file_idx, *line);
                let sub_change = promote_action_attr(&mut sub_attrs, "on_change", subst_action_ref(on_change.as_ref(), bindings), file_idx, *line);
                out.push(ViewNode::Input {
                    kind: kind.clone(), bind: bind.clone(),
                    placeholder: placeholder.as_ref().map(|p| subst_maybe_literal(p, bindings)),
                    on_submit: sub_submit,
                    on_change: sub_change,
                    attrs: sub_attrs, line: *line,
                });
            }
            ViewNode::List { source_expr, item_var, virtualized, item_height, attrs, children, line } => {
                let mut inner = bindings.clone();
                inner.remove(item_var);
                out.push(ViewNode::List {
                    source_expr: subst_expr(source_expr, bindings), item_var: item_var.clone(),
                    virtualized: *virtualized, item_height: *item_height, attrs: subst_attrs(attrs, bindings),
                    children: expand_nodes(files, file_idx, children, map, &inner, stack, extra_reads)?, line: *line,
                });
            }
            ViewNode::If { cond_expr, then_nodes, else_nodes, line } => {
                out.push(ViewNode::If {
                    cond_expr: subst_expr(cond_expr, bindings),
                    then_nodes: expand_nodes(files, file_idx, then_nodes, map, bindings, stack, extra_reads)?,
                    else_nodes: expand_nodes(files, file_idx, else_nodes, map, bindings, stack, extra_reads)?,
                    line: *line,
                });
            }
            ViewNode::Paint { attrs, body_src, line } => {
                out.push(ViewNode::Paint { attrs: subst_attrs(attrs, bindings), body_src: subst_expr(body_src, bindings), line: *line });
            }
            ViewNode::ComponentCall { name, args, attrs, on_click, on_change, children, line } => {
                let sub_args: Vec<String> = args.iter().map(|a| subst_expr(a, bindings)).collect();
                let mut sub_attrs = subst_attrs(attrs, bindings);
                let sub_click = promote_action_attr(&mut sub_attrs, "on_click", subst_action_ref(on_click.as_ref(), bindings), file_idx, *line);
                let sub_change = promote_action_attr(&mut sub_attrs, "on_change", subst_action_ref(on_change.as_ref(), bindings), file_idx, *line);
                if let Some(partial) = map.get(name) {
                    if let Some(pos) = stack.iter().position(|s| s == name) {
                        let mut chain: Vec<&str> = stack[pos..].iter().map(String::as_str).collect();
                        chain.push(name);
                        return Err(partial_err(files, file_idx, *line, "E-PARTIAL-CYCLE", format!("cyclic partial expansion: {}", chain.join(" -> "))));
                    }
                    let site = PartialCall {
                        file_idx, line: *line, pos_args: &sub_args, attrs: &sub_attrs,
                        on_click: sub_click.as_ref(), on_change: sub_change.as_ref(),
                    };
                    let child_bindings = bind_partial_args(files, partial, &site)?;
                    for r in &partial.reads { extra_reads.insert(r.clone()); }
                    stack.push(name.clone());
                    let expanded = expand_nodes(files, partial.file_idx, &partial.nodes, map, &child_bindings, stack, extra_reads)?;
                    stack.pop();
                    out.extend(expanded);
                } else {
                    out.push(ViewNode::ComponentCall {
                        name: name.clone(), args: sub_args, attrs: sub_attrs,
                        on_click: sub_click, on_change: sub_change,
                        children: expand_nodes(files, file_idx, children, map, bindings, stack, extra_reads)?, line: *line,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn bind_partial_args(files: &[&ParsedFile<'_>], partial: &PartialSpec, site: &PartialCall<'_>) -> Result<BTreeMap<String, String>, CompileError> {
    let mut call_kw = site.attrs.clone();
    if let Some(ar) = site.on_click { call_kw.insert("on_click".to_string(), format_action_ref(ar)); }
    if let Some(ar) = site.on_change { call_kw.insert("on_change".to_string(), format_action_ref(ar)); }
    for k in call_kw.keys() {
        if !partial.params.iter().any(|p| p.name == *k) {
            return Err(partial_err(files, site.file_idx, site.line, "E-PARTIAL-ARGS", format!("unknown keyword argument `{k}` for partial `{}`", partial.name)));
        }
    }
    if site.pos_args.len() > partial.params.len() {
        return Err(partial_err(
            files, site.file_idx, site.line, "E-PARTIAL-ARGS",
            format!("partial `{}` expects at most {} argument(s), got {}", partial.name, partial.params.len(), site.pos_args.len()),
        ));
    }
    let mut bound = BTreeMap::new();
    for (idx, param) in partial.params.iter().enumerate() {
        let (pval, kval) = (site.pos_args.get(idx).cloned(), call_kw.get(&param.name).cloned());
        if pval.is_some() && kval.is_some() {
            return Err(partial_err(files, site.file_idx, site.line, "E-PARTIAL-ARGS", format!("parameter `{}` passed both positionally and by keyword to partial `{}`", param.name, partial.name)));
        }
        let Some(val) = kval.or(pval).or_else(|| param.default_expr.clone()) else {
            return Err(partial_err(files, site.file_idx, site.line, "E-PARTIAL-ARGS", format!("missing required argument `{}` for partial `{}`", param.name, partial.name)));
        };
        bound.insert(param.name.clone(), val);
    }
    Ok(bound)
}

fn format_action_ref(ar: &ActionRef) -> String {
    if ar.args.is_empty() { format!(":{}", ar.name) } else { format!("[:{}, {}]", ar.name, ar.args.join(", ")) }
}

fn subst_attrs(attrs: &BTreeMap<String, String>, bindings: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    if bindings.is_empty() { return attrs.clone(); }
    attrs.iter().map(|(k, v)| (k.clone(), subst_expr(v, bindings))).collect()
}

fn promote_action_attr(
    attrs: &mut BTreeMap<String, String>,
    key: &str,
    existing: Option<ActionRef>,
    file_idx: usize,
    line: usize,
) -> Option<ActionRef> {
    if existing.is_some() { return existing; }
    let raw = attrs.get(key)?.trim().to_string();
    let parsed = ruby_prism::parse(raw.as_bytes());
    let first = parsed.node().as_program_node()?.statements().body().iter().next()?;
    let ar = if let Some(sym) = r2r_core::prism_util::as_symbol_or_string(&first) {
        Some(ActionRef { name: sym, args: Vec::new(), line, byte_start: 0, byte_end: 0, file_idx })
    } else if let Some(arr) = first.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        let name = r2r_core::prism_util::as_symbol_or_string(elems.first()?)?;
        let args = elems[1..].iter().map(|e| String::from_utf8_lossy(e.location().as_slice()).into_owned()).collect();
        Some(ActionRef { name, args, line, byte_start: 0, byte_end: 0, file_idx })
    } else {
        None
    }?;
    attrs.remove(key);
    Some(ar)
}

fn subst_action_ref(ar: Option<&ActionRef>, bindings: &BTreeMap<String, String>) -> Option<ActionRef> {
    let r = ar?;
    if bindings.is_empty() { return Some(r.clone()); }
    let mut next = r.clone();
    next.args = r.args.iter().map(|a| subst_expr(a, bindings)).collect();
    Some(next)
}

fn subst_maybe_literal(raw: &str, bindings: &BTreeMap<String, String>) -> String {
    if bindings.is_empty() { return raw.to_string(); }
    let trimmed = raw.trim();
    if let Some(rep) = bindings.get(trimmed) { return rep.clone(); }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') || trimmed.contains("#{") {
        return subst_expr(raw, bindings);
    }
    raw.to_string()
}

/// Substitute bound parameter identifiers inside a Ruby* expression, respecting boundaries and `#{...}`.
pub fn subst_expr(src: &str, bindings: &BTreeMap<String, String>) -> String {
    if bindings.is_empty() { return src.to_string(); }
    let b = src.as_bytes();
    let (mut i, n) = (0usize, b.len());
    let mut out = String::with_capacity(src.len());
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

    while i < n {
        match b[i] {
            b'#' => { let s = i; while i < n && b[i] != b'\n' { i += 1; } out.push_str(&src[s..i]); }
            b'\'' => {
                let s = i; i += 1;
                while i < n && b[i] != b'\'' {
                    if b[i] == b'\\' && i + 1 < n {
                        i += 1 + src[i + 1..].chars().next().map_or(0, char::len_utf8);
                    } else {
                        i += src[i..].chars().next().map_or(1, char::len_utf8);
                    }
                }
                if i < n { i += 1; }
                out.push_str(&src[s..i]);
            }
            b'"' => {
                out.push('"'); i += 1;
                while i < n && b[i] != b'"' {
                    if b[i] == b'\\' && i + 1 < n {
                        let step = 1 + src[i + 1..].chars().next().map_or(0, char::len_utf8);
                        out.push_str(&src[i..i + step]); i += step;
                    } else if b[i] == b'#' && i + 1 < n && b[i + 1] == b'{' {
                        out.push_str("#{"); i += 2;
                        let (inner_start, mut depth) = (i, 1usize);
                        while i < n && depth > 0 {
                            match b[i] {
                                b'"' | b'\'' => {
                                    let q = b[i]; i += 1;
                                    while i < n && b[i] != q {
                                        if b[i] == b'\\' && i + 1 < n {
                                            i += 1 + src[i + 1..].chars().next().map_or(0, char::len_utf8);
                                        } else {
                                            i += src[i..].chars().next().map_or(1, char::len_utf8);
                                        }
                                    }
                                    if i < n { i += 1; }
                                }
                                b'{' => { depth += 1; i += 1; }
                                b'}' => { depth -= 1; if depth > 0 { i += 1; } }
                                _ => { i += src[i..].chars().next().map_or(1, char::len_utf8); }
                            }
                        }
                        out.push_str(&subst_expr(&src[inner_start..i], bindings));
                        if i < n && b[i] == b'}' { out.push('}'); i += 1; }
                    } else {
                        let ch = src[i..].chars().next().unwrap_or('\0');
                        out.push(ch); i += ch.len_utf8();
                    }
                }
                if i < n && b[i] == b'"' { out.push('"'); i += 1; }
            }
            b'@' => {
                let s = i;
                while i < n && b[i] == b'@' { i += 1; }
                while i < n && is_id(b[i]) { i += 1; }
                out.push_str(&src[s..i]);
            }
            b':' => {
                if i + 1 < n && b[i + 1] == b':' { out.push_str("::"); i += 2; }
                else if i + 1 < n && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_') {
                    let s = i; i += 1;
                    while i < n && is_id(b[i]) { i += 1; }
                    if i < n && matches!(b[i], b'?' | b'!') { i += 1; }
                    out.push_str(&src[s..i]);
                } else { out.push(':'); i += 1; }
            }
            b'.' => {
                let s = i; i += 1;
                if i < n && (b[i].is_ascii_alphabetic() || b[i] == b'_') {
                    while i < n && is_id(b[i]) { i += 1; }
                    if i < n && matches!(b[i], b'?' | b'!') { i += 1; }
                }
                out.push_str(&src[s..i]);
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let s = i;
                while i < n && is_id(b[i]) { i += 1; }
                if i < n && matches!(b[i], b'?' | b'!') { i += 1; }
                let ident = &src[s..i];
                let is_kw_label = i < n && b[i] == b':' && (i + 1 >= n || b[i + 1] != b':');
                if !is_kw_label {
                    if let Some(rep) = bindings.get(ident) { out.push_str(&wrap_if_compound(rep)); continue; }
                }
                out.push_str(ident);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch); i += ch.len_utf8();
            }
        }
    }
    out
}

fn is_single_wrapped(t: &str) -> bool {
    let b = t.as_bytes();
    if b.len() < 2 { return false; }
    match (b[0], b[b.len() - 1]) {
        (b'"', b'"') | (b'\'', b'\'') => {
            let q = b[0];
            let mut i = 1usize;
            while i < b.len() - 1 {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1 + t[i + 1..].chars().next().map_or(0, char::len_utf8);
                } else if q == b'"' && b[i] == b'#' && i + 1 < b.len() - 1 && b[i + 1] == b'{' {
                    i += 2;
                    let mut depth = 1usize;
                    while i < b.len() - 1 && depth > 0 {
                        if b[i] == b'{' { depth += 1; i += 1; }
                        else if b[i] == b'}' { depth -= 1; i += 1; }
                        else { i += t[i..].chars().next().map_or(1, char::len_utf8); }
                    }
                } else if b[i] == q {
                    return false;
                } else {
                    i += t[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
            true
        }
        (b'(', b')') | (b'[', b']') | (b'{', b'}') => {
            let (open, close) = (b[0], b[b.len() - 1]);
            let (mut depth, mut i) = (0usize, 0usize);
            while i < b.len() {
                match b[i] {
                    b'"' | b'\'' => {
                        let q = b[i]; i += 1;
                        while i < b.len() && b[i] != q {
                            if b[i] == b'\\' && i + 1 < b.len() {
                                i += 1 + t[i + 1..].chars().next().map_or(0, char::len_utf8);
                            } else {
                                i += t[i..].chars().next().map_or(1, char::len_utf8);
                            }
                        }
                        if i < b.len() { i += 1; }
                    }
                    c if c == open => { depth += 1; i += 1; }
                    c if c == close => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && i + 1 < b.len() { return false; }
                        i += 1;
                    }
                    _ => { i += t[i..].chars().next().map_or(1, char::len_utf8); }
                }
            }
            depth == 0
        }
        _ => false,
    }
}

fn wrap_if_compound(rep: &str) -> String {
    let t = rep.trim();
    if t.is_empty() { return String::new(); }
    if is_single_wrapped(t) { return t.to_string(); }
    let atomic = t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b':' | b'?' | b'!'))
        || (t.starts_with('-') && t[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b'_'));
    if atomic { t.to_string() } else { format!("({t})") }
}

#[cfg(test)]
mod tests {
    use crate::compile;
    use crate::ir::ViewNode;

    #[test]
    fn expands_partial_with_positional_and_keyword_defaults() {
        let src = r##"ui "partial_demo" do
  state do
    field :gain, :i64, default: 64
  end
  action :set_gain, cc: :i64 do
    @gain = cc
  end
  partial :cc_dial do |cc, label, big: true|
    column :items_center do
      text "CC #{cc}: #{label}", color: :label, scale: big
      button label, on_click: [:set_gain, cc]
    end
  end
  view :Main do
    column :size_full do
      cc_dial 16, "Drive"
      cc_dial 1 + 2, "Tone", big: false
    end
  end
end
"##;
        let ir = compile("partial_demo.rbst", src).expect("partial expansion must succeed");
        let main = ir.views.iter().find(|v| v.name == "Main").unwrap();
        let ViewNode::Container { children, .. } = &main.nodes[0] else { panic!("expected root column") };
        assert_eq!(children.len(), 2);
        let ViewNode::Container { children: first, .. } = &children[0] else { panic!("expected expanded column") };
        let ViewNode::Text { expr, attrs, .. } = &first[0] else { panic!("expected text") };
        assert_eq!(expr, r##""CC #{16}: #{"Drive"}""##);
        assert_eq!(attrs.get("color").map(String::as_str), Some(":label"));
        assert_eq!(attrs.get("scale").map(String::as_str), Some("true"));
        let ViewNode::Button { label, on_click, .. } = &first[1] else { panic!("expected button") };
        assert_eq!(label, r##""Drive""##);
        assert_eq!(on_click.as_ref().unwrap().args, vec!["16"]);
        let ViewNode::Container { children: second, .. } = &children[1] else { panic!("expected expanded column") };
        let ViewNode::Text { expr: expr2, attrs: attrs2, .. } = &second[0] else { panic!("expected text") };
        assert_eq!(expr2, r##""CC #{(1 + 2)}: #{"Tone"}""##);
        assert_eq!(attrs2.get("scale").map(String::as_str), Some("false"));
    }

    #[test]
    fn expands_nested_partials_and_propagates_reads() {
        let src = r##"ui "nested_partials" do
  state do
    field :gain, :i64, default: 10
  end
  partial :inner_readout do |prefix|
    text "#{prefix} #{@gain}"
  end
  partial :outer_card do |title|
    column :items_center do
      inner_readout title
    end
  end
  view :Main do
    outer_card "Level"
  end
end
"##;
        let ir = compile("nested.rbst", src).expect("nested partials must expand");
        let main = ir.views.iter().find(|v| v.name == "Main").unwrap();
        let gain_bit = ir.state.slot_bit("gain").unwrap();
        assert_ne!(main.dirty_mask & gain_bit, 0);
        let ViewNode::Container { children, .. } = &main.nodes[0] else { panic!("expected expanded container") };
        let ViewNode::Text { expr, .. } = &children[0] else { panic!("expected expanded inner text") };
        assert_eq!(expr, r##""#{"Level"} #{@gain}""##);
    }

    #[test]
    fn rejects_cyclic_partials_with_e_partial_cycle() {
        let src = r##"ui "cyclic" do
  partial :alpha do |x|
    beta x
  end
  partial :beta do |y|
    alpha y
  end
  view :Main do
    alpha 1
  end
end
"##;
        let err = compile("cyclic.rbst", src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-PARTIAL-CYCLE"));
    }

    #[test]
    fn wraps_split_delimiters_and_handles_utf8_escapes() {
        let mut b = std::collections::BTreeMap::new();
        b.insert("x".to_string(), "(1) + (2)".to_string());
        b.insert("s".to_string(), "\"a\" + \"b\"".to_string());
        assert_eq!(super::subst_expr("x * 3", &b), "((1) + (2)) * 3");
        assert_eq!(super::subst_expr("s.upcase", &b), "(\"a\" + \"b\").upcase");
        assert_eq!(super::subst_expr("\"\\é #{x}\"", &b), "\"\\é #{((1) + (2))}\"");
    }

    #[test]
    fn rejects_bad_partial_arity_and_unknown_keywords_with_e_partial_args() {
        let missing = "ui \"m\" do\n  partial :pill do |a, b|\n    text \"#{a} #{b}\"\n  end\n  view :Main do\n    pill 1\n  end\nend\n";
        assert_eq!(compile("m.rbst", missing).unwrap_err().diagnostics[0].code.as_deref(), Some("E-PARTIAL-ARGS"));
        let extra_kw = "ui \"k\" do\n  partial :pill do |a, tone: :ok|\n    text \"#{a}\", color: tone\n  end\n  view :Main do\n    pill 1, nope: 2\n  end\nend\n";
        assert_eq!(compile("k.rbst", extra_kw).unwrap_err().diagnostics[0].code.as_deref(), Some("E-PARTIAL-ARGS"));
        let too_many = "ui \"t\" do\n  partial :pill do |a|\n    text \"#{a}\"\n  end\n  view :Main do\n    pill 1, 2\n  end\nend\n";
        assert_eq!(compile("t.rbst", too_many).unwrap_err().diagnostics[0].code.as_deref(), Some("E-PARTIAL-ARGS"));
    }
}
