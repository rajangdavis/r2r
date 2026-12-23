//! Built-in Rails-idiom linter for `r2r-axum` (`r2r check` and `r2r lsp` warnings).
//!
//! Emits non-blocking `Severity::Warning` diagnostics for:
//! - `W-AXUM-MAGIC-NUMBER`: raw numeric HTTP status codes, `*_id = <int>`, magic `== 1` / `!= 1` / `!= 0` / `status == 2` checks, or `0`/`1` boolean kwargs in controllers.
//! - `W-AXUM-DECORATOR`: controller actions with heavy imperative logic (>= 18 statements) or sprawling `@ivar` setup (>= 6 `@ivar` writes).
//! - `W-AXUM-RAW-RAISE`: hardcoded string literals in `raise("...")` instead of symbol raises (`raise :not_found`) or `config/locales` (`t(...)`).

use r2r_core::diagnostic::{Diagnostic, LineIndex, Severity, Span};
use r2r_core::prism_util::{self, loc_byte_range};
use ruby_prism::Visit;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DECORATOR_IVAR_THRESHOLD: usize = 6;
const DECORATOR_STMT_THRESHOLD: usize = 18;

fn status_symbol_hint(code: i64) -> Option<&'static str> {
    match code {
        200 => Some(":ok"),
        201 => Some(":created"),
        202 => Some(":accepted"),
        204 => Some(":no_content"),
        400 => Some(":bad_request"),
        401 => Some(":unauthorized"),
        403 => Some(":forbidden"),
        404 => Some(":not_found"),
        406 => Some(":not_acceptable"),
        409 => Some(":conflict"),
        410 => Some(":gone"),
        422 => Some(":unprocessable_entity"),
        429 => Some(":too_many_requests"),
        500 => Some(":internal_server_error"),
        _ => None,
    }
}

fn warn_at(path: &str, index: &LineIndex, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: String) -> Diagnostic {
    let span = prism_util::node_span(index, source, loc);
    Diagnostic {
        path: Some(path.to_string()),
        span: Some(span),
        severity: Severity::Warning,
        code: Some(code.to_string()),
        message: msg,
        fixes: Vec::new(),
        related: Vec::new(),
    }
}

fn is_count_like(name: &str) -> bool {
    name.ends_with("_count") || name == "count" || name == "length" || name == "size" || name == "page" || name == "offset" || name == "limit" || name == "since"
}

fn is_id_like(name: &str) -> bool {
    name == "id" || name.ends_with("_id")
}

fn is_bool_flag_kw(name: &str) -> bool {
    matches!(name, "direct" | "status" | "role" | "admin" | "include_banned" | "has_name" | "has_email" | "has_bio")
}

fn int_value(node: &ruby_prism::Node<'_>) -> Option<i64> {
    prism_util::as_i64(node)
}

fn expr_ident(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(lv) = node.as_local_variable_read_node() {
        return std::str::from_utf8(lv.name().as_slice()).ok().map(str::to_string);
    }
    if let Some(iv) = node.as_instance_variable_read_node() {
        return std::str::from_utf8(iv.name().as_slice()).ok().map(|s| s.trim_start_matches('@').to_string());
    }
    if let Some(c) = node.as_call_node() {
        return std::str::from_utf8(c.name().as_slice()).ok().map(str::to_string);
    }
    None
}

struct ActionLinter<'a> {
    path: &'a str,
    source: &'a str,
    index: &'a LineIndex,
    ivar_writes: usize,
    out: Vec<Diagnostic>,
}

impl<'a, 'pr> Visit<'pr> for ActionLinter<'a> {
    fn visit_instance_variable_write_node(&mut self, node: &ruby_prism::InstanceVariableWriteNode<'pr>) {
        self.ivar_writes += 1;
        let name = std::str::from_utf8(node.name().as_slice()).unwrap_or("").trim_start_matches('@');
        if is_id_like(name) {
            if let Some(v) = int_value(&node.value()) {
                self.out.push(warn_at(
                    self.path, self.index, self.source, &node.location(), "W-AXUM-MAGIC-NUMBER",
                    format!("avoid magic integer `{v}` for `@{name}`; use `nil` (`:i64?`), an enum, or a model/decorator helper"),
                ));
            }
        }
        ruby_prism::visit_instance_variable_write_node(self, node);
    }

    fn visit_local_variable_write_node(&mut self, node: &ruby_prism::LocalVariableWriteNode<'pr>) {
        let name = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        if is_id_like(name) {
            if let Some(v) = int_value(&node.value()) {
                self.out.push(warn_at(
                    self.path, self.index, self.source, &node.location(), "W-AXUM-MAGIC-NUMBER",
                    format!("avoid magic integer `{v}` for `{name}`; prefer `nil` (`:i64?`), an enum, or a named constant"),
                ));
            }
        }
        ruby_prism::visit_local_variable_write_node(self, node);
    }

    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        let cname = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        // 1. Raw numeric HTTP status codes in `head(403)` or `status: 422`
        if node.receiver().is_none() && cname == "head" {
            if let Some(first) = node.arguments().and_then(|a| a.arguments().iter().next()) {
                if let Some(code) = int_value(&first) {
                    if let Some(sym) = status_symbol_hint(code) {
                        self.out.push(warn_at(
                            self.path, self.index, self.source, &first.location(), "W-AXUM-MAGIC-NUMBER",
                            format!("avoid raw numeric HTTP status `{code}`; use Rails symbol `head {sym}`"),
                        ));
                    }
                }
            }
        }
        if let Some(args) = node.arguments() {
            for arg in args.arguments().iter() {
                if let Some(kh) = arg.as_keyword_hash_node() {
                    for elem in kh.elements().iter() {
                        let Some(assoc) = elem.as_assoc_node() else { continue; };
                        let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) else { continue; };
                        if k == "status" {
                            if let Some(code) = int_value(&assoc.value()) {
                                if let Some(sym) = status_symbol_hint(code) {
                                    self.out.push(warn_at(
                                        self.path, self.index, self.source, &assoc.location(), "W-AXUM-MAGIC-NUMBER",
                                        format!("avoid raw numeric HTTP status `status: {code}`; use `status: {sym}`"),
                                    ));
                                }
                            }
                        } else if is_bool_flag_kw(&k) {
                            if let Some(v) = int_value(&assoc.value()) {
                                self.out.push(warn_at(
                                    self.path, self.index, self.source, &assoc.location(), "W-AXUM-MAGIC-NUMBER",
                                    format!("avoid magic integer `{k}: {v}`; use a boolean (`true`/`false`) or enum symbol"),
                                ));
                            }
                        }
                    }
                }
            }
        }
        // 2. Magic integer comparisons like `saved != 1`, `room_id != 0`, `status == 2`
        if matches!(cname, "==" | "!=") && node.receiver().is_some() {
            if let Some(rhs) = node.arguments().and_then(|a| a.arguments().iter().next()) {
                if let Some(v) = int_value(&rhs) {
                    if let Some(lhs_name) = node.receiver().and_then(|r| expr_ident(&r)) {
                        if !is_count_like(&lhs_name) && (matches!(v, 0 | 1 | 2) || is_id_like(&lhs_name)) {
                            self.out.push(warn_at(
                                self.path, self.index, self.source, &node.location(), "W-AXUM-MAGIC-NUMBER",
                                format!("avoid magic integer comparison `{lhs_name} {cname} {v}`; return a `:bool` predicate, enum predicate, or `:i64?` optional from the model"),
                            ));
                        }
                    }
                }
            }
        }
        // 3. Hardcoded string literals in `raise("...")`
        if node.receiver().is_none() && cname == "raise" {
            if let Some(first) = node.arguments().and_then(|a| a.arguments().iter().next()) {
                if first.as_string_node().is_some() {
                    self.out.push(warn_at(
                        self.path, self.index, self.source, &node.location(), "W-AXUM-RAW-RAISE",
                        "avoid hardcoded string in `raise(...)`; use a symbol (`raise :not_found`) or `t(\"errors.key\")` from `config/locales/`".to_string(),
                    ));
                }
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

fn lint_controller_block(path: &str, source: &str, index: &LineIndex, block: &ruby_prism::BlockNode<'_>, check_decorator: bool, out: &mut Vec<Diagnostic>) {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else { return; };
    let mut private_mode = false;
    let mut before_methods: BTreeSet<String> = BTreeSet::new();
    for st in stmts.body().iter() {
        if let Some(call) = st.as_call_node() {
            if call.receiver().is_none() && call.name().as_slice() == b"before_action" {
                if let Some(first) = call.arguments().and_then(|a| a.arguments().iter().next()) {
                    if let Some(sym) = prism_util::as_symbol_or_string(&first) {
                        before_methods.insert(sym);
                    }
                }
            }
        }
    }
    for st in stmts.body().iter() {
        if let Some(call) = st.as_call_node() {
            if call.receiver().is_none() && call.name().as_slice() == b"private" && call.arguments().is_none() {
                private_mode = true;
                continue;
            }
        }
        let Some(def_n) = st.as_def_node() else { continue; };
        let dname = std::str::from_utf8(def_n.name().as_slice()).unwrap_or("");
        let Some(body) = def_n.body() else { continue; };
        let stmt_count = body.as_statements_node().map(|s| s.body().len()).unwrap_or(1);
        let mut linter = ActionLinter { path, source, index, ivar_writes: 0, out: Vec::new() };
        linter.visit(&body);
        out.extend(linter.out);
        if check_decorator && !private_mode && !before_methods.contains(dname) {
            if linter.ivar_writes >= DECORATOR_IVAR_THRESHOLD || stmt_count >= DECORATOR_STMT_THRESHOLD {
                let (s, e) = loc_byte_range(source, &def_n.name_loc());
                let (line, col) = index.line_col(source, s);
                let (end_line, end_col) = index.line_col(source, e);
                out.push(Diagnostic {
                    path: Some(path.to_string()),
                    span: Some(Span { line, col, end_line, end_col }),
                    severity: Severity::Warning,
                    code: Some("W-AXUM-DECORATOR".to_string()),
                    message: format!("action `def {dname}` has {} `@ivar` assignments and {stmt_count} statements; extract view setup into an `app/decorators/*_decorator.rbst` (`decorate :...`) or move logic into a model", linter.ivar_writes),
                    fixes: Vec::new(),
                    related: Vec::new(),
                });
            }
        }
    }
}

fn lint_source_file(path: &str, source: &str, out: &mut Vec<Diagnostic>) {
    let Ok(parsed) = prism_util::ParsedFile::parse(path, source) else { return; };
    let Some(prog) = parsed.result().node().as_program_node() else { return; };
    struct CtrlFinder<'a> { path: &'a str, source: &'a str, index: &'a LineIndex, out: &'a mut Vec<Diagnostic> }
    impl<'pr> Visit<'pr> for CtrlFinder<'_> {
        fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
            if node.receiver().is_none() && matches!(node.name().as_slice(), b"controller" | b"concern") {
                if let Some(block) = node.block().and_then(|b| b.as_block_node()) {
                    lint_controller_block(self.path, self.source, self.index, &block, node.name().as_slice() == b"controller", self.out);
                    return;
                }
            }
            ruby_prism::visit_call_node(self, node);
        }
    }
    let mut finder = CtrlFinder { path, source, index: &parsed.index, out };
    finder.visit(&prog.as_node());
}

fn walk_controllers(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return; };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|d| d.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk_controllers(&p, out);
        } else if p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.ends_with(".rbst")) {
            out.push(p);
        }
    }
}

/// Lint an `r2r-axum` application root and its discovered `app/controllers/**/*_controller.rbst` tree.
pub fn lint_application(path: &str, source: &str) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    lint_source_file(path, source, &mut out);
    let p = Path::new(path);
    let app_root = p.parent().and_then(|parent| {
        if parent.file_name().and_then(|s| s.to_str()) == Some("config") { parent.parent() } else { Some(parent) }
    });
    if let Some(root) = app_root {
        let ctrl_dir = root.join("app/controllers");
        if ctrl_dir.is_dir() {
            let mut files = Vec::new();
            walk_controllers(&ctrl_dir, &mut files);
            for f in files {
                let fpath = f.to_string_lossy().into_owned();
                let fsrc = r2r_core::fragments::read_source_file(&f).ok();
                if let Some(src) = fsrc {
                    lint_source_file(&fpath, &src, &mut out);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_on_magic_numbers_raw_raises_and_bloated_actions() {
        let src = r#"
controller do
  def show
    room_id = 0
    return head(403) if saved != 1
    return text("", status: 422) if page.status == 2
    list_items(direct: 1)
    raise("hardcoded failure")
    @a = 1
    @b = 2
    @c = 3
    @d = 4
    @e = 5
    @f = 6
    render "rooms/show"
  end
end
"#;
        let mut diags = Vec::new();
        lint_source_file("app/controllers/rooms_controller.rbst", src, &mut diags);
        let codes: Vec<&str> = diags.iter().filter_map(|d| d.code.as_deref()).collect();
        assert!(codes.iter().filter(|&&c| c == "W-AXUM-MAGIC-NUMBER").count() >= 5, "expected magic number warnings: {diags:?}");
        assert!(codes.contains(&"W-AXUM-RAW-RAISE"), "expected raw raise warning: {diags:?}");
        assert!(codes.contains(&"W-AXUM-DECORATOR"), "expected decorator warning: {diags:?}");
    }

    #[test]
    fn clean_idiomatic_controller_emits_zero_warnings() {
        let src = r#"
controller do
  decorate :RoomDecorator
  def show
    return head :forbidden unless current_admin?
    return not_found unless update_bot(params[:id], bot_params)
    decorate_room(room)
    render "rooms/show"
  end
end
"#;
        let mut diags = Vec::new();
        lint_source_file("app/controllers/rooms_controller.rbst", src, &mut diags);
        assert!(diags.is_empty(), "expected 0 warnings, got: {diags:?}");
    }
}
