use crate::expr::{ExprCompiler, ExprConfig, Local};
use crate::ir::{indent, SlotKind, Ty, ViewKind};
use crate::reader::{ParsedApp, ParsedView};
use crate::responsive::{responsive_constraint, responsive_render, ResponsiveGuard};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{as_bool, as_i64, as_symbol, loc_byte_range, DslCall, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};

const WIDGETS: &[&str] = &[
    "vstack", "hstack", "pane", "text", "spacer", "list", "table", "tabs", "popup", "bar_chart", "sparkline",
    "canvas",
];

pub(crate) const CONSTRAINT_KEYS: &[&str] = &["len", "fill", "pct", "percent", "min", "max", "h", "w", "min_width", "min_height"];
pub(crate) const STYLE_KEYS: &[&str] = &[
    "fg",
    "color",
    "bg",
    "bold",
    "dim",
    "italic",
    "underlined",
    "reversed",
];
pub(crate) const BLOCK_KEYS: &[&str] = &["title", "borders", "border_type", "border_color", "padding"];

const ANSI_COLORS: &[(&str, &str)] = &[
    ("black", "Color::Black"),
    ("red", "Color::Red"),
    ("green", "Color::Green"),
    ("yellow", "Color::Yellow"),
    ("blue", "Color::Blue"),
    ("magenta", "Color::Magenta"),
    ("cyan", "Color::Cyan"),
    ("gray", "Color::Gray"),
    ("dark_gray", "Color::DarkGray"),
    ("light_red", "Color::LightRed"),
    ("light_green", "Color::LightGreen"),
    ("light_yellow", "Color::LightYellow"),
    ("light_blue", "Color::LightBlue"),
    ("light_magenta", "Color::LightMagenta"),
    ("light_cyan", "Color::LightCyan"),
    ("white", "Color::White"),
    ("reset", "Color::Reset"),
];

const BORDERS: &[(&str, &str)] = &[
    ("all", "Borders::ALL"),
    ("none", "Borders::NONE"),
    ("top", "Borders::TOP"),
    ("bottom", "Borders::BOTTOM"),
    ("left", "Borders::LEFT"),
    ("right", "Borders::RIGHT"),
];

const BORDER_TYPES: &[(&str, &str)] = &[
    ("plain", "BorderType::Plain"),
    ("rounded", "BorderType::Rounded"),
    ("double", "BorderType::Double"),
    ("thick", "BorderType::Thick"),
];

const ALIGNMENTS: &[(&str, &str)] = &[
    ("left", "Alignment::Left"),
    ("center", "Alignment::Center"),
    ("right", "Alignment::Right"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Vertical,
    Horizontal,
}

/// Output of compiling a single `view` body to Ratatui drawing code.
pub struct CompiledViewOutput {
    pub code: String,
    pub children: Vec<String>,
}

/// Compiles one `view` body to pure Ratatui `draw(&self, area: Rect, buf: &mut Buffer)` Rust code.
pub struct ViewCompiler<'a, 'b> {
    parsed: &'a ParsedFile<'a>,
    app: &'b ParsedApp<'a>,
    view: &'b ParsedView<'a>,
    children: Vec<String>,
    tmp: usize,
    pub(crate) expr: ExprCompiler<'a, 'b>,
}

impl<'a, 'b> ViewCompiler<'a, 'b> {
    pub fn new(
        parsed: &'a ParsedFile<'a>,
        app: &'b ParsedApp<'a>,
        view: &'b ParsedView<'a>,
    ) -> Self {
        let mut locals = BTreeMap::new();
        if view.kind == ViewKind::Props {
            for prop in &view.props {
                locals.insert(
                    prop.name.clone(),
                    Local {
                        ty: prop.ty.clone(),
                        rust: format!("props.{}", prop.name),
                        mutable: false,
                    },
                );
            }
        }
        let expr = ExprCompiler::new(parsed, app, ExprConfig::for_view(), locals);
        Self {
            parsed,
            app,
            view,
            children: Vec::new(),
            tmp: 0,
            expr,
        }
    }

    pub fn run(mut self) -> Result<CompiledViewOutput, CompileError> {
        let stmts = collect_stmts_opt(self.view.body.as_ref());
        if stmts.is_empty() {
            return Err(Diagnostic::bad(
                &self.parsed.path,
                self.parsed.source,
                self.view.range.start,
                self.view.range.end,
                "E-TUI-VIEW",
                format!("view `{}` cannot be empty", self.view.name),
                None,
                std::iter::empty::<&str>(),
            ));
        }
        let code = self.compile_region(&stmts, "area")?;
        let mut unique_children = Vec::new();
        for ch in self.children {
            if !unique_children.contains(&ch) {
                unique_children.push(ch);
            }
        }
        Ok(CompiledViewOutput {
            code,
            children: unique_children,
        })
    }

    pub(crate) fn fresh(&mut self, base: &str) -> String {
        self.tmp += 1;
        format!("__{base}_{}", self.tmp)
    }

    pub(crate) fn bad(&self, loc: &ruby_prism::Location<'_>, code: &str, message: impl Into<String>) -> CompileError {
        let (start, end) = loc_byte_range(self.parsed.source, loc);
        Diagnostic::bad(
            &self.parsed.path,
            self.parsed.source,
            start,
            end,
            code,
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }

    pub(crate) fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (start, end) = loc_byte_range(self.parsed.source, loc);
        Diagnostic::bad(
            &self.parsed.path,
            self.parsed.source,
            start,
            end,
            code,
            message,
            Some(word),
            candidates,
        )
    }

    pub(crate) fn parse_call(&self, call: &ruby_prism::CallNode<'a>) -> Result<DslCall<'a>, CompileError> {
        if call.receiver().is_some() {
            return Err(self.bad(
                &call.location(),
                "E-TUI-VIEW",
                "unexpected receiver in view widget call",
            ));
        }
        DslCall::from_call(
            call,
            &self.parsed.index,
            &self.parsed.path,
            self.parsed.source,
        )
    }

    pub(crate) fn only_keys(&self, call: &DslCall<'a>, allowed: &[&str]) -> Result<(), CompileError> {
        for (k, _, v) in &call.kw {
            if !allowed.contains(&k.as_str()) {
                return Err(self.bad_suggest(
                    &v.location(),
                    "E-TUI-VIEW",
                    format!("`{}` takes no `{k}:`", call.name),
                    k,
                    allowed.iter().copied(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn expect_sym(&self, node: &ruby_prism::Node<'a>, what: &str) -> Result<String, CompileError> {
        as_symbol(node)
            .ok_or_else(|| self.bad(&node.location(), "E-TUI-VIEW", format!("{what} must be a symbol")))
    }

    fn expect_bool(&self, node: &ruby_prism::Node<'a>, what: &str) -> Result<bool, CompileError> {
        as_bool(node)
            .ok_or_else(|| self.bad(&node.location(), "E-TUI-VIEW", format!("{what} must be `true` or `false`")))
    }

    fn is_overlay_stmt(&self, node: &ruby_prism::Node<'a>, seen: &BTreeSet<String>) -> bool {
        if let Some(call) = node.as_call_node() {
            if call.receiver().is_some() {
                return false;
            }
            let name = String::from_utf8_lossy(call.name().as_slice());
            if name == "popup" {
                return true;
            }
            let Some(target) = self.app.view_by_snake(&name) else {
                return false;
            };
            if seen.contains(&target.name) {
                return false;
            }
            let body = collect_stmts_opt(target.body.as_ref());
            if body.is_empty() {
                return false;
            }
            let mut next_seen = seen.clone();
            next_seen.insert(target.name.clone());
            return body.iter().all(|s| self.is_overlay_stmt(s, &next_seen));
        }
        if let Some(if_node) = node.as_if_node() {
            let body = collect_stmts_node(if_node.statements());
            return !body.is_empty()
                && body.iter().all(|s| self.is_overlay_stmt(s, seen))
                && if_node
                    .subsequent()
                    .is_none_or(|sub| self.is_overlay_branch(&sub, seen));
        }
        if let Some(unless_node) = node.as_unless_node() {
            let body = collect_stmts_node(unless_node.statements());
            return !body.is_empty()
                && body.iter().all(|s| self.is_overlay_stmt(s, seen))
                && unless_node.else_clause().is_none_or(|els| {
                    let ebody = collect_stmts_node(els.statements());
                    !ebody.is_empty() && ebody.iter().all(|s| self.is_overlay_stmt(s, seen))
                });
        }
        false
    }

    fn is_overlay_branch(&self, branch: &ruby_prism::Node<'a>, seen: &BTreeSet<String>) -> bool {
        if let Some(els) = branch.as_else_node() {
            let body = collect_stmts_node(els.statements());
            return !body.is_empty() && body.iter().all(|s| self.is_overlay_stmt(s, seen));
        }
        if branch.as_if_node().is_some() {
            return self.is_overlay_stmt(branch, seen);
        }
        false
    }

    fn has_layout_node(&self, nodes: &[ruby_prism::Node<'a>]) -> bool {
        let empty = BTreeSet::new();
        for n in nodes {
            if self.is_overlay_stmt(n, &empty) {
                continue;
            }
            if n.as_call_node().is_some() {
                return true;
            }
            if let Some(if_node) = n.as_if_node() {
                let then_body = collect_stmts_node(if_node.statements());
                if self.has_layout_node(&then_body) {
                    return true;
                }
                if let Some(sub) = if_node.subsequent() {
                    if self.has_layout_branch(&sub) {
                        return true;
                    }
                }
                continue;
            }
            if let Some(unless_node) = n.as_unless_node() {
                let then_body = collect_stmts_node(unless_node.statements());
                if self.has_layout_node(&then_body) {
                    return true;
                }
                if let Some(els) = unless_node.else_clause() {
                    let ebody = collect_stmts_node(els.statements());
                    if self.has_layout_node(&ebody) {
                        return true;
                    }
                }
                continue;
            }
            return true;
        }
        false
    }

    fn has_layout_branch(&self, branch: &ruby_prism::Node<'a>) -> bool {
        if let Some(els) = branch.as_else_node() {
            let body = collect_stmts_node(els.statements());
            return self.has_layout_node(&body);
        }
        if branch.as_if_node().is_some() {
            return self.has_layout_node(std::slice::from_ref(branch));
        }
        false
    }

    fn compile_region(
        &mut self,
        stmts: &[ruby_prism::Node<'a>],
        area_var: &str,
    ) -> Result<String, CompileError> {
        let empty = BTreeSet::new();
        let mut overlays = Vec::new();
        let mut main = Vec::new();
        for s in stmts {
            if self.is_overlay_stmt(s, &empty) {
                overlays.push(s);
            } else {
                main.push(s);
            }
        }
        let mut parts = Vec::new();
        if main.len() == 1 {
            let code = self.compile_node(main[0], area_var)?;
            parts.push(self.guard_top_level(main[0], code, area_var)?);
        } else if main.len() > 1 {
            let owned: Vec<&ruby_prism::Node<'a>> = main;
            parts.push(self.compile_stack_refs("Direction::Vertical", &owned, None, area_var)?);
        }
        for ov in overlays {
            parts.push(self.compile_node(ov, area_var)?);
        }
        Ok(parts.join("\n"))
    }

    fn compile_node(
        &mut self,
        node: &ruby_prism::Node<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        if let Some(if_node) = node.as_if_node() {
            return self.compile_if(&if_node, area_var);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.compile_unless(&unless_node, area_var);
        }
        if let Some(call) = node.as_call_node() {
            return self.compile_call(&call, area_var);
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-VIEW",
            "expected a widget or conditional in view",
        ))
    }

    fn compile_if(
        &mut self,
        node: &ruby_prism::IfNode<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let cond = self.expr.bool_expr(&node.predicate())?;
        let then_stmts = collect_stmts_node(node.statements());
        let body = self.compile_region(&then_stmts, area_var)?;
        let mut out = format!("if {cond} {{\n{}\n}}", indent(&body, 4));
        if let Some(sub) = node.subsequent() {
            if let Some(els) = sub.as_else_node() {
                let else_stmts = collect_stmts_node(els.statements());
                let ebody = self.compile_region(&else_stmts, area_var)?;
                out.push_str(&format!(" else {{\n{}\n}}", indent(&ebody, 4)));
            } else if let Some(elsif) = sub.as_if_node() {
                let ecode = self.compile_if(&elsif, area_var)?;
                out.push_str(&format!(" else {ecode}"));
            }
        }
        Ok(out)
    }

    fn compile_unless(
        &mut self,
        node: &ruby_prism::UnlessNode<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let cond = self.expr.bool_expr(&node.predicate())?;
        let then_stmts = collect_stmts_node(node.statements());
        let body = self.compile_region(&then_stmts, area_var)?;
        let mut out = format!("if !({cond}) {{\n{}\n}}", indent(&body, 4));
        if let Some(els) = node.else_clause() {
            let else_stmts = collect_stmts_node(els.statements());
            let ebody = self.compile_region(&else_stmts, area_var)?;
            out.push_str(&format!(" else {{\n{}\n}}", indent(&ebody, 4)));
        }
        Ok(out)
    }

    fn compile_call(
        &mut self,
        call_node: &ruby_prism::CallNode<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let call = self.parse_call(call_node)?;
        match call.name.as_str() {
            "vstack" => self.compile_box_stack(Direction::Vertical, &call, area_var),
            "hstack" => self.compile_box_stack(Direction::Horizontal, &call, area_var),
            "pane" => self.compile_pane(&call, area_var),
            "text" => self.compile_text(&call, area_var),
            "spacer" => self.compile_spacer(&call),
            "list" => self.compile_list(&call, area_var),
            "table" => self.compile_table(&call, area_var),
            "tabs" => self.compile_tabs(&call, area_var),
            "popup" => self.compile_popup(&call, area_var),
            // chart widgets live in charts.rs; this stays a thin dispatch
            "bar_chart" => self.compile_bar_chart(&call, area_var),
            "sparkline" => self.compile_sparkline(&call, area_var),
            "canvas" => self.compile_canvas(&call, area_var),
            _ => self.compile_child_view(&call, area_var),
        }
    }

    pub(crate) fn compile_stack_refs(
        &mut self,
        direction_code: &str,
        stmts: &[&ruby_prism::Node<'a>],
        gap_node: Option<&ruby_prism::Node<'a>>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let empty = BTreeSet::new();
        let mut overlays = Vec::new();
        let mut children = Vec::new();
        for &s in stmts {
            if self.is_overlay_stmt(s, &empty) {
                overlays.push(s);
            } else {
                children.push(s);
            }
        }
        let child_has_layout = children
            .iter()
            .any(|&c| self.has_layout_node(std::slice::from_ref(c)));
        if !child_has_layout {
            let mut rendered = Vec::new();
            for ov in overlays {
                rendered.push(self.compile_node(ov, area_var)?);
            }
            return Ok(rendered.join("\n"));
        }

        let gap_code = match gap_node {
            Some(g) => {
                let gv = self.expr.recv_typed(g, &Ty::I64)?;
                format!(".spacing({gv}.clamp(0, u16::MAX as i64) as u16)")
            }
            None => String::new(),
        };

        let cs_var = self.fresh("constraints");
        let chunks_var = self.fresh("chunks");
        let iter_var = self.fresh("chunks_iter");

        let mut collect_lines = vec![format!("let mut {cs_var}: Vec<Constraint> = Vec::new();")];
        let mut render_lines = vec![format!("let mut {iter_var} = {chunks_var}.iter().copied();")];
        let mut nested_overlay_lines = Vec::new();

        for &child in &children {
            let c = self.emit_constraint_collect(child, &cs_var, area_var)?;
            if !c.is_empty() {
                collect_lines.push(c);
            }
            let r = self.emit_child_render(child, &iter_var, area_var)?;
            if !r.is_empty() {
                render_lines.push(r);
            }
            let ov = self.emit_nested_overlays(child, area_var)?;
            if !ov.is_empty() {
                nested_overlay_lines.push(ov);
            }
        }

        let mut out = Vec::new();
        out.push("{".to_string());
        out.push(indent(&collect_lines.join("\n"), 4));
        out.push(format!(
            "    let {chunks_var} = Layout::default().direction({direction_code}).constraints({cs_var}){gap_code}.split({area_var});"
        ));
        out.push(indent(&render_lines.join("\n"), 4));
        for ov in nested_overlay_lines {
            out.push(indent(&ov, 4));
        }
        for ov in overlays {
            let ov_code = self.compile_node(ov, area_var)?;
            out.push(indent(&ov_code, 4));
        }
        out.push("}".to_string());
        Ok(out.join("\n"))
    }

    fn emit_nested_overlays(
        &mut self,
        node: &ruby_prism::Node<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let empty = BTreeSet::new();
        if self.is_overlay_stmt(node, &empty) {
            return self.compile_node(node, area_var);
        }
        if let Some(if_node) = node.as_if_node() {
            let cond = self.expr.bool_expr(&if_node.predicate())?;
            let then_stmts = collect_stmts_node(if_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_nested_overlays(s, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let inner = inner_parts.join("\n");
            let (einner, is_elsif) = match if_node.subsequent() {
                None => (String::new(), false),
                Some(sub) => {
                    if let Some(els) = sub.as_else_node() {
                        let else_stmts = collect_stmts_node(els.statements());
                        let mut ep = Vec::new();
                        for s in &else_stmts {
                            let p = self.emit_nested_overlays(s, area_var)?;
                            if !p.is_empty() {
                                ep.push(p);
                            }
                        }
                        (ep.join("\n"), false)
                    } else if sub.as_if_node().is_some() {
                        (self.emit_nested_overlays(&sub, area_var)?, true)
                    } else {
                        (String::new(), false)
                    }
                }
            };
            if inner.is_empty() && einner.is_empty() {
                return Ok(String::new());
            }
            let out = format!("if {cond} {{\n{}\n}}", indent(&inner, 4));
            if einner.is_empty() {
                return Ok(out);
            }
            return Ok(if is_elsif {
                format!("{out} else {einner}")
            } else {
                format!("{out} else {{\n{}\n}}", indent(&einner, 4))
            });
        }
        if let Some(unless_node) = node.as_unless_node() {
            let cond = self.expr.bool_expr(&unless_node.predicate())?;
            let then_stmts = collect_stmts_node(unless_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_nested_overlays(s, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let inner = inner_parts.join("\n");
            let einner = match unless_node.else_clause() {
                None => String::new(),
                Some(els) => {
                    let else_stmts = collect_stmts_node(els.statements());
                    let mut ep = Vec::new();
                    for s in &else_stmts {
                        let p = self.emit_nested_overlays(s, area_var)?;
                        if !p.is_empty() {
                            ep.push(p);
                        }
                    }
                    ep.join("\n")
                }
            };
            if inner.is_empty() && einner.is_empty() {
                return Ok(String::new());
            }
            let out = format!("if !({cond}) {{\n{}\n}}", indent(&inner, 4));
            if einner.is_empty() {
                return Ok(out);
            }
            return Ok(format!("{out} else {{\n{}\n}}", indent(&einner, 4)));
        }
        Ok(String::new())
    }

    fn emit_constraint_collect(
        &mut self,
        node: &ruby_prism::Node<'a>,
        cs_var: &str,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let empty = BTreeSet::new();
        if self.is_overlay_stmt(node, &empty) {
            return Ok(String::new());
        }
        if let Some(if_node) = node.as_if_node() {
            let cond = self.expr.bool_expr(&if_node.predicate())?;
            let then_stmts = collect_stmts_node(if_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_constraint_collect(s, cs_var, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let mut out = format!("if {cond} {{\n{}\n}}", indent(&inner_parts.join("\n"), 4));
            if let Some(sub) = if_node.subsequent() {
                if let Some(els) = sub.as_else_node() {
                    let else_stmts = collect_stmts_node(els.statements());
                    let mut ep = Vec::new();
                    for s in &else_stmts {
                        let p = self.emit_constraint_collect(s, cs_var, area_var)?;
                        if !p.is_empty() {
                            ep.push(p);
                        }
                    }
                    out.push_str(&format!(" else {{\n{}\n}}", indent(&ep.join("\n"), 4)));
                } else if sub.as_if_node().is_some() {
                    let ec = self.emit_constraint_collect(&sub, cs_var, area_var)?;
                    out.push_str(&format!(" else {ec}"));
                }
            }
            return Ok(out);
        }
        if let Some(unless_node) = node.as_unless_node() {
            let cond = self.expr.bool_expr(&unless_node.predicate())?;
            let then_stmts = collect_stmts_node(unless_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_constraint_collect(s, cs_var, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let mut out = format!(
                "if !({cond}) {{\n{}\n}}",
                indent(&inner_parts.join("\n"), 4)
            );
            if let Some(els) = unless_node.else_clause() {
                let else_stmts = collect_stmts_node(els.statements());
                let mut ep = Vec::new();
                for s in &else_stmts {
                    let p = self.emit_constraint_collect(s, cs_var, area_var)?;
                    if !p.is_empty() {
                        ep.push(p);
                    }
                }
                out.push_str(&format!(" else {{\n{}\n}}", indent(&ep.join("\n"), 4)));
            }
            return Ok(out);
        }
        if let Some(call) = node.as_call_node() {
            let (constraint, guard) = self.constraint_of(&call)?;
            return Ok(responsive_constraint(cs_var, &constraint, guard.as_ref(), area_var));
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-VIEW",
            "expected a widget or conditional inside stack",
        ))
    }

    fn emit_child_render(
        &mut self,
        node: &ruby_prism::Node<'a>,
        iter_var: &str,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let empty = BTreeSet::new();
        if self.is_overlay_stmt(node, &empty) {
            return Ok(String::new());
        }
        if let Some(if_node) = node.as_if_node() {
            let cond = self.expr.bool_expr(&if_node.predicate())?;
            let then_stmts = collect_stmts_node(if_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_child_render(s, iter_var, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let mut out = format!("if {cond} {{\n{}\n}}", indent(&inner_parts.join("\n"), 4));
            if let Some(sub) = if_node.subsequent() {
                if let Some(els) = sub.as_else_node() {
                    let else_stmts = collect_stmts_node(els.statements());
                    let mut ep = Vec::new();
                    for s in &else_stmts {
                        let p = self.emit_child_render(s, iter_var, area_var)?;
                        if !p.is_empty() {
                            ep.push(p);
                        }
                    }
                    out.push_str(&format!(" else {{\n{}\n}}", indent(&ep.join("\n"), 4)));
                } else if sub.as_if_node().is_some() {
                    let ec = self.emit_child_render(&sub, iter_var, area_var)?;
                    out.push_str(&format!(" else {ec}"));
                }
            }
            return Ok(out);
        }
        if let Some(unless_node) = node.as_unless_node() {
            let cond = self.expr.bool_expr(&unless_node.predicate())?;
            let then_stmts = collect_stmts_node(unless_node.statements());
            let mut inner_parts = Vec::new();
            for s in &then_stmts {
                let p = self.emit_child_render(s, iter_var, area_var)?;
                if !p.is_empty() {
                    inner_parts.push(p);
                }
            }
            let mut out = format!(
                "if !({cond}) {{\n{}\n}}",
                indent(&inner_parts.join("\n"), 4)
            );
            if let Some(els) = unless_node.else_clause() {
                let else_stmts = collect_stmts_node(els.statements());
                let mut ep = Vec::new();
                for s in &else_stmts {
                    let p = self.emit_child_render(s, iter_var, area_var)?;
                    if !p.is_empty() {
                        ep.push(p);
                    }
                }
                out.push_str(&format!(" else {{\n{}\n}}", indent(&ep.join("\n"), 4)));
            }
            return Ok(out);
        }
        if let Some(call_node) = node.as_call_node() {
            let slot_var = self.fresh("slot");
            let body = self.compile_node(node, &slot_var)?;
            if body.is_empty() {
                return Ok(format!("let _ = {iter_var}.next();"));
            }
            let guard = self.responsive_guard(&self.parse_call(&call_node)?)?;
            let body = responsive_render(body, guard.as_ref(), area_var);
            return Ok(format!(
                "if let Some({slot_var}) = {iter_var}.next() {{\n{}\n}}",
                indent(&body, 4)
            ));
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-VIEW",
            "expected a widget or conditional inside stack",
        ))
    }

    fn constraint_of(
        &mut self,
        call_node: &ruby_prism::CallNode<'a>,
    ) -> Result<(String, Option<ResponsiveGuard>), CompileError> {
        let call = self.parse_call(call_node)?;
        let guard = self.responsive_guard(&call)?;
        let present: Vec<&str> = CONSTRAINT_KEYS
            .iter()
            .copied()
            .filter(|k| !matches!(*k, "min_width" | "min_height"))
            .filter(|k| call.kw_get(k).is_some())
            .collect();
        if present.len() > 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                format!(
                    "widget `{}` takes at most one layout constraint ({})",
                    call.name,
                    present.join(", ")
                ),
            ));
        }
        let constraint = match present.first() {
            None => "Constraint::Fill(1)".to_string(),
            Some(&k) => {
                let node = call.kw_get(k).expect("checked");
                let val = format!(
                    "{}.clamp(0, u16::MAX as i64) as u16",
                    self.expr.recv_typed(node, &Ty::I64)?
                );
                match k {
                    "len" | "h" | "w" => format!("Constraint::Length({val})"),
                    "fill" => format!("Constraint::Fill({val})"),
                    "pct" | "percent" => {
                        let p = format!(
                            "{}.clamp(0, 100) as u16",
                            self.expr.recv_typed(node, &Ty::I64)?
                        );
                        format!("Constraint::Percentage({p})")
                    }
                    "min" => format!("Constraint::Min({val})"),
                    "max" => format!("Constraint::Max({val})"),
                    _ => unreachable!(),
                }
            }
        };
        Ok((constraint, guard))
    }

    fn compile_pane(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[CONSTRAINT_KEYS, BLOCK_KEYS, STYLE_KEYS]);
        self.only_keys(call, &allowed)?;
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`pane` takes optional keywords and a block",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`pane` takes optional keywords and a block",
            ));
        }
        let block_var = self.fresh("block");
        let inner_var = self.fresh("inner");
        let stmts = collect_stmts_opt(block.body().as_ref());
        let inner_code = if stmts.is_empty() {
            String::new()
        } else {
            self.compile_region(&stmts, &inner_var)?
        };
        let blk_expr = self.build_block(call, "all")?;
        let mut lines = vec![
            "{".to_string(),
            format!("    let {block_var} = {blk_expr};"),
        ];
        if !inner_code.is_empty() {
            lines.push(format!("    let {inner_var} = {block_var}.inner({area_var});"));
        }
        lines.push(format!("    {block_var}.render({area_var}, buf);"));
        if !inner_code.is_empty() {
            lines.push(indent(&inner_code, 4));
        }
        lines.push("}".to_string());
        Ok(lines.join("\n"))
    }

    fn compile_text(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[CONSTRAINT_KEYS, STYLE_KEYS, &["wrap", "align", "scroll"]]);
        self.only_keys(call, &allowed)?;
        if call.pos.len() != 1 || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`text expr` takes one string expression and no block",
            ));
        }
        let str_code = self.expr.typed(&call.pos[0], &Ty::String)?;
        let mut chain = format!("Paragraph::new({str_code})");
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        if let Some(anode) = call.kw_get("align") {
            let al = self.expect_sym(anode, "align:")?;
            let Some(&(_, rust_al)) = ALIGNMENTS.iter().find(|(k, _)| *k == al.as_str()) else {
                let keys: Vec<&str> = ALIGNMENTS.iter().map(|(k, _)| *k).collect();
                return Err(self.bad_suggest(
                    &anode.location(),
                    "E-TUI-VIEW",
                    format!("unknown alignment `:{al}`"),
                    &al,
                    keys,
                ));
            };
            chain.push_str(&format!(".alignment({rust_al})"));
        }
        if let Some(wnode) = call.kw_get("wrap") {
            if self.expect_bool(wnode, "wrap:")? {
                chain.push_str(".wrap(Wrap { trim: false })");
            }
        }
        if let Some(snode) = call.kw_get("scroll") {
            let sc = format!(
                "{}.clamp(0, u16::MAX as i64) as u16",
                self.expr.recv_typed(snode, &Ty::I64)?
            );
            chain.push_str(&format!(".scroll(({sc}, 0))"));
        }
        Ok(format!("{chain}.render({area_var}, buf);"))
    }

    fn compile_spacer(&self, call: &DslCall<'a>) -> Result<String, CompileError> {
        self.only_keys(call, CONSTRAINT_KEYS)?;
        if !call.pos.is_empty() || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`spacer` takes only layout constraint keywords (e.g. `spacer fill: 1`)",
            ));
        }
        Ok(String::new())
    }

    fn compile_list(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[
            CONSTRAINT_KEYS,
            BLOCK_KEYS,
            STYLE_KEYS,
            &[
                "items",
                "selected",
                "highlight",
                "highlight_fg",
                "highlight_bg",
                "highlight_bold",
            ],
        ]);
        self.only_keys(call, &allowed)?;
        let (Some(items_node), Some(block)) = (call.kw_get("items"), call.block.as_ref()) else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`list items: @list do |item| ... end` requires `items:` and a block",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`list items: @list do |item| ... end` requires `items:` and a block",
            ));
        }

        let (iter_code, model_name) = self.compile_items_source(items_node)?;
        let param = self.expr.tui_block_param(block)?;
        self.expr.push_scope();
        self.expr.bind(
            param.clone(),
            Local {
                ty: Ty::Record(model_name),
                rust: param.clone(),
                mutable: false,
            },
        );
        let item_node = self
            .expr
            .body_single_expr(block.body(), &block.location(), "list item")?;
        let item_expr = self.expr.typed(&item_node, &Ty::String)?;
        self.expr.pop_scope();

        let items_var = self.fresh("items");
        let len_var = self.fresh("len");
        let list_var = self.fresh("list");
        let state_var = self.fresh("list_state");

        let mut lines = vec![
            "{".to_string(),
            format!("    let {items_var}: Vec<ListItem> = {iter_code}.map(|{param}| ListItem::new(Line::from({item_expr}))).collect();"),
            format!("    let {len_var} = {items_var}.len();"),
        ];
        let mut chain = format!("List::new({items_var})");
        if has_any_key(call, BLOCK_KEYS) {
            let blk_expr = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk_expr})"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        if let Some(hnode) = call.kw_get("highlight") {
            let hl = self.expr.typed(hnode, &Ty::String)?;
            chain.push_str(&format!(".highlight_symbol(Line::from({hl}))"));
        }
        if let Some(hstyle) = self.build_highlight_style(call)? {
            chain.push_str(&format!(".highlight_style({hstyle})"));
        }
        lines.push(format!("    let {list_var} = {chain};"));
        if let Some(sel_node) = call.kw_get("selected") {
            let sel_code = self.expr.typed(sel_node, &Ty::I64)?;
            lines.push(format!("    let mut {state_var} = ListState::default();"));
            lines.push(format!("    let __sel = {sel_code};"));
            lines.push(format!(
                "    if __sel >= 0 && (__sel as usize) < {len_var} {{ {state_var}.select(Some(__sel as usize)); }}"
            ));
            lines.push(format!(
                "    StatefulWidget::render({list_var}, {area_var}, buf, &mut {state_var});"
            ));
        } else {
            lines.push(format!("    let _ = {len_var};"));
            lines.push(format!("    Widget::render({list_var}, {area_var}, buf);"));
        }
        lines.push("}".to_string());
        Ok(lines.join("\n"))
    }

    fn compile_table(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[
            CONSTRAINT_KEYS,
            BLOCK_KEYS,
            STYLE_KEYS,
            &[
                "items",
                "headers",
                "widths",
                "selected",
                "highlight",
                "highlight_fg",
                "highlight_bg",
                "highlight_bold",
                "header_fg",
                "header_bg",
                "column_spacing",
            ],
        ]);
        self.only_keys(call, &allowed)?;
        let (Some(items_node), Some(widths_node), Some(block)) = (
            call.kw_get("items"),
            call.kw_get("widths"),
            call.block.as_ref(),
        ) else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`table items: @list, widths: [...] do |row| [...] end` requires `items:`, `widths:`, and a block",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`table items: @list, widths: [...] do |row| [...] end` requires `items:`, `widths:`, and a block",
            ));
        }

        let (iter_code, model_name) = self.compile_items_source(items_node)?;
        let (widths_code, widths_count) = self.compile_column_widths(widths_node)?;
        let param = self.expr.tui_block_param(block)?;

        self.expr.push_scope();
        self.expr.bind(
            param.clone(),
            Local {
                ty: Ty::Record(model_name),
                rust: param.clone(),
                mutable: false,
            },
        );
        let arr_node = self
            .expr
            .body_single_expr(block.body(), &block.location(), "table row")?;
        let Some(arr) = arr_node.as_array_node() else {
            self.expr.pop_scope();
            return Err(self.bad(
                &arr_node.location(),
                "E-TUI-VIEW",
                "table block must return an array of column strings, e.g. `[r.id.to_s, r.name]`",
            ));
        };
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() != widths_count {
            self.expr.pop_scope();
            return Err(self.bad(
                &arr_node.location(),
                "E-TUI-VIEW",
                format!(
                    "table row has {} column(s), but `widths:` declares {widths_count}",
                    elems.len()
                ),
            ));
        }
        let mut cells = Vec::with_capacity(elems.len());
        for el in &elems {
            let s = self.expr.typed(el, &Ty::String)?;
            cells.push(format!("Cell::from({s})"));
        }
        let cells_code = format!("Row::new(vec![{}])", cells.join(", "));
        self.expr.pop_scope();

        let rows_var = self.fresh("rows");
        let len_var = self.fresh("len");
        let tbl_var = self.fresh("table");
        let state_var = self.fresh("table_state");

        let mut lines = vec![
            "{".to_string(),
            format!("    let {rows_var}: Vec<Row> = {iter_code}.map(|{param}| {cells_code}).collect();"),
            format!("    let {len_var} = {rows_var}.len();"),
        ];
        let mut chain = format!("Table::new({rows_var}, {widths_code})");
        if let Some(hnode) = call.kw_get("headers") {
            let Some(harr) = hnode.as_array_node() else {
                return Err(self.bad(
                    &hnode.location(),
                    "E-TUI-VIEW",
                    "`headers:` must be an array of strings",
                ));
            };
            let helems: Vec<_> = harr.elements().iter().collect();
            if helems.len() != widths_count {
                return Err(self.bad(
                    &hnode.location(),
                    "E-TUI-VIEW",
                    format!(
                        "table `headers:` has {} column(s), but `widths:` declares {widths_count}",
                        helems.len()
                    ),
                ));
            }
            let mut hcells = Vec::with_capacity(helems.len());
            for el in &helems {
                let s = self.expr.typed(el, &Ty::String)?;
                hcells.push(format!("Cell::from({s})"));
            }
            let hstyle = self.build_prefixed_style(call, "header_", true)?;
            chain.push_str(&format!(
                ".header(Row::new(vec![{}]).style({hstyle}))",
                hcells.join(", ")
            ));
        }
        if let Some(cs_node) = call.kw_get("column_spacing") {
            let sp = format!(
                "{}.clamp(0, u16::MAX as i64) as u16",
                self.expr.recv_typed(cs_node, &Ty::I64)?
            );
            chain.push_str(&format!(".column_spacing({sp})"));
        }
        if has_any_key(call, BLOCK_KEYS) {
            let blk_expr = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk_expr})"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        if let Some(hnode) = call.kw_get("highlight") {
            let hl = self.expr.typed(hnode, &Ty::String)?;
            chain.push_str(&format!(".highlight_symbol({hl})"));
        }
        if let Some(hstyle) = self.build_highlight_style(call)? {
            chain.push_str(&format!(".row_highlight_style({hstyle})"));
        }
        lines.push(format!("    let {tbl_var} = {chain};"));
        if let Some(sel_node) = call.kw_get("selected") {
            let sel_code = self.expr.typed(sel_node, &Ty::I64)?;
            lines.push(format!("    let mut {state_var} = TableState::default();"));
            lines.push(format!("    let __sel = {sel_code};"));
            lines.push(format!(
                "    if __sel >= 0 && (__sel as usize) < {len_var} {{ {state_var}.select(Some(__sel as usize)); }}"
            ));
            lines.push(format!(
                "    StatefulWidget::render({tbl_var}, {area_var}, buf, &mut {state_var});"
            ));
        } else {
            lines.push(format!("    let _ = {len_var};"));
            lines.push(format!("    Widget::render({tbl_var}, {area_var}, buf);"));
        }
        lines.push("}".to_string());
        Ok(lines.join("\n"))
    }

    fn compile_tabs(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[
            CONSTRAINT_KEYS,
            BLOCK_KEYS,
            STYLE_KEYS,
            &[
                "items",
                "selected",
                "divider",
                "highlight_fg",
                "highlight_bg",
                "highlight_bold",
            ],
        ]);
        self.only_keys(call, &allowed)?;
        let Some(inode) = call.kw_get("items") else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`tabs items: [...], selected: @tab` requires `items:` and no block",
            ));
        };
        if !call.pos.is_empty() || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`tabs items: [...], selected: @tab` requires `items:` and no block",
            ));
        }
        let Some(arr) = inode.as_array_node() else {
            return Err(self.bad(
                &inode.location(),
                "E-TUI-VIEW",
                "`tabs items:` must be an array of string expressions",
            ));
        };
        let elems: Vec<_> = arr.elements().iter().collect();
        let mut titles = Vec::with_capacity(elems.len());
        for el in &elems {
            let s = self.expr.typed(el, &Ty::String)?;
            titles.push(format!("Line::from({s})"));
        }
        let mut chain = format!("Tabs::new(vec![{}])", titles.join(", "));
        if let Some(sel_node) = call.kw_get("selected") {
            let sel_code = self.expr.typed(sel_node, &Ty::I64)?;
            let tab_count = elems.len();
            chain.push_str(&format!(
                ".select({{ let __s = {sel_code}; (__s >= 0 && (__s as usize) < {tab_count}).then_some(__s as usize) }})"
            ));
        }
        if let Some(dnode) = call.kw_get("divider") {
            let d = self.expr.typed(dnode, &Ty::String)?;
            chain.push_str(&format!(".divider({d})"));
        }
        if has_any_key(call, BLOCK_KEYS) {
            let blk_expr = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk_expr})"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        if let Some(hstyle) = self.build_highlight_style(call)? {
            chain.push_str(&format!(".highlight_style({hstyle})"));
        }
        Ok(format!("{chain}.render({area_var}, buf);"))
    }

    fn compile_popup(&mut self, call: &DslCall<'a>, area_var: &str) -> Result<String, CompileError> {
        let allowed = concat_slices(&[BLOCK_KEYS, STYLE_KEYS, &["width_pct", "height_pct", "w", "h"]]);
        self.only_keys(call, &allowed)?;
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`popup` takes optional sizing/block keywords and a block",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`popup` takes optional sizing/block keywords and a block",
            ));
        }

        let pop_var = self.fresh("popup");
        let block_var = self.fresh("pop_block");
        let inner_var = self.fresh("pop_inner");

        let pw = if let Some(w_node) = call.kw_get("w") {
            let wv = self.expr.recv_typed(w_node, &Ty::I64)?;
            format!("{wv}.max(1).min({area_var}.width as i64) as u16")
        } else {
            let pct = match call.kw_get("width_pct") {
                Some(wp) => format!("{}.clamp(1, 100) as u32", self.expr.recv_typed(wp, &Ty::I64)?),
                None => "60u32".to_string(),
            };
            format!(
                "((({area_var}.width as u32) * ({pct})) / 100).max(1).min({area_var}.width as u32) as u16"
            )
        };

        let ph = if let Some(h_node) = call.kw_get("h") {
            let hv = self.expr.recv_typed(h_node, &Ty::I64)?;
            format!("{hv}.max(1).min({area_var}.height as i64) as u16")
        } else {
            let pct = match call.kw_get("height_pct") {
                Some(hp) => format!("{}.clamp(1, 100) as u32", self.expr.recv_typed(hp, &Ty::I64)?),
                None => "40u32".to_string(),
            };
            format!(
                "((({area_var}.height as u32) * ({pct})) / 100).max(1).min({area_var}.height as u32) as u16"
            )
        };

        let stmts = collect_stmts_opt(block.body().as_ref());
        let inner_code = if stmts.is_empty() {
            String::new()
        } else {
            self.compile_region(&stmts, &inner_var)?
        };
        let blk_expr = self.build_block(call, "all")?;

        let mut lines = vec![
            "{".to_string(),
            format!("    let __pw = {pw};"),
            format!("    let __ph = {ph};"),
            format!("    let {pop_var} = Rect::new("),
            format!("        {area_var}.x.saturating_add({area_var}.width.saturating_sub(__pw) / 2),"),
            format!("        {area_var}.y.saturating_add({area_var}.height.saturating_sub(__ph) / 2),"),
            "        __pw,".to_string(),
            "        __ph,".to_string(),
            "    );".to_string(),
            format!("    Clear.render({pop_var}, buf);"),
            format!("    let {block_var} = {blk_expr};"),
        ];
        if !inner_code.is_empty() {
            lines.push(format!("    let {inner_var} = {block_var}.inner({pop_var});"));
        }
        lines.push(format!("    {block_var}.render({pop_var}, buf);"));
        if !inner_code.is_empty() {
            lines.push(indent(&inner_code, 4));
        }
        lines.push("}".to_string());
        Ok(lines.join("\n"))
    }

    fn compile_child_view(
        &mut self,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let Some(target) = self.app.view_by_snake(&call.name) else {
            let mut known: Vec<&str> = WIDGETS.to_vec();
            known.extend(self.app.views.iter().map(|v| v.snake.as_str()));
            return Err(self.bad_suggest(
                &call.loc,
                "E-TUI-VIEW",
                format!("unknown widget or view `{}`", call.name),
                &call.name,
                known,
            ));
        };
        if call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                format!("child view `{}` does not take a block", call.name),
            ));
        }
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                format!(
                    "child view `{}` takes keyword props only, not positional arguments",
                    call.name
                ),
            ));
        }
        self.children.push(target.name.clone());
        let prop_names: Vec<&str> = target.props.iter().map(|p| p.name.as_str()).collect();
        for (k, _, v) in &call.kw {
            if CONSTRAINT_KEYS.contains(&k.as_str()) {
                continue;
            }
            if target.kind == ViewKind::Plain || !prop_names.contains(&k.as_str()) {
                return Err(self.bad_suggest(
                    &v.location(),
                    "E-TUI-VIEW",
                    format!("`{}` takes no `{k}:`", call.name),
                    k,
                    prop_names.iter().copied(),
                ));
            }
        }
        if target.kind == ViewKind::Plain {
            return Ok(format!("self.render_{}({area_var}, buf);", target.snake));
        }
        let missing: Vec<String> = target
            .props
            .iter()
            .filter(|p| call.kw_get(&p.name).is_none())
            .map(|p| format!("`{}:`", p.name))
            .collect();
        if !missing.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                format!(
                    "view `{}` is missing prop(s): {}",
                    target.name,
                    missing.join(", ")
                ),
            ));
        }
        let mut inits = Vec::with_capacity(target.props.len());
        for p in &target.props {
            let vnode = call.kw_get(&p.name).expect("checked");
            let vcode = self.expr.typed(vnode, &p.ty)?;
            inits.push(format!("{}: {vcode}", p.name));
        }
        Ok(format!(
            "self.render_{}({area_var}, buf, &{}Props {{ {} }});",
            target.snake,
            target.name,
            inits.join(", ")
        ))
    }

    pub(crate) fn compile_items_source(
        &mut self,
        node: &ruby_prism::Node<'a>,
    ) -> Result<(String, String), CompileError> {
        if let Some(ivar) = node.as_instance_variable_read_node() {
            let raw = String::from_utf8_lossy(ivar.name().as_slice()).into_owned();
            let name = raw.strip_prefix('@').unwrap_or(&raw);
            let Some(slot) = self.app.slot(name) else {
                let list_names: Vec<&str> = self
                    .app
                    .slots
                    .iter()
                    .filter(|s| s.kind == SlotKind::List)
                    .map(|s| s.name.as_str())
                    .collect();
                return Err(self.bad_suggest(
                    &node.location(),
                    "E-TUI-VIEW",
                    format!("`items:` expects a state `list`; `{raw}` is not one"),
                    name,
                    list_names,
                ));
            };
            if slot.kind != SlotKind::List {
                let list_names: Vec<&str> = self
                    .app
                    .slots
                    .iter()
                    .filter(|s| s.kind == SlotKind::List)
                    .map(|s| s.name.as_str())
                    .collect();
                return Err(self.bad_suggest(
                    &node.location(),
                    "E-TUI-VIEW",
                    format!("`items:` expects a state `list`; `{raw}` is not one"),
                    name,
                    list_names,
                ));
            }
            let Ty::List(model_name) = &slot.ty else {
                unreachable!();
            };
            return Ok((format!("self.{}.iter()", slot.name), model_name.clone()));
        }
        if let Some(call) = node.as_call_node() {
            let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            if matches!(cname.as_str(), "select" | "reject") {
                if let (Some(recv), Some(blk)) = (
                    call.receiver(),
                    call.block().and_then(|b| b.as_block_node()),
                ) {
                    if call.arguments().is_some() {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-VIEW",
                            format!("`{cname}` takes no arguments"),
                        ));
                    }
                    let (base_iter, model_name) = self.compile_items_source(&recv)?;
                    let param = self.expr.tui_block_param(&blk)?;
                    self.expr.push_scope();
                    self.expr.bind(
                        param.clone(),
                        Local {
                            ty: Ty::Record(model_name.clone()),
                            rust: param.clone(),
                            mutable: false,
                        },
                    );
                    let pred_node = self.expr.body_single_expr(
                        blk.body(),
                        &blk.location(),
                        &format!("`{cname}` predicate"),
                    )?;
                    let mut pred = self.expr.bool_expr(&pred_node)?;
                    self.expr.pop_scope();
                    if cname == "reject" {
                        pred = format!("!({pred})");
                    }
                    return Ok((format!("{base_iter}.filter(|{param}| {pred})"), model_name));
                }
            }
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-VIEW",
            "`items:` must be `@list` (optionally chained with `.select { |x| ... }` / `.reject { |x| ... }`)",
        ))
    }

    fn compile_column_widths(
        &mut self,
        node: &ruby_prism::Node<'a>,
    ) -> Result<(String, usize), CompileError> {
        let Some(arr) = node.as_array_node() else {
            return Err(self.bad(
                &node.location(),
                "E-TUI-VIEW",
                "`widths:` must be a non-empty array like `[len(6), fill(1), pct(30)]`",
            ));
        };
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.is_empty() {
            return Err(self.bad(
                &node.location(),
                "E-TUI-VIEW",
                "`widths:` must be a non-empty array like `[len(6), fill(1), pct(30)]`",
            ));
        }
        let mut parts = Vec::with_capacity(elems.len());
        for el in &elems {
            if el.as_integer_node().is_some() {
                if let Some(v) = as_i64(el) {
                    let clamped = v.clamp(0, 65_535);
                    parts.push(format!("Constraint::Length({clamped}u16)"));
                    continue;
                }
            }
            if let Some(c) = el.as_call_node() {
                if c.receiver().is_none() && c.block().is_none() {
                    let cname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
                    let cargs: Vec<_> = c
                        .arguments()
                        .map(|a| a.arguments().iter().collect())
                        .unwrap_or_default();
                    if cargs.len() != 1 {
                        return Err(self.bad(
                            &el.location(),
                            "E-TUI-VIEW",
                            format!("`{cname}(n)` takes one integer"),
                        ));
                    }
                    let n_code = format!(
                        "{}.clamp(0, u16::MAX as i64) as u16",
                        self.expr.recv_typed(&cargs[0], &Ty::I64)?
                    );
                    let constraint = match cname.as_str() {
                        "len" => format!("Constraint::Length({n_code})"),
                        "fill" => format!("Constraint::Fill({n_code})"),
                        "pct" | "percent" => {
                            let p = format!(
                                "{}.clamp(0, 100) as u16",
                                self.expr.recv_typed(&cargs[0], &Ty::I64)?
                            );
                            format!("Constraint::Percentage({p})")
                        }
                        "min" => format!("Constraint::Min({n_code})"),
                        "max" => format!("Constraint::Max({n_code})"),
                        other => {
                            return Err(self.bad_suggest(
                                &el.location(),
                                "E-TUI-VIEW",
                                format!("unknown column constraint `{other}`"),
                                other,
                                ["len", "fill", "pct", "min", "max"],
                            ));
                        }
                    };
                    parts.push(constraint);
                    continue;
                }
            }
            return Err(self.bad(
                &el.location(),
                "E-TUI-VIEW",
                "column width must be `len(n)`, `fill(n)`, `pct(n)`, `min(n)`, `max(n)`, or an integer",
            ));
        }
        Ok((format!("vec![{}]", parts.join(", ")), parts.len()))
    }

    pub(crate) fn build_block(
        &mut self,
        call: &DslCall<'a>,
        default_borders: &str,
    ) -> Result<String, CompileError> {
        let bname = match call.kw_get("borders") {
            Some(bnode) => self.expect_sym(bnode, "borders:")?,
            None => default_borders.to_string(),
        };
        let Some(&(_, rust_borders)) = BORDERS.iter().find(|(k, _)| *k == bname.as_str()) else {
            let loc_opt = call.kw_get("borders").map(|n| n.location());
            let loc = loc_opt.as_ref().unwrap_or(&call.loc);
            let keys: Vec<&str> = BORDERS.iter().map(|(k, _)| *k).collect();
            return Err(self.bad_suggest(
                loc,
                "E-TUI-VIEW",
                format!("unknown `borders: :{bname}`"),
                &bname,
                keys,
            ));
        };
        let mut chain = format!("Block::default().borders({rust_borders})");
        if let Some(btnode) = call.kw_get("border_type") {
            let bt = self.expect_sym(btnode, "border_type:")?;
            let Some(&(_, rust_bt)) = BORDER_TYPES.iter().find(|(k, _)| *k == bt.as_str()) else {
                let keys: Vec<&str> = BORDER_TYPES.iter().map(|(k, _)| *k).collect();
                return Err(self.bad_suggest(
                    &btnode.location(),
                    "E-TUI-VIEW",
                    format!("unknown `border_type: :{bt}`"),
                    &bt,
                    keys,
                ));
            };
            chain.push_str(&format!(".border_type({rust_bt})"));
        }
        if let Some(tnode) = call.kw_get("title") {
            let t = self.expr.typed(tnode, &Ty::String)?;
            chain.push_str(&format!(".title(Line::from({t}))"));
        }
        if let Some(bcnode) = call.kw_get("border_color") {
            let col = self.compile_color(bcnode)?;
            chain.push_str(&format!(".border_style(Style::default().fg({col}))"));
        }
        if let Some(pnode) = call.kw_get("padding") {
            let p = format!(
                "{}.clamp(0, u16::MAX as i64) as u16",
                self.expr.recv_typed(pnode, &Ty::I64)?
            );
            chain.push_str(&format!(".padding(Padding::uniform({p}))"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        Ok(chain)
    }

    pub(crate) fn build_style(&mut self, call: &DslCall<'a>) -> Result<Option<String>, CompileError> {
        let mut parts = Vec::new();
        if let Some(fg_node) = call.kw_get("fg").or_else(|| call.kw_get("color")) {
            let col = self.compile_color(fg_node)?;
            parts.push(format!(".fg({col})"));
        }
        if let Some(bg_node) = call.kw_get("bg") {
            let col = self.compile_color(bg_node)?;
            parts.push(format!(".bg({col})"));
        }
        for &(k, modifier) in &[
            ("bold", "Modifier::BOLD"),
            ("dim", "Modifier::DIM"),
            ("italic", "Modifier::ITALIC"),
            ("underlined", "Modifier::UNDERLINED"),
            ("reversed", "Modifier::REVERSED"),
        ] {
            if let Some(node) = call.kw_get(k) {
                if self.expect_bool(node, &format!("{k}:"))? {
                    parts.push(format!(".add_modifier({modifier})"));
                }
            }
        }
        if parts.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!("Style::default(){}", parts.join(""))))
    }

    fn build_highlight_style(&mut self, call: &DslCall<'a>) -> Result<Option<String>, CompileError> {
        let mut parts = Vec::new();
        if let Some(fg) = call.kw_get("highlight_fg") {
            let col = self.compile_color(fg)?;
            parts.push(format!(".fg({col})"));
        }
        if let Some(bg) = call.kw_get("highlight_bg") {
            let col = self.compile_color(bg)?;
            parts.push(format!(".bg({col})"));
        }
        if let Some(bold) = call.kw_get("highlight_bold") {
            if self.expect_bool(bold, "highlight_bold:")? {
                parts.push(".add_modifier(Modifier::BOLD)".to_string());
            }
        }
        if parts.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!("Style::default(){}", parts.join(""))))
    }

    fn build_prefixed_style(
        &mut self,
        call: &DslCall<'a>,
        prefix: &str,
        default_bold: bool,
    ) -> Result<String, CompileError> {
        let mut parts = Vec::new();
        let fg_key = format!("{prefix}fg");
        let bg_key = format!("{prefix}bg");
        if let Some(fg) = call.kw_get(&fg_key) {
            let col = self.compile_color(fg)?;
            parts.push(format!(".fg({col})"));
        }
        if let Some(bg) = call.kw_get(&bg_key) {
            let col = self.compile_color(bg)?;
            parts.push(format!(".bg({col})"));
        }
        if default_bold {
            parts.push(".add_modifier(Modifier::BOLD)".to_string());
        }
        Ok(format!("Style::default(){}", parts.join("")))
    }

    pub(crate) fn compile_color(&mut self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        if let Some(name) = as_symbol(node) {
            if let Some(&(_, ansi)) = ANSI_COLORS.iter().find(|(k, _)| *k == name.as_str()) {
                return Ok(ansi.to_string());
            }
            if let Some(slot) = self.app.slot(&name) {
                if slot.is_color_token {
                    return Ok(format!("rgb(self.{})", slot.name));
                }
            }
            let mut known: Vec<&str> = ANSI_COLORS.iter().map(|(k, _)| *k).collect();
            known.extend(self.app.theme_token_names());
            return Err(self.bad_suggest(
                &node.location(),
                "E-TUI-THEME",
                format!("unknown color `:{name}`"),
                &name,
                known,
            ));
        }
        let hex = self.expr.typed(node, &Ty::I64)?;
        Ok(format!("rgb({hex})"))
    }
}

pub(crate) fn collect_stmts_opt<'a>(body: Option<&ruby_prism::Node<'a>>) -> Vec<ruby_prism::Node<'a>> {
    let Some(node) = body else {
        return Vec::new();
    };
    if let Some(stmts) = node.as_statements_node() {
        stmts.body().iter().collect()
    } else {
        Vec::new()
    }
}

fn collect_stmts_node<'a>(stmts: Option<ruby_prism::StatementsNode<'a>>) -> Vec<ruby_prism::Node<'a>> {
    match stmts {
        Some(s) => s.body().iter().collect(),
        None => Vec::new(),
    }
}

pub(crate) fn has_any_key(call: &DslCall<'_>, keys: &[&str]) -> bool {
    call.kw.iter().any(|(k, _, _)| keys.contains(&k.as_str()))
}

pub(crate) fn concat_slices<'a>(slices: &[&[&'a str]]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for s in slices {
        out.extend_from_slice(s);
    }
    out
}
