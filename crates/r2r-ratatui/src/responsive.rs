//! Responsive stack layouts: `hstack collapse_below:`, `vstack expand_above:`, and the
//! `min_width:` / `min_height:` visibility guard that hides a child (letting its `fill:` /
//! `pct:` siblings reclaim the space) when the parent area is too small.
//!
//! Kept beside `view_compiler.rs` so that file stays a thin widget dispatcher; the
//! `impl ViewCompiler` block below extends the same compiler.

use crate::ir::indent;
use crate::view_compiler::{collect_stmts_opt, Direction, ViewCompiler, CONSTRAINT_KEYS};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{as_i64, DslCall};

/// Responsive-visibility guard parsed from `min_width:` / `min_height:`.
pub(crate) struct ResponsiveGuard {
    width: Option<u16>,
    height: Option<u16>,
}

/// Runtime condition that keeps a guarded widget visible.
pub(crate) fn responsive_cond(guard: &ResponsiveGuard, area_var: &str) -> String {
    let mut parts = Vec::new();
    if let Some(w) = guard.width {
        parts.push(format!("{area_var}.width >= {w}"));
    }
    if let Some(h) = guard.height {
        parts.push(format!("{area_var}.height >= {h}"));
    }
    parts.join(" && ")
}

/// Constraint push for a stack child: `Length(0)` when its guard hides it.
pub(crate) fn responsive_constraint(
    cs_var: &str,
    constraint: &str,
    guard: Option<&ResponsiveGuard>,
    area_var: &str,
) -> String {
    match guard {
        None => format!("{cs_var}.push({constraint});"),
        Some(g) => format!(
            "if {} {{\n    {cs_var}.push({constraint});\n}} else {{\n    {cs_var}.push(Constraint::Length(0));\n}}",
            responsive_cond(g, area_var)
        ),
    }
}

/// Render code for a stack child, wrapped in its visibility guard when it declares one.
pub(crate) fn responsive_render(
    body: String,
    guard: Option<&ResponsiveGuard>,
    area_var: &str,
) -> String {
    match guard {
        None => body,
        Some(g) => format!(
            "if {} {{\n{}\n}}",
            responsive_cond(g, area_var),
            indent(&body, 4)
        ),
    }
}

impl<'a, 'b> ViewCompiler<'a, 'b> {
    /// Compile `hstack do ... end` / `vstack do ... end`, including responsive flips.
    pub(crate) fn compile_box_stack(
        &mut self,
        dir: Direction,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let mut allowed: Vec<&str> = CONSTRAINT_KEYS.to_vec();
        allowed.push("gap");
        // Responsive flip: `collapse_below:` narrows an `hstack`, `expand_above:` widens a `vstack`.
        allowed.push(if dir == Direction::Horizontal {
            "collapse_below"
        } else {
            "expand_above"
        });
        self.only_keys(call, &allowed)?;
        let help = format!("`{} do ... end` takes a block of child widgets", call.name);
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", help));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", help));
        }
        let stmts = collect_stmts_opt(block.body().as_ref());
        if stmts.is_empty() {
            return Ok(String::new());
        }
        let refs: Vec<&ruby_prism::Node<'a>> = stmts.iter().collect();
        let direction = self.stack_direction(dir, call, area_var)?;
        self.compile_stack_refs(&direction, &refs, call.kw_get("gap"), area_var)
    }

    /// Parse `min_width:` / `min_height:` responsive-visibility guards off a widget call.
    pub(crate) fn responsive_guard(
        &self,
        call: &DslCall<'a>,
    ) -> Result<Option<ResponsiveGuard>, CompileError> {
        let width = match call.kw_get("min_width") {
            Some(node) => Some(self.responsive_dim(node, "min_width:")?),
            None => None,
        };
        let height = match call.kw_get("min_height") {
            Some(node) => Some(self.responsive_dim(node, "min_height:")?),
            None => None,
        };
        Ok(if width.is_none() && height.is_none() {
            None
        } else {
            Some(ResponsiveGuard { width, height })
        })
    }

    fn responsive_dim(&self, node: &ruby_prism::Node<'a>, what: &str) -> Result<u16, CompileError> {
        let value = if node.as_integer_node().is_some() {
            as_i64(node)
        } else {
            None
        };
        match value {
            Some(v) if v > 0 && v <= i64::from(u16::MAX) => Ok(v as u16),
            _ => Err(self.bad(
                &node.location(),
                "E-TUI-VIEW",
                format!("{what} must be a positive integer literal (e.g. `{what} 80`)"),
            )),
        }
    }

    /// Emit the runtime direction expression for `hstack collapse_below:` / `vstack expand_above:`.
    fn stack_direction(
        &mut self,
        dir: Direction,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let (key, base) = match dir {
            Direction::Horizontal => ("collapse_below", "Direction::Horizontal"),
            Direction::Vertical => ("expand_above", "Direction::Vertical"),
        };
        let Some(node) = call.kw_get(key) else {
            return Ok(base.to_string());
        };
        let threshold = self.responsive_dim(node, &format!("{key}:"))?;
        Ok(match dir {
            Direction::Horizontal => format!(
                "if {area_var}.width < {threshold} {{ Direction::Vertical }} else {{ Direction::Horizontal }}"
            ),
            Direction::Vertical => format!(
                "if {area_var}.width >= {threshold} {{ Direction::Horizontal }} else {{ Direction::Vertical }}"
            ),
        })
    }

    /// Wrap a lone top-level widget's render code in its `min_width:` / `min_height:` guard.
    pub(crate) fn guard_top_level(
        &mut self,
        node: &ruby_prism::Node<'a>,
        code: String,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let Some(call_node) = node.as_call_node() else {
            return Ok(code);
        };
        let call = self.parse_call(&call_node)?;
        if code.is_empty() {
            return Ok(code);
        }
        let guard = self.responsive_guard(&call)?;
        Ok(responsive_render(code, guard.as_ref(), area_var))
    }
}
