//! Declarative `canvas` widget compiler: lines and scatter plots from a state list.
//!
//! Mirrors `charts.rs`: `items:` names a state list, the block takes one parameter and
//! returns `[x, y]` numbers. Every item lowers to an `(f64, f64)` point, then draws as a
//! polyline (`mode: :line`, the default) or as dots (`mode: :points`) on a Ratatui
//! `Canvas`. Bounds come from `x_bounds:` / `y_bounds:` when given, otherwise they are
//! derived from the points so a flat or empty series never divides by zero or clips.

use crate::expr::Local;
use crate::ir::{indent, Ty};
use crate::view_compiler::{
    concat_slices, has_any_key, ViewCompiler, BLOCK_KEYS, CONSTRAINT_KEYS, STYLE_KEYS,
};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::DslCall;

const CANVAS_KEYS: &[&str] = &["items", "mode", "marker", "color", "x_bounds", "y_bounds"];
const CANVAS_HELP: &str =
    "`canvas items: @list do |row| [x, y] end` requires `items:` and a block returning `[x, y]`";

/// Text-style modifiers a canvas cannot honour (it paints shapes, not glyphs).
const CANVAS_REJECTED_STYLES: &[&str] = &["bold", "dim", "italic", "underlined", "reversed"];

impl<'a, 'b> ViewCompiler<'a, 'b> {
    /// Compile `canvas items: @list, mode: :line ... do |row| [x, y] end`.
    pub(crate) fn compile_canvas(
        &mut self,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let allowed = concat_slices(&[CONSTRAINT_KEYS, BLOCK_KEYS, STYLE_KEYS, CANVAS_KEYS]);
        self.only_keys(call, &allowed)?;
        let (Some(items_node), Some(block)) = (call.kw_get("items"), call.block.as_ref()) else {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", CANVAS_HELP));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", CANVAS_HELP));
        }
        for key in CANVAS_REJECTED_STYLES {
            if let Some(node) = call.kw_get(key) {
                return Err(self.bad(
                    &node.location(),
                    "E-TUI-VIEW",
                    format!(
                        "`canvas` draws shapes, not text: it takes no `{key}:` (use `color:` or `bg:`)"
                    ),
                ));
            }
        }
        let points_only = self.canvas_mode(call)?;
        let marker = self.canvas_marker(call)?;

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
        let row_node = self
            .expr
            .body_single_expr(block.body(), &block.location(), "canvas point")?;
        let Some(arr) = row_node.as_array_node() else {
            self.expr.pop_scope();
            return Err(self.bad(
                &row_node.location(),
                "E-TUI-VIEW",
                "canvas block must return `[x, y]`",
            ));
        };
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() != 2 {
            let msg = format!(
                "canvas block must return 2 elements (`[x, y]`), got {}",
                elems.len()
            );
            self.expr.pop_scope();
            return Err(self.bad(&row_node.location(), "E-TUI-VIEW", msg));
        }
        let x = self.canvas_num(&elems[0])?;
        let y = self.canvas_num(&elems[1])?;
        self.expr.pop_scope();

        let color = match call.kw_get("color").or_else(|| call.kw_get("fg")) {
            Some(node) => self.compile_color(node)?,
            None => "Color::Reset".to_string(),
        };
        let bg = match call.kw_get("bg") {
            Some(node) => Some(self.compile_color(node)?),
            None => None,
        };

        let pts_var = self.fresh("canvas_pts");
        let canvas_var = self.fresh("canvas");
        let mut body = vec![format!(
            "let {pts_var}: Vec<(f64, f64)> = {iter_code}.map(|{param}| {{ let _ = &{param}; (({x}) as f64, ({y}) as f64) }}).filter(|(x, y)| x.is_finite() && y.is_finite()).collect();"
        )];
        body.extend(self.canvas_bounds(call, &pts_var, "x_bounds", false)?);
        body.extend(self.canvas_bounds(call, &pts_var, "y_bounds", true)?);

        let mut chain = format!(
            "Canvas::default().x_bounds([__cx_lo, __cx_hi]).y_bounds([__cy_lo, __cy_hi]).marker({marker})"
        );
        if let Some(bg) = bg {
            chain.push_str(&format!(".background_color({bg})"));
        }
        if has_any_key(call, BLOCK_KEYS) {
            let blk = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk})"));
        }
        let draw = if points_only {
            format!("ctx.draw(&CanvasPoints {{ coords: &{pts_var}, color: {color} }});")
        } else {
            format!(
                "if {pts_var}.len() >= 2 {{\n    for w in {pts_var}.windows(2) {{\n        ctx.draw(&CanvasLine {{ x1: w[0].0, y1: w[0].1, x2: w[1].0, y2: w[1].1, color: {color} }});\n    }}\n}} else if {pts_var}.len() == 1 {{\n    ctx.draw(&CanvasPoints {{ coords: &{pts_var}, color: {color} }});\n}}"
            )
        };
        body.push(format!("let {canvas_var} = {chain};"));
        body.push(format!(
            "let {canvas_var} = {canvas_var}.paint(|ctx| {{\n{}\n}});",
            indent(&draw, 4)
        ));
        body.push(format!("Widget::render({canvas_var}, {area_var}, buf);"));
        Ok(format!("{{\n{}\n}}", indent(&body.join("\n"), 4)))
    }

    /// `mode:` -> true when the canvas draws points only.
    fn canvas_mode(&self, call: &DslCall<'a>) -> Result<bool, CompileError> {
        let Some(node) = call.kw_get("mode") else {
            return Ok(false);
        };
        let name = self.expect_sym(node, "mode:")?;
        match name.as_str() {
            "line" => Ok(false),
            "points" => Ok(true),
            other => Err(self.bad_suggest(
                &node.location(),
                "E-TUI-VIEW",
                format!("unknown `mode: :{other}`"),
                other,
                ["line", "points"],
            )),
        }
    }

    fn canvas_marker(&self, call: &DslCall<'a>) -> Result<String, CompileError> {
        let Some(node) = call.kw_get("marker") else {
            return Ok("Marker::Braille".to_string());
        };
        let name = self.expect_sym(node, "marker:")?;
        match name.as_str() {
            "braille" => Ok("Marker::Braille".to_string()),
            "dot" => Ok("Marker::Dot".to_string()),
            "half_block" => Ok("Marker::HalfBlock".to_string()),
            other => Err(self.bad_suggest(
                &node.location(),
                "E-TUI-VIEW",
                format!("unknown `marker: :{other}`"),
                other,
                ["braille", "dot", "half_block"],
            )),
        }
    }

    /// Emit the `(__cx_lo, __cx_hi)` / `(__cy_lo, __cy_hi)` bindings for one axis.
    fn canvas_bounds(
        &mut self,
        call: &DslCall<'a>,
        pts_var: &str,
        key: &str,
        y_axis: bool,
    ) -> Result<Vec<String>, CompileError> {
        let (lo_var, hi_var) = if y_axis {
            ("__cy_lo", "__cy_hi")
        } else {
            ("__cx_lo", "__cx_hi")
        };
        if let Some(node) = call.kw_get(key) {
            let Some(arr) = node.as_array_node() else {
                return Err(self.bad(
                    &node.location(),
                    "E-TUI-VIEW",
                    format!("`{key}:` must be a two-element array like `[0, 100]`"),
                ));
            };
            let elems: Vec<_> = arr.elements().iter().collect();
            if elems.len() != 2 {
                return Err(self.bad(
                    &node.location(),
                    "E-TUI-VIEW",
                    format!("`{key}:` must be a two-element array like `[0, 100]`"),
                ));
            }
            let lo = self.canvas_num(&elems[0])?;
            let hi = self.canvas_num(&elems[1])?;
            return Ok(vec![
                format!("let {lo_var}: f64 = {lo};"),
                format!("let {hi_var}: f64 = {hi};"),
            ]);
        }
        let axis = if y_axis { "1" } else { "0" };
        let mut lines = vec![
            format!(
                "let __pt_min_{axis} = {pts_var}.iter().map(|p| p.{axis}).fold(f64::INFINITY, f64::min);"
            ),
            format!(
                "let __pt_max_{axis} = {pts_var}.iter().map(|p| p.{axis}).fold(f64::NEG_INFINITY, f64::max);"
            ),
        ];
        let fresh = format!(
            "let ({lo_var}, {hi_var}) = if {pts_var}.is_empty() {{ (0.0f64, 1.0f64) }} else if __pt_min_{axis} == __pt_max_{axis} {{ (__pt_min_{axis}, __pt_min_{axis} + 1.0) }} else {{ (__pt_min_{axis}, __pt_max_{axis}) }};"
        );
        let padded = format!(
            "let ({lo_var}, {hi_var}) = if {pts_var}.is_empty() {{ (0.0f64, 1.0f64) }} else {{ let __lo = __pt_min_{axis}.min(0.0); let __hi = __pt_max_{axis}.max(1.0) * 1.05; if __lo == __hi {{ (__lo, __lo + 1.0) }} else {{ (__lo, __hi) }} }};"
        );
        lines.push(if y_axis { padded } else { fresh });
        Ok(lines)
    }

    /// Compile a numeric `i64` / `f64` expression as an `f64`.
    fn canvas_num(&mut self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        let (code, ty) = self.expr.compile(node)?;
        if !ty.is_num() {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                format!("canvas coordinates must be i64 or f64, got {ty}"),
            ));
        }
        Ok(format!("({code}) as f64"))
    }
}
