//! Chart widget compilers: `bar_chart` and `sparkline`.
//!
//! They live in their own module so `view_compiler.rs` stays a thin widget
//! dispatcher. Both follow the `list` / `table` conventions: `items:` names a
//! state list (optionally `select` / `reject` filtered), the block takes exactly one
//! parameter, and `title:` / `borders:` / `border_type:` / `border_color:` come from
//! the shared block keyword set.
//!
//! `max_value:` (never `max:`) carries the chart scale ceiling so it can never
//! collide with the layout `max:` constraint used by `hstack` / `vstack` children.

use crate::expr::Local;
use crate::ir::Ty;
use crate::view_compiler::{
    concat_slices, has_any_key, ViewCompiler, BLOCK_KEYS, CONSTRAINT_KEYS, STYLE_KEYS,
};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::DslCall;

const BAR_CHART_KEYS: &[&str] = &[
    "items",
    "direction",
    "bar_width",
    "bar_gap",
    "bar_color",
    "value_color",
    "label_color",
    "max_value",
];

const SPARKLINE_KEYS: &[&str] = &["items", "max_value"];

const BAR_CHART_HELP: &str =
    "`bar_chart items: @list do |row| [label, value] end` requires `items:` and a block";
const SPARKLINE_HELP: &str =
    "`sparkline items: @list do |row| value end` requires `items:` and a block";

/// Chart direction plus the DSL defaults for `bar_width` / `bar_gap`.
struct ChartDirection {
    rust: &'static str,
    bar_width: u16,
    bar_gap: u16,
}

impl<'a, 'b> ViewCompiler<'a, 'b> {
    /// Compile `bar_chart items: @list, ... do |row| [label, value] end`.
    pub(crate) fn compile_bar_chart(
        &mut self,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let allowed = concat_slices(&[CONSTRAINT_KEYS, BLOCK_KEYS, STYLE_KEYS, BAR_CHART_KEYS]);
        self.only_keys(call, &allowed)?;
        let (Some(items_node), Some(block)) = (call.kw_get("items"), call.block.as_ref()) else {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", BAR_CHART_HELP));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", BAR_CHART_HELP));
        }
        let direction = self.chart_direction(call)?;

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
            .body_single_expr(block.body(), &block.location(), "bar_chart row")?;
        let Some(arr) = row_node.as_array_node() else {
            self.expr.pop_scope();
            return Err(self.bad(
                &row_node.location(),
                "E-TUI-VIEW",
                "bar_chart block must return `[label, value]` or `[label, value, text]`",
            ));
        };
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() != 2 && elems.len() != 3 {
            self.expr.pop_scope();
            return Err(self.bad(
                &row_node.location(),
                "E-TUI-VIEW",
                format!(
                    "bar_chart block must return 2 or 3 elements (`[label, value]` or `[label, value, text]`), got {}",
                    elems.len()
                ),
            ));
        }
        let label = self.expr.typed(&elems[0], &Ty::String)?;
        let value = self.expr.recv_typed(&elems[1], &Ty::I64)?;
        let text = match elems.get(2) {
            Some(node) => Some(self.expr.typed(node, &Ty::String)?),
            None => None,
        };
        self.expr.pop_scope();

        let bars_var = self.fresh("bars");
        let chart_var = self.fresh("bar_chart");
        let mut bar =
            format!("Bar::default().value(({value}).max(0) as u64).label(Line::from({label}))");
        if let Some(text) = text {
            bar.push_str(&format!(".text_value({text})"));
        }

        let mut chain = format!(
            "BarChart::default().data(BarGroup::default().bars(&{bars_var})).direction({})",
            direction.rust
        );
        match call.kw_get("bar_width") {
            Some(node) => {
                let w = self.expr.recv_typed(node, &Ty::I64)?;
                chain.push_str(&format!(
                    ".bar_width(({w}).clamp(0, u16::MAX as i64) as u16)"
                ));
            }
            None => chain.push_str(&format!(".bar_width({}u16)", direction.bar_width)),
        }
        match call.kw_get("bar_gap") {
            Some(node) => {
                let g = self.expr.recv_typed(node, &Ty::I64)?;
                chain.push_str(&format!(".bar_gap(({g}).clamp(0, u16::MAX as i64) as u16)"));
            }
            None => chain.push_str(&format!(".bar_gap({}u16)", direction.bar_gap)),
        }
        if let Some(node) = call.kw_get("bar_color") {
            let col = self.compile_color(node)?;
            chain.push_str(&format!(".bar_style(Style::default().fg({col}))"));
        }
        if let Some(node) = call.kw_get("value_color") {
            let col = self.compile_color(node)?;
            chain.push_str(&format!(".value_style(Style::default().fg({col}))"));
        }
        if let Some(node) = call.kw_get("label_color") {
            let col = self.compile_color(node)?;
            chain.push_str(&format!(".label_style(Style::default().fg({col}))"));
        }
        if has_any_key(call, BLOCK_KEYS) {
            let blk = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk})"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }
        if let Some(node) = call.kw_get("max_value") {
            let m = self.expr.recv_typed(node, &Ty::I64)?;
            chain.push_str(&format!(".max(({m}).max(1) as u64)"));
        }

        Ok(format!(
            "{{\n    let {bars_var}: Vec<Bar> = {iter_code}\n        .map(|{param}| {bar})\n        .collect();\n    let {chart_var} = {chain};\n    Widget::render({chart_var}, {area_var}, buf);\n}}"
        ))
    }

    /// Compile `sparkline items: @list, ... do |row| value end`.
    pub(crate) fn compile_sparkline(
        &mut self,
        call: &DslCall<'a>,
        area_var: &str,
    ) -> Result<String, CompileError> {
        let allowed = concat_slices(&[CONSTRAINT_KEYS, BLOCK_KEYS, STYLE_KEYS, SPARKLINE_KEYS]);
        self.only_keys(call, &allowed)?;
        let (Some(items_node), Some(block)) = (call.kw_get("items"), call.block.as_ref()) else {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", SPARKLINE_HELP));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", SPARKLINE_HELP));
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
        let value_node =
            self.expr
                .body_single_expr(block.body(), &block.location(), "sparkline value")?;
        let value = self.expr.recv_typed(&value_node, &Ty::I64)?;
        self.expr.pop_scope();

        let data_var = self.fresh("spark_data");
        let spark_var = self.fresh("sparkline");
        let mut chain = format!("Sparkline::default().data(&{data_var})");
        if has_any_key(call, BLOCK_KEYS) {
            let blk = self.build_block(call, "all")?;
            chain.push_str(&format!(".block({blk})"));
        }
        if let Some(node) = call.kw_get("max_value") {
            let m = self.expr.recv_typed(node, &Ty::I64)?;
            chain.push_str(&format!(".max(({m}).max(1) as u64)"));
        }
        if let Some(style) = self.build_style(call)? {
            chain.push_str(&format!(".style({style})"));
        }

        Ok(format!(
            "{{\n    let {data_var}: Vec<u64> = {iter_code}\n        .map(|{param}| ({value}).max(0) as u64)\n        .collect();\n    let {spark_var} = {chain};\n    Widget::render({spark_var}, {area_var}, buf);\n}}"
        ))
    }

    fn chart_direction(&self, call: &DslCall<'a>) -> Result<ChartDirection, CompileError> {
        let Some(node) = call.kw_get("direction") else {
            return Ok(ChartDirection {
                rust: "Direction::Horizontal",
                bar_width: 1,
                bar_gap: 0,
            });
        };
        let name = self.expect_sym(node, "direction:")?;
        match name.as_str() {
            "horizontal" => Ok(ChartDirection {
                rust: "Direction::Horizontal",
                bar_width: 1,
                bar_gap: 0,
            }),
            "vertical" => Ok(ChartDirection {
                rust: "Direction::Vertical",
                bar_width: 5,
                bar_gap: 1,
            }),
            other => Err(self.bad_suggest(
                &node.location(),
                "E-TUI-VIEW",
                format!("unknown `direction: :{other}`"),
                other,
                ["horizontal", "vertical"],
            )),
        }
    }
}
