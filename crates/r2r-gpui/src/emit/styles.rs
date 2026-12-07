use crate::emit::expr::{compile_expr, ExprEnv};
use crate::emit::sanitize_ident;
use crate::ir::{ThemeTokenKind, UiIr};
use r2r_core::prism_util::as_symbol_or_string;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Context for lowering GPUI 0.2.2 style flags, keyword attrs, theme tokens, and `with:` overrides.
pub struct StyleCtx<'a> {
    pub ir: &'a UiIr,
    pub state_var: &'a str,
    pub in_component: bool,
    pub comp_states: &'a [crate::ir::ComponentPropSpec],
    pub params: &'a [(String, Type)],
    pub theme_overrides: &'a BTreeMap<String, String>,
}

impl<'a> StyleCtx<'a> {
    pub fn expr_env(&self) -> ExprEnv<'a> {
        ExprEnv {
            ir: self.ir,
            state_var: self.state_var,
            comp_states: self.comp_states,
            track_dirty: false,
            allow_effects: false,
            law_mode: false,
            law_name: None,
        }
    }
}

/// Parse a `with: { key: value, ... }` Ruby hash literal into a theme/prop override map.
pub fn parse_with_overrides(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return out;
    }
    let parsed = ruby_prism::parse(trimmed.as_bytes());
    let Some(prog) = parsed.node().as_program_node() else {
        return out;
    };
    let Some(first) = prog.statements().body().iter().next() else {
        return out;
    };
    if let Some(hash) = first.as_hash_node() {
        for elem in hash.elements().iter() {
            if let Some(assoc) = elem.as_assoc_node() {
                if let Some(k) = as_symbol_or_string(&assoc.key()) {
                    let loc = assoc.value().location();
                    let val = std::str::from_utf8(loc.as_slice()).unwrap_or("")
                        .trim()
                        .to_string();
                    out.insert(k, val);
                }
            }
        }
    }
    out
}

/// Merge parent `with:` overrides with any child `with:` attr.
pub fn merge_overrides(
    parent: &BTreeMap<String, String>,
    attrs: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = parent.clone();
    if let Some(raw) = attrs.get("with") {
        for (k, v) in parse_with_overrides(raw) {
            merged.insert(k, v);
        }
    }
    merged
}

fn flag_method(name: &str, allow_occlude: bool) -> Option<&'static str> {
    match name {
        "flex" => Some(".flex()"),
        "flex_col" => Some(".flex_col()"),
        "flex_row" => Some(".flex_row()"),
        "flex_wrap" => Some(".flex_wrap()"),
        "flex_1" => Some(".flex_1()"),
        "flex_none" => Some(".flex_none()"),
        "flex_grow" | "grow" => Some(".flex_grow()"),
        "flex_shrink_0" | "shrink_0" => Some(".flex_shrink_0()"),
        "size_full" => Some(".size_full()"),
        "w_full" => Some(".w_full()"),
        "h_full" => Some(".h_full()"),
        "relative" => Some(".relative()"),
        "absolute" => Some(".absolute()"),
        "items_center" => Some(".items_center()"),
        "items_start" => Some(".items_start()"),
        "items_end" => Some(".items_end()"),
        "justify_start" => Some(".justify_start()"),
        "justify_center" => Some(".justify_center()"),
        "justify_between" => Some(".justify_between()"),
        "justify_end" => Some(".justify_end()"),
        "overflow_hidden" => Some(".overflow_hidden()"),
        "cursor_default" => Some(".cursor(gpui::CursorStyle::Arrow)"),
        "cursor_pointer" => Some(".cursor_pointer()"),
        "cursor_text" => Some(".cursor(gpui::CursorStyle::IBeam)"),
        "cursor_crosshair" => Some(".cursor(gpui::CursorStyle::Crosshair)"),
        "cursor_grab" => Some(".cursor(gpui::CursorStyle::OpenHand)"),
        "cursor_grabbing" => Some(".cursor(gpui::CursorStyle::ClosedHand)"),
        "cursor_ew_resize" => Some(".cursor(gpui::CursorStyle::ResizeLeftRight)"),
        "cursor_ns_resize" => Some(".cursor(gpui::CursorStyle::ResizeUpDown)"),
        "cursor_move" => Some(".cursor(gpui::CursorStyle::ClosedHand)"),
        "cursor_not_allowed" => Some(".cursor(gpui::CursorStyle::OperationNotAllowed)"),
        "cursor_none" => Some(".cursor(gpui::CursorStyle::None)"),
        "text_center" => Some(".text_center()"),
        "font_bold" => Some(".font_bold()"),
        "border_1" => Some(".border_1()"),
        "border_2" => Some(".border_2()"),
        "shadow_sm" => Some(".shadow_sm()"),
        "shadow_md" => Some(".shadow_md()"),
        "shadow_lg" => Some(".shadow_lg()"),
        "text_xs" => Some(".text_xs()"),
        "text_sm" => Some(".text_sm()"),
        "text_base" => Some(".text_base()"),
        "text_lg" => Some(".text_lg()"),
        "text_xl" => Some(".text_xl()"),
        "text_2xl" => Some(".text_2xl()"),
        "rounded_sm" => Some(".rounded_sm()"),
        "rounded_md" => Some(".rounded_md()"),
        "rounded_lg" => Some(".rounded_lg()"),
        "rounded_full" => Some(".rounded_full()"),
        "occlude" if allow_occlude => Some(".occlude()"),
        _ => None,
    }
}

fn spacing_suffix(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "0" | "0.0" => Some("0"), "0.5" => Some("0p5"),
        "1" | "1.0" => Some("1"), "1.5" => Some("1p5"),
        "2" | "2.0" => Some("2"), "2.5" => Some("2p5"),
        "3" | "3.0" => Some("3"), "4" | "4.0" => Some("4"),
        "5" | "5.0" => Some("5"), "6" | "6.0" => Some("6"),
        "8" | "8.0" => Some("8"), "10" | "10.0" => Some("10"),
        "12" | "12.0" => Some("12"), "16" | "16.0" => Some("16"),
        _ => None,
    }
}

/// Lower positional symbol style flags onto a GPUI builder chain.
pub fn emit_flag_methods(out: &mut String, styles: &[String], pad: &str, allow_occlude: bool) {
    for st in styles {
        if let Some(method) = flag_method(st.as_str(), allow_occlude) {
            let _ = writeln!(out, "{pad}{method}");
        }
    }
}

/// Lower GPUI 0.2.2 keyword style attributes onto an element builder chain.
pub fn emit_attr_methods(
    out: &mut String,
    attrs: &BTreeMap<String, String>,
    ctx: &StyleCtx<'_>,
    pad: &str,
    is_svg: bool,
) {
    emit_attr_methods_skip(out, attrs, ctx, pad, is_svg, &[]);
}

/// Lower GPUI 0.2.2 keyword style attributes onto an element builder chain, skipping keys in `skip`.
pub fn emit_attr_methods_skip(
    out: &mut String,
    attrs: &BTreeMap<String, String>,
    ctx: &StyleCtx<'_>,
    pad: &str,
    is_svg: bool,
    skip: &[&str],
) {
    for (key, raw_val) in attrs {
        if matches!(key.as_str(), "transition" | "pulse" | "appear") || skip.contains(&key.as_str()) {
            continue;
        }
        match key.as_str() {
            "w" => emit_size_attr(out, "w", "w_full", raw_val, ctx, pad),
            "h" => emit_size_attr(out, "h", "h_full", raw_val, ctx, pad),
            "size" => emit_size_attr(out, "size", "size_full", raw_val, ctx, pad),
            "min_w" | "max_w" | "min_h" | "max_h" => emit_limit_attr(out, key, raw_val, ctx, pad),
            "left" | "top" | "right" | "bottom" | "line_height" => emit_px_attr(out, key, raw_val, ctx, pad),
            "p" | "px" | "py" | "pt" | "pb" | "pl" | "pr" | "m" | "mx" | "my" | "mt" | "mb"
            | "ml" | "mr" | "gap" => emit_space_attr(out, key, raw_val, ctx, pad),
            "bg" => {
                let c = lower_color_with_alpha(raw_val, attrs.get("bg_alpha").map(String::as_str), ctx);
                let _ = writeln!(out, "{pad}.bg({c})");
            }
            "color" => {
                let _ = writeln!(out, "{pad}.text_color({})", lower_color_expr(raw_val, ctx));
            }
            "border_color" => {
                let c = lower_color_with_alpha(raw_val, attrs.get("border_alpha").map(String::as_str), ctx);
                let _ = writeln!(out, "{pad}.border_color({c})");
            }
            "bg_alpha" | "border_alpha" => {}
            "gradient" => emit_gradient_attr(out, raw_val, ctx, pad),
            "glow" => {
                let c = lower_color_expr(raw_val, ctx);
                let _ = writeln!(out, "{pad}.shadow(vec![gpui::BoxShadow {{ color: gpui::Hsla::from({c}), offset: gpui::point(gpui::px(0.0), gpui::px(0.0)), blur_radius: gpui::px(8.0), spread_radius: gpui::px(0.0) }}])");
            }
            "font" => { let _ = writeln!(out, "{pad}.font_family({})", lower_font_expr(raw_val, ctx, 0)); }
            "ligatures" => {
                let on = compile_expr(&ctx.expr_env(), raw_val, Some(&Type::Scalar(ScalarType::Bool)), ctx.params);
                let _ = writeln!(
                    out,
                    "{pad}.map(|mut __el| {{ __el.text_style().get_or_insert_default().font_features = Some(if {on} {{ gpui::FontFeatures::default() }} else {{ gpui::FontFeatures(std::sync::Arc::new(vec![(\"calt\".to_string(), 0), (\"liga\".to_string(), 0), (\"dlig\".to_string(), 0)])) }}); __el }})"
                );
            }
            "border" | "border_t" | "border_b" | "border_l" | "border_r" => {
                let t = raw_val.trim();
                let w = if t == "true" { 1u8 } else { t.parse::<u8>().map_or(1u8, |n| n.min(8)) };
                let _ = writeln!(out, "{pad}.{key}_{w}()");
            }
            "rounded" => match raw_val.trim().trim_start_matches(':').trim_matches('"') {
                "sm" => { let _ = writeln!(out, "{pad}.rounded_sm()"); }
                "md" => { let _ = writeln!(out, "{pad}.rounded_md()"); }
                "lg" => { let _ = writeln!(out, "{pad}.rounded_lg()"); }
                "full" => { let _ = writeln!(out, "{pad}.rounded_full()"); }
                _ => emit_px_attr(out, "rounded", raw_val, ctx, pad),
            },
            "shadow" => match raw_val.trim().trim_start_matches(':').trim_matches('"') {
                "sm" => { let _ = writeln!(out, "{pad}.shadow_sm()"); }
                "md" => { let _ = writeln!(out, "{pad}.shadow_md()"); }
                "lg" => { let _ = writeln!(out, "{pad}.shadow_lg()"); }
                _ => {}
            },
            "weight" => match raw_val.trim().trim_start_matches(':').trim_matches('"') {
                "normal" => { let _ = writeln!(out, "{pad}.font_weight(gpui::FontWeight::NORMAL)"); }
                "medium" => { let _ = writeln!(out, "{pad}.font_weight(gpui::FontWeight::MEDIUM)"); }
                "semibold" => { let _ = writeln!(out, "{pad}.font_weight(gpui::FontWeight::SEMIBOLD)"); }
                "bold" => { let _ = writeln!(out, "{pad}.font_weight(gpui::FontWeight::BOLD)"); }
                _ => {}
            },
            "opacity" => { let _ = writeln!(out, "{pad}.opacity({})", lower_opacity_expr(raw_val, ctx)); }
            "text_size" => match raw_val.trim().trim_start_matches(':').trim_matches('"') {
                "xs" => { let _ = writeln!(out, "{pad}.text_xs()"); }
                "sm" => { let _ = writeln!(out, "{pad}.text_sm()"); }
                "base" => { let _ = writeln!(out, "{pad}.text_base()"); }
                "lg" => { let _ = writeln!(out, "{pad}.text_lg()"); }
                "xl" => { let _ = writeln!(out, "{pad}.text_xl()"); }
                "xxl" | "2xl" => { let _ = writeln!(out, "{pad}.text_2xl()"); }
                _ => { let _ = writeln!(out, "{pad}.text_size(gpui::px({}))", lower_f32_expr(raw_val, ctx)); }
            },
            "cursor" => emit_cursor_attr(out, raw_val, ctx, pad),
            "hover" => emit_hover_attr(out, raw_val, ctx, pad),
            "rotate" if is_svg => {
                let deg = lower_f32_expr(raw_val, ctx);
                let _ = writeln!(out, "{pad}.with_transformation(gpui::Transformation::rotate(gpui::radians(({deg}).to_radians())))");
            }
            _ if raw_val.trim() == "true" => {
                if let Some(m) = flag_method(key, !is_svg) { let _ = writeln!(out, "{pad}{m}"); }
            }
            _ => {}
        }
    }
}

/// Emit scroll overflow modifier for a container's `scroll:` directive.
pub fn emit_scroll_method(out: &mut String, scroll: Option<&str>, pad: &str) {
    let Some(axis) = scroll else { return; };
    let m = match axis {
        "x" => ".overflow_x_scroll()",
        "both" | "xy" => ".overflow_scroll()",
        _ => ".overflow_y_scroll()",
    };
    let _ = writeln!(out, "{pad}{m}");
}

fn emit_space_attr(out: &mut String, key: &str, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    if let Some(suf) = spacing_suffix(raw_val) { let _ = writeln!(out, "{pad}.{key}_{suf}()"); }
    else { emit_px_attr(out, key, raw_val, ctx, pad); }
}

fn parse_unit_fraction(raw_val: &str) -> Option<f64> {
    let n = raw_val.trim().parse::<f64>().ok()?;
    (n > 0.0 && n < 1.0).then_some(n)
}

fn emit_size_attr(out: &mut String, method: &str, full_method: &str, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    let t = raw_val.trim();
    if t == ":full" || t == "\"full\"" { let _ = writeln!(out, "{pad}.{full_method}()"); }
    else if let Some(n) = parse_unit_fraction(t) { let _ = writeln!(out, "{pad}.{method}(gpui::relative({n}_f32))"); }
    else { emit_px_attr(out, method, raw_val, ctx, pad); }
}

fn emit_limit_attr(out: &mut String, method: &str, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    if let Some(n) = parse_unit_fraction(raw_val) { let _ = writeln!(out, "{pad}.{method}(gpui::relative({n}_f32))"); }
    else { emit_px_attr(out, method, raw_val, ctx, pad); }
}

fn emit_px_attr(out: &mut String, method: &str, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    let _ = writeln!(out, "{pad}.{method}(gpui::px({}))", lower_f32_expr(raw_val, ctx));
}

pub(crate) fn lower_opacity_expr(raw_val: &str, ctx: &StyleCtx<'_>) -> String {
    let t = raw_val.trim();
    if t.contains('.') {
        if let Ok(n) = t.parse::<f64>() {
            if (0.0..=1.0).contains(&n) { return format!("{n}_f32"); }
        }
    }
    let v = lower_f32_expr(raw_val, ctx);
    format!("(({v}) / 100.0_f32).clamp(0.0_f32, 1.0_f32)")
}

pub(crate) fn lower_color_with_alpha(raw_val: &str, alpha_raw: Option<&str>, ctx: &StyleCtx<'_>) -> String {
    let c = lower_color_expr(raw_val, ctx);
    if let Some(alpha_s) = alpha_raw {
        let alpha = lower_f32_expr(alpha_s, ctx);
        format!("{{ let mut __c = {c}; __c.a = (({alpha}) / 100.0_f32).clamp(0.0_f32, 1.0_f32); __c }}")
    } else { c }
}

fn emit_gradient_attr(out: &mut String, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    let map = parse_with_overrides(raw_val);
    let (Some(from_raw), Some(to_raw)) = (map.get("from"), map.get("to")) else { return; };
    let angle = map.get("angle").map_or_else(|| "180.0_f32".to_string(), |a| lower_f32_expr(a, ctx));
    let s0 = gradient_stop(from_raw, map.get("from_alpha").map(String::as_str), "0.0_f32", ctx);
    let s1 = gradient_stop(to_raw, map.get("to_alpha").map(String::as_str), "1.0_f32", ctx);
    let _ = writeln!(out, "{pad}.bg(gpui::linear_gradient({angle}, {s0}, {s1}))");
}

fn gradient_stop(color_raw: &str, alpha_raw: Option<&str>, at: &str, ctx: &StyleCtx<'_>) -> String {
    let c = lower_color_expr(color_raw, ctx);
    let col = if let Some(a_raw) = alpha_raw {
        let a = lower_f32_expr(a_raw, ctx);
        format!("{{ let mut __c = gpui::Hsla::from({c}); __c.a = (({a}) / 100.0_f32).clamp(0.0_f32, 1.0_f32); __c }}")
    } else { format!("gpui::Hsla::from({c})") };
    format!("gpui::linear_color_stop({col}, {at})")
}

pub(crate) fn lower_font_expr(raw_val: &str, ctx: &StyleCtx<'_>, depth: u8) -> String {
    let trimmed = raw_val.trim();
    if let Some(sym) = trimmed.strip_prefix(':') {
        if depth < 4 {
            if let Some(ov) = ctx.theme_overrides.get(sym).filter(|ov| ov.trim() != trimmed) {
                return lower_font_expr(ov, ctx, depth + 1);
            }
        }
        if !ctx.in_component && !ctx.state_var.is_empty() {
            if let Some(f) = ctx.ir.state.fields.iter().find(|f| f.name == sym) {
                if matches!(f.ty, Type::Scalar(ScalarType::String)) {
                    return format!("{}.{}.clone()", ctx.state_var, f.name);
                }
            }
        }
        for th in &ctx.ir.themes {
            if let Some(tok) = th.tokens.iter().find(|t| t.name == sym && t.kind == ThemeTokenKind::Font) {
                let v = tok.value.trim().trim_matches('"').trim_matches('\'');
                return format!("{v:?}");
            }
        }
        return format!("{sym:?}");
    }
    compile_expr(&ctx.expr_env(), trimmed, Some(&Type::Scalar(ScalarType::String)), ctx.params)
}

fn cursor_style_variant(name: &str) -> Option<&'static str> {
    match name {
        "default" | "arrow" => Some("gpui::CursorStyle::Arrow"),
        "pointer" | "pointing_hand" => Some("gpui::CursorStyle::PointingHand"),
        "text" | "ibeam" => Some("gpui::CursorStyle::IBeam"),
        "crosshair" => Some("gpui::CursorStyle::Crosshair"),
        "grab" | "open_hand" => Some("gpui::CursorStyle::OpenHand"),
        "grabbing" | "closed_hand" | "move" => Some("gpui::CursorStyle::ClosedHand"),
        "ew_resize" | "col_resize" => Some("gpui::CursorStyle::ResizeLeftRight"),
        "ns_resize" | "row_resize" => Some("gpui::CursorStyle::ResizeUpDown"),
        "not_allowed" => Some("gpui::CursorStyle::OperationNotAllowed"),
        "none" => Some("gpui::CursorStyle::None"),
        _ => None,
    }
}

fn emit_cursor_attr(out: &mut String, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return;
    }
    let parsed = ruby_prism::parse(trimmed.as_bytes());
    if let Some(prog) = parsed.node().as_program_node() {
        let stmts: Vec<_> = prog.statements().body().iter().collect();
        if stmts.len() == 1 {
            if let Some(lit) = as_symbol_or_string(&stmts[0]) {
                let variant = cursor_style_variant(&lit).unwrap_or("gpui::CursorStyle::Arrow");
                let _ = writeln!(out, "{pad}.cursor({variant})");
                return;
            }
        }
    }
    let expr = compile_expr(&ctx.expr_env(), trimmed, Some(&Type::Scalar(ScalarType::String)), ctx.params);
    let _ = writeln!(
        out,
        "{pad}.cursor(match ({expr}).as_str() {{ \"pointer\" | \"pointing_hand\" => gpui::CursorStyle::PointingHand, \"text\" | \"ibeam\" => gpui::CursorStyle::IBeam, \"crosshair\" => gpui::CursorStyle::Crosshair, \"grab\" | \"open_hand\" => gpui::CursorStyle::OpenHand, \"grabbing\" | \"closed_hand\" | \"move\" => gpui::CursorStyle::ClosedHand, \"ew_resize\" | \"col_resize\" => gpui::CursorStyle::ResizeLeftRight, \"ns_resize\" | \"row_resize\" => gpui::CursorStyle::ResizeUpDown, \"not_allowed\" => gpui::CursorStyle::OperationNotAllowed, \"none\" => gpui::CursorStyle::None, _ => gpui::CursorStyle::Arrow }})"
    );
}

fn emit_hover_attr(out: &mut String, raw_val: &str, ctx: &StyleCtx<'_>, pad: &str) {
    let map = parse_with_overrides(raw_val);
    if !map.is_empty() {
        let mut chain = String::from("style");
        for (k, v) in &map {
            match k.as_str() {
                "bg" => { let _ = write!(chain, ".bg({})", lower_color_with_alpha(v, map.get("bg_alpha").map(String::as_str), ctx)); }
                "color" => { let _ = write!(chain, ".text_color({})", lower_color_expr(v, ctx)); }
                "border_color" => { let _ = write!(chain, ".border_color({})", lower_color_with_alpha(v, map.get("border_alpha").map(String::as_str), ctx)); }
                "opacity" => { let _ = write!(chain, ".opacity({})", lower_opacity_expr(v, ctx)); }
                _ => {}
            }
        }
        if chain != "style" { let _ = writeln!(out, "{pad}.hover(|style| {chain})"); }
    } else {
        let _ = writeln!(out, "{pad}.hover(|style| style.bg({}))", lower_color_expr(raw_val, ctx));
    }
}

/// Lower a GPUI color attribute value (theme symbol, hex, override, or dynamic expr) to `gpui::rgb(...)` / `gpui::rgba(...)`.
pub fn lower_color_expr(raw_val: &str, ctx: &StyleCtx<'_>) -> String {
    lower_color_inner(raw_val, ctx, 0)
}

fn lower_color_inner(raw_val: &str, ctx: &StyleCtx<'_>, depth: u8) -> String {
    let trimmed = raw_val.trim();
    if let Some(sym) = trimmed.strip_prefix(':') {
        if depth < 4 {
            if let Some(ov) = ctx.theme_overrides.get(sym).filter(|ov| ov.trim() != trimmed) {
                return lower_color_inner(ov, ctx, depth + 1);
            }
        }
        if !ctx.in_component && !ctx.state_var.is_empty() {
            if let Some(f) = ctx.ir.state.fields.iter().find(|f| f.name == sym) {
                if matches!(f.ty, Type::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64)) {
                    return format!("gpui::rgb({}.{} as u32)", ctx.state_var, f.name);
                }
            }
        }
        for th in &ctx.ir.themes {
            if let Some(tok) = th.tokens.iter().find(|t| t.name == sym && t.kind == ThemeTokenKind::Color) {
                let mod_name = sanitize_ident(&th.name);
                let cname = sanitize_ident(&tok.name).to_ascii_uppercase();
                return format!("gpui::rgb(super::types::theme_{mod_name}::{cname})");
            }
        }
        return format!("gpui::rgb(0x{:06x}_u32)", default_semantic_color(sym));
    }
    if depth < 4 {
        if let Some(ov) = ctx.theme_overrides.get(trimmed).filter(|ov| ov.trim() != trimmed) {
            return lower_color_inner(ov, ctx, depth + 1);
        }
    }
    if let Some((hex, has_alpha)) = parse_hex_literal(trimmed) {
        return if has_alpha { format!("gpui::rgba(0x{hex:08x}_u32)") } else { format!("gpui::rgb(0x{hex:06x}_u32)") };
    }
    let compiled = compile_expr(&ctx.expr_env(), trimmed, Some(&Type::Scalar(ScalarType::I64)), ctx.params);
    format!("gpui::rgb(({compiled}) as u32)")
}

/// Lower a numeric length/size/angle/opacity expression to a Rust `f32` expression.
pub fn lower_f32_expr(raw_val: &str, ctx: &StyleCtx<'_>) -> String {
    lower_f32_inner(raw_val, ctx, 0)
}

fn lower_f32_inner(raw_val: &str, ctx: &StyleCtx<'_>, depth: u8) -> String {
    let trimmed = raw_val.trim();
    if let Some(sym) = trimmed.strip_prefix(':') {
        if depth < 4 {
            if let Some(ov) = ctx.theme_overrides.get(sym).filter(|ov| ov.trim() != trimmed) {
                return lower_f32_inner(ov, ctx, depth + 1);
            }
        }
        if !ctx.in_component && !ctx.state_var.is_empty() {
            if let Some(f) = ctx.ir.state.fields.iter().find(|f| f.name == sym) {
                if matches!(f.ty, Type::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64)) {
                    return format!("{}.{} as f32", ctx.state_var, f.name);
                }
            }
        }
        for th in &ctx.ir.themes {
            if let Some(tok) = th.tokens.iter().find(|t| t.name == sym && t.kind == ThemeTokenKind::Size) {
                if let Ok(n) = tok.value.trim().trim_end_matches("px").parse::<f32>() {
                    return format!("{n:.1}_f32");
                }
            }
        }
        return format!("{:.1}_f32", default_semantic_size(sym));
    }
    if let Ok(n) = trimmed.parse::<f64>() { return format!("{n}_f32"); }
    let compiled = compile_expr(&ctx.expr_env(), trimmed, Some(&Type::Scalar(ScalarType::F64)), ctx.params);
    format!("({compiled}) as f32")
}

pub(crate) fn parse_hex_literal(raw: &str) -> Option<(u32, bool)> {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let clean: String = hex.chars().filter(|&c| c != '_').collect();
        let val = u32::from_str_radix(&clean, 16).ok()?;
        return Some((val, clean.len() == 8 || val > 0x00ff_ffff));
    }
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 3 {
            let full: String = hex.chars().flat_map(|ch| [ch, ch]).collect();
            return u32::from_str_radix(&full, 16).ok().map(|v| (v, false));
        }
        if hex.len() == 6 { return u32::from_str_radix(hex, 16).ok().map(|v| (v, false)); }
        if hex.len() == 8 { return u32::from_str_radix(hex, 16).ok().map(|v| (v, true)); }
    }
    None
}

fn default_semantic_color(sym: &str) -> u32 {
    match sym {
        "background" | "bg" => 0x111827,
        "foreground" | "fg" | "ink" => 0xf3f4f6,
        "card" | "surface" | "panel" => 0x1f2937,
        "raised" => 0x263244,
        "border" => 0x374151,
        "muted" => 0x4b5563,
        "muted_foreground" => 0x9ca3af,
        "primary" | "accent" => 0x38bdf8,
        "secondary" => 0x6366f1,
        "destructive" | "danger" => 0xef4444,
        "success" => 0x22c55e,
        "warning" => 0xf59e0b,
        _ => 0x888888,
    }
}

fn default_semantic_size(sym: &str) -> f32 {
    match sym {
        "radius" => 6.0,
        "font_size" => 14.0,
        "gap" => 8.0,
        "padding" => 12.0,
        _ => 8.0,
    }
}
