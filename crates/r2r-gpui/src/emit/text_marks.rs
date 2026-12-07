//! Codegen for `TEXT_MARKS`, `marks:`, `tokens:`/`token_colors:`, and `on_click_char`/`on_secondary_click_char`.

use crate::emit::expr::compile_expr;
use crate::emit::sanitize_ident;
use crate::emit::state::default_value_rust;
use crate::emit::styles::{emit_attr_methods_skip, lower_color_expr};
use crate::emit::views::{lower_string_expr, ViewEmitCtx};
use crate::ir::{ActionRef, UiIr, ViewNode};
use r2r_core::prism_util::as_symbol_or_string;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Semantic token kinds in exact LSP legend order (matches `assets/lsp_client.rs`).
pub(crate) const TOKEN_KINDS: [&str; 9] = [
    "comment",
    "string",
    "number",
    "keyword",
    "type",
    "variable",
    "property",
    "symbol",
    "function",
];

const TEXT_MARKS_SKIP_KEYS: &[&str] = &["marks", "tokens", "token_colors"];

/// True when a `ViewNode::Text` needs `StyledText` highlights or char-column click hit-testing.
pub(crate) fn text_needs_marks(
    attrs: &BTreeMap<String, String>,
    on_click_char: Option<&ActionRef>,
    on_secondary_click_char: Option<&ActionRef>,
) -> bool {
    attrs.contains_key("marks")
        || attrs.contains_key("tokens")
        || attrs.contains_key("token_colors")
        || on_click_char.is_some()
        || on_secondary_click_char.is_some()
}

/// True when any view in `ir` uses `marks:`, `tokens:`, `token_colors:`, or `on_*click_char:`.
pub(crate) fn ir_uses_text_marks(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| nodes_use_text_marks(&v.nodes))
}

fn nodes_use_text_marks(nodes: &[ViewNode]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Text {
            attrs,
            on_click_char,
            on_secondary_click_char,
            ..
        } => text_needs_marks(attrs, on_click_char.as_ref(), on_secondary_click_char.as_ref()),
        ViewNode::Container { children, .. }
        | ViewNode::List { children, .. }
        | ViewNode::ComponentCall { children, .. } => nodes_use_text_marks(children),
        ViewNode::If {
            then_nodes,
            else_nodes,
            ..
        } => nodes_use_text_marks(then_nodes) || nodes_use_text_marks(else_nodes),
        _ => false,
    })
}

/// Emit `pub fn text_marks(...)` helper into generated `views.rs` when text marks/tokens are used.
pub(crate) fn emit_text_marks_helper(out: &mut String) {
    out.push_str(
r#"/// Compute ordered, non-overlapping GPUI 0.2.2 highlight runs for `marks:` and `tokens:`.
/// Supports space-separated (`from len kind ...`) and colon-delimited (`from:len:kind ...`) token strings.
#[allow(dead_code)]
pub fn text_marks(
    text: &str,
    marks: &[(i64, i64, Option<gpui::Rgba>, Option<gpui::Rgba>, bool)],
    tokens: &str,
    colors: &[Option<gpui::Rgba>],
) -> Vec<(std::ops::Range<usize>, gpui::HighlightStyle)> {
    let no_marks = marks.iter().all(|m| m.1 <= 0);
    if text.is_empty() || (no_marks && tokens.is_empty()) {
        return Vec::new();
    }
    let starts: Option<Vec<usize>> = (!text.is_ascii())
        .then(|| Iterator::map(text.char_indices(), |(i, _)| i).chain([text.len()]).collect());
    let chars = starts.as_ref().map_or(text.len(), |s| s.len() - 1) as i64;
    let byte_at = |idx: usize| starts.as_ref().map_or(idx, |s| s[idx]);

    if no_marks {
        let mut out: Vec<(std::ops::Range<usize>, gpui::HighlightStyle)> = Vec::new();
        let mut last_end = 0usize;
        let mut prev_color: Option<gpui::Rgba> = None;
        let mut prev_end = 0usize;
        let mut ordered = true;
        let mut numbers = tokens
            .split(|c: char| c.is_ascii_whitespace() || c == ':')
            .filter(|s| !s.is_empty())
            .filter_map(|n| n.parse::<i64>().ok());
        while let (Some(from), Some(count), Some(kind)) =
            (numbers.next(), numbers.next(), numbers.next())
        {
            let a = from.clamp(0, chars) as usize;
            let b = from.saturating_add(count).clamp(a as i64, chars) as usize;
            if a == b {
                continue;
            }
            if a < last_end {
                ordered = false;
                break;
            }
            last_end = b;
            let color = usize::try_from(kind)
                .ok()
                .and_then(|k| colors.get(k).copied().flatten());
            if let Some(c) = color {
                let ba = byte_at(a);
                let bb = byte_at(b);
                if prev_color == Some(c) && prev_end == a {
                    if let Some(last) = out.last_mut() {
                        last.0.end = bb;
                    }
                } else {
                    out.push((
                        ba..bb,
                        gpui::HighlightStyle {
                            color: Some(c.into()),
                            ..Default::default()
                        },
                    ));
                }
                prev_color = Some(c);
                prev_end = b;
            } else {
                prev_color = None;
            }
        }
        if ordered {
            return out;
        }
    }

    let mut tone: Vec<Option<gpui::Rgba>> = vec![None; chars as usize];
    if !tokens.is_empty() {
        let mut numbers = tokens
            .split(|c: char| c.is_ascii_whitespace() || c == ':')
            .filter(|s| !s.is_empty())
            .filter_map(|n| n.parse::<i64>().ok());
        while let (Some(from), Some(count), Some(kind)) =
            (numbers.next(), numbers.next(), numbers.next())
        {
            let a = from.clamp(0, chars) as usize;
            let b = from.saturating_add(count).clamp(a as i64, chars) as usize;
            let color = usize::try_from(kind)
                .ok()
                .and_then(|k| colors.get(k).copied().flatten());
            for slot in &mut tone[a..b] {
                *slot = color;
            }
        }
    }

    let mut own: Vec<Option<usize>> = vec![None; chars as usize];
    for (m, (from, count, _, _, _)) in marks.iter().enumerate() {
        let a = (*from).clamp(0, chars) as usize;
        let b = from.saturating_add(*count).clamp(a as i64, chars) as usize;
        for slot in &mut own[a..b] {
            *slot = Some(m);
        }
    }

    let look: Vec<(Option<gpui::Rgba>, Option<gpui::Rgba>, bool)> = Iterator::map(
        own.iter().zip(&tone),
        |(o, t)| o.map_or((None, *t, false), |m| (marks[m].2, marks[m].3.or(*t), marks[m].4)),
    )
    .collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < look.len() {
        if look[i] == (None, None, false) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < look.len() && look[j] == look[i] {
            j += 1;
        }
        out.push((
            byte_at(i)..byte_at(j),
            gpui::HighlightStyle {
                color: look[i].1.map(Into::into),
                background_color: look[i].0.map(Into::into),
                underline: look[i].2.then(|| gpui::UnderlineStyle {
                    thickness: gpui::px(1.0),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ));
        i = j;
    }
    out
}

"#,
    );
}

/// Emit a `ViewNode::Text` that uses `marks:`, `tokens:`, `token_colors:`, or `on_*click_char:`.
pub(crate) fn emit_marked_or_clickable_text(
    out: &mut String,
    expr: &str,
    attrs: &BTreeMap<String, String>,
    on_click_char: Option<&ActionRef>,
    on_secondary_click_char: Option<&ActionRef>,
    ctx: &mut ViewEmitCtx<'_>,
    depth: usize,
) {
    let pad = "    ".repeat(depth);
    let cpad = format!("{pad}    ");
    let ip = format!("{cpad}    ");
    let txt_expr = lower_string_expr(expr, ctx);
    let marks_slice = lower_marks_slice(attrs.get("marks").map(String::as_str), ctx);
    let tokens_expr = attrs
        .get("tokens")
        .map(|raw| format!("({}).to_string()", lower_string_expr(raw, ctx)))
        .unwrap_or_else(|| "String::new()".to_string());
    let colors_slice = lower_token_colors_slice(attrs.get("token_colors").map(String::as_str), ctx);

    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{cpad}let __tm_text = ({txt_expr}).to_string();");
    let _ = writeln!(out, "{cpad}let __tm_tokens = {tokens_expr};");
    let _ = writeln!(
        out,
        "{cpad}let __tm_marks = text_marks(&__tm_text, &[{marks_slice}], &__tm_tokens, &[{colors_slice}]);"
    );

    if on_click_char.is_none() && on_secondary_click_char.is_none() {
        let _ = writeln!(out, "{cpad}gpui::div()");
        emit_attr_methods_skip(out, attrs, &ctx.style_ctx(), &ip, false, TEXT_MARKS_SKIP_KEYS);
        let _ = writeln!(
            out,
            "{ip}.child(gpui::StyledText::new(__tm_text).with_highlights(__tm_marks))"
        );
        let _ = writeln!(out, "{pad}}}");
        return;
    }

    let pri = on_click_char.map(|act| emit_char_action_preamble(out, &cpad, "p", act, ctx));
    let sec = on_secondary_click_char.map(|act| emit_char_action_preamble(out, &cpad, "s", act, ctx));
    if !ctx.has_cx_listener && ctx.has_weak_ctx {
        let _ = writeln!(out, "{cpad}let __weak = __render_ctx.weak.clone();");
    }
    let _ = writeln!(
        out,
        "{cpad}let __styled = gpui::StyledText::new(__tm_text.clone()).with_highlights(__tm_marks);"
    );
    let _ = writeln!(out, "{cpad}let __layout = __styled.layout().clone();");
    let _ = writeln!(out, "{cpad}gpui::div()");
    emit_attr_methods_skip(out, attrs, &ctx.style_ctx(), &ip, false, TEXT_MARKS_SKIP_KEYS);

    let live = ctx.has_cx_listener && !ctx.in_component;
    if live {
        let _ = writeln!(
            out,
            "{ip}.on_mouse_down(gpui::MouseButton::Left, cx.listener(move |this, __e: &gpui::MouseDownEvent, _w, cx| {{"
        );
    } else if ctx.has_weak_ctx {
        let _ = writeln!(
            out,
            "{ip}.on_mouse_down(gpui::MouseButton::Left, move |__e: &gpui::MouseDownEvent, _w, cx: &mut gpui::App| {{"
        );
    } else {
        let _ = writeln!(
            out,
            "{ip}.on_mouse_down(gpui::MouseButton::Left, move |__e: &gpui::MouseDownEvent, _w, _cx: &mut gpui::App| {{"
        );
    }

    let _ = writeln!(
        out,
        "{ip}    let __i = match __layout.index_for_position(__e.position) {{ Ok(i) | Err(i) => i }};"
    );
    let _ = writeln!(
        out,
        "{ip}    let __char = __tm_text.get(..__i).map_or(0, |t| t.chars().count()) as i64;"
    );

    let emit_dispatch = |out: &mut String, ctor: &str, used: bool, bpad: &str| {
        if !used {
            let _ = writeln!(out, "{bpad}let _ = __char;");
        }
        if live {
            let _ = writeln!(out, "{bpad}this.dispatch({ctor}, cx);");
        } else if ctx.has_weak_ctx {
            let _ = writeln!(
                out,
                "{bpad}let _ = __weak.update(cx, |this, cx| {{ this.dispatch({ctor}, cx); }});"
            );
        } else {
            let _ = writeln!(out, "{bpad}let _ = {ctor};");
        }
    };

    match (pri, sec) {
        (Some((p_ctor, p_used)), Some((s_ctor, s_used))) => {
            let _ = writeln!(out, "{ip}    if __e.modifiers.secondary() {{");
            emit_dispatch(out, &s_ctor, s_used, &format!("{ip}        "));
            let _ = writeln!(out, "{ip}    }} else {{");
            emit_dispatch(out, &p_ctor, p_used, &format!("{ip}        "));
            let _ = writeln!(out, "{ip}    }}");
        }
        (Some((p_ctor, p_used)), None) => {
            emit_dispatch(out, &p_ctor, p_used, &format!("{ip}    "));
        }
        (None, Some((s_ctor, s_used))) => {
            let _ = writeln!(out, "{ip}    if __e.modifiers.secondary() {{");
            emit_dispatch(out, &s_ctor, s_used, &format!("{ip}        "));
            let _ = writeln!(out, "{ip}    }}");
        }
        (None, None) => {}
    }

    if live {
        let _ = writeln!(out, "{ip}}}))");
    } else {
        let _ = writeln!(out, "{ip}}})");
    }
    let _ = writeln!(out, "{ip}.child(__styled)");
    let _ = writeln!(out, "{pad}}}");
}

fn emit_char_action_preamble(
    out: &mut String,
    pad: &str,
    tag: &str,
    act: &ActionRef,
    ctx: &ViewEmitCtx<'_>,
) -> (String, bool) {
    let Some(spec) = ctx.ir.actions.iter().find(|a| a.name == act.name) else {
        return (format!("Action::{}", sanitize_ident(&act.name)), false);
    };
    let vname = spec.struct_name();
    if spec.params.is_empty() {
        return (format!("Action::{vname}"), false);
    }
    let lead_n = act.args.len().min(spec.params.len());
    for i in 0..lead_n {
        let val = compile_expr(&ctx.expr_env(), &act.args[i], Some(&spec.params[i].ty), &ctx.params);
        let _ = writeln!(out, "{pad}let __ca_{tag}_{i} = {val};");
    }
    let mut used = false;
    let fields: Vec<String> = spec
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let val = if i < lead_n {
                format!("__ca_{tag}_{i}.clone()")
            } else if i == lead_n {
                used = true;
                match p.ty {
                    Type::Scalar(ScalarType::I32) => "(__char as i32)".to_string(),
                    Type::Scalar(ScalarType::F64) => "(__char as f64)".to_string(),
                    _ => "__char".to_string(),
                }
            } else {
                default_value_rust(&p.ty, None)
            };
            format!("{}: {val}", p.name)
        })
        .collect();
    (format!("Action::{vname} {{ {} }}", fields.join(", ")), used)
}

fn lower_marks_slice(raw: Option<&str>, ctx: &ViewEmitCtx<'_>) -> String {
    let Some(src) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let parsed = ruby_prism::parse(src.as_bytes());
    let Some(stmt) = parsed
        .node()
        .as_program_node()
        .and_then(|p| p.statements().body().iter().next())
    else {
        return String::new();
    };
    let Some(arr) = stmt.as_array_node() else {
        return String::new();
    };
    let sctx = ctx.style_ctx();
    let eenv = ctx.expr_env();
    let mut items = Vec::new();
    for el in arr.elements().iter() {
        let Some(h) = el.as_hash_node() else { continue; };
        let mut parts: BTreeMap<String, String> = BTreeMap::new();
        for assoc in h.elements().iter() {
            if let Some(an) = assoc.as_assoc_node() {
                if let Some(k) = as_symbol_or_string(&an.key()) {
                    if let Ok(v) = std::str::from_utf8(an.value().location().as_slice()) {
                        parts.insert(k, v.trim().to_string());
                    }
                }
            }
        }
        let from = parts
            .get("from")
            .map(|v| compile_expr(&eenv, v, Some(&Type::Scalar(ScalarType::I64)), &ctx.params))
            .unwrap_or_else(|| "0i64".to_string());
        let count = parts
            .get("count")
            .map(|v| compile_expr(&eenv, v, Some(&Type::Scalar(ScalarType::I64)), &ctx.params))
            .unwrap_or_else(|| "0i64".to_string());
        let bg = parts
            .get("bg")
            .map(|v| format!("Some({})", lower_color_expr(v, &sctx)))
            .unwrap_or_else(|| "None".to_string());
        let color = parts
            .get("color")
            .map(|v| format!("Some({})", lower_color_expr(v, &sctx)))
            .unwrap_or_else(|| "None".to_string());
        let underline = parts
            .get("underline")
            .map(|v| compile_expr(&eenv, v, Some(&Type::Scalar(ScalarType::Bool)), &ctx.params))
            .unwrap_or_else(|| "false".to_string());
        items.push(format!("({from}, {count}, {bg}, {color}, {underline})"));
    }
    items.join(", ")
}

fn lower_token_colors_slice(raw: Option<&str>, ctx: &ViewEmitCtx<'_>) -> String {
    let Some(src) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    let parsed = ruby_prism::parse(src.as_bytes());
    let Some(stmt) = parsed
        .node()
        .as_program_node()
        .and_then(|p| p.statements().body().iter().next())
    else {
        return String::new();
    };
    let Some(h) = stmt.as_hash_node() else {
        return String::new();
    };
    let mut by_kind: BTreeMap<String, String> = BTreeMap::new();
    for assoc in h.elements().iter() {
        if let Some(an) = assoc.as_assoc_node() {
            if let Some(k) = as_symbol_or_string(&an.key()) {
                if let Ok(v) = std::str::from_utf8(an.value().location().as_slice()) {
                    by_kind.insert(k, v.trim().to_string());
                }
            }
        }
    }
    let sctx = ctx.style_ctx();
    TOKEN_KINDS
        .iter()
        .map(|k| {
            by_kind
                .get(*k)
                .map(|v| format!("Some({})", lower_color_expr(v, &sctx)))
                .unwrap_or_else(|| "None".to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}
