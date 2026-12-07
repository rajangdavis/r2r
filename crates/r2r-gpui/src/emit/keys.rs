//! Codegen for command palette builtins, keyboard shortcuts, `typed`, and `held` modifiers.

use crate::emit::expr::{compile_stmts, ExprEnv};
use crate::emit::{nodes_mention_ident, sanitize_ident};
use crate::ir::UiIr;
use r2r_core::body::rust_string_literal;
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Parsed representation of a GPUI keystroke string such as `"secondary-shift-p"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedKeystroke {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub plat: bool,
    pub func: bool,
    pub sec: bool,
    pub key: String,
}

impl ParsedKeystroke {
    pub(crate) fn mod_count(&self) -> usize {
        usize::from(self.ctrl)
            + usize::from(self.alt)
            + usize::from(self.shift)
            + usize::from(self.plat)
            + usize::from(self.func)
            + usize::from(self.sec)
    }
}

/// Parse a validated GPUI keystroke string into exact modifier flags and key name.
pub(crate) fn parse_keystroke(stroke: &str) -> ParsedKeystroke {
    let mut out = ParsedKeystroke {
        ctrl: false,
        alt: false,
        shift: false,
        plat: false,
        func: false,
        sec: false,
        key: String::new(),
    };
    let mut rest = stroke.trim();
    while let Some(idx) = rest.find('-') {
        if idx + 1 >= rest.len() {
            break;
        }
        match &rest[..idx] {
            "ctrl" => out.ctrl = true,
            "alt" => out.alt = true,
            "shift" => out.shift = true,
            "fn" => out.func = true,
            "secondary" => out.sec = true,
            "cmd" | "super" | "win" => out.plat = true,
            _ => {}
        }
        rest = &rest[idx + 1..];
    }
    out.key = rest.to_string();
    out
}

/// True when the IR declares any root keyboard, `typed`, or `held` handler.
pub(crate) fn has_keyboard_handlers(ir: &UiIr) -> bool {
    !ir.keys.is_empty() || ir.typed.is_some() || !ir.held.is_empty()
}

/// True when `State` should emit `commands_matching` and `run_command`.
pub(crate) fn needs_command_palette(ir: &UiIr) -> bool {
    if ir.actions.iter().any(|a| a.command.is_some()) {
        return true;
    }
    let mentions = |s: &str| s.contains("commands_matching") || s.contains("run_command");
    ir.actions.iter().any(|a| mentions(&a.body_src))
        || ir.state.derives.iter().any(|d| mentions(&d.body_src))
        || ir.init.as_ref().is_some_and(|i| mentions(&i.body_src))
        || ir.helpers.iter().any(|h| mentions(&h.body_src))
        || ir.laws.iter().any(|l| mentions(&l.body_src))
        || ir.views.iter().any(|v| {
            nodes_mention_ident(&v.nodes, "commands_matching")
                || nodes_mention_ident(&v.nodes, "run_command")
        })
}

/// Emit `State::commands_matching` and `State::run_command` inside `impl State`.
pub(crate) fn emit_state_command_methods(out: &mut String, ir: &UiIr) {
    if !needs_command_palette(ir) {
        return;
    }
    let mut key_by_action: BTreeMap<&str, String> = BTreeMap::new();
    for kb in &ir.keys {
        key_by_action.insert(
            kb.action.as_str(),
            kb.keystroke.replace("secondary-", "cmd-"),
        );
    }
    let cmds: Vec<_> = ir.actions.iter().filter(|a| a.command.is_some()).collect();

    let _ = writeln!(
        out,
        "\n    #[allow(dead_code)]\n    pub fn commands_matching(&self, query: &str) -> String {{"
    );
    if cmds.is_empty() {
        let _ = writeln!(out, "        let _ = query;\n        String::new()");
    } else {
        let _ = writeln!(out, "        let q = query.to_lowercase();");
        let _ = writeln!(out, "        const COMMANDS: &[(&str, &str, &str)] = &[");
        for a in &cmds {
            let label = a.command.as_deref().unwrap_or(a.name.as_str());
            let shortcut = key_by_action.get(a.name.as_str()).map(String::as_str).unwrap_or("");
            let _ = writeln!(
                out,
                "            ({}, {}, {}),",
                rust_string_literal(&a.name),
                rust_string_literal(label),
                rust_string_literal(shortcut),
            );
        }
        let _ = writeln!(out, "        ];");
        let _ = writeln!(out, "        COMMANDS.iter()");
        let _ = writeln!(
            out,
            "            .filter(|(n, l, _)| q.is_empty() || l.to_lowercase().contains(&q) || n.to_lowercase().contains(&q))"
        );
        let _ = writeln!(out, "            .map(|(n, l, k)| format!(\"{{n}}\\t{{l}}\\t{{k}}\"))");
        let _ = writeln!(out, "            .collect::<Vec<_>>()");
        let _ = writeln!(out, "            .join(\"\\n\")");
    }
    let _ = writeln!(out, "    }}");

    let zero_arg_cmds: Vec<_> = cmds.into_iter().filter(|a| a.params.is_empty()).collect();
    let _ = writeln!(
        out,
        "\n    #[allow(dead_code)]\n    pub fn run_command(&mut self, name: &str) {{"
    );
    if zero_arg_cmds.is_empty() {
        let _ = writeln!(out, "        let _ = name;");
    } else {
        let _ = writeln!(out, "        let __d = match name {{");
        for a in &zero_arg_cmds {
            let _ = writeln!(
                out,
                "            {} => self.dispatch(Action::{}),",
                rust_string_literal(&a.name),
                a.struct_name(),
            );
        }
        let _ = writeln!(out, "            _ => 0u64,");
        let _ = writeln!(out, "        }};");
        let _ = writeln!(out, "        self.dirty_mask |= __d;");
    }
    let _ = writeln!(out, "    }}");
}

/// Emit `State::__set_<field>(down: bool) -> u64` setters for `held` modifier bindings.
pub(crate) fn emit_state_held_methods(out: &mut String, ir: &UiIr) {
    if ir.held.is_empty() {
        return;
    }
    let mut emitted = BTreeSet::new();
    for h in &ir.held {
        if !emitted.insert(h.field.as_str()) {
            continue;
        }
        if !ir.state.fields.iter().any(|f| f.name == h.field) {
            continue;
        }
        let bit = format!("F_{}", sanitize_ident(&h.field).to_ascii_uppercase());
        let dmut = if ir.state.derives.is_empty() { "" } else { "mut " };
        let _ = writeln!(
            out,
            "\n    #[allow(dead_code)]\n    pub fn __set_{}(&mut self, down: bool) -> u64 {{",
            h.field
        );
        let _ = writeln!(out, "        if self.{} == down {{ return 0u64; }}", h.field);
        let _ = writeln!(out, "        self.{} = down;", h.field);
        let _ = writeln!(out, "        let {dmut}dirty: u64 = {bit};");
        if !ir.state.derives.is_empty() {
            let _ = writeln!(out, "        dirty |= self.recompute_derives_for(dirty);");
        }
        let _ = writeln!(out, "        self.dirty_mask |= dirty;");
        let _ = writeln!(out, "        dirty");
        let _ = writeln!(out, "    }}");
    }
}

/// Emit `State::__handle_typed` when `typed do |ch| ... end` uses an inline block.
pub(crate) fn emit_state_typed_method(out: &mut String, ir: &UiIr) {
    let Some(typed) = &ir.typed else { return; };
    if typed.action.is_some() {
        return;
    }
    let Some(body_src) = &typed.body_src else { return; };
    let env = ExprEnv {
        ir,
        state_var: "self",
        comp_states: &[],
        track_dirty: true,
        allow_effects: true,
        law_mode: false,
        law_name: None,
    };
    let params = vec![("text".to_string(), Type::Scalar(ScalarType::String))];
    let body = compile_stmts(&env, body_src, &params, 2);
    let any_dirty = !ir.state.derives.is_empty() || body.contains("dirty |=");
    let dmut = if any_dirty { "mut " } else { "" };
    let _ = writeln!(
        out,
        "\n    #[allow(dead_code)]\n    pub fn __handle_typed(&mut self, text: String) -> u64 {{"
    );
    let _ = writeln!(out, "        let _ = &text;");
    let _ = writeln!(out, "        let {dmut}dirty: u64 = 0;");
    out.push_str(&body);
    if !ir.state.derives.is_empty() {
        let _ = writeln!(out, "        if dirty != 0 {{ dirty |= self.recompute_derives_for(dirty); }}");
    }
    let _ = writeln!(out, "        self.dirty_mask |= dirty;");
    let _ = writeln!(out, "        dirty");
    let _ = writeln!(out, "    }}");
}

/// Emit exact-modifier keystroke matcher helper in `views.rs` when `ir.keys` is non-empty.
pub(crate) fn emit_key_match_helper(out: &mut String) {
    out.push_str(
r#"#[allow(dead_code)]
fn __key_matches(
    ks: &gpui::Keystroke,
    ctrl: bool,
    alt: bool,
    shift: bool,
    plat: bool,
    func: bool,
    sec: bool,
    key: &str,
) -> bool {
    let m = &ks.modifiers;
    let want_ctrl = if cfg!(target_os = "macos") { ctrl } else { ctrl || sec };
    let want_plat = if cfg!(target_os = "macos") { plat || sec } else { plat };
    ks.key.eq_ignore_ascii_case(key)
        && m.control == want_ctrl
        && m.alt == alt
        && m.shift == shift
        && m.platform == want_plat
        && m.function == func
}

"#,
    );
}

fn held_modifier_expr(modifier: &str) -> &'static str {
    match modifier {
        "ctrl" => "control",
        "alt" => "alt",
        "shift" => "shift",
        "fn" => "function",
        "secondary" => "secondary()",
        "cmd" | "super" | "win" => "platform",
        _ => "control",
    }
}

/// Emit `visible_range` helper function into generated `views.rs`.
pub(crate) fn emit_visible_range_fn(out: &mut String) {
    let _ = writeln!(out, "/// Compute the contiguous visible item slice for a virtualized GPUI list.");
    let _ = writeln!(out, "pub fn visible_range(scroll_offset_px: u32, viewport_px: u32, item_height_px: u32, total_items: usize, overscan: usize) -> Range<usize> {{");
    let _ = writeln!(out, "    if total_items == 0 || item_height_px == 0 {{ return 0..0; }}");
    let _ = writeln!(out, "    let first = (scroll_offset_px / item_height_px) as usize;");
    let _ = writeln!(out, "    let visible = ((viewport_px + item_height_px - 1) / item_height_px) as usize + 1;");
    let _ = writeln!(out, "    let start = first.saturating_sub(overscan).min(total_items);");
    let _ = writeln!(out, "    let end = (first + visible + overscan).min(total_items);\n    start..end\n}}\n");
}

/// Emit optional widget/focus fields on `{root}View` (text_inputs, text_areas, select, color_picker, on_width, dialog, keyboard focus).
pub(crate) fn emit_root_widget_fields(out: &mut String, ir: &UiIr) {
    if has_keyboard_handlers(ir) {
        let _ = writeln!(out, "    pub focus_handle: Option<gpui::FocusHandle>,\n    focused_once: bool,");
    }
    if crate::emit::uses_text_input(ir) {
        let _ = writeln!(out, "    text_inputs: std::collections::BTreeMap<String, gpui::Entity<super::text_input::TextInput>>,");
    }
    if crate::emit::uses_text_area(ir) {
        let _ = writeln!(out, "    text_areas: std::collections::BTreeMap<String, gpui::Entity<super::text_area::TextArea>>,");
    }
    let has_sel = crate::emit::uses_select(ir);
    let has_dlg = crate::emit::uses_dialog(ir);
    if has_sel {
        let _ = writeln!(out, "    select_open: Option<String>,\n    select_at: std::collections::BTreeMap<String, std::rc::Rc<std::cell::Cell<[f32; 4]>>>,");
    }
    if crate::emit::uses_color_picker(ir) {
        let _ = writeln!(out, "    color_picker_open: Option<String>,");
    }
    if crate::emit::uses_on_width(ir) {
        let _ = writeln!(out, "    width_sites: std::collections::BTreeMap<String, std::rc::Rc<std::cell::Cell<i64>>>,");
    }
    if has_dlg {
        let _ = writeln!(out, "    dialog_focus: Option<gpui::FocusHandle>,\n    deferred_depth: usize,");
    }
    if has_dlg && has_sel {
        let _ = writeln!(out, "    dialog_lifted: Option<Vec<gpui::AnyElement>>,");
    }
}

/// Emit matching `Self::new()` initializers for `emit_root_widget_fields`.
pub(crate) fn emit_root_widget_inits(out: &mut String, ir: &UiIr) {
    if has_keyboard_handlers(ir) {
        let _ = writeln!(out, "            focus_handle: None, focused_once: false,");
    }
    if crate::emit::uses_text_input(ir) {
        let _ = writeln!(out, "            text_inputs: std::collections::BTreeMap::new(),");
    }
    if crate::emit::uses_text_area(ir) {
        let _ = writeln!(out, "            text_areas: std::collections::BTreeMap::new(),");
    }
    let has_sel = crate::emit::uses_select(ir);
    let has_dlg = crate::emit::uses_dialog(ir);
    if has_sel {
        let _ = writeln!(out, "            select_open: None, select_at: std::collections::BTreeMap::new(),");
    }
    if crate::emit::uses_color_picker(ir) {
        let _ = writeln!(out, "            color_picker_open: None,");
    }
    if crate::emit::uses_on_width(ir) {
        let _ = writeln!(out, "            width_sites: std::collections::BTreeMap::new(),");
    }
    if has_dlg {
        let _ = writeln!(out, "            dialog_focus: None, deferred_depth: 0,");
    }
    if has_dlg && has_sel {
        let _ = writeln!(out, "            dialog_lifted: None,");
    }
}

/// Emit key-to-index lookup + `ScrollStrategy::Center` jump for a virtualized list's `scroll_to:`.
pub(crate) fn emit_scroll_to_check(
    out: &mut String,
    scroll_to_raw: &str,
    rec_name: Option<&str>,
    vidx: usize,
    ctx: &crate::emit::views::ViewEmitCtx<'_>,
    cpad: &str,
) {
    let rec_spec = rec_name.and_then(|rn| ctx.ir.records.iter().find(|r| r.name == rn));
    let key_field = rec_spec.and_then(|r| if r.key.is_empty() { r.fields.first() } else { r.field(&r.key) });
    if let Some(kf) = key_field {
        let target = crate::emit::expr::compile_expr(&ctx.expr_env(), scroll_to_raw, Some(&kf.ty), &ctx.params);
        let kname = &kf.name;
        let _ = writeln!(
            out,
            "{cpad}let __st = ({target}); if self.scroll_to_{vidx}.as_ref() != Some(&__st) {{ if let Some(__ix) = __vitems.iter().position(|__it| __it.{kname} == __st) {{ self.scroll_handle_{vidx}.scroll_to_item(__ix, gpui::ScrollStrategy::Center); self.scroll_to_{vidx} = Some(__st.clone()); }} }}"
        );
    } else {
        let target = crate::emit::expr::compile_expr(&ctx.expr_env(), scroll_to_raw, Some(&Type::Scalar(ScalarType::I64)), &ctx.params);
        let _ = writeln!(
            out,
            "{cpad}let __st = ({target}); if self.scroll_to_{vidx} != Some(__st) {{ if __st >= 0 && (__st as usize) < __vlen {{ self.scroll_handle_{vidx}.scroll_to_item(__st as usize, gpui::ScrollStrategy::Center); self.scroll_to_{vidx} = Some(__st); }} }}"
        );
    }
}

/// Emit `.track_focus`, `.on_key_down`, and `.on_modifiers_changed` onto the root view wrapper.
pub(crate) fn emit_root_key_handlers(out: &mut String, ir: &UiIr, pad: &str) {
    let _ = writeln!(out, "{pad}.track_focus(&__focus)");
    if !ir.keys.is_empty() || ir.typed.is_some() {
        let _ = writeln!(
            out,
            "{pad}.on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, _w, cx| {{\n{pad}    let _ = (&this, ev, &cx);"
        );
        let mut parsed_keys: Vec<(ParsedKeystroke, &crate::ir::KeyBindingSpec)> = ir
            .keys
            .iter()
            .map(|kb| (parse_keystroke(&kb.keystroke), kb))
            .collect();
        parsed_keys.sort_by(|a, b| b.0.mod_count().cmp(&a.0.mod_count()));
        for (pk, kb) in &parsed_keys {
            let Some(act) = ir.actions.iter().find(|a| a.name == kb.action) else { continue; };
            if !act.params.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "{pad}    if __key_matches(&ev.keystroke, {}, {}, {}, {}, {}, {}, {}) {{",
                pk.ctrl,
                pk.alt,
                pk.shift,
                pk.plat,
                pk.func,
                pk.sec,
                rust_string_literal(&pk.key),
            );
            let _ = writeln!(
                out,
                "{pad}        this.dispatch(Action::{}, cx);\n{pad}        cx.stop_propagation();\n{pad}        return;\n{pad}    }}",
                act.struct_name(),
            );
        }
        if let Some(typed) = &ir.typed {
            let _ = writeln!(out, "{pad}    let __m = &ev.keystroke.modifiers;");
            let _ = writeln!(
                out,
                "{pad}    let __typed = ev.keystroke.key_char.clone().filter(|t| !__m.platform && !__m.control && !t.is_empty() && !t.chars().any(char::is_control));"
            );
            let _ = writeln!(out, "{pad}    if let Some(__text) = __typed {{");
            if let Some(act_name) = &typed.action {
                if let Some(act) = ir.actions.iter().find(|a| a.name == *act_name) {
                    if let Some(first_p) = act.params.first() {
                        let _ = writeln!(
                            out,
                            "{pad}        this.dispatch(Action::{} {{ {}: __text }}, cx);",
                            act.struct_name(),
                            first_p.name,
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "{pad}        let _ = __text;\n{pad}        this.dispatch(Action::{}, cx);",
                            act.struct_name(),
                        );
                    }
                } else {
                    let _ = writeln!(out, "{pad}        let _ = __text;");
                }
            } else if typed.body_src.is_some() {
                let _ = writeln!(
                    out,
                    "{pad}        let __d = this.state.__handle_typed(__text);\n{pad}        this.last_dirty = __d;\n{pad}        super::runtime::run_effects(this, cx);\n{pad}        cx.notify();"
                );
            } else {
                let _ = writeln!(out, "{pad}        let _ = __text;");
            }
            let _ = writeln!(out, "{pad}        cx.stop_propagation();\n{pad}        return;\n{pad}    }}");
        }
        let _ = writeln!(out, "{pad}}}))");
    }
    if !ir.held.is_empty() {
        let _ = writeln!(
            out,
            "{pad}.on_modifiers_changed(cx.listener(|this, ev: &gpui::ModifiersChangedEvent, _w, cx| {{"
        );
        let _ = writeln!(out, "{pad}    let _ = (&this, ev, &cx);\n{pad}    let mut __chg: u64 = 0;");
        for h in &ir.held {
            if !ir.state.fields.iter().any(|f| f.name == h.field) {
                continue;
            }
            let expr = held_modifier_expr(&h.modifier);
            let _ = writeln!(
                out,
                "{pad}    __chg |= this.state.__set_{}(ev.modifiers.{expr});",
                h.field
            );
        }
        let _ = writeln!(
            out,
            "{pad}    if __chg != 0 {{ this.last_dirty = __chg; cx.notify(); }}\n{pad}}}))"
        );
    }
}
