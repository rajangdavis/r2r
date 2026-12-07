use crate::bindings::BindingTy;
use crate::emit::expr::compile_expr;
use crate::emit::sanitize_ident;
use crate::emit::state::default_value_rust;
use crate::emit::styles::{emit_attr_methods, emit_flag_methods, lower_color_expr, parse_with_overrides};
use crate::emit::views::{emit_container_children, lower_string_expr, ViewEmitCtx};
use crate::ir::{ActionRef, ComponentSpec, ViewNode};
use r2r_core::prism_util::as_symbol_or_string;
use r2r_core::types::{camel_to_snake, ScalarType, Type};
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Default)]
pub(crate) struct DeferredCtx {
    pub depth: usize,
    pub in_dialog: usize,
    pub lifted: usize,
}

const SELECT_WRAP_KEYS: &[&str] = &[
    "w", "min_w", "max_w", "m", "mx", "my", "mt", "mb", "ml", "mr", "flex_1", "flex_none", "flex_grow", "w_full",
];

pub(crate) fn emit_key_expr(ctx: &mut ViewEmitCtx<'_>, prefix: &str) -> String {
    let id = ctx.alloc_id();
    let site = format!("{prefix}_{id}");
    if ctx.scope_prefix.is_empty() && ctx.loop_key_exprs.is_empty() {
        return format!("{site:?}.to_string()");
    }
    let mut args = Vec::new();
    let mut fmt = String::new();
    if !ctx.scope_prefix.is_empty() {
        fmt.push_str("{}:");
        args.push(ctx.scope_prefix.clone());
    }
    fmt.push_str(&site);
    for expr in &ctx.loop_key_exprs {
        fmt.push_str(":{}");
        args.push(expr.clone());
    }
    format!("format!({fmt:?}, {})", args.join(", "))
}

pub(crate) fn emit_elem_id(ctx: &mut ViewEmitCtx<'_>, prefix: &str) -> String {
    if ctx.scope_prefix.is_empty() && ctx.loop_key_exprs.is_empty() {
        let id = ctx.alloc_id();
        format!("({prefix:?}, {id}usize)")
    } else {
        format!("gpui::SharedString::from({})", emit_key_expr(ctx, prefix))
    }
}

pub(crate) fn emit_click_preamble(out: &mut String, act: &ActionRef, ctx: &ViewEmitCtx<'_>, pad: &str) {
    let _ = writeln!(out, "{pad}let __act = {};", emit_action_ctor(act, ctx));
    if !ctx.has_cx_listener && ctx.has_weak_ctx {
        let _ = writeln!(out, "{pad}let __weak = __render_ctx.weak.clone();");
    }
}

pub(crate) fn emit_click_handler(out: &mut String, ctx: &ViewEmitCtx<'_>, pad: &str) {
    if ctx.has_cx_listener && !ctx.in_component {
        let _ = writeln!(out, "{pad}.on_click(cx.listener(move |this, _ev, _window, cx| {{ this.dispatch(__act.clone(), cx); }}))");
    } else if ctx.has_weak_ctx {
        let _ = writeln!(out, "{pad}.on_click(move |_ev, _window, cx| {{ let _ = __weak.update(cx, |this, cx| {{ this.dispatch(__act.clone(), cx); }}); }})");
    } else {
        let _ = writeln!(out, "{pad}.on_click(move |_ev, _window, _cx| {{ let _ = &__act; }})");
    }
}

pub(crate) fn emit_action_ctor(act: &ActionRef, ctx: &ViewEmitCtx<'_>) -> String {
    let Some(spec) = ctx.ir.actions.iter().find(|a| a.name == act.name) else {
        return format!("Action::{}", sanitize_ident(&act.name));
    };
    let vname = spec.struct_name();
    if spec.params.is_empty() { return format!("Action::{vname}"); }
    let fields: Vec<String> = spec.params.iter().enumerate().map(|(i, p)| {
        let val = act.args.get(i)
            .map(|arg| compile_expr(&ctx.expr_env(), arg, Some(&p.ty), &ctx.params))
            .unwrap_or_else(|| default_value_rust(&p.ty, None));
        format!("{}: {val}", p.name)
    }).collect();
    format!("Action::{vname} {{ {} }}", fields.join(", "))
}

pub(crate) fn emit_action_ctor_with_emitted(
    out: &mut String, pad: &str, act: &ActionRef, emitted_var: &str, emitted_ty: Option<&Type>, ctx: &ViewEmitCtx<'_>,
) -> (String, bool) {
    let Some(spec) = ctx.ir.actions.iter().find(|a| a.name == act.name) else {
        return (format!("Action::{}", sanitize_ident(&act.name)), false);
    };
    let vname = spec.struct_name();
    if spec.params.is_empty() { return (format!("Action::{vname}"), false); }
    let lead_n = act.args.len().min(spec.params.len());
    for i in 0..lead_n {
        let val = compile_expr(&ctx.expr_env(), &act.args[i], Some(&spec.params[i].ty), &ctx.params);
        let _ = writeln!(out, "{pad}let __arg_{i} = {val};");
    }
    let mut used = false;
    let fields: Vec<String> = spec.params.iter().enumerate().map(|(i, p)| {
        let val = if i < lead_n { format!("__arg_{i}.clone()") }
            else if i == lead_n { used = true; coerce_emitted_expr(emitted_var, emitted_ty, &p.ty) }
            else { default_value_rust(&p.ty, None) };
        format!("{}: {val}", p.name)
    }).collect();
    (format!("Action::{vname} {{ {} }}", fields.join(", ")), used)
}

fn coerce_emitted_expr(var: &str, from: Option<&Type>, to: &Type) -> String {
    if from == Some(to) { return format!("{var}.clone()"); }
    match (from, to) {
        (Some(Type::Scalar(ScalarType::I64)), Type::Scalar(ScalarType::I32)) => format!("({var} as i32)"),
        (Some(Type::Scalar(ScalarType::I64)), Type::Scalar(ScalarType::F64)) => format!("({var} as f64)"),
        (Some(Type::Scalar(ScalarType::String)), Type::Scalar(ScalarType::I64)) => format!("{var}.parse::<i64>().unwrap_or(0)"),
        _ => format!("{var}.clone()"),
    }
}

pub(crate) fn emit_dialog_node(out: &mut String, node: &ViewNode, ctx: &mut ViewEmitCtx<'_>, depth: usize) {
    let ViewNode::Container { styles, attrs, children, .. } = node else { return; };
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let bpad = format!("{cpad}    ");
    let close_act = attrs.get("on_close").and_then(|s| parse_inline_action_ref(s));
    let live = ctx.has_cx_listener && !ctx.in_component;
    let has_sel = crate::emit::uses_select(ctx.ir);
    let outer_deferred = ctx.deferred.depth > 0;
    let _ = writeln!(out, "{pad}{{");
    if live {
        let _ = writeln!(out, "{cpad}let __focus = self.dialog_focus.get_or_insert_with(|| cx.focus_handle()).clone();");
        let _ = writeln!(out, "{cpad}if !__focus.contains_focused(window, cx) {{ window.focus(&__focus); }}");
        if has_sel {
            let _ = writeln!(out, "{cpad}let __prev_lifted = self.dialog_lifted.replace(Vec::new());");
        }
        if !outer_deferred {
            let _ = writeln!(out, "{cpad}let __in_deferred = self.deferred_depth > 0;");
        }
        let _ = writeln!(out, "{cpad}self.deferred_depth += 1;");
    }
    if let Some(ref act) = close_act {
        let _ = writeln!(out, "{cpad}let __close_act = {};\n{cpad}let __esc_act = __close_act.clone();", emit_action_ctor(act, ctx));
    }
    let _ = writeln!(out, "{cpad}let __box = {{");
    let _ = writeln!(out, "{bpad}gpui::div().flex().flex_col()");
    if live {
        let _ = writeln!(out, "{bpad}    .track_focus(&__focus)");
        if close_act.is_some() && has_sel {
            let _ = writeln!(out, "{bpad}    .on_key_down(cx.listener(move |this, ev: &gpui::KeyDownEvent, _w, cx| {{ if ev.keystroke.key == \"escape\" {{ if this.select_open.is_some() {{ this.select_open = None; cx.stop_propagation(); cx.notify(); return; }} this.dispatch(__esc_act.clone(), cx); cx.stop_propagation(); }} }}))");
        } else if close_act.is_some() {
            let _ = writeln!(out, "{bpad}    .on_key_down(cx.listener(move |this, ev: &gpui::KeyDownEvent, _w, cx| {{ if ev.keystroke.key == \"escape\" {{ this.dispatch(__esc_act.clone(), cx); cx.stop_propagation(); }} }}))");
        } else if has_sel {
            let _ = writeln!(out, "{bpad}    .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, _w, cx| {{ if ev.keystroke.key == \"escape\" && this.select_open.is_some() {{ this.select_open = None; cx.stop_propagation(); cx.notify(); }} }}))");
        }
    }
    let _ = writeln!(out, "{bpad}    .on_mouse_down(gpui::MouseButton::Left, |_: &gpui::MouseDownEvent, _: &mut gpui::Window, cx: &mut gpui::App| {{ cx.stop_propagation(); }})");
    emit_flag_methods(out, styles, &format!("{bpad}    "), true);
    emit_attr_methods(out, attrs, &ctx.style_ctx(), &format!("{bpad}    "), false);
    ctx.deferred.depth += 1;
    ctx.deferred.in_dialog += 1;
    emit_container_children(out, children, ctx, &format!("{bpad}    "), depth + 3);
    ctx.deferred.in_dialog -= 1;
    ctx.deferred.depth -= 1;
    let _ = writeln!(out, "{cpad}}};");
    if live {
        let _ = writeln!(out, "{cpad}self.deferred_depth -= 1;");
        if has_sel {
            let _ = writeln!(out, "{cpad}let __lifted = self.dialog_lifted.take().unwrap_or_default();\n{cpad}self.dialog_lifted = __prev_lifted;");
        }
    }
    let _ = writeln!(out, "{cpad}let __backdrop = gpui::div().occlude().w(window.viewport_size().width).h(window.viewport_size().height).flex().items_center().justify_center().bg(gpui::hsla(0.0, 0.0, 0.0, 0.55))");
    if has_sel {
        if let Some(font_val) = attrs.get("font") {
            let mut font_only = BTreeMap::new();
            font_only.insert("font".to_string(), font_val.clone());
            emit_attr_methods(out, &font_only, &ctx.style_ctx(), &format!("{cpad}    "), false);
        }
    }
    if close_act.is_some() && live {
        let clear_sel = if has_sel { "this.select_open = None; " } else { "" };
        let _ = writeln!(out, "{cpad}    .on_mouse_down(gpui::MouseButton::Left, cx.listener(move |this, _ev: &gpui::MouseDownEvent, _w, cx| {{ {clear_sel}this.dispatch(__close_act.clone(), cx); }}))");
    } else if close_act.is_some() {
        let _ = writeln!(out, "{cpad}    .on_mouse_down(gpui::MouseButton::Left, move |_, _, _| {{ let _ = (&__close_act, &__esc_act); }})");
    }
    let lifted_tail = if live && has_sel { ".children(__lifted)" } else { "" };
    let _ = writeln!(out, "{cpad}    .child(__box){lifted_tail};");
    let _ = writeln!(out, "{cpad}let __anchored = gpui::anchored().position_mode(gpui::AnchoredPositionMode::Window).position(gpui::point(gpui::px(0.0), gpui::px(0.0))).child(__backdrop);");
    if outer_deferred {
        let _ = writeln!(out, "{cpad}__anchored.into_any_element()\n{pad}}}");
    } else if live {
        let _ = writeln!(out, "{cpad}if __in_deferred {{ __anchored.into_any_element() }} else {{ gpui::deferred(__anchored).with_priority(3).into_any_element() }}\n{pad}}}");
    } else {
        let _ = writeln!(out, "{cpad}gpui::deferred(__anchored).with_priority(3)\n{pad}}}");
    }
}

pub(crate) fn emit_input_node(out: &mut String, node: &ViewNode, ctx: &mut ViewEmitCtx<'_>, depth: usize) {
    let ViewNode::Input { kind, bind, placeholder, on_submit, on_change, attrs, .. } = node else { return; };
    if let Some(comp) = ctx.ir.components.iter().find(|c| c.snake_name() == *kind || c.name == *kind) {
        emit_custom_component_invoke(out, comp, &[], attrs, on_change.as_ref().or(on_submit.as_ref()), ctx, depth);
        return;
    }
    if (kind == "text_input" || kind == "input") && ctx.has_cx_listener && !ctx.in_component {
        emit_text_input_node(out, bind.as_deref(), placeholder.as_deref(), on_submit.as_ref(), attrs, ctx, depth);
        return;
    }
    if (kind == "text_area" || kind == "textarea") && ctx.has_cx_listener && !ctx.in_component {
        emit_text_area_node(out, bind.as_deref(), placeholder.as_deref(), on_change.as_ref(), attrs, ctx, depth);
        return;
    }
    if kind == "select" && ctx.has_cx_listener && !ctx.in_component {
        emit_select_node(out, bind.as_deref(), on_change.as_ref(), attrs, ctx, depth);
        return;
    }
    if kind == "color_picker" {
        emit_color_picker_node(out, bind.as_deref(), on_change.as_ref(), attrs, ctx, depth);
        return;
    }
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let eid = emit_elem_id(ctx, "inp");
    let display_expr = match bind.as_deref() {
        Some(f) if !ctx.state_var.is_empty() && ctx.ir.state.fields.iter().any(|sf| sf.name == f) => format!("format!(\"{{}}\", {}.{f})", ctx.state_var),
        Some(f) => format!("{:?}.to_string()", placeholder.as_deref().unwrap_or(f)),
        None => format!("{:?}.to_string()", placeholder.as_deref().unwrap_or("")),
    };
    if let Some(act) = on_change.as_ref().or(on_submit.as_ref()) {
        let _ = writeln!(out, "{pad}{{");
        emit_click_preamble(out, act, ctx, &cpad);
        let _ = writeln!(out, "{cpad}gpui::div().id({eid}).cursor_pointer()");
        emit_attr_methods(out, attrs, &ctx.style_ctx(), &format!("{cpad}    "), false);
        emit_click_handler(out, ctx, &format!("{cpad}    "));
        let _ = writeln!(out, "{cpad}    .child({display_expr})\n{pad}}}");
    } else {
        let _ = writeln!(out, "{pad}gpui::div().id({eid})");
        emit_attr_methods(out, attrs, &ctx.style_ctx(), &cpad, false);
        let _ = writeln!(out, "{cpad}.child({display_expr})");
    }
}

fn emit_text_input_node(
    out: &mut String, bind: Option<&str>, placeholder: Option<&str>, on_submit: Option<&ActionRef>,
    attrs: &BTreeMap<String, String>, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let key_expr = emit_key_expr(ctx, "ti");
    let ph = placeholder.unwrap_or("");
    let bound_spec = bind.and_then(|f| ctx.ir.state.fields.iter().find(|sf| sf.name == f));
    let value_expr = attrs.get("value").map(|v| lower_string_expr(v, ctx));
    let _ = writeln!(out, "{pad}{{\n{cpad}let __key: String = {key_expr};");
    let sub_info = on_submit.map(|act| emit_action_ctor_with_emitted(out, &cpad, act, "__txt", Some(&Type::Scalar(ScalarType::String)), ctx));
    let _ = writeln!(out, "{cpad}let __weak_sub = cx.entity().downgrade();");
    if bound_spec.is_some() { let _ = writeln!(out, "{cpad}let __weak_chg = cx.entity().downgrade();"); }
    let _ = writeln!(out, "{cpad}let __inp = self.text_inputs.entry(__key).or_insert_with(|| cx.new(|cx| {{");
    let _ = writeln!(out, "{cpad}    let __on_sub: super::text_input::OnSubmit = Box::new(move |__txt: String, _win, cx| {{");
    if let Some((ref ctor, used)) = sub_info {
        if !used { let _ = writeln!(out, "{cpad}        let _ = &__txt;"); }
        let _ = writeln!(out, "{cpad}        let _ = __weak_sub.update(cx, |this, cx| {{ this.dispatch({ctor}, cx); }});");
    } else {
        let _ = writeln!(out, "{cpad}        let _ = (&__txt, &__weak_sub, cx);");
    }
    let _ = writeln!(out, "{cpad}    }});\n{cpad}    let __ti = super::text_input::TextInput::new({ph:?}, __on_sub, cx);");
    if let Some(bf) = bound_spec {
        let _ = writeln!(out, "{cpad}    __ti.bound(Box::new(move |__txt: String, _win, cx| {{");
        let _ = writeln!(out, "{cpad}        let _ = __weak_chg.update(cx, |this, cx| {{");
        let _ = writeln!(out, "{cpad}            this.state.{} = __txt;\n{cpad}            let _ = this.state.recompute_derives();", bf.name);
        if bf.stored { let _ = writeln!(out, "{cpad}            if let Some(ref p) = this.storage_path {{ let _ = super::runtime::save_stored(p, &this.state); }}"); }
        let _ = writeln!(out, "{cpad}            cx.notify();\n{cpad}        }});\n{cpad}    }}))");
    } else if value_expr.is_some() {
        let _ = writeln!(out, "{cpad}    __ti.controlled()");
    } else {
        let _ = writeln!(out, "{cpad}    __ti");
    }
    let _ = writeln!(out, "{cpad}}})).clone();");
    if let Some(bf) = bound_spec {
        let _ = writeln!(out, "{cpad}let __cur_val = self.state.{}.clone();\n{cpad}__inp.update(cx, |inp, _| inp.sync_idle(&__cur_val, window));", bf.name);
    } else if let Some(ref vexpr) = value_expr {
        let _ = writeln!(out, "{cpad}let __cur_val = {vexpr};\n{cpad}__inp.update(cx, |inp, _| inp.sync_idle(&__cur_val, window));");
    }
    let _ = writeln!(out, "{cpad}gpui::div().flex().items_center().overflow_hidden()");
    emit_attr_methods(out, attrs, &ctx.style_ctx(), &format!("{cpad}    "), false);
    let _ = writeln!(out, "{cpad}    .child(gpui::div().flex_1().min_w_0().overflow_hidden().child(__inp))\n{pad}}}");
}

fn emit_select_node(
    out: &mut String, bind: Option<&str>, on_change: Option<&ActionRef>,
    attrs: &BTreeMap<String, String>, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let key_expr = emit_key_expr(ctx, "sel");
    let bound_spec = bind.and_then(|f| ctx.ir.state.fields.iter().find(|sf| sf.name == f));
    let label_expr = attrs.get("value").map(|v| lower_string_expr(v, ctx))
        .or_else(|| bound_spec.map(|bf| format!("self.state.{}.clone()", bf.name)))
        .unwrap_or_else(|| "String::new()".to_string());
    let (mut wrap_attrs, mut trig_attrs) = (BTreeMap::new(), BTreeMap::new());
    for (k, v) in attrs {
        if SELECT_WRAP_KEYS.contains(&k.as_str()) { wrap_attrs.insert(k.clone(), v.clone()); }
        else if !matches!(k.as_str(), "menu" | "options" | "value" | "bind") { trig_attrs.insert(k.clone(), v.clone()); }
    }
    let opts_expr = attrs.get("options").map(|raw| lower_options_expr(raw, ctx)).unwrap_or_else(|| "Vec::<String>::new()".to_string());
    let menu_map = attrs.get("menu").map(|m| parse_with_overrides(m)).unwrap_or_default();
    let hover_expr = menu_map.get("item_hover").map(|h| lower_color_expr(h, &ctx.style_ctx())).unwrap_or_else(|| "gpui::rgb(0x27272a)".to_string());

    let has_dlg = crate::emit::uses_dialog(ctx.ir);
    let wrap_mut = if ctx.deferred.in_dialog > 0 { "" } else { "mut " };
    let _ = writeln!(out, "{pad}{{\n{cpad}let __key: String = {key_expr};\n{cpad}let __key_trig = __key.clone();");
    let _ = writeln!(out, "{cpad}let __is_open = self.select_open.as_deref() == Some(__key.as_str());");
    let _ = writeln!(out, "{cpad}let __at = self.select_at.entry(__key.clone()).or_insert_with(|| std::rc::Rc::new(std::cell::Cell::new([0.0, 0.0, 0.0, 0.0]))).clone();\n{cpad}let __at_meas = __at.clone();");
    let _ = writeln!(out, "{cpad}let {wrap_mut}__wrap = gpui::div().relative().flex().flex_col()");
    if wrap_attrs.get("flex_1").map(String::as_str) == Some("true") && !wrap_attrs.contains_key("min_w") {
        let _ = writeln!(out, "{cpad}    .min_w_0()");
    }
    emit_attr_methods(out, &wrap_attrs, &ctx.style_ctx(), &format!("{cpad}    "), false);
    let _ = writeln!(out, "{cpad}    .child(gpui::div().id(gpui::SharedString::from(format!(\"{{__key}}:trig\"))).relative().w_full().flex().items_center().justify_between().gap_2().cursor_pointer()");
    emit_attr_methods(out, &trig_attrs, &ctx.style_ctx(), &format!("{cpad}        "), false);
    let _ = writeln!(out, "{cpad}        .child(gpui::canvas(move |__b: gpui::Bounds<gpui::Pixels>, _, _| {{ __at_meas.set([f32::from(__b.origin.x), f32::from(__b.origin.y), f32::from(__b.size.width), f32::from(__b.size.height)]); }}, |_, _, _, _| {{}}).absolute().left_0().top_0().size_full())");
    let _ = writeln!(out, "{cpad}        .child(gpui::div().flex_1().min_w_0().overflow_hidden().whitespace_nowrap().child({label_expr}))");
    let _ = writeln!(out, "{cpad}        .child(gpui::div().flex_none().child(\"▾\"))");
    let _ = writeln!(out, "{cpad}        .on_click(cx.listener(move |this, _ev, _w, cx| {{ this.select_open = if this.select_open.as_deref() == Some(__key_trig.as_str()) {{ None }} else {{ Some(__key_trig.clone()) }}; cx.notify(); }})));");
    let _ = writeln!(out, "{cpad}if __is_open {{\n{cpad}    let [__x, __y, __w, __h] = __at.get();\n{cpad}    let __at_out = __at.clone();");
    let chg_info = on_change.map(|act| emit_action_ctor_with_emitted(out, &format!("{cpad}    "), act, "__opt", Some(&Type::Scalar(ScalarType::String)), ctx));
    let lead_n = on_change.map_or(0, |act| act.args.len().min(ctx.ir.actions.iter().find(|a| a.name == act.name).map_or(0, |s| s.params.len())));
    let _ = writeln!(out, "{cpad}    let __opts: Vec<String> = {opts_expr};\n{cpad}    let __hover = {hover_expr};");
    let _ = writeln!(out, "{cpad}    let mut __rows: Vec<gpui::AnyElement> = Vec::with_capacity(__opts.len());");
    let _ = writeln!(out, "{cpad}    for (__ix, __opt) in __opts.into_iter().enumerate() {{");
    let _ = writeln!(out, "{cpad}        let (__opt_lbl, __opt_val) = (__opt.clone(), __opt);");
    for i in 0..lead_n { let _ = writeln!(out, "{cpad}        let __arg_{i} = __arg_{i}.clone();"); }
    let _ = writeln!(out, "{cpad}        __rows.push(gpui::div().id(gpui::SharedString::from(format!(\"{{__key}}:opt:{{__ix}}\"))).w_full().px_2().py_1().cursor_pointer().hover(move |s| s.bg(__hover)).child(__opt_lbl)");
    let _ = writeln!(out, "{cpad}            .on_click(cx.listener(move |this, _ev, _w, cx| {{");
    let _ = writeln!(out, "{cpad}                let __opt = __opt_val.clone();\n{cpad}                this.select_open = None;");
    if let Some(bf) = bound_spec {
        let _ = writeln!(out, "{cpad}                this.state.{} = __opt.clone();\n{cpad}                let _ = this.state.recompute_derives();", bf.name);
        if bf.stored { let _ = writeln!(out, "{cpad}                if let Some(ref p) = this.storage_path {{ let _ = super::runtime::save_stored(p, &this.state); }}"); }
    }
    if let Some((ref ctor, used)) = chg_info {
        if !used { let _ = writeln!(out, "{cpad}                let _ = &__opt;"); }
        let _ = writeln!(out, "{cpad}                this.dispatch({ctor}, cx);");
    } else {
        let _ = writeln!(out, "{cpad}                let _ = &__opt; cx.notify();");
    }
    let _ = writeln!(out, "{cpad}            }})).into_any_element());\n{cpad}    }}");
    let _ = writeln!(out, "{cpad}    let __popup = gpui::div().id(gpui::SharedString::from(format!(\"{{__key}}:menu\"))).occlude().w(gpui::px(__w.max(220.0))).max_h(gpui::px(260.0)).overflow_y_scroll().flex().flex_col().p_1().shadow_lg()");
    if menu_map.is_empty() {
        let _ = writeln!(out, "{cpad}        .bg(gpui::rgb(0x18181b)).text_color(gpui::rgb(0xe5e5e5)).border_1().border_color(gpui::rgb(0x3f3f46)).rounded_md()");
    } else {
        let mut clean_menu = menu_map.clone();
        clean_menu.remove("item_hover");
        if !clean_menu.contains_key("border") { let _ = writeln!(out, "{cpad}        .border_1()"); }
        emit_attr_methods(out, &clean_menu, &ctx.style_ctx(), &format!("{cpad}        "), false);
    }
    let _ = writeln!(out, "{cpad}        .on_mouse_down(gpui::MouseButton::Left, |_: &gpui::MouseDownEvent, _: &mut gpui::Window, cx: &mut gpui::App| {{ cx.stop_propagation(); }})");
    let _ = writeln!(out, "{cpad}        .on_mouse_down_out(cx.listener(move |this, ev: &gpui::MouseDownEvent, _w, cx| {{ let [__tx, __ty, __tw, __th] = __at_out.get(); let (__px, __py) = (f32::from(ev.position.x), f32::from(ev.position.y)); if __tw > 0.0 && __th > 0.0 && __px >= __tx && __px <= __tx + __tw && __py >= __ty && __py <= __ty + __th {{ return; }} this.select_open = None; cx.notify(); }}))");
    let _ = writeln!(out, "{cpad}        .on_key_down(cx.listener(|this, ev: &gpui::KeyDownEvent, _w, cx| {{ if ev.keystroke.key == \"escape\" {{ this.select_open = None; cx.stop_propagation(); cx.notify(); }} }}))");
    let _ = writeln!(out, "{cpad}        .children(__rows);");
    let _ = writeln!(out, "{cpad}    let __anchored = gpui::anchored().position_mode(gpui::AnchoredPositionMode::Window).position(gpui::point(gpui::px(__x), gpui::px(__y + __h))).snap_to_window_with_margin(gpui::px(8.0)).child(__popup);");
    if ctx.deferred.in_dialog > 0 {
        ctx.deferred.lifted += 1;
        let _ = writeln!(out, "{cpad}    if let Some(ref mut __lifted) = self.dialog_lifted {{ __lifted.push(__anchored.into_any_element()); }}\n{cpad}}}");
    } else if ctx.deferred.depth > 0 {
        let _ = writeln!(out, "{cpad}    __wrap = __wrap.child(__anchored);\n{cpad}}}");
    } else if has_dlg {
        let _ = writeln!(out, "{cpad}    if let Some(ref mut __lifted) = self.dialog_lifted {{ __lifted.push(__anchored.into_any_element()); }} else {{ __wrap = __wrap.child(gpui::deferred(__anchored).with_priority(4)); }}\n{cpad}}}");
    } else {
        let _ = writeln!(out, "{cpad}    __wrap = __wrap.child(gpui::deferred(__anchored).with_priority(4));\n{cpad}}}");
    }
    let _ = writeln!(out, "{cpad}__wrap\n{pad}}}");
}

fn lower_options_expr(raw: &str, ctx: &ViewEmitCtx<'_>) -> String {
    let trimmed = raw.trim();
    let parsed = ruby_prism::parse(trimmed.as_bytes());
    if let Some(stmt) = parsed.node().as_program_node().and_then(|p| p.statements().body().iter().next()) {
        if let Some(arr) = stmt.as_array_node() {
            let elems: Vec<String> = arr.elements().iter().map(|e| {
                lower_string_expr(std::str::from_utf8(e.location().as_slice()).unwrap_or("\"\""), ctx)
            }).collect();
            return format!("vec![{}]", elems.join(", "));
        }
        if let Some(call) = stmt.as_call_node() {
            if let Some(cr) = call.receiver().and_then(|r| r.as_constant_read_node()) {
                let (mod_name, fn_name) = (String::from_utf8_lossy(cr.name().as_slice()), String::from_utf8_lossy(call.name().as_slice()));
                if let Some(b) = ctx.ir.bindings.iter().find(|b| !b.connected && b.module_name == mod_name.as_ref()) {
                    if let Some(bfn) = b.fns.get(fn_name.as_ref()).filter(|f| f.effect && f.returns == Some(BindingTy::StringList)) {
                        let raw_args: Vec<ruby_prism::Node<'_>> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
                        let cargs: Vec<String> = bfn.params.iter().enumerate().map(|(i, p)| {
                            let asrc = raw_args.get(i).and_then(|n| std::str::from_utf8(n.location().as_slice()).ok()).unwrap_or("");
                            let expr = compile_expr(&ctx.expr_env(), asrc, Some(&p.ty.to_core_type()), &ctx.params);
                            match p.ty { BindingTy::String | BindingTy::StringList => format!("&({expr})"), _ => expr }
                        }).collect();
                        return format!("super::runtime::effect_list_{}_{fn_name}({})", camel_to_snake(&b.module_name), cargs.join(", "));
                    }
                }
            }
        }
    }
    compile_expr(&ctx.expr_env(), trimmed, Some(&Type::List(Box::new(Type::Scalar(ScalarType::String)))), &ctx.params)
}

pub(crate) fn emit_custom_component_invoke(
    out: &mut String, comp: &ComponentSpec, args: &[String], attrs: &BTreeMap<String, String>,
    action: Option<&ActionRef>, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let snake = sanitize_ident(&comp.snake_name());
    let prefix = if ctx.in_component { "" } else { "super::components::" };
    let _ = writeln!(out, "{pad}{{\n{cpad}let __props = {prefix}{}Props {{", comp.name);
    for (i, p) in comp.props.iter().enumerate() {
        if let Some(val_src) = attrs.get(&p.name).or_else(|| args.get(i)).or_else(|| ctx.theme_overrides.get(&p.name)) {
            let expr = compile_expr(&ctx.expr_env(), val_src, Some(&p.ty), &ctx.params);
            let _ = writeln!(out, "{cpad}    {}: {expr},", p.name);
        }
    }
    let _ = writeln!(out, "{cpad}    ..Default::default()\n{cpad}}};");
    if ctx.has_cx_listener && !ctx.in_component {
        let key_expr = emit_key_expr(ctx, &snake);
        let emit_ty = comp.emits.as_ref().map(|t| t.rust_type()).unwrap_or_else(|| "()".to_string());
        let act_info = action.map(|act| emit_action_ctor_with_emitted(out, &cpad, act, "__emitted", comp.emits.as_ref(), ctx));
        let _ = writeln!(out, "{cpad}let __key: String = {key_expr};\n{cpad}let __weak = cx.entity().downgrade();");
        let _ = writeln!(out, "{cpad}let __emit: Box<dyn Fn({emit_ty}, &mut gpui::Window, &mut gpui::App)> = Box::new(move |__emitted, _win, cx| {{");
        if let Some((ref ctor, used)) = act_info {
            if !used { let _ = writeln!(out, "{cpad}    let _ = &__emitted;"); }
            let _ = writeln!(out, "{cpad}    let _ = __weak.update(cx, |this, cx| {{ this.dispatch({ctor}, cx); }});");
        } else {
            let _ = writeln!(out, "{cpad}    let _ = (&__emitted, &__weak, cx);");
        }
        let _ = writeln!(out, "{cpad}}});\n{cpad}let __ent = self.comp_{snake}.entry(__key).or_insert_with(|| {{");
        let _ = writeln!(out, "{cpad}    cx.new(|_cx| super::components::{}::new(__props.clone(), Box::new(|_, _, _| {{}})))", comp.name);
        let _ = writeln!(out, "{cpad}}}).clone();\n{cpad}__ent.update(cx, |c, cx| c.sync(__props, __emit, cx));");
        let extra: BTreeMap<String, String> = attrs.iter()
            .filter(|(k, _)| !comp.props.iter().any(|p| p.name == **k) && !matches!(k.as_str(), "on_change" | "on_click" | "bind"))
            .map(|(k, v)| (k.clone(), v.clone())).collect();
        if extra.is_empty() {
            let _ = writeln!(out, "{cpad}__ent.into_any_element()");
        } else {
            let _ = writeln!(out, "{cpad}gpui::div()");
            emit_attr_methods(out, &extra, &ctx.style_ctx(), &format!("{cpad}    "), false);
            let _ = writeln!(out, "{cpad}    .child(__ent).into_any_element()");
        }
    } else {
        if let Some(act) = action { let _ = writeln!(out, "{cpad}let __act = {}; let _ = &__act;", emit_action_ctor(act, ctx)); }
        let _ = writeln!(out, "{cpad}{prefix}render_{snake}(__props)");
    }
    let _ = writeln!(out, "{pad}}}");
}

fn emit_text_area_node(
    out: &mut String, bind: Option<&str>, placeholder: Option<&str>, on_change: Option<&ActionRef>,
    attrs: &BTreeMap<String, String>, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let key_expr = emit_key_expr(ctx, "ta");
    let ph = placeholder.unwrap_or("");
    let rows = attrs.get("rows").and_then(|s| s.trim().parse::<usize>().ok()).unwrap_or(3).max(1);
    let read_only = attrs.get("read_only").map(String::as_str) == Some("true");
    let bound_spec = bind.and_then(|f| ctx.ir.state.fields.iter().find(|sf| sf.name == f));
    let value_expr = attrs.get("value").map(|v| lower_string_expr(v, ctx));
    let cur_expr = bound_spec.map(|bf| format!("self.state.{}.clone()", bf.name))
        .or(value_expr)
        .unwrap_or_else(|| "String::new()".to_string());
    let _ = writeln!(out, "{pad}{{\n{cpad}let __key: String = {key_expr};\n{cpad}let __cur_val: String = {cur_expr};");
    let chg_info = on_change.map(|act| emit_action_ctor_with_emitted(out, &cpad, act, "__txt", Some(&Type::Scalar(ScalarType::String)), ctx));
    let _ = writeln!(out, "{cpad}let __weak_ta = cx.entity().downgrade();\n{cpad}let __init_val = __cur_val.clone();");
    let _ = writeln!(out, "{cpad}let __area = self.text_areas.entry(__key).or_insert_with(|| cx.new(|cx| {{");
    let _ = writeln!(out, "{cpad}    let __on_chg: super::text_area::OnChange = Box::new(move |__txt: String, _win, cx| {{");
    if bound_spec.is_some() || chg_info.is_some() {
        let _ = writeln!(out, "{cpad}        let _ = __weak_ta.update(cx, |this, cx| {{");
        if let Some(bf) = bound_spec {
            let _ = writeln!(out, "{cpad}            this.state.{} = __txt.clone();\n{cpad}            let _ = this.state.recompute_derives();", bf.name);
            if bf.stored { let _ = writeln!(out, "{cpad}            if let Some(ref p) = this.storage_path {{ let _ = super::runtime::save_stored(p, &this.state); }}"); }
        }
        if let Some((ref ctor, used)) = chg_info {
            if !used { let _ = writeln!(out, "{cpad}            let _ = &__txt;"); }
            let _ = writeln!(out, "{cpad}            this.dispatch({ctor}, cx);");
        } else {
            let _ = writeln!(out, "{cpad}            let _ = &__txt; cx.notify();");
        }
        let _ = writeln!(out, "{cpad}        }});");
    } else {
        let _ = writeln!(out, "{cpad}        let _ = (&__txt, &__weak_ta, cx);");
    }
    let ro_tail = if read_only { ".read_only()" } else { "" };
    let _ = writeln!(out, "{cpad}    }});\n{cpad}    super::text_area::TextArea::new({ph:?}, __init_val, {rows}usize, __on_chg, cx){ro_tail}\n{cpad}}})).clone();");
    let _ = writeln!(out, "{cpad}__area.update(cx, |a, _| a.sync(&__cur_val));");
    let _ = writeln!(out, "{cpad}gpui::div().flex().flex_col().overflow_hidden()");
    emit_attr_methods(out, attrs, &ctx.style_ctx(), &format!("{cpad}    "), false);
    let _ = writeln!(out, "{cpad}    .child(__area)\n{pad}}}");
}

fn emit_color_picker_node(
    out: &mut String, bind: Option<&str>, on_change: Option<&ActionRef>,
    attrs: &BTreeMap<String, String>, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let key_expr = emit_key_expr(ctx, "cp");
    let bound_spec = bind.and_then(|f| ctx.ir.state.fields.iter().find(|sf| sf.name == f));
    let val_expr = attrs.get("value")
        .map(|v| compile_expr(&ctx.expr_env(), v, Some(&Type::Scalar(ScalarType::I64)), &ctx.params))
        .or_else(|| bound_spec.map(|bf| format!("{}.{}", ctx.state_var, bf.name)))
        .unwrap_or_else(|| "0x3b82f6_i64".to_string());
    let label_expr = attrs.get("label").map(|v| lower_string_expr(v, ctx));
    let live = ctx.has_cx_listener && !ctx.in_component;
    let _ = writeln!(out, "{pad}{{\n{cpad}let __cp_val: i64 = ({val_expr});\n{cpad}let __cp_hex = format!(\"#{{:06x}}\", (__cp_val as u32) & 0x00ff_ffff);");
    if !live {
        let _ = writeln!(out, "{cpad}let __cp_row = gpui::div().flex().items_center().gap_2()");
        let _ = writeln!(out, "{cpad}    .child(gpui::div().w(gpui::px(18.0)).h(gpui::px(18.0)).rounded_sm().border_1().border_color(gpui::rgb(0x52525b)).bg(gpui::rgb(__cp_val as u32)))");
        if let Some(ref le) = label_expr { let _ = writeln!(out, "{cpad}    .child({le})"); }
        let _ = writeln!(out, "{cpad}    .child(__cp_hex);\n{cpad}__cp_row\n{pad}}}");
        return;
    }
    let _ = writeln!(out, "{cpad}let __key: String = {key_expr};\n{cpad}let __key_trig = __key.clone();");
    let _ = writeln!(out, "{cpad}let __is_open = self.color_picker_open.as_deref() == Some(__key.as_str());");
    let _ = writeln!(out, "{cpad}let mut __wrap = gpui::div().flex().flex_col().gap_1()");
    emit_attr_methods(out, attrs, &ctx.style_ctx(), &format!("{cpad}    "), false);
    let _ = writeln!(out, "{cpad}    .child(gpui::div().id(gpui::SharedString::from(format!(\"{{__key}}:trig\"))).flex().items_center().gap_2().cursor_pointer()");
    let _ = writeln!(out, "{cpad}        .child(gpui::div().w(gpui::px(18.0)).h(gpui::px(18.0)).rounded_sm().border_1().border_color(gpui::rgb(0x52525b)).bg(gpui::rgb(__cp_val as u32)))");
    if let Some(ref le) = label_expr { let _ = writeln!(out, "{cpad}        .child({le})"); }
    let _ = writeln!(out, "{cpad}        .child(__cp_hex)");
    let _ = writeln!(out, "{cpad}        .on_click(cx.listener(move |this, _ev, _w, cx| {{ this.color_picker_open = if this.color_picker_open.as_deref() == Some(__key_trig.as_str()) {{ None }} else {{ Some(__key_trig.clone()) }}; cx.notify(); }})));");
    let _ = writeln!(out, "{cpad}if __is_open {{");
    let chg_info = on_change.map(|act| emit_action_ctor_with_emitted(out, &format!("{cpad}    "), act, "__sw", Some(&Type::Scalar(ScalarType::I64)), ctx));
    let lead_n = on_change.map_or(0, |act| act.args.len().min(ctx.ir.actions.iter().find(|a| a.name == act.name).map_or(0, |s| s.params.len())));
    let _ = writeln!(out, "{cpad}    const __SWATCHES: &[i64] = &[0xef4444, 0xf97316, 0xeab308, 0x22c55e, 0x06b6d4, 0x3b82f6, 0x8b5cf6, 0xec4899, 0xffffff, 0xa1a1aa, 0x27272a, 0x09090b];");
    let _ = writeln!(out, "{cpad}    let mut __cells: Vec<gpui::AnyElement> = Vec::with_capacity(__SWATCHES.len());");
    let _ = writeln!(out, "{cpad}    for (__ix, &__sw) in __SWATCHES.iter().enumerate() {{");
    for i in 0..lead_n { let _ = writeln!(out, "{cpad}        let __arg_{i} = __arg_{i}.clone();"); }
    let _ = writeln!(out, "{cpad}        __cells.push(gpui::div().id(gpui::SharedString::from(format!(\"{{__key}}:sw:{{__ix}}\" ))).w(gpui::px(20.0)).h(gpui::px(20.0)).rounded_sm().border_1().border_color(gpui::rgb(0x52525b)).bg(gpui::rgb(__sw as u32)).cursor_pointer()");
    let _ = writeln!(out, "{cpad}            .on_click(cx.listener(move |this, _ev, _w, cx| {{\n{cpad}                this.color_picker_open = None;");
    if let Some(bf) = bound_spec {
        let _ = writeln!(out, "{cpad}                this.state.{} = __sw;\n{cpad}                let _ = this.state.recompute_derives();", bf.name);
        if bf.stored { let _ = writeln!(out, "{cpad}                if let Some(ref p) = this.storage_path {{ let _ = super::runtime::save_stored(p, &this.state); }}"); }
    }
    if let Some((ref ctor, used)) = chg_info {
        if !used { let _ = writeln!(out, "{cpad}                let _ = __sw;"); }
        let _ = writeln!(out, "{cpad}                this.dispatch({ctor}, cx);");
    } else {
        let _ = writeln!(out, "{cpad}                let _ = __sw; cx.notify();");
    }
    let _ = writeln!(out, "{cpad}            }})).into_any_element());\n{cpad}    }}");
    let _ = writeln!(out, "{cpad}    __wrap = __wrap.child(gpui::div().flex().flex_wrap().gap_1().p_1().rounded_md().border_1().border_color(gpui::rgb(0x3f3f46)).bg(gpui::rgb(0x18181b)).children(__cells));\n{cpad}}}");
    let _ = writeln!(out, "{cpad}__wrap\n{pad}}}");
}

pub(crate) fn emit_on_width_child(out: &mut String, raw_width: &str, ctx: &mut ViewEmitCtx<'_>, pad: &str) {
    let Some(act) = parse_inline_action_ref(raw_width) else { return; };
    let live = ctx.has_cx_listener && !ctx.in_component;
    if !live && !ctx.has_weak_ctx { return; }
    let key_expr = emit_key_expr(ctx, "ow");
    let ip = format!("{pad}    ");
    let _ = writeln!(out, "{pad}.child({{");
    let (ctor, used) = emit_action_ctor_with_emitted(out, &ip, &act, "__fit", Some(&Type::Scalar(ScalarType::I64)), ctx);
    let lead_n = act.args.len().min(ctx.ir.actions.iter().find(|a| a.name == act.name).map_or(0, |s| s.params.len()));
    if live {
        let _ = writeln!(out, "{ip}let __wkey: String = {key_expr};");
        let _ = writeln!(out, "{ip}let __wlast = self.width_sites.entry(__wkey).or_insert_with(|| std::rc::Rc::new(std::cell::Cell::new(-1i64))).clone();");
        let _ = writeln!(out, "{ip}let __wweak = cx.entity().downgrade();");
    } else {
        let _ = writeln!(out, "{ip}let __wlast = std::rc::Rc::new(std::cell::Cell::new(-1i64));\n{ip}let __wweak = __render_ctx.weak.clone();");
    }
    let _ = writeln!(out, "{ip}gpui::canvas(|_, _, _| (), move |__b: gpui::Bounds<gpui::Pixels>, _: (), window: &mut gpui::Window, cx: &mut gpui::App| {{");
    let _ = writeln!(out, "{ip}    let __style = window.text_style();\n{ip}    let __size = __style.font_size.to_pixels(window.rem_size());");
    let _ = writeln!(out, "{ip}    let __line = window.text_system().shape_line(\"0\".repeat(100).into(), __size, &[__style.to_run(100)], None);");
    let _ = writeln!(out, "{ip}    let __one = f32::from(__line.width) / 100.0;");
    let _ = writeln!(out, "{ip}    let __fit = if __one > 0.0 {{ (f32::from(__b.size.width) / __one).floor() as i64 }} else {{ 0 }};");
    let _ = writeln!(out, "{ip}    if __wlast.replace(__fit) != __fit {{");
    let _ = writeln!(out, "{ip}        let __wd = __wweak.clone();");
    for i in 0..lead_n { let _ = writeln!(out, "{ip}        let __arg_{i} = __arg_{i}.clone();"); }
    let unused_fit = if used { "" } else { "let _ = __fit; " };
    let _ = writeln!(out, "{ip}        cx.defer(move |cx| {{ let _ = __wd.update(cx, |this, cx| {{ {unused_fit}this.dispatch({ctor}, cx); }}); }});");
    let _ = writeln!(out, "{ip}    }}\n{ip}}}).absolute().size_full()\n{pad}}})");
}

fn parse_inline_action_ref(raw: &str) -> Option<ActionRef> {
    let parsed = ruby_prism::parse(raw.trim().as_bytes());
    let node = parsed.node().as_program_node()?.statements().body().iter().next()?;
    if let Some(sym) = as_symbol_or_string(&node) {
        return Some(ActionRef { name: sym, args: Vec::new(), line: 0, byte_start: 0, byte_end: 0, file_idx: 0 });
    }
    let elems: Vec<ruby_prism::Node<'_>> = node.as_array_node()?.elements().iter().collect();
    let name = as_symbol_or_string(elems.first()?)?;
    let args = elems[1..].iter().map(|e| std::str::from_utf8(e.location().as_slice()).unwrap_or("").to_string()).collect();
    Some(ActionRef { name, args, line: 0, byte_start: 0, byte_end: 0, file_idx: 0 })
}
