use crate::emit::styles::{
    emit_attr_methods_skip, lower_color_expr, lower_color_with_alpha, lower_f32_expr,
    lower_font_expr, lower_opacity_expr, parse_hex_literal, parse_with_overrides,
};
use crate::emit::views::ViewEmitCtx;
use crate::emit::views_controls::{emit_click_handler, emit_click_preamble, emit_elem_id, emit_key_expr};
use crate::ir::{ActionRef, UiIr, ViewNode};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const TWEEN_RUNTIME_RS: &str = r#"/// Smooth time-based numeric interpolator for GPUI 0.2.2 `transition:` animations.
pub struct Tween {
    from: Vec<f32>,
    to: Vec<f32>,
    start: std::time::Instant,
    ms: u64,
    ease: fn(f32) -> f32,
    gen: u64,
}

impl Tween {
    pub fn new(ms: u64, ease: fn(f32) -> f32) -> Self {
        Self {
            from: Vec::new(),
            to: Vec::new(),
            start: std::time::Instant::now(),
            ms: ms.max(1),
            ease,
            gen: 0,
        }
    }

    pub fn linear(t: f32) -> f32 { t }
    pub fn ease_in(t: f32) -> f32 { t * t }
    pub fn ease_out(t: f32) -> f32 { 1.0 - (1.0 - t).powi(3) }
    pub fn ease_in_out(t: f32) -> f32 {
        if t < 0.5 { 2.0 * t * t } else { let x = -2.0 * t + 2.0; 1.0 - x * x / 2.0 }
    }

    pub fn shown_at(&self, now: std::time::Instant) -> Vec<f32> {
        let t = (now.saturating_duration_since(self.start).as_secs_f32() * 1000.0 / self.ms as f32).clamp(0.0, 1.0);
        let e = (self.ease)(t);
        self.from.iter().zip(&self.to).map(|(a, b)| a + (b - a) * e).collect()
    }

    pub fn retarget_at(&mut self, target: &[f32], now: std::time::Instant) -> (u64, Vec<f32>, Vec<f32>) {
        if self.to.is_empty() {
            self.from = target.to_vec();
            self.to = target.to_vec();
            self.start = now;
        } else if self.to.as_slice() != target {
            self.from = self.shown_at(now);
            self.to = target.to_vec();
            self.start = now;
            self.gen += 1;
        }
        (self.gen, self.from.clone(), self.to.clone())
    }

    pub fn retarget(&mut self, target: &[f32]) -> (u64, Vec<f32>, Vec<f32>) {
        self.retarget_at(target, std::time::Instant::now())
    }

    pub fn animation(&self) -> gpui::Animation {
        gpui::Animation::new(std::time::Duration::from_millis(self.ms)).with_easing(self.ease)
    }
}
"#;

/// Emit `pub struct Tween` and easing curves into `src/runtime.rs`.
pub(crate) fn emit_tween_runtime(out: &mut String) {
    out.push_str(TWEEN_RUNTIME_RS);
    out.push('\n');
}

pub(crate) fn ir_uses_transition(ir: &UiIr) -> bool {
    views_use_transition(ir) || ir.components.iter().any(|c| nodes_use_transition(&c.nodes))
}

pub(crate) fn views_use_transition(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| nodes_use_transition(&v.nodes))
}

pub(crate) fn nodes_use_transition(nodes: &[ViewNode]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Container { attrs, children, .. } => attrs.contains_key("transition") || nodes_use_transition(children),
        ViewNode::Text { attrs, .. } | ViewNode::Button { attrs, .. } | ViewNode::Input { attrs, .. } | ViewNode::Paint { attrs, .. } => {
            attrs.contains_key("transition")
        }
        ViewNode::List { attrs, children, .. } | ViewNode::ComponentCall { attrs, children, .. } => {
            attrs.contains_key("transition") || nodes_use_transition(children)
        }
        ViewNode::If { then_nodes, else_nodes, .. } => nodes_use_transition(then_nodes) || nodes_use_transition(else_nodes),
    })
}

#[allow(dead_code)]
pub(crate) fn ir_uses_hover_text(ir: &UiIr) -> bool {
    views_use_hover_text(ir) || ir.components.iter().any(|c| nodes_use_hover_text(&c.nodes))
}

pub(crate) fn views_use_hover_text(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| nodes_use_hover_text(&v.nodes))
}

pub(crate) fn nodes_use_hover_text(nodes: &[ViewNode]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Container { attrs, children, .. } => attrs_have_hover_text(attrs) || nodes_use_hover_text(children),
        ViewNode::Text { attrs, .. } | ViewNode::Button { attrs, .. } => attrs_have_hover_text(attrs),
        ViewNode::List { children, .. } | ViewNode::ComponentCall { children, .. } => nodes_use_hover_text(children),
        ViewNode::If { then_nodes, else_nodes, .. } => nodes_use_hover_text(then_nodes) || nodes_use_hover_text(else_nodes),
        _ => false,
    })
}

fn attrs_have_hover_text(attrs: &BTreeMap<String, String>) -> bool {
    attrs.get("hover").is_some_and(|raw| {
        let m = parse_with_overrides(raw);
        ["color", "text_size", "weight", "font"].iter().any(|k| m.contains_key(*k))
    })
}

pub(crate) fn has_pulse_or_appear(attrs: &BTreeMap<String, String>) -> (bool, bool) {
    (
        attrs.get("pulse").is_some_and(|v| v.trim() == "true"),
        attrs.get("appear").is_some_and(|v| v.trim() == "true"),
    )
}

pub(crate) fn node_has_animation_wrapper(node: &ViewNode) -> bool {
    let attrs = match node {
        ViewNode::Container { attrs, .. } | ViewNode::Text { attrs, .. } | ViewNode::Button { attrs, .. } => attrs,
        _ => return false,
    };
    let (pulse, appear) = has_pulse_or_appear(attrs);
    attrs.contains_key("transition") || pulse || appear
}

pub(crate) struct TransitionPlan {
    ms: u64,
    ease: &'static str,
    pub(crate) skip_keys: Vec<&'static str>,
    color_bindings: Vec<(String, String)>,
    target_elems: Vec<String>,
    setters: String,
}

pub(crate) struct HoverTextPlan {
    methods: String,
}

/// Combined animation + hover-text plan attached to a single `Container`, `Text`, or `Button`.
pub(crate) struct ElementFx {
    pub(crate) tr: Option<TransitionPlan>,
    pub(crate) hov: Option<HoverTextPlan>,
    pub(crate) pulse: bool,
    pub(crate) appear: bool,
}

impl ElementFx {
    pub(crate) fn plan(attrs: &BTreeMap<String, String>, ctx: &ViewEmitCtx<'_>) -> Self {
        let (pulse, appear) = has_pulse_or_appear(attrs);
        Self {
            tr: plan_transition(attrs, ctx),
            hov: plan_hover_text(attrs, ctx),
            pulse,
            appear,
        }
    }

    pub(crate) fn needs_block(&self) -> bool {
        self.tr.is_some() || self.hov.is_some() || self.multi_anim()
    }

    pub(crate) fn skip_keys(&self) -> &[&'static str] {
        self.tr.as_ref().map_or(&[], |p| p.skip_keys.as_slice())
    }

    fn multi_anim(&self) -> bool {
        usize::from(self.tr.is_some()) + usize::from(self.pulse) + usize::from(self.appear) > 1
    }

    pub(crate) fn emit_preamble(&self, out: &mut String, ctx: &mut ViewEmitCtx<'_>, pad: &str) {
        if let Some(ref tp) = self.tr {
            emit_transition_preamble(out, tp, ctx, pad);
        }
        if self.hov.is_some() {
            emit_hover_preamble(out, ctx, pad);
        }
        if self.multi_anim() {
            let _ = writeln!(out, "{pad}let __anim_el =");
        }
    }

    pub(crate) fn emit_hover_methods(&self, out: &mut String, ctx: &ViewEmitCtx<'_>, pad: &str) {
        if let Some(ref hp) = self.hov {
            emit_hover_methods(out, hp, ctx, pad);
        }
    }

    pub(crate) fn emit_hitbox_reconcile(&self, out: &mut String, ctx: &ViewEmitCtx<'_>, pad: &str) {
        if self.hov.is_some() {
            emit_hover_hitbox_reconcile(out, ctx, pad);
        }
    }

    pub(crate) fn emit_wrappers(&self, out: &mut String, ctx: &mut ViewEmitCtx<'_>, bpad: &str, ip: &str) {
        let mut wrapped = false;
        if let Some(ref tp) = self.tr {
            emit_transition_wrapper(out, tp, ip);
            wrapped = true;
        }
        if self.pulse {
            if wrapped {
                let _ = writeln!(out, "{bpad};");
                let _ = writeln!(out, "{bpad}let __anim_el = gpui::div().child(__anim_el)");
            }
            let key = emit_key_expr(ctx, "pulse");
            let _ = writeln!(
                out,
                "{ip}.with_animation(gpui::ElementId::Name(format!(\"{{}}:pulse\", {key}).into()), gpui::Animation::new(std::time::Duration::from_millis(1400)).repeat(), |__el, __t| __el.opacity(0.4_f32 + 0.6_f32 * (1.0_f32 - (__t * 2.0_f32 - 1.0_f32).abs())))"
            );
            wrapped = true;
        }
        if self.appear {
            if wrapped {
                let _ = writeln!(out, "{bpad};");
                let _ = writeln!(out, "{bpad}let __anim_el = gpui::div().child(__anim_el)");
            }
            let key = emit_key_expr(ctx, "appear");
            let _ = writeln!(
                out,
                "{ip}.with_animation(gpui::ElementId::Name(format!(\"{{}}:appear\", {key}).into()), gpui::Animation::new(std::time::Duration::from_millis(300)), |__el, __t| {{ let __e = 1.0_f32 - (1.0_f32 - __t).powi(3); __el.opacity(__e).relative().top(gpui::px((1.0_f32 - __e) * 8.0_f32)) }})"
            );
        }
        if self.multi_anim() {
            let _ = writeln!(out, "{bpad};\n{bpad}__anim_el");
        }
    }
}

fn static_px_key(k: &str) -> Option<&'static str> {
    match k {
        "w" => Some("w"), "h" => Some("h"), "size" => Some("size"),
        "min_w" => Some("min_w"), "max_w" => Some("max_w"), "min_h" => Some("min_h"), "max_h" => Some("max_h"),
        "left" => Some("left"), "top" => Some("top"), "right" => Some("right"), "bottom" => Some("bottom"),
        "p" => Some("p"), "px" => Some("px"), "py" => Some("py"), "pt" => Some("pt"), "pb" => Some("pb"), "pl" => Some("pl"), "pr" => Some("pr"),
        "m" => Some("m"), "mx" => Some("mx"), "my" => Some("my"), "mt" => Some("mt"), "mb" => Some("mb"), "ml" => Some("ml"), "mr" => Some("mr"),
        "gap" => Some("gap"), "rounded" => Some("rounded"), "text_size" => Some("text_size"),
        _ => None,
    }
}

pub(crate) fn plan_transition(attrs: &BTreeMap<String, String>, ctx: &ViewEmitCtx<'_>) -> Option<TransitionPlan> {
    if !ctx.has_tweens {
        return None;
    }
    let raw_tr = attrs.get("transition")?.trim();
    let (ms, ease) = if let Ok(n) = raw_tr.parse::<i64>() {
        (n.max(1) as u64, "ease_out")
    } else {
        let map = parse_with_overrides(raw_tr);
        let ms = map.get("ms").and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(300).max(1) as u64;
        let ease = match map.get("ease").map(|s| s.trim().trim_start_matches(':').trim_matches('"')) {
            Some("linear") => "linear",
            Some("ease_in") => "ease_in",
            Some("ease_in_out") => "ease_in_out",
            _ => "ease_out",
        };
        (ms, ease)
    };
    let sctx = ctx.style_ctx();
    let (mut skip_keys, mut color_bindings, mut target_elems, mut setters) = (Vec::new(), Vec::new(), Vec::new(), String::new());
    for (k, raw) in attrs {
        let t = raw.trim();
        if let Some(sk) = static_px_key(k.as_str()) {
            if t.parse::<f64>().is_ok() { continue; }
            let stripped = t.trim_start_matches(':').trim_matches('"');
            if matches!(sk, "w" | "h" | "size") && stripped == "full" { continue; }
            if sk == "rounded" && matches!(stripped, "sm" | "md" | "lg" | "full") { continue; }
            if sk == "text_size" && matches!(stripped, "xs" | "sm" | "base" | "lg" | "xl" | "xxl" | "2xl") { continue; }
            let idx = target_elems.len();
            target_elems.push(lower_f32_expr(raw, &sctx));
            let _ = write!(setters, ".{sk}(gpui::px(__v({idx})))");
            skip_keys.push(sk);
            continue;
        }
        match k.as_str() {
            "bg" | "color" | "border_color" => {
                let alpha_raw = match k.as_str() {
                    "bg" => attrs.get("bg_alpha").map(String::as_str),
                    "border_color" => attrs.get("border_alpha").map(String::as_str),
                    _ => None,
                };
                if parse_hex_literal(raw).is_some() && alpha_raw.is_none_or(|a| a.trim().parse::<f64>().is_ok()) {
                    continue;
                }
                let var = format!("__tc_{k}");
                let rhs = if k == "color" { lower_color_expr(raw, &sctx) } else { lower_color_with_alpha(raw, alpha_raw, &sctx) };
                color_bindings.push((var.clone(), rhs));
                let idx = target_elems.len();
                target_elems.extend([format!("{var}.r"), format!("{var}.g"), format!("{var}.b"), format!("{var}.a")]);
                let (sk, method) = match k.as_str() {
                    "bg" => ("bg", "bg"),
                    "color" => ("color", "text_color"),
                    _ => ("border_color", "border_color"),
                };
                let _ = write!(setters, ".{method}(gpui::Rgba {{ r: __v({idx}), g: __v({}), b: __v({}), a: __v({}) }})", idx + 1, idx + 2, idx + 3);
                skip_keys.push(sk);
            }
            "opacity" => {
                if t.parse::<f64>().is_ok() { continue; }
                let idx = target_elems.len();
                target_elems.push(lower_opacity_expr(raw, &sctx));
                let _ = write!(setters, ".opacity(__v({idx}).clamp(0.0_f32, 1.0_f32))");
                skip_keys.push("opacity");
            }
            _ => {}
        }
    }
    if skip_keys.is_empty() { None } else { Some(TransitionPlan { ms, ease, skip_keys, color_bindings, target_elems, setters }) }
}

fn emit_transition_preamble(out: &mut String, plan: &TransitionPlan, ctx: &mut ViewEmitCtx<'_>, pad: &str) {
    let key_expr = emit_key_expr(ctx, "tr");
    let tweens = ctx.tweens_expr();
    let _ = writeln!(out, "{pad}let __tr_key: String = {key_expr};");
    for (var, rhs) in &plan.color_bindings {
        let _ = writeln!(out, "{pad}let {var}: gpui::Rgba = {rhs};");
    }
    let _ = writeln!(out, "{pad}let (__tr_gen, __tr_from, __tr_to, __tr_anim) = {{");
    let _ = writeln!(out, "{pad}    let mut __tm = ({tweens}).borrow_mut();");
    let _ = writeln!(
        out,
        "{pad}    let __tw = __tm.entry(__tr_key.clone()).or_insert_with(|| super::runtime::Tween::new({}u64, super::runtime::Tween::{}));",
        plan.ms, plan.ease
    );
    let _ = writeln!(out, "{pad}    let (__g, __f, __t) = __tw.retarget(&[{}]);", plan.target_elems.join(", "));
    let _ = writeln!(out, "{pad}    (__g, __f, __t, __tw.animation())\n{pad}}};");
}

fn emit_transition_wrapper(out: &mut String, plan: &TransitionPlan, pad: &str) {
    let _ = writeln!(
        out,
        "{pad}.with_animation(gpui::ElementId::Name(format!(\"{{__tr_key}}:{{__tr_gen}}\").into()), __tr_anim, move |__el, __t| {{"
    );
    let _ = writeln!(out, "{pad}    let __v = |__i: usize| __tr_from[__i] + (__tr_to[__i] - __tr_from[__i]) * __t;");
    let _ = writeln!(out, "{pad}    __el{}", plan.setters);
    let _ = writeln!(out, "{pad}}})");
}

pub(crate) fn plan_hover_text(attrs: &BTreeMap<String, String>, ctx: &ViewEmitCtx<'_>) -> Option<HoverTextPlan> {
    if !ctx.has_hovered || !(ctx.has_cx_listener || ctx.has_weak_ctx) {
        return None;
    }
    let map = parse_with_overrides(attrs.get("hover")?);
    let sctx = ctx.style_ctx();
    let mut methods = String::new();
    for (k, v) in &map {
        match k.as_str() {
            "color" => { let _ = write!(methods, ".text_color({})", lower_color_expr(v, &sctx)); }
            "text_size" => match v.trim().trim_start_matches(':').trim_matches('"') {
                "xs" => methods.push_str(".text_xs()"),
                "sm" => methods.push_str(".text_sm()"),
                "base" => methods.push_str(".text_base()"),
                "lg" => methods.push_str(".text_lg()"),
                "xl" => methods.push_str(".text_xl()"),
                "xxl" | "2xl" => methods.push_str(".text_2xl()"),
                _ => { let _ = write!(methods, ".text_size(gpui::px({}))", lower_f32_expr(v, &sctx)); }
            },
            "weight" => match v.trim().trim_start_matches(':').trim_matches('"') {
                "normal" => methods.push_str(".font_weight(gpui::FontWeight::NORMAL)"),
                "medium" => methods.push_str(".font_weight(gpui::FontWeight::MEDIUM)"),
                "semibold" => methods.push_str(".font_weight(gpui::FontWeight::SEMIBOLD)"),
                "bold" => methods.push_str(".font_weight(gpui::FontWeight::BOLD)"),
                _ => {}
            },
            "font" => { let _ = write!(methods, ".font_family({})", lower_font_expr(v, &sctx, 0)); }
            _ => {}
        }
    }
    if methods.is_empty() { None } else { Some(HoverTextPlan { methods }) }
}

fn emit_hover_preamble(out: &mut String, ctx: &mut ViewEmitCtx<'_>, pad: &str) {
    let key_expr = emit_key_expr(ctx, "hov");
    let hov_set = ctx.hovered_expr();
    let _ = writeln!(out, "{pad}let __hov_key: String = {key_expr};");
    let _ = writeln!(out, "{pad}let __is_hov: bool = ({hov_set}).contains(&__hov_key);");
    let _ = writeln!(out, "{pad}let __hov_key_ev = __hov_key.clone();");
    if !ctx.has_cx_listener && ctx.has_weak_ctx {
        let _ = writeln!(out, "{pad}let __hov_weak = __render_ctx.weak.clone();");
    }
}

fn emit_hover_methods(out: &mut String, plan: &HoverTextPlan, ctx: &ViewEmitCtx<'_>, pad: &str) {
    if ctx.has_cx_listener {
        let _ = writeln!(
            out,
            "{pad}.on_hover(cx.listener(move |this, __h: &bool, _w, cx| {{ let __chg = if *__h {{ this.hovered.insert(__hov_key_ev.clone()) }} else {{ this.hovered.remove(&__hov_key_ev) }}; if __chg {{ cx.notify(); }} }}))"
        );
    } else if ctx.has_weak_ctx {
        let _ = writeln!(
            out,
            "{pad}.on_hover(move |__h: &bool, _w, cx| {{ let __hv = *__h; let __k = __hov_key_ev.clone(); let _ = __hov_weak.update(cx, |this, cx| {{ let __chg = if __hv {{ this.hovered.insert(__k) }} else {{ this.hovered.remove(&__k) }}; if __chg {{ cx.notify(); }} }}); }})"
        );
    }
    let _ = writeln!(out, "{pad}.when(__is_hov, |__s| __s{})", plan.methods);
}

fn emit_hover_hitbox_reconcile(out: &mut String, ctx: &ViewEmitCtx<'_>, pad: &str) {
    let weak_init = if ctx.has_cx_listener { "cx.entity().downgrade()" } else { "__render_ctx.weak.clone()" };
    let _ = writeln!(
        out,
        "{pad}.child({{ let __hb_weak = {weak_init}; let __hb_key = __hov_key.clone(); gpui::canvas(|__b, window, _cx| window.insert_hitbox(__b, gpui::HitboxBehavior::Normal), move |_b, __hb, window, cx| {{ let __inside = __hb.is_hovered(window); if __inside != __is_hov {{ cx.defer(move |cx| {{ let _ = __hb_weak.update(cx, |this, cx| {{ let __chg = if __inside {{ this.hovered.insert(__hb_key) }} else {{ this.hovered.remove(&__hb_key) }}; if __chg {{ cx.notify(); }} }}); }}); }} }}).absolute().size_full() }})"
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_leaf_node(
    out: &mut String, attrs: &BTreeMap<String, String>, child_expr: &str, act: Option<&ActionRef>,
    always_id: bool, prefix: &str, ctx: &mut ViewEmitCtx<'_>, depth: usize,
) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let fx = ElementFx::plan(attrs, ctx);
    let blk = act.is_some() || fx.needs_block();
    let (bpad, ip) = (if blk { cpad.as_str() } else { pad.as_str() }, format!("{}    ", if blk { &cpad } else { &pad }));
    if blk { let _ = writeln!(out, "{pad}{{"); if let Some(a) = act { emit_click_preamble(out, a, ctx, &cpad); } fx.emit_preamble(out, ctx, &cpad); }
    if always_id || act.is_some() { let eid = emit_elem_id(ctx, prefix); let _ = writeln!(out, "{bpad}gpui::div().id({eid}).cursor_pointer()"); }
    else if fx.hov.is_some() { let _ = writeln!(out, "{bpad}gpui::div().id(gpui::SharedString::from(__hov_key.clone()))"); }
    else { let _ = writeln!(out, "{bpad}gpui::div()"); }
    emit_attr_methods_skip(out, attrs, &ctx.style_ctx(), &ip, false, fx.skip_keys());
    fx.emit_hover_methods(out, ctx, &ip);
    if act.is_some() { emit_click_handler(out, ctx, &ip); }
    let _ = writeln!(out, "{ip}.child({child_expr})");
    fx.emit_wrappers(out, ctx, bpad, &ip);
    if blk { let _ = writeln!(out, "{pad}}}"); }
}
