use crate::emit_shader::{ClipRectSpec, ShaderRenderPlan};
use crate::ir::{
    to_pascal_case, AnimValue, AnimationSpec, EasingSpec, FontWeightSpec, SvgNode, SvgNodeKind,
    VideoIr,
};

/// Emit the root `fframes::svgr!(<svg ...>...</svg>)` tree for `impl fframes::Video`.
pub fn emit_root_svgr(ir: &VideoIr, plan: &ShaderRenderPlan, indent: usize) -> String {
    let pad = "    ".repeat(indent);
    let mut out = String::new();
    let mut shader_cursor = 0usize;
    out.push_str(&format!("{pad}fframes::svgr!(\n"));
    out.push_str(&format!(
        "{pad}    <svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} {}\" width={{Self::WIDTH}} height={{Self::HEIGHT}}>\n",
        ir.width, ir.height
    ));
    emit_clip_defs(&plan.clips, indent + 2, &mut out);
    for node in &ir.root_nodes {
        emit_node(node, plan, &mut shader_cursor, indent + 2, &mut out);
    }
    if !ir.scenes.is_empty() {
        out.push_str(&format!("{pad}        {{ctx.render_scenes(&frame)}}\n"));
    }
    out.push_str(&format!("{pad}    </svg>\n"));
    out.push_str(&format!("{pad})"));
    out
}

/// Emit an `fframes::svgr!(...)` tree for a scene's SVG nodes.
pub fn emit_scene_svgr(nodes: &[SvgNode], plan: &ShaderRenderPlan, indent: usize) -> String {
    let pad = "    ".repeat(indent);
    let mut out = String::new();
    let mut shader_cursor = 0usize;
    out.push_str(&format!("{pad}fframes::svgr!(\n"));
    if nodes.is_empty() && plan.clips.is_empty() {
        out.push_str(&format!("{pad}    <g />\n"));
    } else if nodes.len() == 1 && plan.clips.is_empty() {
        emit_node(&nodes[0], plan, &mut shader_cursor, indent + 1, &mut out);
    } else {
        out.push_str(&format!("{pad}    <g>\n"));
        emit_clip_defs(&plan.clips, indent + 2, &mut out);
        for node in nodes {
            emit_node(node, plan, &mut shader_cursor, indent + 2, &mut out);
        }
        out.push_str(&format!("{pad}    </g>\n"));
    }
    out.push_str(&format!("{pad})"));
    out
}

fn emit_clip_defs(clips: &[ClipRectSpec], indent: usize, out: &mut String) {
    if clips.is_empty() {
        return;
    }
    let pad = "    ".repeat(indent);
    out.push_str(&format!("{pad}<defs>\n"));
    for c in clips {
        out.push_str(&format!("{pad}    <clipPath id=\"{}\">\n", escape_attr(&c.id)));
        out.push_str(&format!(
            "{pad}        <rect x={{{}}} y={{{}}} width={{{}}} height={{{}}} rx={{{}}} />\n",
            fmt_f64(c.x), fmt_f64(c.y), fmt_f64(c.width), fmt_f64(c.height), fmt_f64(c.rx)
        ));
        out.push_str(&format!("{pad}    </clipPath>\n"));
    }
    out.push_str(&format!("{pad}</defs>\n"));
}

fn emit_node(
    node: &SvgNode,
    plan: &ShaderRenderPlan,
    shader_cursor: &mut usize,
    indent: usize,
    out: &mut String,
) {
    let pad = "    ".repeat(indent);
    let mut attrs: Vec<String> = Vec::new();
    match &node.kind {
        SvgNodeKind::Rect { x, y, width, height, rx, fill, stroke, stroke_width, opacity } => {
            push_num_attr(&mut attrs, "x", *x, &node.animations);
            push_num_attr(&mut attrs, "y", *y, &node.animations);
            push_num_attr(&mut attrs, "width", *width, &node.animations);
            push_num_attr(&mut attrs, "height", *height, &node.animations);
            if let Some(r) = rx { push_num_attr(&mut attrs, "rx", *r, &node.animations); }
            push_str_attr(&mut attrs, "fill", fill.as_deref(), &node.animations);
            push_str_attr(&mut attrs, "stroke", stroke.as_deref(), &node.animations);
            if let Some(sw) = stroke_width { push_num_attr(&mut attrs, "stroke-width", *sw, &node.animations); }
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            out.push_str(&format!("{pad}<rect {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::Circle { cx, cy, r, fill, stroke, stroke_width, opacity } => {
            push_num_attr(&mut attrs, "cx", *cx, &node.animations);
            push_num_attr(&mut attrs, "cy", *cy, &node.animations);
            push_num_attr(&mut attrs, "r", *r, &node.animations);
            push_str_attr(&mut attrs, "fill", fill.as_deref(), &node.animations);
            push_str_attr(&mut attrs, "stroke", stroke.as_deref(), &node.animations);
            if let Some(sw) = stroke_width { push_num_attr(&mut attrs, "stroke-width", *sw, &node.animations); }
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            out.push_str(&format!("{pad}<circle {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::Text { content, x, y, font_family, font_size, font_weight, fill, text_anchor, opacity, .. } => {
            push_num_attr(&mut attrs, "x", *x, &node.animations);
            push_num_attr(&mut attrs, "y", *y, &node.animations);
            if let Some(ff) = font_family { attrs.push(format!("font-family=\"{}\"", escape_attr(ff))); }
            if let Some(fs) = font_size { push_num_attr(&mut attrs, "font-size", *fs, &node.animations); }
            if let Some(fw) = font_weight {
                let v = match fw { FontWeightSpec::Numeric(n) => n.to_string(), FontWeightSpec::Keyword(k) => k.clone() };
                attrs.push(format!("font-weight=\"{v}\""));
            }
            push_str_attr(&mut attrs, "fill", fill.as_deref(), &node.animations);
            if let Some(ta) = text_anchor { attrs.push(format!("text-anchor=\"{}\"", escape_attr(ta))); }
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            out.push_str(&format!("{pad}<text {}>\"{}\"</text>\n", attrs.join(" "), content.escape_default()));
        }
        SvgNodeKind::Path { d, fill, stroke, stroke_width, opacity } => {
            attrs.push(format!("d=\"{}\"", escape_attr(d)));
            push_str_attr(&mut attrs, "fill", fill.as_deref(), &node.animations);
            push_str_attr(&mut attrs, "stroke", stroke.as_deref(), &node.animations);
            if let Some(sw) = stroke_width { push_num_attr(&mut attrs, "stroke-width", *sw, &node.animations); }
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            out.push_str(&format!("{pad}<path {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::Image { href, x, y, width, height, opacity } => {
            attrs.push(format!("href=\"{}\"", escape_attr(href)));
            push_num_attr(&mut attrs, "x", *x, &node.animations);
            push_num_attr(&mut attrs, "y", *y, &node.animations);
            push_num_attr(&mut attrs, "width", *width, &node.animations);
            push_num_attr(&mut attrs, "height", *height, &node.animations);
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            out.push_str(&format!("{pad}<image {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::Shader { layer, x, y, width, height, opacity, .. } => {
            let (var_prefix, clip_id) = match plan.instances.get(*shader_cursor) {
                Some(inst) => {
                    *shader_cursor += 1;
                    (inst.var_prefix.as_str(), inst.clip_id.as_deref())
                }
                None => (layer.as_str(), None),
            };
            attrs.push(format!("href={{{var_prefix}_layer.href()}}"));
            push_num_attr(&mut attrs, "x", *x, &node.animations);
            push_num_attr(&mut attrs, "y", *y, &node.animations);
            push_num_attr(&mut attrs, "width", *width, &node.animations);
            push_num_attr(&mut attrs, "height", *height, &node.animations);
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, None, &node.animations);
            if let Some(cid) = clip_id {
                out.push_str(&format!("{pad}<g clip-path=\"url(#{})\">\n", escape_attr(cid)));
                out.push_str(&format!("{pad}    <image {} />\n", attrs.join(" ")));
                out.push_str(&format!("{pad}</g>\n"));
            } else {
                out.push_str(&format!("{pad}<image {} />\n", attrs.join(" ")));
            }
        }
        SvgNodeKind::Lottie { file, start, x, y, width, height, looping } => {
            attrs.push(format!("file=\"{}\"", escape_attr(file)));
            attrs.push(format!("start={{{}}}", fmt_f64(*start)));
            attrs.push(format!("x={{{}}}", fmt_f64(*x)));
            attrs.push(format!("y={{{}}}", fmt_f64(*y)));
            attrs.push(format!("width={{{}}}", fmt_f64(*width)));
            if let Some(h) = height { attrs.push(format!("height={{{}}}", fmt_f64(*h))); }
            attrs.push(format!("looping={{{looping}}}"));
            out.push_str(&format!("{pad}<Lottie {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::CaptionTrack { x, y, font_family, font_size, fill, text_anchor } => {
            attrs.push(format!("x={{{}}}", fmt_f64(*x)));
            attrs.push(format!("y={{{}}}", fmt_f64(*y)));
            if let Some(ff) = font_family { attrs.push(format!("font-family=\"{}\"", escape_attr(ff))); }
            if let Some(fs) = font_size { attrs.push(format!("font-size={{{}}}", fmt_f64(*fs))); }
            if let Some(fl) = fill { attrs.push(format!("fill=\"{}\"", escape_attr(fl))); }
            if let Some(ta) = text_anchor { attrs.push(format!("text-anchor=\"{}\"", escape_attr(ta))); }
            out.push_str(&format!("{pad}<Captions {} />\n", attrs.join(" ")));
        }
        SvgNodeKind::Group { id, opacity, transform, children } => {
            if let Some(i) = id { attrs.push(format!("id=\"{}\"", escape_attr(i))); }
            push_opt_num_attr(&mut attrs, "opacity", *opacity, &node.animations);
            push_transform_attr(&mut attrs, transform.as_deref(), &node.animations);
            let open = if attrs.is_empty() { "<g>".to_string() } else { format!("<g {}>", attrs.join(" ")) };
            out.push_str(&format!("{pad}{open}\n"));
            for ch in children {
                emit_node(ch, plan, shader_cursor, indent + 1, out);
            }
            out.push_str(&format!("{pad}</g>\n"));
        }
    }
}

fn find_anim<'a>(anims: &'a [AnimationSpec], prop: &str) -> Option<&'a AnimationSpec> {
    anims.iter().find(|a| a.prop == prop || a.prop.replace('_', "-") == prop)
}

fn push_num_attr(attrs: &mut Vec<String>, name: &str, val: f64, anims: &[AnimationSpec]) {
    if let Some(a) = find_anim(anims, name) {
        attrs.push(format!("{name}={{{}}}", emit_anim_expr(a)));
    } else {
        attrs.push(format!("{name}={{{}}}", fmt_f64(val)));
    }
}

fn push_opt_num_attr(attrs: &mut Vec<String>, name: &str, val: Option<f64>, anims: &[AnimationSpec]) {
    if let Some(a) = find_anim(anims, name) {
        attrs.push(format!("{name}={{{}}}", emit_anim_expr(a)));
    } else if let Some(v) = val {
        attrs.push(format!("{name}={{{}}}", fmt_f64(v)));
    }
}

fn push_str_attr(attrs: &mut Vec<String>, name: &str, val: Option<&str>, anims: &[AnimationSpec]) {
    if let Some(a) = find_anim(anims, name) {
        attrs.push(format!("{name}={{{}}}", emit_anim_expr(a)));
    } else if let Some(v) = val {
        attrs.push(format!("{name}=\"{}\"", escape_attr(v)));
    }
}

fn push_transform_attr(attrs: &mut Vec<String>, static_tf: Option<&str>, anims: &[AnimationSpec]) {
    if let Some(a) = find_anim(anims, "transform") {
        attrs.push(format!("transform={{{}}}", emit_transform_anim(a)));
    } else if let Some(tf) = static_tf {
        attrs.push(format!("transform=\"{}\"", escape_attr(tf)));
    }
}

fn emit_anim_expr(anim: &AnimationSpec) -> String {
    match (&anim.from, &anim.to) {
        (AnimValue::Number(a), AnimValue::Number(b)) => {
            format!("frame.animate(&{})", emit_scalar_timeline_lit(anim.at, anim.to_time, *a, *b, &anim.easing))
        }
        (AnimValue::Color(a), AnimValue::Color(b)) => {
            format!("frame.animate(&{})", emit_color_timeline_lit(anim.at, anim.to_time, a, b, &anim.easing))
        }
        _ => "0.0_f32".to_string(),
    }
}

fn emit_transform_anim(anim: &AnimationSpec) -> String {
    let range = fmt_timeline_range(anim.at, anim.to_time);
    let easing = emit_easing(&anim.easing);
    match (&anim.from, &anim.to) {
        (AnimValue::Vec2(a), AnimValue::Vec2(b)) => format!(
            "frame.animate(&fframes::timeline!({range}, animate fframes::Transform::translate({}, {}) => fframes::Transform::translate({}, {}), {easing},))",
            fmt_coord(a[0]), fmt_coord(a[1]), fmt_coord(b[0]), fmt_coord(b[1])
        ),
        (AnimValue::Number(a), AnimValue::Number(b)) => format!(
            "frame.animate(&fframes::timeline!({range}, animate fframes::Transform::translate({}, 0) => fframes::Transform::translate({}, 0), {easing},))",
            fmt_coord(*a), fmt_coord(*b)
        ),
        _ => "fframes::Transform::translate(0, 0)".to_string(),
    }
}

/// Format an `fframes::timeline!(...)` expression interpolating an `f32` scalar.
pub fn emit_scalar_timeline_lit(
    at: f64,
    to_time: Option<f64>,
    from: f64,
    to: f64,
    easing: &EasingSpec,
) -> String {
    let range = fmt_timeline_range(at, to_time);
    format!(
        "fframes::timeline!({range}, animate {} => {}, {},)",
        fmt_f32(from),
        fmt_f32(to),
        emit_easing(easing)
    )
}

/// Format an `fframes::timeline!(...)` expression interpolating `fframes::Color`.
pub fn emit_color_timeline_lit(
    at: f64,
    to_time: Option<f64>,
    from: &str,
    to: &str,
    easing: &EasingSpec,
) -> String {
    let range = fmt_timeline_range(at, to_time);
    format!(
        "fframes::timeline!({range}, animate fframes::Color::hex(\"{}\") => fframes::Color::hex(\"{}\"), {},)",
        escape_attr(from),
        escape_attr(to),
        emit_easing(easing)
    )
}

fn fmt_timeline_range(at: f64, to_time: Option<f64>) -> String {
    match to_time {
        Some(end) => format!("at {} => {}", fmt_f64(at), fmt_f64(end)),
        None => format!("at {}", fmt_f64(at)),
    }
}

/// Format an `fframes::animation::Easing` expression.
pub fn emit_easing(easing: &EasingSpec) -> String {
    match easing {
        EasingSpec::Linear => "fframes::animation::Easing::Linear".to_string(),
        EasingSpec::Named(name) => format!("fframes::animation::Easing::{}", to_pascal_case(name)),
        EasingSpec::Spring { mass, stiffness, damping } => format!(
            "fframes::animation::Easing::Spring {{ mass: {}, stiffness: {}, damping: {} }}",
            fmt_f64(*mass), fmt_f64(*stiffness), fmt_f64(*damping)
        ),
        EasingSpec::CubicBezier([x1, y1, x2, y2]) => format!(
            "fframes::animation::Easing::CubicBezier({}, {}, {}, {})",
            fmt_f64(*x1), fmt_f64(*y1), fmt_f64(*x2), fmt_f64(*y2)
        ),
    }
}

pub fn fmt_f64(v: f64) -> String {
    if v == 0.0 { return "0.0".to_string(); }
    let s = v.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') { s } else { format!("{s}.0") }
}

pub fn fmt_f32(v: f64) -> String {
    format!("{}_f32", fmt_f64(v))
}

fn fmt_coord(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v >= (i32::MIN as f64) && v <= (i32::MAX as f64) {
        format!("{}", v as i32)
    } else {
        fmt_f32(v)
    }
}

pub fn escape_attr(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
