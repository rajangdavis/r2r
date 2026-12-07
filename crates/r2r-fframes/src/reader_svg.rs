use crate::ir::{
    AnimValue, AnimationSpec, EasingSpec, FontWeightSpec, SvgNode, SvgNodeKind, UniformAnimateSpec,
};
use crate::reader::{
    as_f64_vec, as_num, bad_loc, bad_suggest, collect_block_call_nodes, parse_shader_uniform, Ctx,
};
use r2r_core::diagnostic::{CompileError, Span};
use r2r_core::prism_util::{self, DslCall};

pub const SVG_NODE_NAMES: &[&str] = &[
    "rect",
    "circle",
    "text",
    "path",
    "image",
    "shader",
    "lottie",
    "caption_track",
    "group",
];

pub fn is_svg_node(name: &str) -> bool {
    SVG_NODE_NAMES.contains(&name)
}

pub fn parse_svg_node(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<SvgNode, CompileError> {
    let span = ctx.span(&call.loc);
    let mut animations = Vec::new();
    let kind = match call.name.as_str() {
        "rect" => {
            parse_node_animations(ctx, call, &mut animations)?;
            SvgNodeKind::Rect {
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                width: kw_num_req(ctx, call, "width", "rect")?,
                height: kw_num_req(ctx, call, "height", "rect")?,
                rx: kw_num_opt(ctx, call, "rx")?,
                fill: kw_str_opt(ctx, call, "fill")?,
                stroke: kw_str_opt(ctx, call, "stroke")?,
                stroke_width: kw_num_opt(ctx, call, "stroke_width")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
            }
        }
        "circle" => {
            parse_node_animations(ctx, call, &mut animations)?;
            SvgNodeKind::Circle {
                cx: kw_num_or(ctx, call, "cx", 0.0)?,
                cy: kw_num_or(ctx, call, "cy", 0.0)?,
                r: kw_num_req(ctx, call, "r", "circle")?,
                fill: kw_str_opt(ctx, call, "fill")?,
                stroke: kw_str_opt(ctx, call, "stroke")?,
                stroke_width: kw_num_opt(ctx, call, "stroke_width")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
            }
        }
        "text" => {
            parse_node_animations(ctx, call, &mut animations)?;
            let content = call
                .pos
                .first()
                .and_then(prism_util::as_string)
                .ok_or_else(|| bad_loc(ctx, &call.loc, "E-SYNTAX", "`text` requires a string literal"))?;
            let (font_weight, font_weight_span) = parse_font_weight(ctx, call)?;
            SvgNodeKind::Text {
                content,
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                font_family: kw_str_opt(ctx, call, "font_family")?,
                font_size: kw_num_opt(ctx, call, "font_size")?,
                font_weight,
                font_weight_span,
                fill: kw_str_opt(ctx, call, "fill")?,
                text_anchor: kw_str_opt(ctx, call, "text_anchor")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
            }
        }
        "path" => {
            parse_node_animations(ctx, call, &mut animations)?;
            let d = kw_str_opt(ctx, call, "d")?.ok_or_else(|| {
                bad_loc(ctx, &call.loc, "E-SYNTAX", "`path` requires `d: \"...\"`")
            })?;
            SvgNodeKind::Path {
                d,
                fill: kw_str_opt(ctx, call, "fill")?,
                stroke: kw_str_opt(ctx, call, "stroke")?,
                stroke_width: kw_num_opt(ctx, call, "stroke_width")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
            }
        }
        "image" => {
            parse_node_animations(ctx, call, &mut animations)?;
            let href = kw_str_opt(ctx, call, "href")?.ok_or_else(|| {
                bad_loc(ctx, &call.loc, "E-SYNTAX", "`image` requires `href: \"...\"`")
            })?;
            SvgNodeKind::Image {
                href,
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                width: kw_num_req(ctx, call, "width", "image")?,
                height: kw_num_req(ctx, call, "height", "image")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
            }
        }
        "shader" => {
            let mut uniforms = Vec::new();
            if let Some(ref block) = call.block {
                for raw in collect_block_call_nodes(block, ctx, "shader")? {
                    let child = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
                    if child.name == "animate" {
                        animations.push(parse_animate_call(ctx, &child)?);
                    } else if child.name == "uniform" {
                        uniforms.push(parse_shader_uniform(ctx, &child)?);
                    } else {
                        return Err(bad_suggest(
                            ctx,
                            &child.loc,
                            "E-DECL",
                            format!("only `animate` and `uniform` are allowed inside `shader` block, found `{}`", child.name),
                            &child.name,
                            ["animate", "uniform"],
                        ));
                    }
                }
            }
            let layer = call
                .pos
                .first()
                .and_then(prism_util::as_symbol_or_string)
                .ok_or_else(|| bad_loc(ctx, &call.loc, "E-FFRAMES-SHADER-REF", "`shader` requires a shader layer name"))?;
            SvgNodeKind::Shader {
                layer,
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                width: kw_num_req(ctx, call, "width", "shader")?,
                height: kw_num_req(ctx, call, "height", "shader")?,
                rx: kw_num_opt(ctx, call, "rx")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
                uniforms,
            }
        }
        "lottie" => {
            parse_node_animations(ctx, call, &mut animations)?;
            let file = kw_str_opt(ctx, call, "file")?.ok_or_else(|| {
                bad_loc(ctx, &call.loc, "E-SYNTAX", "`lottie` requires `file: \"...\"`")
            })?;
            let looping = match call.kw_get("looping") {
                Some(v) => prism_util::as_bool(v).ok_or_else(|| {
                    bad_loc(ctx, &v.location(), "E-SYNTAX", "`looping:` expects true or false")
                })?,
                None => false,
            };
            SvgNodeKind::Lottie {
                file,
                start: kw_num_or(ctx, call, "start", 0.0)?,
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                width: kw_num_req(ctx, call, "width", "lottie")?,
                height: kw_num_opt(ctx, call, "height")?,
                looping,
            }
        }
        "caption_track" => {
            parse_node_animations(ctx, call, &mut animations)?;
            SvgNodeKind::CaptionTrack {
                x: kw_num_or(ctx, call, "x", 0.0)?,
                y: kw_num_or(ctx, call, "y", 0.0)?,
                font_family: kw_str_opt(ctx, call, "font_family")?,
                font_size: kw_num_opt(ctx, call, "font_size")?,
                fill: kw_str_opt(ctx, call, "fill")?,
                text_anchor: kw_str_opt(ctx, call, "text_anchor")?,
            }
        }
        "group" => {
            let mut children = Vec::new();
            if let Some(ref block) = call.block {
                for raw in collect_block_call_nodes(block, ctx, "group")? {
                    let child = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
                    if child.name == "animate" {
                        animations.push(parse_animate_call(ctx, &child)?);
                    } else if is_svg_node(&child.name) {
                        children.push(parse_svg_node(ctx, &child)?);
                    } else {
                        let mut cands = SVG_NODE_NAMES.to_vec();
                        cands.push("animate");
                        return Err(bad_suggest(
                            ctx,
                            &child.loc,
                            "E-DECL",
                            format!("unknown declaration `{}` inside `group`", child.name),
                            &child.name,
                            cands,
                        ));
                    }
                }
            }
            SvgNodeKind::Group {
                id: kw_str_opt(ctx, call, "id")?,
                opacity: kw_num_opt(ctx, call, "opacity")?,
                transform: kw_str_opt(ctx, call, "transform")?,
                children,
            }
        }
        other => {
            return Err(bad_suggest(
                ctx,
                &call.loc,
                "E-DECL",
                format!("unknown SVG node `{other}`"),
                other,
                SVG_NODE_NAMES.iter().copied(),
            ));
        }
    };
    Ok(SvgNode { kind, animations, span })
}

fn parse_node_animations(
    ctx: &Ctx<'_>,
    call: &DslCall<'_>,
    out: &mut Vec<AnimationSpec>,
) -> Result<(), CompileError> {
    let Some(ref block) = call.block else { return Ok(()); };
    for raw in collect_block_call_nodes(block, ctx, &call.name)? {
        let child = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
        if child.name == "animate" {
            out.push(parse_animate_call(ctx, &child)?);
        } else {
            return Err(bad_suggest(
                ctx,
                &child.loc,
                "E-DECL",
                format!("only `animate` is allowed inside `{}` block", call.name),
                &child.name,
                ["animate"],
            ));
        }
    }
    Ok(())
}

pub fn parse_animate_call(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<AnimationSpec, CompileError> {
    let prop = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| bad_loc(ctx, &call.loc, "E-FFRAMES-TIMELINE", "`animate` requires a property name"))?;
    let at = kw_num_or(ctx, call, "at", 0.0)?;
    let to_time = kw_num_opt(ctx, call, "to_time")?;
    let from_node = call.kw_get("from").ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-FFRAMES-TIMELINE", "`animate` requires `from:`")
    })?;
    let to_node = call.kw_get("to").ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-FFRAMES-TIMELINE", "`animate` requires `to:`")
    })?;
    let from = parse_anim_value(ctx, from_node)?;
    let to = parse_anim_value(ctx, to_node)?;
    let easing = parse_easing_from_call(ctx, call)?;
    Ok(AnimationSpec { prop, at, to_time, from, to, easing, span: ctx.span(&call.loc) })
}

pub fn parse_uniform_animate_hash(
    ctx: &Ctx<'_>,
    node: &ruby_prism::Node<'_>,
) -> Result<UniformAnimateSpec, CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "`animate:` expects a hash `{ from: ..., to: ... }`"));
    };
    let mut from = None;
    let mut to = None;
    let mut start = 0.0;
    let mut stop = None;
    let mut easing_name: Option<String> = None;
    let mut mass = 1.0;
    let mut stiffness = 180.0;
    let mut damping = 20.0;
    let mut bezier: Option<[f64; 4]> = None;

    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(bad_loc(ctx, &elem.location(), "E-SYNTAX", "splat not supported in `animate:` hash"));
        };
        let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) else {
            return Err(bad_loc(ctx, &assoc.key().location(), "E-SYNTAX", "`animate:` keys must be symbols or strings"));
        };
        let v = assoc.value();
        match k.as_str() {
            "from" => from = Some(parse_anim_value(ctx, &v)?),
            "to" => to = Some(parse_anim_value(ctx, &v)?),
            "start" | "at" => start = req_num(ctx, &v, &k)?,
            "stop" | "to_time" => stop = Some(req_num(ctx, &v, &k)?),
            "easing" => {
                easing_name = Some(prism_util::as_symbol_or_string(&v).ok_or_else(|| {
                    bad_loc(ctx, &v.location(), "E-FFRAMES-TIMELINE", "`easing:` expects a symbol or string")
                })?);
            }
            "mass" => mass = req_num(ctx, &v, "mass")?,
            "stiffness" => stiffness = req_num(ctx, &v, "stiffness")?,
            "damping" => damping = req_num(ctx, &v, "damping")?,
            "cubic_bezier" => bezier = Some(parse_bezier(ctx, &v)?),
            other => {
                return Err(bad_suggest(
                    ctx,
                    &assoc.key().location(),
                    "E-FFRAMES-TIMELINE",
                    format!("unknown `animate:` option `{other}`"),
                    other,
                    ["from", "to", "start", "stop", "easing", "cubic_bezier", "mass", "stiffness", "damping"],
                ));
            }
        }
    }
    let from = from.ok_or_else(|| bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "`animate:` requires `from:`"))?;
    let to = to.ok_or_else(|| bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "`animate:` requires `to:`"))?;
    let easing = build_easing(easing_name.as_deref(), bezier, mass, stiffness, damping);
    Ok(UniformAnimateSpec { from, to, start, stop, easing, span: ctx.span(&node.location()) })
}

pub fn parse_anim_value(ctx: &Ctx<'_>, node: &ruby_prism::Node<'_>) -> Result<AnimValue, CompileError> {
    if let Some(n) = as_num(node) {
        return Ok(AnimValue::Number(n));
    }
    if let Some(s) = prism_util::as_string(node) {
        return Ok(AnimValue::Color(s));
    }
    if let Some(nums) = as_f64_vec(node) {
        return match nums.as_slice() {
            [a, b] => Ok(AnimValue::Vec2([*a, *b])),
            [a, b, c] => Ok(AnimValue::Vec3([*a, *b, *c])),
            [a, b, c, d] => Ok(AnimValue::Vec4([*a, *b, *c, *d])),
            _ => Err(bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "vector animation value must have 2, 3, or 4 numeric elements")),
        };
    }
    Err(bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "animation value must be a number, color string, or numeric array"))
}

fn parse_easing_from_call(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<EasingSpec, CompileError> {
    let easing_name = match call.kw_get("easing") {
        Some(v) => Some(prism_util::as_symbol_or_string(v).ok_or_else(|| {
            bad_loc(ctx, &v.location(), "E-FFRAMES-TIMELINE", "`easing:` expects a symbol or string")
        })?),
        None => None,
    };
    let bezier = match call.kw_get("cubic_bezier") {
        Some(v) => Some(parse_bezier(ctx, v)?),
        None => None,
    };
    let mass = kw_num_or(ctx, call, "mass", 1.0)?;
    let stiffness = kw_num_or(ctx, call, "stiffness", 180.0)?;
    let damping = kw_num_or(ctx, call, "damping", 20.0)?;
    Ok(build_easing(easing_name.as_deref(), bezier, mass, stiffness, damping))
}

fn build_easing(
    easing_name: Option<&str>,
    bezier: Option<[f64; 4]>,
    mass: f64,
    stiffness: f64,
    damping: f64,
) -> EasingSpec {
    if let Some(pts) = bezier {
        return EasingSpec::CubicBezier(pts);
    }
    match easing_name {
        None | Some("linear") => EasingSpec::Linear,
        Some("spring") => EasingSpec::Spring { mass, stiffness, damping },
        Some(other) => EasingSpec::Named(other.to_string()),
    }
}

fn parse_bezier(ctx: &Ctx<'_>, node: &ruby_prism::Node<'_>) -> Result<[f64; 4], CompileError> {
    let nums = as_f64_vec(node).ok_or_else(|| {
        bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "`cubic_bezier:` expects `[x1, y1, x2, y2]`")
    })?;
    if nums.len() != 4 {
        return Err(bad_loc(ctx, &node.location(), "E-FFRAMES-TIMELINE", "`cubic_bezier:` requires exactly 4 numbers"));
    }
    Ok([nums[0], nums[1], nums[2], nums[3]])
}

fn parse_font_weight(
    ctx: &Ctx<'_>,
    call: &DslCall<'_>,
) -> Result<(Option<FontWeightSpec>, Option<Span>), CompileError> {
    let Some((_, v)) = call.kw_entry("font_weight") else { return Ok((None, None)); };
    let sp = ctx.span(&v.location());
    if let Some(n) = prism_util::as_i64(v) {
        Ok((Some(FontWeightSpec::Numeric(n)), Some(sp)))
    } else if let Some(s) = prism_util::as_symbol_or_string(v) {
        Ok((Some(FontWeightSpec::Keyword(s)), Some(sp)))
    } else {
        Err(bad_loc(ctx, &v.location(), "E-FFRAMES-FONT-WEIGHT", "`font_weight:` expects an integer (1..=1000), \"normal\", or \"bold\""))
    }
}

fn req_num(ctx: &Ctx<'_>, node: &ruby_prism::Node<'_>, key: &str) -> Result<f64, CompileError> {
    as_num(node).ok_or_else(|| bad_loc(ctx, &node.location(), "E-SYNTAX", format!("`{key}:` expects a number")))
}

fn kw_num_opt(ctx: &Ctx<'_>, call: &DslCall<'_>, key: &str) -> Result<Option<f64>, CompileError> {
    match call.kw_get(key) {
        Some(v) => Ok(Some(req_num(ctx, v, key)?)),
        None => Ok(None),
    }
}

fn kw_num_or(ctx: &Ctx<'_>, call: &DslCall<'_>, key: &str, default: f64) -> Result<f64, CompileError> {
    Ok(kw_num_opt(ctx, call, key)?.unwrap_or(default))
}

fn kw_num_req(ctx: &Ctx<'_>, call: &DslCall<'_>, key: &str, node_name: &str) -> Result<f64, CompileError> {
    kw_num_opt(ctx, call, key)?.ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", format!("`{node_name}` requires `{key}:`"))
    })
}

fn kw_str_opt(ctx: &Ctx<'_>, call: &DslCall<'_>, key: &str) -> Result<Option<String>, CompileError> {
    match call.kw_get(key) {
        Some(v) => Ok(Some(prism_util::as_symbol_or_string(v).ok_or_else(|| {
            bad_loc(ctx, &v.location(), "E-SYNTAX", format!("`{key}:` expects a string or symbol"))
        })?)),
        None => Ok(None),
    }
}

