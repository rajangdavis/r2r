use crate::emit_svg::{
    emit_color_timeline_lit, emit_scalar_timeline_lit, escape_attr, fmt_f32, fmt_f64,
};
use crate::ir::{
    parse_hex_color, AnimValue, ShaderLayerSpec, ShaderSourceKind, ShaderUniformBinding, SvgNode,
    SvgNodeKind, UniformAnimateSpec, UniformExpr, VideoIr,
};
use r2r_glsl::GlslType;
use std::collections::{BTreeMap, BTreeSet};

/// Cached `KeyFramesAnimation<...>` field stored on a `Video` or `Scene` struct.
#[derive(Debug, Clone)]
pub struct AnimFieldSpec {
    pub field_name: String,
    pub rust_type: &'static str,
    pub init_expr: String,
}

/// Rounded-rect `<clipPath>` definition emitted in `<defs>` for a clipped `shader` node.
#[derive(Debug, Clone)]
pub struct ClipRectSpec {
    pub id: String,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub rx: f64,
}

/// Pre-planned shader draw call corresponding 1-to-1 with an `SvgNodeKind::Shader` in pre-order.
#[derive(Debug, Clone)]
pub struct ShaderInstancePlan {
    pub var_prefix: String,
    pub layer: String,
    pub clip_id: Option<String>,
    pub chain_calls: Vec<String>,
    pub image_binds: Vec<(String, String)>,
}

/// Complete shader rendering & cached animation plan for one `Video` root or `Scene`.
#[derive(Debug, Clone, Default)]
pub struct ShaderRenderPlan {
    pub used_layers: Vec<String>,
    pub anim_fields: Vec<AnimFieldSpec>,
    pub clips: Vec<ClipRectSpec>,
    pub instances: Vec<ShaderInstancePlan>,
    pub uses_ctx: bool,
}

/// Build a deterministic shader render plan for a slice of SVG nodes.
pub fn plan_shaders(ir: &VideoIr, scope: &str, nodes: &[SvgNode]) -> ShaderRenderPlan {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    count_shader_nodes(nodes, &mut counts);

    let mut plan = ShaderRenderPlan::default();
    let mut used_set: BTreeSet<String> = BTreeSet::new();
    let mut seen_idx: BTreeMap<String, usize> = BTreeMap::new();
    collect_plan(ir, scope, nodes, &counts, &mut used_set, &mut seen_idx, &mut plan);
    plan
}

/// Emit the `fframes::Shader::sksl(...)` / `shadertoy(...)` initializer expression.
pub fn emit_shader_init(layer: &ShaderLayerSpec) -> String {
    match &layer.source {
        ShaderSourceKind::RbstFile(_) | ShaderSourceKind::InlineRbst(_) => {
            format!("fframes::Shader::sksl(include_str!(\"../shaders/{}.sksl\"))", layer.name)
        }
        ShaderSourceKind::RawSksl(p) => {
            format!("fframes::Shader::sksl(include_str!(\"../{}\"))", p.escape_default())
        }
        ShaderSourceKind::RawShadertoy(p) => {
            format!("fframes::Shader::shadertoy(include_str!(\"../{}\"))", p.escape_default())
        }
    }
}

/// Emit `ShaderUniforms` construction and `self.shader_<layer>.draw(&frame, ...)` calls.
pub fn emit_shader_draws(plan: &ShaderRenderPlan, indent: usize, lines: &mut Vec<String>) {
    let pad = "    ".repeat(indent);
    for inst in &plan.instances {
        if inst.chain_calls.is_empty() && inst.image_binds.is_empty() {
            lines.push(format!(
                "{pad}let {}_layer = self.shader_{}.draw(&frame, fframes::ShaderUniforms::new());",
                inst.var_prefix, inst.layer
            ));
            continue;
        }
        let mut_kw = if inst.image_binds.is_empty() { "" } else { "mut " };
        if inst.chain_calls.is_empty() {
            lines.push(format!(
                "{pad}let {mut_kw}{}_uniforms = fframes::ShaderUniforms::new();",
                inst.var_prefix
            ));
        } else if inst.chain_calls.len() == 1 {
            lines.push(format!(
                "{pad}let {mut_kw}{}_uniforms = fframes::ShaderUniforms::new().{};",
                inst.var_prefix, inst.chain_calls[0]
            ));
        } else {
            lines.push(format!(
                "{pad}let {mut_kw}{}_uniforms = fframes::ShaderUniforms::new()",
                inst.var_prefix
            ));
            let last = inst.chain_calls.len() - 1;
            for (i, call) in inst.chain_calls.iter().enumerate() {
                let suffix = if i == last { ";" } else { "" };
                lines.push(format!("{pad}    .{call}{suffix}"));
            }
        }
        for (uname, img_path) in &inst.image_binds {
            lines.push(format!(
                "{pad}if let Some(img) = ctx.get_image(\"{}\") {{",
                escape_attr(img_path)
            ));
            lines.push(format!(
                "{pad}    {}_uniforms = {}_uniforms.image(\"{}\", img);",
                inst.var_prefix, inst.var_prefix, escape_attr(uname)
            ));
            lines.push(format!("{pad}}}"));
        }
        lines.push(format!(
            "{pad}let {}_layer = self.shader_{}.draw(&frame, {}_uniforms);",
            inst.var_prefix, inst.layer, inst.var_prefix
        ));
    }
}

fn count_shader_nodes(nodes: &[SvgNode], counts: &mut BTreeMap<String, usize>) {
    for node in nodes {
        match &node.kind {
            SvgNodeKind::Shader { layer, .. } => {
                *counts.entry(layer.clone()).or_insert(0) += 1;
            }
            SvgNodeKind::Group { children, .. } => count_shader_nodes(children, counts),
            _ => {}
        }
    }
}

fn collect_plan(
    ir: &VideoIr,
    scope: &str,
    nodes: &[SvgNode],
    counts: &BTreeMap<String, usize>,
    used_set: &mut BTreeSet<String>,
    seen_idx: &mut BTreeMap<String, usize>,
    plan: &mut ShaderRenderPlan,
) {
    for node in nodes {
        match &node.kind {
            SvgNodeKind::Shader { layer, x, y, width, height, rx, uniforms, .. } => {
                if used_set.insert(layer.clone()) {
                    plan.used_layers.push(layer.clone());
                }
                let idx = seen_idx.entry(layer.clone()).or_insert(0);
                let cur = *idx;
                *idx += 1;
                let total = counts.get(layer).copied().unwrap_or(1);
                let var_prefix = if total == 1 {
                    layer.clone()
                } else {
                    format!("{layer}_{cur}")
                };

                let clip_id = match rx {
                    Some(r) if *r > 0.0 => {
                        let id = format!("shader_clip_{scope}_{}", plan.clips.len());
                        plan.clips.push(ClipRectSpec {
                            id: id.clone(),
                            x: *x,
                            y: *y,
                            width: *width,
                            height: *height,
                            rx: *r,
                        });
                        Some(id)
                    }
                    _ => None,
                };

                let layer_spec = ir.shader_layers.iter().find(|l| l.name == *layer);
                let merged = merge_uniforms(layer_spec, uniforms);
                let mut chain_calls = Vec::new();
                let mut image_binds = Vec::new();
                for binding in &merged {
                    let glsl_ty = layer_spec
                        .and_then(|l| l.compiled.as_ref())
                        .and_then(|s| s.uniforms.iter().find(|u| u.name == binding.name))
                        .map(|u| &u.ty);
                    lower_uniform(
                        &var_prefix,
                        binding,
                        glsl_ty,
                        &mut plan.anim_fields,
                        &mut chain_calls,
                        &mut image_binds,
                    );
                }
                if !image_binds.is_empty() {
                    plan.uses_ctx = true;
                }
                plan.instances.push(ShaderInstancePlan {
                    var_prefix,
                    layer: layer.clone(),
                    clip_id,
                    chain_calls,
                    image_binds,
                });
            }
            SvgNodeKind::Group { children, .. } => {
                collect_plan(ir, scope, children, counts, used_set, seen_idx, plan);
            }
            _ => {}
        }
    }
}

fn merge_uniforms(
    layer: Option<&ShaderLayerSpec>,
    overrides: &[ShaderUniformBinding],
) -> Vec<ShaderUniformBinding> {
    let mut merged = layer.map(|l| l.uniforms.clone()).unwrap_or_default();
    for ov in overrides {
        if let Some(slot) = merged.iter_mut().find(|b| b.name == ov.name) {
            *slot = ov.clone();
        } else {
            merged.push(ov.clone());
        }
    }
    merged
}

fn lower_uniform(
    var_prefix: &str,
    binding: &ShaderUniformBinding,
    glsl_ty: Option<&GlslType>,
    anim_fields: &mut Vec<AnimFieldSpec>,
    chain_calls: &mut Vec<String>,
    image_binds: &mut Vec<(String, String)>,
) {
    let uname = escape_attr(&binding.name);
    match &binding.value {
        UniformExpr::Float(v) => {
            chain_calls.push(format!("float(\"{uname}\", {})", fmt_f32(*v)));
        }
        UniformExpr::Int(v) => {
            if matches!(glsl_ty, Some(GlslType::Float)) {
                chain_calls.push(format!("float(\"{uname}\", {})", fmt_f32(*v as f64)));
            } else {
                chain_calls.push(format!("int(\"{uname}\", {v}_i32)"));
            }
        }
        UniformExpr::Vec2(a) => {
            chain_calls.push(format!("float2(\"{uname}\", {}, {})", fmt_f32(a[0]), fmt_f32(a[1])));
        }
        UniformExpr::Vec3(a) => {
            chain_calls.push(format!(
                "float3(\"{uname}\", {}, {}, {})",
                fmt_f32(a[0]), fmt_f32(a[1]), fmt_f32(a[2])
            ));
        }
        UniformExpr::Vec4(a) => {
            chain_calls.push(format!(
                "float4(\"{uname}\", {}, {}, {}, {})",
                fmt_f32(a[0]), fmt_f32(a[1]), fmt_f32(a[2]), fmt_f32(a[3])
            ));
        }
        UniformExpr::Color(hex) => {
            if matches!(glsl_ty, Some(GlslType::Vec3)) {
                let c = parse_hex_color(hex).unwrap_or([1.0, 1.0, 1.0, 1.0]);
                chain_calls.push(format!(
                    "float3(\"{uname}\", {}, {}, {})",
                    fmt_f32(c[0]), fmt_f32(c[1]), fmt_f32(c[2])
                ));
            } else {
                chain_calls.push(format!(
                    "color(\"{uname}\", fframes::Color::hex(\"{}\"))",
                    escape_attr(hex)
                ));
            }
        }
        UniformExpr::Image(path) => {
            image_binds.push((binding.name.clone(), path.clone()));
        }
        UniformExpr::Animate(anim) => {
            lower_animated_uniform(var_prefix, &binding.name, anim, glsl_ty, anim_fields, chain_calls);
        }
    }
}

fn lower_animated_uniform(
    var_prefix: &str,
    uname_raw: &str,
    anim: &UniformAnimateSpec,
    glsl_ty: Option<&GlslType>,
    anim_fields: &mut Vec<AnimFieldSpec>,
    chain_calls: &mut Vec<String>,
) {
    let uname = escape_attr(uname_raw);
    let base = format!("anim_{var_prefix}_{uname_raw}");
    match (&anim.from, &anim.to) {
        (AnimValue::Number(a), AnimValue::Number(b)) => {
            anim_fields.push(AnimFieldSpec {
                field_name: base.clone(),
                rust_type: "fframes::animation::KeyFramesAnimation<f32>",
                init_expr: emit_scalar_timeline_lit(anim.start, anim.stop, *a, *b, &anim.easing),
            });
            if matches!(glsl_ty, Some(GlslType::Int | GlslType::Uint)) {
                chain_calls.push(format!("int(\"{uname}\", frame.animate(&self.{base}) as i32)"));
            } else {
                chain_calls.push(format!("float(\"{uname}\", frame.animate(&self.{base}))"));
            }
        }
        (AnimValue::Color(a), AnimValue::Color(b)) => {
            if matches!(glsl_ty, Some(GlslType::Vec3)) {
                let ca = parse_hex_color(a).unwrap_or([1.0, 1.0, 1.0, 1.0]);
                let cb = parse_hex_color(b).unwrap_or([1.0, 1.0, 1.0, 1.0]);
                let f_r = push_f32_anim(anim_fields, &format!("{base}_r"), anim, ca[0], cb[0]);
                let f_g = push_f32_anim(anim_fields, &format!("{base}_g"), anim, ca[1], cb[1]);
                let f_b = push_f32_anim(anim_fields, &format!("{base}_b"), anim, ca[2], cb[2]);
                chain_calls.push(format!(
                    "float3(\"{uname}\", frame.animate(&self.{f_r}), frame.animate(&self.{f_g}), frame.animate(&self.{f_b}))"
                ));
            } else {
                anim_fields.push(AnimFieldSpec {
                    field_name: base.clone(),
                    rust_type: "fframes::animation::KeyFramesAnimation<fframes::Color>",
                    init_expr: emit_color_timeline_lit(anim.start, anim.stop, a, b, &anim.easing),
                });
                chain_calls.push(format!("color(\"{uname}\", frame.animate(&self.{base}))"));
            }
        }
        (AnimValue::Vec2(a), AnimValue::Vec2(b)) => {
            let fx = push_f32_anim(anim_fields, &format!("{base}_x"), anim, a[0], b[0]);
            let fy = push_f32_anim(anim_fields, &format!("{base}_y"), anim, a[1], b[1]);
            chain_calls.push(format!(
                "float2(\"{uname}\", frame.animate(&self.{fx}), frame.animate(&self.{fy}))"
            ));
        }
        (AnimValue::Vec3(a), AnimValue::Vec3(b)) => {
            let fx = push_f32_anim(anim_fields, &format!("{base}_x"), anim, a[0], b[0]);
            let fy = push_f32_anim(anim_fields, &format!("{base}_y"), anim, a[1], b[1]);
            let fz = push_f32_anim(anim_fields, &format!("{base}_z"), anim, a[2], b[2]);
            chain_calls.push(format!(
                "float3(\"{uname}\", frame.animate(&self.{fx}), frame.animate(&self.{fy}), frame.animate(&self.{fz}))"
            ));
        }
        (AnimValue::Vec4(a), AnimValue::Vec4(b)) => {
            let fx = push_f32_anim(anim_fields, &format!("{base}_x"), anim, a[0], b[0]);
            let fy = push_f32_anim(anim_fields, &format!("{base}_y"), anim, a[1], b[1]);
            let fz = push_f32_anim(anim_fields, &format!("{base}_z"), anim, a[2], b[2]);
            let fw = push_f32_anim(anim_fields, &format!("{base}_w"), anim, a[3], b[3]);
            chain_calls.push(format!(
                "float4(\"{uname}\", frame.animate(&self.{fx}), frame.animate(&self.{fy}), frame.animate(&self.{fz}), frame.animate(&self.{fw}))"
            ));
        }
        _ => {
            chain_calls.push(format!("float(\"{uname}\", {}_f32)", fmt_f64(0.0)));
        }
    }
}

fn push_f32_anim(
    anim_fields: &mut Vec<AnimFieldSpec>,
    name: &str,
    anim: &UniformAnimateSpec,
    from: f64,
    to: f64,
) -> String {
    anim_fields.push(AnimFieldSpec {
        field_name: name.to_string(),
        rust_type: "fframes::animation::KeyFramesAnimation<f32>",
        init_expr: emit_scalar_timeline_lit(anim.start, anim.stop, from, to, &anim.easing),
    });
    name.to_string()
}
