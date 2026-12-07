use crate::ir::{
    parse_hex_color, parse_timecode, AnimValue, DurationSpec, EasingSpec, FontWeightSpec,
    ShaderLayerSpec, ShaderUniformBinding, SvgNode, SvgNodeKind, UniformExpr, VideoBackend,
    VideoIr, KNOWN_EASINGS, KNOWN_ENCODER_PRESETS,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::suggest;
use r2r_glsl::{GlslType, UniformRange, UniformValue};
use std::collections::BTreeSet;

const SHADER_BUILTINS: &[&str] = &["iTime", "iResolution", "iTimeDelta", "iFrame"];
const GLSL_BUILTIN_ALIASES: &[&str] = &["u_time", "u_res", "u_resolution", "u_time_delta", "u_frame"];

/// Enforce all compile-time `fframes` video invariants on [`VideoIr`].
pub fn analyze(ir: &VideoIr) -> Result<(), CompileError> {
    // 1. Dimensions & FPS
    if ir.width <= 0 || ir.height <= 0 || ir.width > 16384 || ir.height > 16384 {
        return Err(err(
            ir, ir.size_span, "E-FFRAMES-DIMENSIONS",
            format!("invalid video dimensions {}x{} (must be within 1..=16384)", ir.width, ir.height),
        ));
    }
    if ir.fps <= 0 || ir.fps > 240 {
        return Err(err(
            ir, ir.fps_span, "E-FFRAMES-FPS",
            format!("invalid fps {} (must be within 1..=240)", ir.fps),
        ));
    }

    // 2. Pure-DSL guardrails (`set :rust, :none`)
    if ir.pure_dsl {
        if let Some(&sp) = ir.rust_escapes.first() {
            return Err(err(ir, sp, "E-FFRAMES-PURE", "`rust(...)` escape is forbidden under `set :rust, :none`"));
        }
        for layer in &ir.shader_layers {
            if layer.source.is_raw_escape() {
                return Err(err(
                    ir, layer.span, "E-FFRAMES-PURE",
                    format!("raw `sksl:`/`shadertoy:` escape on shader_layer `:{}` is forbidden under `set :rust, :none`; use `rbst:` or `source:`", layer.name),
                ));
            }
        }
    }

    // 2b. Backend compatibility with runtime shaders
    if !ir.shader_layers.is_empty() && ir.backend_explicit && ir.backend == VideoBackend::Cpu {
        return Err(err(
            ir,
            ir.backend_span,
            "E-FFRAMES-SHADER-BACKEND",
            "`backend :cpu` (`tiny-skia`) renders runtime shaders as blank; use `backend :skia_cpu` (headless CPU Skia), `:skia_metal`, or `:skia_vulkan`",
        ));
    }

    // 2c. Encoder configuration
    if let Some(ref enc) = ir.encoder {
        if let Some(crf) = enc.crf {
            if crf > 51 {
                return Err(err(
                    ir,
                    enc.span,
                    "E-FFRAMES-ENCODER",
                    format!("invalid encoder `crf` {crf} (must be in 0..=51)"),
                ));
            }
        }
        if let Some(bitrate) = enc.bitrate {
            if bitrate <= 0 {
                return Err(err(
                    ir,
                    enc.span,
                    "E-FFRAMES-ENCODER",
                    format!("invalid encoder `bitrate` {bitrate} (must be > 0)"),
                ));
            }
        }
        if let Some(ref preset) = enc.preset {
            if !KNOWN_ENCODER_PRESETS.contains(&preset.as_str()) {
                return Err(err_suggest(
                    ir,
                    enc.span,
                    "E-FFRAMES-ENCODER",
                    format!("unknown encoder `preset` \"{preset}\""),
                    preset,
                    KNOWN_ENCODER_PRESETS,
                ));
            }
        }
    }

    // 3. Video duration
    check_duration(ir, &ir.duration, ir.duration_span, true)?;

    // 4. Duplicate shader layers & shader uniform verification
    let mut shader_names = BTreeSet::new();
    for layer in &ir.shader_layers {
        if !shader_names.insert(layer.name.as_str()) {
            return Err(err(ir, layer.span, "E-FFRAMES-DUPLICATE", format!("duplicate `shader_layer :{}`", layer.name)));
        }
        check_shader_layer(ir, layer)?;
    }

    // 5. Duplicate audio tracks
    let mut audio_names = BTreeSet::new();
    for track in &ir.audio_tracks {
        if !audio_names.insert(track.name.as_str()) {
            return Err(err(ir, track.span, "E-FFRAMES-DUPLICATE", format!("duplicate `audio_track :{}`", track.name)));
        }
    }

    // 6. Scenes (duplicates, duration, overlap, nodes)
    let mut scene_names = BTreeSet::new();
    let shader_name_list: Vec<&str> = shader_names.iter().copied().collect();
    for (idx, scene) in ir.scenes.iter().enumerate() {
        if !scene_names.insert(scene.name.as_str()) {
            return Err(err(ir, scene.span, "E-FFRAMES-DUPLICATE", format!("duplicate `scene :{}`", scene.name)));
        }
        check_duration(ir, &scene.duration, scene.duration_span, false)?;
        if let Some(ov) = scene.overlap {
            let osp = scene.overlap_span.unwrap_or(scene.span);
            if idx == 0 {
                return Err(err(ir, osp, "E-FFRAMES-OVERLAP", format!("first scene `:{}` cannot specify `overlap:`", scene.name)));
            }
            if !ov.is_finite() || ov < 0.0 {
                return Err(err(ir, osp, "E-FFRAMES-OVERLAP", format!("scene `:{}` overlap must be >= 0.0 (got {ov})", scene.name)));
            }
            if let Some(dur_s) = scene.duration.known_seconds(ir.fps) {
                if ov >= dur_s {
                    return Err(err(ir, osp, "E-FFRAMES-OVERLAP", format!("scene `:{}` overlap ({ov}s) must be less than scene duration ({dur_s}s)", scene.name)));
                }
            }
        }
        for node in &scene.nodes {
            check_node(ir, node, &shader_name_list)?;
        }
    }

    // 7. Single-scene root SVG nodes
    for node in &ir.root_nodes {
        check_node(ir, node, &shader_name_list)?;
    }

    Ok(())
}

fn check_duration(ir: &VideoIr, dur: &DurationSpec, span: Span, is_video: bool) -> Result<(), CompileError> {
    match dur {
        DurationSpec::Seconds(s) => {
            if !s.is_finite() || *s <= 0.0 {
                return Err(err(ir, span, "E-FFRAMES-DURATION", format!("duration must be positive and finite (got {s})")));
            }
        }
        DurationSpec::Frames(f) => {
            if *f <= 0 {
                return Err(err(ir, span, "E-FFRAMES-DURATION", format!("frame duration must be > 0 (got {f})")));
            }
        }
        DurationSpec::Timecode(tc) => {
            if parse_timecode(tc).is_none() {
                return Err(err(ir, span, "E-FFRAMES-DURATION", format!("invalid timecode `{tc}` (expected HH:MM:SS(.fff) or MM:SS(.fff) > 0)")));
            }
        }
        DurationSpec::FromAudio(f) => {
            if f.trim().is_empty() {
                return Err(err(ir, span, "E-FFRAMES-DURATION", "`from_audio:` path cannot be empty"));
            }
        }
        DurationSpec::Auto => {
            if is_video && ir.scenes.is_empty() {
                return Err(err(ir, span, "E-FFRAMES-DURATION", "`duration :auto` requires at least one `scene` (or specify an explicit `duration`)"));
            }
        }
    }
    Ok(())
}

fn check_shader_layer(ir: &VideoIr, layer: &ShaderLayerSpec) -> Result<(), CompileError> {
    check_shader_uniform_bindings(ir, layer, &layer.uniforms)
}

fn check_shader_uniform_bindings(
    ir: &VideoIr,
    layer: &ShaderLayerSpec,
    bindings: &[ShaderUniformBinding],
) -> Result<(), CompileError> {
    let mut seen_uniforms = BTreeSet::new();
    for binding in bindings {
        if SHADER_BUILTINS.contains(&binding.name.as_str())
            || (layer.compiled.is_some() && GLSL_BUILTIN_ALIASES.contains(&binding.name.as_str()))
        {
            return Err(err(
                ir, binding.span, "E-FFRAMES-SHADER-BUILTIN",
                format!("cannot bind built-in SkSL uniform `{}` on shader_layer `:{}`; `fframes` supplies built-ins automatically", binding.name, layer.name),
            ));
        }
        if !seen_uniforms.insert(binding.name.as_str()) {
            return Err(err(ir, binding.span, "E-FFRAMES-DUPLICATE", format!("duplicate uniform binding `{}` on shader_layer `:{}`", binding.name, layer.name)));
        }
        if let UniformExpr::Animate(ref anim) = binding.value {
            check_timeline(ir, anim.start, anim.stop, &anim.easing, anim.span)?;
            if std::mem::discriminant(&anim.from) != std::mem::discriminant(&anim.to) {
                return Err(err(ir, anim.span, "E-FFRAMES-TIMELINE", format!("animated uniform `{}` `from:` and `to:` values must have matching types", binding.name)));
            }
        }
        if let Some(ref shader_ir) = layer.compiled {
            let Some(spec) = shader_ir.uniforms.iter().find(|u| u.name == binding.name) else {
                let cands: Vec<&str> = shader_ir.uniforms.iter().map(|u| u.name.as_str()).collect();
                return Err(err_suggest(
                    ir, binding.span, "E-FFRAMES-SHADER-UNIFORM-UNKNOWN",
                    format!("uniform `{}` is not declared in shader_layer `:{}`", binding.name, layer.name),
                    &binding.name, &cands,
                ));
            };
            check_uniform_type_and_range(ir, binding, &spec.ty, spec.range.as_ref())?;
        }
    }
    Ok(())
}

fn check_uniform_type_and_range(
    ir: &VideoIr,
    binding: &ShaderUniformBinding,
    ty: &GlslType,
    range: Option<&UniformRange>,
) -> Result<(), CompileError> {
    if ty.is_shader() {
        return match &binding.value {
            UniformExpr::Image(_) => Ok(()),
            _ => Err(err(
                ir,
                binding.span,
                "E-FFRAMES-SHADER-UNIFORM-TYPE",
                format!("shader uniform `{}` requires an image binding (`uniform :{}, image: \"file.png\"`)", binding.name, binding.name),
            )),
        };
    }
    match &binding.value {
        UniformExpr::Image(_) => {
            return Err(type_err(ir, binding, "image", ty));
        }
        UniformExpr::Float(v) => {
            if *ty != GlslType::Float {
                return Err(type_err(ir, binding, "float", ty));
            }
            check_range_val(ir, binding, range, &UniformValue::Float(*v))?;
        }
        UniformExpr::Int(v) => match ty {
            GlslType::Int => check_range_val(ir, binding, range, &UniformValue::Int(*v))?,
            GlslType::Uint => {
                if *v < 0 {
                    return Err(err(ir, binding.span, "E-FFRAMES-SHADER-UNIFORM-RANGE", format!("uint uniform `{}` cannot be negative ({v})", binding.name)));
                }
                check_range_val(ir, binding, range, &UniformValue::Uint(*v as u64))?;
            }
            GlslType::Float => check_range_val(ir, binding, range, &UniformValue::Float(*v as f64))?,
            _ => return Err(type_err(ir, binding, "int", ty)),
        },
        UniformExpr::Vec2(arr) => {
            if *ty != GlslType::Vec2 { return Err(type_err(ir, binding, "vec2", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)?;
        }
        UniformExpr::Vec3(arr) => {
            if *ty != GlslType::Vec3 { return Err(type_err(ir, binding, "vec3", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)?;
        }
        UniformExpr::Vec4(arr) => {
            if *ty != GlslType::Vec4 { return Err(type_err(ir, binding, "vec4", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)?;
        }
        UniformExpr::Color(hex) => {
            if !matches!(ty, GlslType::Vec3 | GlslType::Vec4) || parse_hex_color(hex).is_none() {
                return Err(type_err(ir, binding, "color", ty));
            }
        }
        UniformExpr::Animate(anim) => {
            check_anim_value_type_and_range(ir, binding, &anim.from, ty, range)?;
            check_anim_value_type_and_range(ir, binding, &anim.to, ty, range)?;
        }
    }
    Ok(())
}

fn check_anim_value_type_and_range(
    ir: &VideoIr,
    binding: &ShaderUniformBinding,
    val: &AnimValue,
    ty: &GlslType,
    range: Option<&UniformRange>,
) -> Result<(), CompileError> {
    match val {
        AnimValue::Number(v) => match ty {
            GlslType::Float => check_range_val(ir, binding, range, &UniformValue::Float(*v)),
            GlslType::Int => check_range_val(ir, binding, range, &UniformValue::Int(*v as i64)),
            _ => Err(type_err(ir, binding, "number", ty)),
        },
        AnimValue::Vec2(arr) => {
            if *ty != GlslType::Vec2 { return Err(type_err(ir, binding, "vec2", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)
        }
        AnimValue::Vec3(arr) => {
            if *ty != GlslType::Vec3 { return Err(type_err(ir, binding, "vec3", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)
        }
        AnimValue::Vec4(arr) => {
            if *ty != GlslType::Vec4 { return Err(type_err(ir, binding, "vec4", ty)); }
            let uv = UniformValue::Array(arr.iter().map(|&x| UniformValue::Float(x)).collect());
            check_range_val(ir, binding, range, &uv)
        }
        AnimValue::Color(hex) => {
            if !matches!(ty, GlslType::Vec3 | GlslType::Vec4) || parse_hex_color(hex).is_none() {
                Err(type_err(ir, binding, "color", ty))
            } else {
                Ok(())
            }
        }
    }
}

fn check_range_val(
    ir: &VideoIr,
    binding: &ShaderUniformBinding,
    range: Option<&UniformRange>,
    val: &UniformValue,
) -> Result<(), CompileError> {
    if let Some(r) = range {
        if !r.covers_value(val) {
            let (lo, hi) = r.format_bounds();
            return Err(err(
                ir, binding.span, "E-FFRAMES-SHADER-UNIFORM-RANGE",
                format!("uniform `{}` value is outside declared shader range {lo}..{hi}", binding.name),
            ));
        }
    }
    Ok(())
}

fn type_err(ir: &VideoIr, binding: &ShaderUniformBinding, got: &str, expected: &GlslType) -> CompileError {
    err(
        ir, binding.span, "E-FFRAMES-SHADER-UNIFORM-TYPE",
        format!("uniform `{}` expects `{}`, got `{got}`", binding.name, expected.glsl_name()),
    )
}

fn check_node(ir: &VideoIr, node: &SvgNode, shader_names: &[&str]) -> Result<(), CompileError> {
    for anim in &node.animations {
        check_timeline(ir, anim.at, anim.to_time, &anim.easing, anim.span)?;
        if std::mem::discriminant(&anim.from) != std::mem::discriminant(&anim.to) {
            return Err(err(ir, anim.span, "E-FFRAMES-TIMELINE", format!("animation `{}` `from:` and `to:` values must have matching types", anim.prop)));
        }
    }
    match &node.kind {
        SvgNodeKind::Rect { width, height, .. } => {
            if !width.is_finite() || *width <= 0.0 || !height.is_finite() || *height <= 0.0 {
                return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`rect` requires positive width and height (got {width}x{height})")));
            }
        }
        SvgNodeKind::Circle { r, .. } => {
            if !r.is_finite() || *r <= 0.0 {
                return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`circle` requires positive radius `r` (got {r})")));
            }
        }
        SvgNodeKind::Image { width, height, .. } => {
            if !width.is_finite() || *width <= 0.0 || !height.is_finite() || *height <= 0.0 {
                return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`image` requires positive width and height (got {width}x{height})")));
            }
        }
        SvgNodeKind::Shader { layer, width, height, rx, uniforms, .. } => {
            if !width.is_finite() || *width <= 0.0 || !height.is_finite() || *height <= 0.0 {
                return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`shader` requires positive width and height (got {width}x{height})")));
            }
            if let Some(r) = rx {
                if !r.is_finite() || *r < 0.0 {
                    return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`shader` corner radius `rx` must be finite and >= 0.0 (got {r})")));
                }
            }
            let Some(spec) = ir.shader_layers.iter().find(|l| l.name == *layer) else {
                return Err(err_suggest(
                    ir, node.span, "E-FFRAMES-SHADER-REF",
                    format!("unknown shader_layer `:{layer}`"),
                    layer, shader_names,
                ));
            };
            check_shader_uniform_bindings(ir, spec, uniforms)?;
        }
        SvgNodeKind::Lottie { width, .. } => {
            if !width.is_finite() || *width <= 0.0 {
                return Err(err(ir, node.span, "E-FFRAMES-ZERO-GEOMETRY", format!("`lottie` requires positive width (got {width})")));
            }
        }
        SvgNodeKind::Text { font_weight, font_weight_span, .. } => {
            if let Some(fw) = font_weight {
                let sp = font_weight_span.unwrap_or(node.span);
                match fw {
                    FontWeightSpec::Numeric(n) if !(1..=1000).contains(n) => {
                        return Err(err(ir, sp, "E-FFRAMES-FONT-WEIGHT", format!("`font_weight` {n} must be in 1..=1000")));
                    }
                    FontWeightSpec::Keyword(k) if !matches!(k.as_str(), "normal" | "bold") => {
                        return Err(err_suggest(ir, sp, "E-FFRAMES-FONT-WEIGHT", format!("invalid `font_weight` \"{k}\" (expected 1..=1000, \"normal\", or \"bold\")"), k, &["normal", "bold"]));
                    }
                    _ => {}
                }
            }
        }
        SvgNodeKind::Group { children, .. } => {
            for ch in children {
                check_node(ir, ch, shader_names)?;
            }
        }
        SvgNodeKind::Path { .. } | SvgNodeKind::CaptionTrack { .. } => {}
    }
    Ok(())
}

fn check_timeline(
    ir: &VideoIr,
    at: f64,
    to_time: Option<f64>,
    easing: &EasingSpec,
    span: Span,
) -> Result<(), CompileError> {
    if !at.is_finite() || at < 0.0 {
        return Err(err(ir, span, "E-FFRAMES-TIMELINE", format!("animation start time `at` must be >= 0.0 (got {at})")));
    }
    if let Some(end) = to_time {
        if !end.is_finite() || end < at {
            return Err(err(ir, span, "E-FFRAMES-TIMELINE", format!("animation `to_time` ({end}) must be >= start time ({at})")));
        }
    }
    match easing {
        EasingSpec::Linear => {}
        EasingSpec::Named(name) => {
            if !KNOWN_EASINGS.contains(&name.as_str()) {
                return Err(err_suggest(
                    ir, span, "E-FFRAMES-TIMELINE",
                    format!("unknown easing `:{name}`"),
                    name, KNOWN_EASINGS,
                ));
            }
        }
        EasingSpec::Spring { mass, stiffness, damping } => {
            if !mass.is_finite() || *mass <= 0.0 || !stiffness.is_finite() || *stiffness <= 0.0 || !damping.is_finite() || *damping <= 0.0 {
                return Err(err(ir, span, "E-FFRAMES-TIMELINE", format!("spring physics require positive mass/stiffness/damping (got mass={mass}, stiffness={stiffness}, damping={damping})")));
            }
        }
        EasingSpec::CubicBezier([x1, y1, x2, y2]) => {
            if ![x1, y1, x2, y2].iter().all(|v| v.is_finite()) || !(0.0..=1.0).contains(x1) || !(0.0..=1.0).contains(x2) {
                return Err(err(ir, span, "E-FFRAMES-TIMELINE", "cubic_bezier control points must be finite with x1, x2 in 0.0..=1.0"));
            }
        }
    }
    Ok(())
}

fn err(ir: &VideoIr, span: Span, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(&ir.source, span, code, msg))
}

fn err_suggest(
    ir: &VideoIr,
    span: Span,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    candidates: &[&str],
) -> CompileError {
    let near = suggest::nearest_n(word, candidates.iter().copied(), 3);
    let mut message = msg.into();
    if !near.is_empty() {
        let joined = near.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(" or ");
        message.push_str(&format!("; did you mean {joined}?"));
    }
    CompileError::from_diagnostic(Diagnostic::at(&ir.source, span, code, message)).with_suggestions(near)
}
