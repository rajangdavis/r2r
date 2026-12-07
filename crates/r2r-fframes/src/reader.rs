use crate::ir::{
    AudioTrackSpec, DurationSpec, EncoderConfig, ParamField, ParamsSpec, SceneSpec,
    ShaderLayerSpec, ShaderSourceKind, ShaderUniformBinding, UniformExpr, VideoBackend,
    VideoEncoder, VideoIr,
};
use crate::reader_svg::{is_svg_node, parse_svg_node, parse_uniform_animate_hash, SVG_NODE_NAMES};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::types::ScalarType;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const KNOWN_VIDEO_DECLS: &[&str] = &[
    "fps", "size", "background", "duration", "media_dir", "captions", "backend", "encoder",
    "system_fonts", "portable", "set", "params", "shader_layer", "audio_track", "scene", "enum",
    "newtype", "budget", "resource_budget", "rust",
];
const KNOWN_SET_KEYS: &[&str] = &["fps", "rust", "fips", "pqc", "sandbox"];
const KNOWN_SIZE_PRESETS: &[&str] = &["landscape", "portrait", "square", "uhd"];

pub struct Ctx<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub index: &'a LineIndex,
}

impl<'a> Ctx<'a> {
    pub fn span(&self, loc: &ruby_prism::Location<'_>) -> Span {
        prism_util::node_span(self.index, self.source, loc)
    }
}

/// Parse a `video "name" do ... end` specification into [`VideoIr`].
pub fn read(path: &str, source: &str) -> Result<VideoIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let ctx = Ctx { path, source, index: &parsed.index };
    let top_calls = parsed.top_level_calls()?;
    if top_calls.is_empty() {
        return Err(CompileError::new(format!("{path}: expected a top-level `video \"name\" do ... end` declaration")));
    }
    if top_calls.len() > 1 {
        return Err(bad_loc(&ctx, &top_calls[1].loc, "E-SYNTAX", "expected a single top-level `video` declaration"));
    }
    let root = &top_calls[0];
    if root.name != "video" {
        return Err(bad_suggest(&ctx, &root.loc, "E-ROOT", format!("expected root keyword `video`, found `{}`", root.name), &root.name, ["video"]));
    }
    let name = root.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(&ctx, &root.loc, "E-SYNTAX", "`video` requires a name string")
    })?;
    let version = root.kw_get("version").and_then(prism_util::as_string).unwrap_or_else(|| "0.1.0".to_string());
    let Some(ref root_block) = root.block else {
        return Err(bad_loc(&ctx, &root.loc, "E-SYNTAX", format!("`video \"{name}\"` requires a `do ... end` block")));
    };

    let root_span = ctx.span(&root.loc);
    let mut ir = VideoIr {
        name, version, source: path.to_string(),
        fps: 30, fps_span: root_span,
        width: 1920, height: 1080, size_span: root_span,
        background: "#000000".to_string(),
        duration: DurationSpec::Auto, duration_span: root_span,
        media_dir: None, media_stereo: false, captions: None,
        backend: VideoBackend::Cpu, backend_explicit: false, backend_span: root_span,
        encoder: None, system_fonts: None, portable: true,
        pure_dsl: false, fips_strict: false, pqc_strict: false, sandbox_strict: false,
        params: None, shader_layers: Vec::new(), audio_tracks: Vec::new(),
        scenes: Vec::new(), root_nodes: Vec::new(),
        tagged_enums: Vec::new(), newtypes: Vec::new(), resource_budget: None,
        rust_escapes: Vec::new(),
    };

    let raw_calls = collect_block_call_nodes(root_block, &ctx, "video")?;
    let mut seen_types = BTreeSet::new();
    for raw in &raw_calls {
        let child = DslCall::from_call(raw, &parsed.index, path, source)?;
        match child.name.as_str() {
            "fps" => parse_fps(&ctx, &child, &mut ir)?,
            "size" => parse_size(&ctx, &child, &mut ir)?,
            "background" => parse_background(&ctx, &child, &mut ir)?,
            "duration" => {
                ir.duration = parse_duration_call(&ctx, &child)?;
                ir.duration_span = ctx.span(&child.loc);
            }
            "media_dir" => parse_media_dir(&ctx, &child, &mut ir)?,
            "captions" => {
                let s = child.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
                    bad_loc(&ctx, &child.loc, "E-SYNTAX", "`captions` requires a `.vtt` file path string")
                })?;
                ir.captions = Some(s);
            }
            "backend" => parse_backend(&ctx, &child, &mut ir)?,
            "encoder" => parse_encoder(&ctx, &child, &mut ir)?,
            "system_fonts" => {
                let b = child.pos.first().and_then(prism_util::as_bool).ok_or_else(|| {
                    bad_loc(&ctx, &child.loc, "E-SYNTAX", "`system_fonts` expects `true` or `false`")
                })?;
                ir.system_fonts = Some(b);
            }
            "portable" => {
                let b = child.pos.first().and_then(prism_util::as_bool).ok_or_else(|| {
                    bad_loc(&ctx, &child.loc, "E-SYNTAX", "`portable` expects `true` or `false`")
                })?;
                ir.portable = b;
            }
            "set" => parse_set(&ctx, &child, &mut ir)?,
            "params" => ir.params = Some(parse_params(&ctx, &child)?),
            "shader_layer" => ir.shader_layers.push(parse_shader_layer(&ctx, &child)?),
            "audio_track" => ir.audio_tracks.push(parse_audio_track(&ctx, &child)?),
            "scene" => ir.scenes.push(parse_scene(&ctx, &child, &mut ir.rust_escapes)?),
            "enum" => {
                let spec = parse_tagged_enum_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(&ctx, &child.loc, "E-FFRAMES-DUPLICATE", format!("duplicate type declaration `{}`", spec.name)));
                }
                ir.tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(path, source, raw)?;
                if !seen_types.insert(spec.name.clone()) {
                    return Err(bad_loc(&ctx, &child.loc, "E-FFRAMES-DUPLICATE", format!("duplicate type declaration `{}`", spec.name)));
                }
                ir.newtypes.push(spec);
            }
            "budget" | "resource_budget" => ir.resource_budget = Some(parse_resource_budget_call(path, source, raw)?),
            "rust" => ir.rust_escapes.push(ctx.span(&child.loc)),
            other if is_svg_node(other) => ir.root_nodes.push(parse_svg_node(&ctx, &child)?),
            other => {
                let cands = KNOWN_VIDEO_DECLS.iter().chain(SVG_NODE_NAMES.iter()).copied();
                return Err(bad_suggest(&ctx, &child.loc, "E-DECL", format!("unknown declaration `{other}` inside `video`"), other, cands));
            }
        }
    }
    Ok(ir)
}

fn parse_fps(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    let v = call.pos.first().and_then(prism_util::as_i64).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-FFRAMES-FPS", "`fps` requires an integer frame rate")
    })?;
    ir.fps = v;
    ir.fps_span = ctx.span(&call.loc);
    Ok(())
}

fn parse_size(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    ir.size_span = ctx.span(&call.loc);
    if call.pos.len() == 1 {
        let preset = prism_util::as_symbol_or_string(&call.pos[0]).ok_or_else(|| {
            bad_loc(ctx, &call.pos[0].location(), "E-FFRAMES-DIMENSIONS", "`size` expects a preset (`:landscape`, `:portrait`, `:square`, `:uhd`) or `width, height`")
        })?;
        let (w, h) = match preset.as_str() {
            "landscape" => (1920, 1080),
            "portrait" => (1080, 1920),
            "square" => (1080, 1080),
            "uhd" => (3840, 2160),
            _ => return Err(bad_suggest(ctx, &call.pos[0].location(), "E-FFRAMES-DIMENSIONS", format!("unknown size preset `:{preset}`"), &preset, KNOWN_SIZE_PRESETS.iter().copied())),
        };
        ir.width = w;
        ir.height = h;
        Ok(())
    } else if call.pos.len() == 2 {
        let w = prism_util::as_i64(&call.pos[0]).ok_or_else(|| bad_loc(ctx, &call.pos[0].location(), "E-FFRAMES-DIMENSIONS", "`size` width must be an integer"))?;
        let h = prism_util::as_i64(&call.pos[1]).ok_or_else(|| bad_loc(ctx, &call.pos[1].location(), "E-FFRAMES-DIMENSIONS", "`size` height must be an integer"))?;
        ir.width = w;
        ir.height = h;
        Ok(())
    } else {
        Err(bad_loc(ctx, &call.loc, "E-FFRAMES-DIMENSIONS", "`size` expects 1 preset symbol or 2 integers (`width, height`)"))
    }
}

fn parse_background(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`background` expects a hex string or `:black` / `:white` / `:transparent`")
    })?;
    ir.background = match raw.as_str() {
        "black" => "#000000".to_string(),
        "white" => "#ffffff".to_string(),
        "transparent" => "transparent".to_string(),
        other => other.to_string(),
    };
    Ok(())
}

fn parse_media_dir(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    let dir = call.pos.first().and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`media_dir` requires a directory string")
    })?;
    ir.media_dir = Some(dir);
    if let Some(v) = call.kw_get("stereo") {
        ir.media_stereo = prism_util::as_bool(v).ok_or_else(|| {
            bad_loc(ctx, &v.location(), "E-SYNTAX", "`stereo:` expects `true` or `false`")
        })?;
    }
    Ok(())
}

fn parse_backend(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    let node = call.pos.first().ok_or_else(|| bad_loc(ctx, &call.loc, "E-SYNTAX", "`backend` requires `:cpu`, `:skia_cpu`, `:skia_metal`, or `:skia_vulkan`"))?;
    let raw = prism_util::as_symbol_or_string(node).ok_or_else(|| bad_loc(ctx, &node.location(), "E-SYNTAX", "`backend` expects a symbol or string"))?;
    ir.backend = VideoBackend::from_name(&raw).ok_or_else(|| {
        bad_suggest(ctx, &node.location(), "E-SYNTAX", format!("unknown backend `:{raw}`"), &raw, VideoBackend::ALL_NAMES.iter().copied())
    })?;
    ir.backend_explicit = true;
    ir.backend_span = ctx.span(&call.loc);
    Ok(())
}

fn parse_encoder(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    let node = call.pos.first().ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-FFRAMES-ENCODER", "`encoder` requires `:auto`, `:videotoolbox`, `:h264`, `:libx264`, `:h265`, or `:libx265`")
    })?;
    let raw = prism_util::as_symbol_or_string(node).ok_or_else(|| {
        bad_loc(ctx, &node.location(), "E-FFRAMES-ENCODER", "`encoder` expects a symbol or string")
    })?;
    let kind = VideoEncoder::from_name(&raw).ok_or_else(|| {
        bad_suggest(ctx, &node.location(), "E-FFRAMES-ENCODER", format!("unknown encoder `:{raw}`"), &raw, VideoEncoder::ALL_NAMES.iter().copied())
    })?;
    let crf = match call.kw_get("crf") {
        Some(v) => {
            let n = prism_util::as_i64(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-ENCODER", "`crf:` expects an integer in 0..=51"))?;
            Some(u8::try_from(n).map_err(|_| bad_loc(ctx, &v.location(), "E-FFRAMES-ENCODER", format!("invalid encoder `crf` {n} (must be in 0..=51)")))?)
        }
        None => None,
    };
    let bitrate = match call.kw_get("bitrate") {
        Some(v) => Some(prism_util::as_i64(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-ENCODER", "`bitrate:` expects a positive integer"))?),
        None => None,
    };
    let preset = match call.kw_get("preset") {
        Some(v) => Some(prism_util::as_symbol_or_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-ENCODER", "`preset:` expects a string or symbol"))?),
        None => None,
    };
    ir.encoder = Some(EncoderConfig { kind, crf, bitrate, preset, span: ctx.span(&call.loc) });
    Ok(())
}

fn parse_set(ctx: &Ctx<'_>, call: &DslCall<'_>, ir: &mut VideoIr) -> Result<(), CompileError> {
    if call.pos.len() != 2 {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", "`set` expects `set :key, value`"));
    }
    let k = prism_util::as_symbol_or_string(&call.pos[0]).ok_or_else(|| bad_loc(ctx, &call.pos[0].location(), "E-SYNTAX", "`set` key must be a symbol"))?;
    let v = &call.pos[1];
    match k.as_str() {
        "fps" => {
            ir.fps = prism_util::as_i64(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-FPS", "`set :fps` expects an integer"))?;
            ir.fps_span = ctx.span(&v.location());
        }
        "rust" => match prism_util::as_symbol_or_string(v).as_deref() {
            Some("none") => ir.pure_dsl = true,
            Some("allow") => ir.pure_dsl = false,
            _ => return Err(bad_loc(ctx, &v.location(), "E-SYNTAX", "`set :rust` expects `:none` or `:allow`")),
        },
        "fips" => match prism_util::as_symbol_or_string(v).as_deref() {
            Some("strict") => ir.fips_strict = true,
            Some("off") => ir.fips_strict = false,
            _ => return Err(bad_loc(ctx, &v.location(), "E-SYNTAX", "`set :fips` expects `:strict` or `:off`")),
        },
        "pqc" => match prism_util::as_symbol_or_string(v).as_deref() {
            Some("strict") => ir.pqc_strict = true,
            Some("off") => ir.pqc_strict = false,
            _ => return Err(bad_loc(ctx, &v.location(), "E-SYNTAX", "`set :pqc` expects `:strict` or `:off`")),
        },
        "sandbox" => match prism_util::as_symbol_or_string(v).as_deref() {
            Some("strict") => ir.sandbox_strict = true,
            Some("off") => ir.sandbox_strict = false,
            _ => return Err(bad_loc(ctx, &v.location(), "E-SYNTAX", "`set :sandbox` expects `:strict` or `:off`")),
        },
        _ => return Err(bad_suggest(ctx, &call.pos[0].location(), "E-SYNTAX", format!("unknown `set` key `:{k}`"), &k, KNOWN_SET_KEYS.iter().copied())),
    }
    Ok(())
}

fn parse_duration_call(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<DurationSpec, CompileError> {
    if let Some(p) = call.pos.first() {
        if prism_util::as_symbol_or_string(p).as_deref() == Some("auto") {
            return Ok(DurationSpec::Auto);
        }
        if let Some(secs) = as_num(p) {
            return Ok(DurationSpec::Seconds(secs));
        }
        return Err(bad_loc(ctx, &p.location(), "E-FFRAMES-DURATION", "`duration` expects `:auto`, seconds, or `seconds:` / `frames:` / `timecode:` / `from_audio:`"));
    }
    parse_duration_kws(ctx, call, false)
}

fn parse_duration_kws(ctx: &Ctx<'_>, call: &DslCall<'_>, allow_duration_kw: bool) -> Result<DurationSpec, CompileError> {
    if allow_duration_kw {
        if let Some(v) = call.kw_get("duration") {
            if let Some(secs) = as_num(v) {
                return Ok(DurationSpec::Seconds(secs));
            }
            if let Some(tc) = prism_util::as_string(v) {
                return Ok(DurationSpec::Timecode(tc));
            }
            return Err(bad_loc(ctx, &v.location(), "E-FFRAMES-DURATION", "`duration:` expects seconds or timecode string"));
        }
    }
    if let Some(v) = call.kw_get("seconds") {
        let s = as_num(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-DURATION", "`seconds:` expects a number"))?;
        return Ok(DurationSpec::Seconds(s));
    }
    if let Some(v) = call.kw_get("frames") {
        let f = prism_util::as_i64(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-DURATION", "`frames:` expects an integer"))?;
        return Ok(DurationSpec::Frames(f));
    }
    if let Some(v) = call.kw_get("timecode") {
        let tc = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-DURATION", "`timecode:` expects a string"))?;
        return Ok(DurationSpec::Timecode(tc));
    }
    if let Some(v) = call.kw_get("from_audio") {
        let f = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-DURATION", "`from_audio:` expects a file string"))?;
        return Ok(DurationSpec::FromAudio(f));
    }
    Err(bad_loc(ctx, &call.loc, "E-FFRAMES-DURATION", "duration requires `seconds:`, `frames:`, `timecode:`, `from_audio:`, or `:auto`"))
}

fn parse_params(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<ParamsSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`params` requires a struct name (e.g. `:VideoArgs`)")
    })?;
    let Some(ref block) = call.block else {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", "`params` requires a `do ... end` block"));
    };
    let mut fields = Vec::new();
    for raw in collect_block_call_nodes(block, ctx, "params")? {
        let c = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
        if c.name != "field" {
            return Err(bad_suggest(ctx, &c.loc, "E-DECL", format!("expected `field` inside `params`, found `{}`", c.name), &c.name, ["field"]));
        }
        let fname = c.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| bad_loc(ctx, &c.loc, "E-SYNTAX", "`field` requires a name"))?;
        let ty_node = c.pos.get(1).ok_or_else(|| bad_loc(ctx, &c.loc, "E-SYNTAX", "`field` requires a scalar type"))?;
        let ty_str = prism_util::as_symbol_or_string(ty_node).ok_or_else(|| bad_loc(ctx, &ty_node.location(), "E-SYNTAX", "field type must be a symbol"))?;
        let ty = match ty_str.as_str() {
            "int" => ScalarType::I64,
            "float" => ScalarType::F64,
            other => ScalarType::from_dsl(other).ok_or_else(|| {
                bad_suggest(ctx, &ty_node.location(), "E-SYNTAX", format!("unknown param field type `:{other}`"), other, ["string", "i32", "i64", "f64", "bool"])
            })?,
        };
        let default = c.kw_get("default").map(|v| {
            if let Some(s) = prism_util::as_string(v) { format!("\"{}\"", s.escape_default()) }
            else if let Some(b) = prism_util::as_bool(v) { b.to_string() }
            else if let Some(i) = prism_util::as_i64(v) { i.to_string() }
            else if let Some(f) = prism_util::as_f64(v) { format!("{f:?}") }
            else { String::from_utf8_lossy(v.location().as_slice()).into_owned() }
        });
        fields.push(ParamField { name: fname, ty, default, span: ctx.span(&c.loc) });
    }
    Ok(ParamsSpec { name, fields, span: ctx.span(&call.loc) })
}

fn parse_shader_layer(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<ShaderLayerSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`shader_layer` requires a name symbol")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(ctx, &call.loc, "E-FFRAMES-SHADER-REF", format!("invalid `shader_layer` identifier `{name}`")));
    }
    let (source, compiled) = if let Some(v) = call.kw_get("rbst") {
        let rel = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`rbst:` expects a file path string"))?;
        r2r_core::fs_util::validate_rel_path(&rel).map_err(|msg| {
            bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-REF", format!("unsafe `rbst:` path `{rel}`: {msg}"))
        })?;
        let resolved = resolve_relative(ctx.path, &rel);
        let glsl_src = std::fs::read_to_string(&resolved).map_err(|e| {
            bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-REF", format!("failed to read shader `{}`: {e}", resolved.display()))
        })?;
        let ir = r2r_glsl::compile(&resolved.display().to_string(), &glsl_src)?;
        (ShaderSourceKind::RbstFile(rel), Some(ir))
    } else if let Some(v) = call.kw_get("source") {
        let inline = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`source:` expects a string"))?;
        let ir = r2r_glsl::compile(&format!("{}#{name}", ctx.path), &inline)?;
        (ShaderSourceKind::InlineRbst(inline), Some(ir))
    } else if let Some(v) = call.kw_get("sksl") {
        let p = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`sksl:` expects a file path string"))?;
        r2r_core::fs_util::validate_rel_path(&p).map_err(|msg| {
            bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-REF", format!("unsafe `sksl:` path `{p}`: {msg}"))
        })?;
        (ShaderSourceKind::RawSksl(p), None)
    } else if let Some(v) = call.kw_get("shadertoy") {
        let p = prism_util::as_string(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`shadertoy:` expects a file path string"))?;
        r2r_core::fs_util::validate_rel_path(&p).map_err(|msg| {
            bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-REF", format!("unsafe `shadertoy:` path `{p}`: {msg}"))
        })?;
        (ShaderSourceKind::RawShadertoy(p), None)
    } else {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", "`shader_layer` requires `rbst:`, `source:`, `sksl:`, or `shadertoy:`"));
    };

    let mut uniforms = Vec::new();
    if let Some(ref block) = call.block {
        for raw in collect_block_call_nodes(block, ctx, "shader_layer")? {
            let c = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
            if c.name != "uniform" {
                return Err(bad_suggest(ctx, &c.loc, "E-DECL", format!("expected `uniform` inside `shader_layer`, found `{}`", c.name), &c.name, ["uniform"]));
            }
            uniforms.push(parse_shader_uniform(ctx, &c)?);
        }
    }
    Ok(ShaderLayerSpec { name, source, compiled, uniforms, span: ctx.span(&call.loc) })
}

pub fn parse_shader_uniform(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<ShaderUniformBinding, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`uniform` requires a uniform name")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(ctx, &call.loc, "E-FFRAMES-SHADER-REF", format!("invalid `uniform` identifier `{name}`")));
    }
    let value = if let Some(img) = call.kw_get("image") {
        let rel = prism_util::as_string(img).ok_or_else(|| {
            bad_loc(ctx, &img.location(), "E-SYNTAX", "`image:` expects a relative file path string")
        })?;
        r2r_core::fs_util::validate_rel_path(&rel).map_err(|msg| {
            bad_loc(ctx, &img.location(), "E-FFRAMES-SHADER-REF", format!("unsafe `image:` path `{rel}`: {msg}"))
        })?;
        UniformExpr::Image(rel)
    } else if let Some(anim) = call.kw_get("animate") {
        UniformExpr::Animate(parse_uniform_animate_hash(ctx, anim)?)
    } else if let Some(v) = call.pos.get(1) {
        if let Some(i) = prism_util::as_i64(v) {
            UniformExpr::Int(i)
        } else if let Some(f) = prism_util::as_f64(v) {
            UniformExpr::Float(f)
        } else if let Some(s) = prism_util::as_string(v) {
            UniformExpr::Color(s)
        } else if let Some(nums) = as_f64_vec(v) {
            match nums.as_slice() {
                [a, b] => UniformExpr::Vec2([*a, *b]),
                [a, b, c] => UniformExpr::Vec3([*a, *b, *c]),
                [a, b, c, d] => UniformExpr::Vec4([*a, *b, *c, *d]),
                _ => return Err(bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-UNIFORM-TYPE", "vector uniform expects 2, 3, or 4 numeric elements")),
            }
        } else {
            return Err(bad_loc(ctx, &v.location(), "E-FFRAMES-SHADER-UNIFORM-TYPE", "unsupported uniform literal"));
        }
    } else {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", "`uniform` requires a value, `image: \"...\"`, or `animate: { ... }`"));
    };
    Ok(ShaderUniformBinding { name, value, span: ctx.span(&call.loc) })
}

fn parse_audio_track(ctx: &Ctx<'_>, call: &DslCall<'_>) -> Result<AudioTrackSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`audio_track` requires a name")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", format!("invalid `audio_track` identifier `{name}`")));
    }
    let file = call.kw_get("file").and_then(prism_util::as_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`audio_track` requires `file: \"...\"`")
    })?;
    let start = match call.kw_get("start") {
        Some(v) => as_num(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`start:` expects a number"))?,
        None => 0.0,
    };
    let volume = match call.kw_get("volume") {
        Some(v) => as_num(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-SYNTAX", "`volume:` expects a number"))?,
        None => 1.0,
    };
    Ok(AudioTrackSpec { name, file, start, volume, span: ctx.span(&call.loc) })
}

fn parse_scene(ctx: &Ctx<'_>, call: &DslCall<'_>, rust_escapes: &mut Vec<Span>) -> Result<SceneSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(ctx, &call.loc, "E-SYNTAX", "`scene` requires a name symbol")
    })?;
    if !is_valid_ident(&name) {
        return Err(bad_loc(ctx, &call.loc, "E-SYNTAX", format!("invalid `scene` identifier `{name}`")));
    }
    let duration = parse_duration_kws(ctx, call, true)?;
    let duration_span = call
        .kw_entry("duration")
        .or_else(|| call.kw_entry("seconds"))
        .or_else(|| call.kw_entry("frames"))
        .or_else(|| call.kw_entry("timecode"))
        .or_else(|| call.kw_entry("from_audio"))
        .map(|(_, v)| ctx.span(&v.location()))
        .unwrap_or_else(|| ctx.span(&call.loc));
    let (overlap, overlap_span) = match call.kw_entry("overlap") {
        Some((_, v)) => {
            let n = as_num(v).ok_or_else(|| bad_loc(ctx, &v.location(), "E-FFRAMES-OVERLAP", "`overlap:` expects a number"))?;
            (Some(n), Some(ctx.span(&v.location())))
        }
        None => (None, None),
    };
    let mut nodes = Vec::new();
    if let Some(ref block) = call.block {
        for raw in collect_block_call_nodes(block, ctx, "scene")? {
            let child = DslCall::from_call(&raw, ctx.index, ctx.path, ctx.source)?;
            if child.name == "rust" {
                rust_escapes.push(ctx.span(&child.loc));
            } else if is_svg_node(&child.name) {
                nodes.push(parse_svg_node(ctx, &child)?);
            } else {
                return Err(bad_suggest(ctx, &child.loc, "E-DECL", format!("unknown declaration `{}` inside `scene`", child.name), &child.name, SVG_NODE_NAMES.iter().copied()));
            }
        }
    }
    Ok(SceneSpec { name, duration, duration_span, overlap, overlap_span, nodes, span: ctx.span(&call.loc) })
}

fn is_valid_ident(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn resolve_relative(base_file: &str, rel: &str) -> PathBuf {
    let rel_path = Path::new(rel);
    if let Some(parent) = Path::new(base_file).parent() {
        if !parent.as_os_str().is_empty() {
            return parent.join(rel_path);
        }
    }
    rel_path.to_path_buf()
}

pub fn as_num(node: &ruby_prism::Node<'_>) -> Option<f64> {
    prism_util::as_f64(node).or_else(|| prism_util::as_i64(node).map(|i| i as f64))
}

pub fn as_f64_vec(node: &ruby_prism::Node<'_>) -> Option<Vec<f64>> {
    let arr = node.as_array_node()?;
    let mut out = Vec::new();
    for elem in arr.elements().iter() {
        out.push(as_num(&elem)?);
    }
    Some(out)
}


pub fn collect_block_call_nodes<'a>(
    block: &ruby_prism::BlockNode<'a>,
    ctx: &Ctx<'_>,
    owner: &str,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else { return Ok(Vec::new()); };
    let Some(stmts) = body.as_statements_node() else {
        let span = prism_util::node_token_span(ctx.index, ctx.source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(ctx.path, span, "E-SYNTAX", format!("expected DSL calls inside `{owner}` block"))));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            let span = prism_util::node_token_span(ctx.index, ctx.source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(ctx.path, span, "E-SYNTAX", "expected a DSL call statement")));
        };
        out.push(call);
    }
    Ok(out)
}

pub fn bad_loc(ctx: &Ctx<'_>, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = prism_util::loc_byte_range(ctx.source, loc);
    Diagnostic::bad(ctx.path, ctx.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

pub fn bad_suggest<'a, I>(
    ctx: &Ctx<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    msg: impl Into<String>,
    word: &str,
    candidates: I,
) -> CompileError
where
    I: IntoIterator<Item = &'a str>,
{
    let (s, e) = prism_util::loc_byte_range(ctx.source, loc);
    Diagnostic::bad(ctx.path, ctx.source, s, e, code, msg, Some(word), candidates)
}
