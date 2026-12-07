use r2r_core::{Domain, Effect, Profiler};
use r2r_fframes::ir::{VideoBackend, VideoEncoder};
use r2r_fframes::{build_reflection, compile, emit_files, FframesDomain};

const INLINE_AURORA_SHADER: &str = r#"
shader "aurora" do
  target :sksl
  varying :v_uv, :vec2
  uniform :u_time, :float, default: 0.0
  uniform :u_res, :vec2, default: [1920.0, 1080.0]
  uniform :u_time_delta, :float, default: 0.016
  uniform :u_frame, :int, default: 0
  uniform :u_speed, :float, default: 0.6, range: 0.0..5.0
  uniform :u_palette, :int, default: 0, range: 0..3
  uniform :u_tint, :vec3, default: [1.0, 0.2, 0.4]
  uniform :u_accent, :vec4, default: [0.1, 0.8, 0.9, 1.0]
  fragment do
    uv = v_uv
    w = 0.5 + 0.5 * sin(uv.x * 6.28318 + u_time * u_speed)
    vec4(u_tint * w * u_accent.rgb, u_accent.a)
  end
end
"#;

const INLINE_IMAGE_GLASS_SHADER: &str = r#"
shader "glass_card" do
  target :sksl
  uniform :u_src, :image
  uniform :uBackdrop, :shader
  uniform :u_mix, :float, default: 0.5, range: 0.0..1.0
  fragment do
    src_c = sample(u_src, v_uv)
    bg_c = sample(uBackdrop, frag_coord.xy)
    vec4(mix(bg_c.rgb, src_c.rgb, u_mix), 1.0)
  end
end
"#;

fn assert_err_code(src: &str, expected: &str) {
    let err = compile("test.rbst", src).expect_err(&format!("expected error {expected}"));
    let codes: Vec<&str> = err
        .diagnostics
        .iter()
        .filter_map(|d| d.code.as_deref())
        .collect();
    assert!(
        codes.contains(&expected),
        "expected diagnostic code {expected}, got {:?}: {}",
        codes,
        err.render(Some(src))
    );
}

#[test]
fn compiles_multi_scene_video_with_inline_glsl_shader_params_and_fframes_142_api() {
    let src = format!(
        r##"
video "launch_reel", version: "1.2.0" do
  fps 60
  size :landscape
  background "#0d0d0d"
  duration :auto
  media_dir "media", stereo: true
  captions "subs.vtt"
  portable true
  set :rust, :none
  set :fips, :strict
  set :pqc, :strict

  newtype :FrameCount, :i32, min: 1
  enum :RenderQuality do
    variant :Draft
    variant :Broadcast
  end
  budget max_rss_mb: 512, max_p99_ms: 40

  params :VideoArgs do
    field :title, :string, default: "R2R Launch"
    field :edition, :i32, default: 2026
  end

  shader_layer :aurora, source: <<~RBST do
{INLINE_AURORA_SHADER}
  RBST
    uniform :u_speed, 1.2
    uniform :u_palette, 1
    uniform :u_tint, animate: {{ from: "#ff1e42", to: "#29f5c2", start: 0.0, stop: 2.0, easing: :ease_in_out }}
    uniform :u_accent, animate: {{ from: "#ffffff", to: "#0ea5e9", start: 0.0, stop: 1.5, easing: :ease_out }}
  end

  audio_track :music, file: "music.mp3", start: 0.0, volume: 0.8

  scene :intro, duration: 3.0 do
    shader :aurora, x: 0, y: 0, width: 1920, height: 1080, rx: 32 do
      uniform :u_speed, animate: {{ from: 0.5, to: 2.4, start: 0.0, stop: 3.0, easing: :ease_out }}
    end
    group id: "hero", opacity: 1.0 do
      animate :transform, at: 0.0, from: [0, 60], to: [0, 0], easing: :spring, mass: 1.0, stiffness: 180.0, damping: 20.0
      rect x: 100, y: 100, width: 400, height: 200, rx: 16, fill: "#ff1e42" do
        animate :opacity, at: 0.0, to_time: 0.5, from: 0.0, to: 1.0, easing: :ease_out
        animate :fill, at: 0.0, to_time: 1.5, from: "#ffffff", to: "#0ea5e9", easing: :ease_in_out
      end
      text "Hello", x: 120, y: 540, font_family: "JetBrains Mono", font_size: 74, font_weight: 600, fill: "#ffffff", text_anchor: "start"
    end
  end

  scene :outro, timecode: "00:00:02.5", overlap: 0.4 do
    circle cx: 960, cy: 540, r: 120, fill: "#29f5c2" do
      animate :r, at: 0.0, to_time: 1.0, from: 60, to: 140, cubic_bezier: [0.2, 0.7, 0.2, 1.0]
    end
    lottie file: "confetti.json", start: 0.5, x: 660, y: 240, width: 600, looping: true
    caption_track x: 160, y: 920, font_family: "Inter", font_size: 48, fill: "#ffffff"
  end
end
"##
    );

    let ir = compile("launch_reel.rbst", &src).expect("compile launch_reel");
    assert_eq!(ir.fps, 60);
    assert_eq!(ir.width, 1920);
    assert_eq!(ir.height, 1080);
    assert!(!ir.backend_explicit);
    assert_eq!(ir.effective_backend(), VideoBackend::SkiaCpu);
    assert!(ir.pure_dsl && ir.fips_strict && ir.pqc_strict);

    let files = emit_files(&ir);
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert!(cargo.contains("fframes = { version = \"1.4\""));
    assert!(cargo.contains("[target.'cfg(target_os = \"macos\")'.dependencies]"));
    assert!(cargo.contains("fframes_skia_renderer = { version = \"1.4\", features = [\"metal\", \"cli\"] }"));
    assert!(cargo.contains("[target.'cfg(not(any(target_os = \"macos\", target_arch = \"wasm32\")))'.dependencies]"));
    assert!(cargo.contains("fframes_skia_renderer = { version = \"1.4\", features = [\"vulkan\", \"cli\"] }"));
    assert!(cargo.contains("captions"));
    assert!(cargo.contains("lottie"));
    assert!(cargo.contains("build-portable"));

    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("use fframes::StaticMediaProvider;"));
    assert!(main_rs.contains("fn main() -> std::process::ExitCode"));
    assert!(main_rs.contains("fframes::include_media_dir!(pub struct LaunchReelMedia, \"media\", stereo);"));
    assert!(main_rs.contains("let args = fframes::cli::parse::<video::VideoArgs>();"));
    assert!(main_rs.contains("let video = video::LaunchReelVideo::new(args.app.clone());"));
    assert!(main_rs.contains("LaunchReelMedia::prepare().unwrap()"));
    assert!(main_rs.contains(".args(args)"));
    assert!(main_rs.contains("SkiaRenderers { default: Some(fframes::cli::Renderer::SkiaCpu), pipeline: fframes_skia_renderer::SkiaPipelineConfig::default() }"));

    let video_rs = files.get("src/video.rs").expect("src/video.rs");
    assert!(video_rs.contains("use fframes::cli::clap;"));
    assert!(video_rs.contains("#[derive(Debug, Clone, clap::Args)]"));
    assert!(video_rs.contains("global = true"));
    assert!(video_rs.contains("#[derive(Debug)]\npub struct LaunchReelVideo {"));
    assert!(video_rs.contains("#[derive(Debug)]\npub struct IntroScene {"));
    assert!(video_rs.contains("#[derive(Debug)]\npub struct OutroScene {"));
    assert!(video_rs.contains("pub scene_intro: IntroScene,"));
    assert!(video_rs.contains("pub struct FrameCount("));
    assert!(video_rs.contains("pub enum RenderQuality"));
    assert!(video_rs.contains("const BACKGROUND_COLOR: fframes::Color = fframes::Color::hex(\"#0d0d0d\");"));
    assert!(video_rs.contains("fn render_frame<'a>(&'a self, frame: fframes::Frame, ctx: &fframes::FFramesContext<'a, '_'>) -> fframes::Svgr<'a>".replace("'_'>", "'_>").as_str()));
    assert!(video_rs.contains("{ctx.render_scenes(&frame)}"));
    assert!(video_rs.contains("&self.scene_intro as &dyn fframes::Scene"));
    assert!(video_rs.contains("fframes::AudioTrack::new(\"music.mp3\", fframes::AudioTimestamp::Second(0.0_f32)..fframes::AudioTimestamp::Eof).volume(0.8_f32)"));
    assert!(video_rs.contains("fframes::Overlap::Previous(0.4_f32)"));
    assert!(video_rs.contains("fframes::Duration::Seconds(2.5_f32)"));
    assert!(video_rs.contains("fframes::Shader::sksl(include_str!(\"../shaders/aurora.sksl\"))"));
    assert!(video_rs.contains("fframes::ShaderUniforms::new()"));
    assert!(video_rs.contains("self.shader_aurora.draw(&frame, aurora_uniforms)"));
    // Per-scene u_speed override replaced static 1.2 with cached KeyFramesAnimation<f32> on IntroScene
    assert!(video_rs.contains("pub anim_aurora_u_speed: fframes::animation::KeyFramesAnimation<f32>,"));
    assert!(video_rs.contains(".float(\"u_speed\", frame.animate(&self.anim_aurora_u_speed))"));
    assert!(!video_rs.contains(".float(\"u_speed\", 1.2_f32)"));
    // vec3 u_tint uses 3 cached f32 animations + .float3(...); vec4 u_accent uses KeyFramesAnimation<Color> + .color(...)
    assert!(video_rs.contains("pub anim_aurora_u_tint_r: fframes::animation::KeyFramesAnimation<f32>,"));
    assert!(video_rs.contains(".float3(\"u_tint\", frame.animate(&self.anim_aurora_u_tint_r), frame.animate(&self.anim_aurora_u_tint_g), frame.animate(&self.anim_aurora_u_tint_b))"));
    assert!(video_rs.contains("pub anim_aurora_u_accent: fframes::animation::KeyFramesAnimation<fframes::Color>,"));
    assert!(video_rs.contains(".color(\"u_accent\", frame.animate(&self.anim_aurora_u_accent))"));
    // Rounded-rect rx: 32 shader clipping
    assert!(video_rs.contains("<defs>"));
    assert!(video_rs.contains("<clipPath id=\"shader_clip_intro_0\">"));
    assert!(video_rs.contains("rx={32.0}"));
    assert!(video_rs.contains("<g clip-path=\"url(#shader_clip_intro_0)\">"));
    assert!(video_rs.contains("href={aurora_layer.href()}"));
    // Upstream fframes::timeline! + Transform::translate + Easing
    assert!(video_rs.contains("fframes::Transform::translate(0, 60) => fframes::Transform::translate(0, 0)"));
    assert!(video_rs.contains("fframes::animation::Easing::Spring"));
    assert!(video_rs.contains("fframes::animation::Easing::CubicBezier(0.2, 0.7, 0.2, 1.0)"));
    assert!(video_rs.contains("fframes::Color::hex(\"#ffffff\") => fframes::Color::hex(\"#0ea5e9\")"));
    assert!(video_rs.contains("impl fframes::Scene for IntroScene"));
    assert!(video_rs.contains("impl fframes::Scene for OutroScene"));

    let sksl = files.get("shaders/aurora.sksl").expect("shaders/aurora.sksl");
    assert!(sksl.contains("uniform float3 iResolution;"));
    assert!(sksl.contains("uniform float u_speed;"));
    assert!(sksl.contains("half4 main(float2 coord)"));

    let laws = files.get("tests/frame_laws.rs").expect("tests/frame_laws.rs");
    assert!(laws.contains("let options = fframes::RenderOptions::default();"));
    assert!(laws.contains("let mut previewer = fframes::Previewer::new(&video, &options)?;"));
    assert!(laws.contains("let total_frames = previewer.timeline().duration_in_frames.max(1);"));
    assert!(laws.contains("let frame = frame.min(total_frames.saturating_sub(1));"));
    assert!(laws.contains("previewer.inspect(frame)?"));
    assert!(laws.contains("previewer.svg(frame)?"));
    assert!(laws.contains("fn shaders_compile_sksl()"));
    assert!(laws.contains("fframes_skia_renderer::render::compile_shader(&fframes::Shader::sksl(include_str!(\"../shaders/aurora.sksl\"))).unwrap();"));

    let table = build_reflection(&ir);
    assert_eq!(table.compiler, "r2r-fframes");
    assert_eq!(table.domain, "video");
    assert_eq!(table.root_keyword, "video");
    assert!(table.schema_fp.starts_with("r2r1:"));
    assert_eq!(table.entrypoints[0].name, "render_frame");
    assert_eq!(table.entrypoints[0].effects, vec![Effect::Pure]);
}

#[test]
fn domain_trait_and_skia_metal_gpu_backend_single_scene_work() {
    let src = r##"
video "card_loop" do
  size 1080, 1080
  fps 30
  background :black
  duration frames: 90
  backend :skia_metal
  portable false
  rect x: 40, y: 40, width: 1000, height: 1000, fill: "#111111"
  path d: "M 0 0 L 100 100", stroke: "#ffffff", stroke_width: 2
  image href: "logo.png", x: 100, y: 100, width: 200, height: 200
end
"##;
    let domain = FframesDomain;
    assert_eq!(domain.name(), "r2r-fframes");
    let mut prof = Profiler::new("card_loop.rbst", src.len());
    let (table, files) = domain
        .compile_emit("card_loop.rbst", src, &mut prof)
        .expect("compile_emit");
    assert_eq!(table.compiler, "r2r-fframes");
    assert_eq!(table.unit_name, "card_loop");
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(cargo.contains("fframes_skia_renderer = { version = \"1.4\", features = [\"metal\", \"cli\"] }"));
    assert!(cargo.contains("fframes_native_player = { version = \"1.4\", features = [\"metal\", \"audio\"] }"));
    assert!(!cargo.contains("build-portable"));
    let main_rs = files.get("src/main.rs").unwrap();
    assert!(main_rs.contains("SkiaRenderers::gpu("));
    assert!(main_rs.contains(".preview(fframes_native_player::cli_preview)"));
    let video_rs = files.get("src/video.rs").unwrap();
    assert!(video_rs.contains("fframes::AudioMap::none()"));
}

#[test]
fn image_uniform_and_unbound_backdrop_and_multiple_instances_lower_cleanly() {
    let src = format!(
        r##"
video "glass_reel" do
  set :rust, :none
  fps 30
  size :landscape
  duration seconds: 4.0

  shader_layer :glass, source: <<~RBST do
{INLINE_IMAGE_GLASS_SHADER}
  RBST
    uniform :u_src, image: "photo.png"
    uniform :u_mix, 0.35
  end

  scene :cards, duration: 4.0 do
    shader :glass, x: 80, y: 120, width: 800, height: 600, rx: 28
    shader :glass, x: 1040, y: 120, width: 800, height: 600, rx: 28 do
      uniform :u_src, image: "alt.png"
      uniform :u_mix, 0.8
    end
  end
end
"##
    );

    let ir = compile("glass_reel.rbst", &src).expect("compile glass_reel");
    assert_eq!(ir.effective_backend(), VideoBackend::SkiaCpu);
    let files = emit_files(&ir);
    let sksl = files.get("shaders/glass.sksl").expect("shaders/glass.sksl");
    assert!(sksl.contains("uniform shader u_src;"));
    assert!(sksl.contains("uniform shader uBackdrop;"));
    assert!(sksl.contains("u_src.eval("));
    assert!(sksl.contains("uBackdrop.eval("));

    let video_rs = files.get("src/video.rs").expect("src/video.rs");
    assert!(video_rs.contains("if let Some(img) = ctx.get_image(\"photo.png\")"));
    assert!(video_rs.contains("glass_0_uniforms = glass_0_uniforms.image(\"u_src\", img);"));
    assert!(video_rs.contains("if let Some(img) = ctx.get_image(\"alt.png\")"));
    assert!(video_rs.contains("glass_1_uniforms = glass_1_uniforms.image(\"u_src\", img);"));
    assert!(video_rs.contains("let glass_0_layer = self.shader_glass.draw(&frame, glass_0_uniforms);"));
    assert!(video_rs.contains("let glass_1_layer = self.shader_glass.draw(&frame, glass_1_uniforms);"));
    assert!(video_rs.contains("href={glass_0_layer.href()}"));
    assert!(video_rs.contains("href={glass_1_layer.href()}"));
    assert!(video_rs.contains("clipPath id=\"shader_clip_cards_0\""));
    assert!(video_rs.contains("clipPath id=\"shader_clip_cards_1\""));
}

#[test]
fn enforces_all_fframes_compile_time_invariants() {
    // E-FFRAMES-DIMENSIONS
    assert_err_code("video \"v\" do\n  size 0, 1080\n  duration seconds: 2.0\nend", "E-FFRAMES-DIMENSIONS");
    assert_err_code("video \"v\" do\n  size 20000, 1080\n  duration seconds: 2.0\nend", "E-FFRAMES-DIMENSIONS");

    // E-FFRAMES-FPS
    assert_err_code("video \"v\" do\n  fps 0\n  duration seconds: 2.0\nend", "E-FFRAMES-FPS");
    assert_err_code("video \"v\" do\n  fps 300\n  duration seconds: 2.0\nend", "E-FFRAMES-FPS");

    // E-FFRAMES-ZERO-GEOMETRY
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  rect x: 0, y: 0, width: 0, height: 100\nend", "E-FFRAMES-ZERO-GEOMETRY");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  circle cx: 10, cy: 10, r: -5\nend", "E-FFRAMES-ZERO-GEOMETRY");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST\n{INLINE_AURORA_SHADER}\n  RBST\n  shader :a, x: 0, y: 0, width: 100, height: 100, rx: -4\nend"), "E-FFRAMES-ZERO-GEOMETRY");

    // E-FFRAMES-SHADER-BACKEND (explicit backend :cpu with shader_layer)
    assert_err_code(&format!("video \"v\" do\n  backend :cpu\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST\n{INLINE_AURORA_SHADER}\n  RBST\nend"), "E-FFRAMES-SHADER-BACKEND");

    // E-FFRAMES-DURATION
    assert_err_code("video \"v\" do\n  duration seconds: 0.0\nend", "E-FFRAMES-DURATION");
    assert_err_code("video \"v\" do\n  duration frames: 0\nend", "E-FFRAMES-DURATION");
    assert_err_code("video \"v\" do\n  duration timecode: \"99:99:99\"\nend", "E-FFRAMES-DURATION");
    assert_err_code("video \"v\" do\n  duration :auto\nend", "E-FFRAMES-DURATION");

    // E-FFRAMES-OVERLAP
    assert_err_code("video \"v\" do\n  scene :a, duration: 2.0, overlap: 0.5 do\n  end\nend", "E-FFRAMES-OVERLAP");
    assert_err_code("video \"v\" do\n  scene :a, duration: 2.0 do\n  end\n  scene :b, duration: 2.0, overlap: 2.0 do\n  end\nend", "E-FFRAMES-OVERLAP");
    assert_err_code("video \"v\" do\n  scene :a, duration: 2.0 do\n  end\n  scene :b, duration: 2.0, overlap: -0.2 do\n  end\nend", "E-FFRAMES-OVERLAP");

    // E-FFRAMES-TIMELINE
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  rect x: 0, y: 0, width: 10, height: 10 do\n    animate :opacity, at: -1.0, to_time: 1.0, from: 0.0, to: 1.0\n  end\nend", "E-FFRAMES-TIMELINE");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  rect x: 0, y: 0, width: 10, height: 10 do\n    animate :opacity, at: 1.0, to_time: 0.5, from: 0.0, to: 1.0\n  end\nend", "E-FFRAMES-TIMELINE");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  rect x: 0, y: 0, width: 10, height: 10 do\n    animate :opacity, at: 0.0, from: 0.0, to: 1.0, easing: :spring, stiffness: 0.0\n  end\nend", "E-FFRAMES-TIMELINE");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  rect x: 0, y: 0, width: 10, height: 10 do\n    animate :opacity, at: 0.0, to_time: 1.0, from: 0.0, to: 1.0, easing: :ease_ou\n  end\nend", "E-FFRAMES-TIMELINE");

    // E-FFRAMES-FONT-WEIGHT
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  text \"hi\", font_weight: 1200\nend", "E-FFRAMES-FONT-WEIGHT");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  text \"hi\", font_weight: \"heavy\"\nend", "E-FFRAMES-FONT-WEIGHT");

    // E-FFRAMES-SHADER-REF
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader :aurora, x: 0, y: 0, width: 100, height: 100\nend", "E-FFRAMES-SHADER-REF");

    // E-FFRAMES-SHADER-BUILTIN (including u_time, u_time_delta, u_frame)
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :iTime, 1.0\n  end\nend"), "E-FFRAMES-SHADER-BUILTIN");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_time, 1.0\n  end\nend"), "E-FFRAMES-SHADER-BUILTIN");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_time_delta, 0.016\n  end\nend"), "E-FFRAMES-SHADER-BUILTIN");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_frame, 1\n  end\nend"), "E-FFRAMES-SHADER-BUILTIN");

    // E-FFRAMES-SHADER-UNIFORM-UNKNOWN (layer and per-scene override)
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_sped, 1.0\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-UNKNOWN");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST\n{INLINE_AURORA_SHADER}\n  RBST\n  shader :a, x: 0, y: 0, width: 100, height: 100 do\n    uniform :u_sped, 1.0\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-UNKNOWN");

    // E-FFRAMES-SHADER-UNIFORM-TYPE (including image <-> float mismatches)
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_speed, [1.0, 2.0]\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-TYPE");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_speed, image: \"photo.png\"\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-TYPE");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :g, source: <<~RBST do\n{INLINE_IMAGE_GLASS_SHADER}\n  RBST\n    uniform :u_src, 1.0\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-TYPE");

    // E-FFRAMES-SHADER-UNIFORM-RANGE (layer & per-scene override)
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_speed, 9.5\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-RANGE");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST do\n{INLINE_AURORA_SHADER}\n  RBST\n    uniform :u_speed, animate: {{ from: 0.5, to: 8.0, start: 0.0, stop: 1.0 }}\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-RANGE");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :a, source: <<~RBST\n{INLINE_AURORA_SHADER}\n  RBST\n  shader :a, x: 0, y: 0, width: 100, height: 100 do\n    uniform :u_speed, 9.5\n  end\nend"), "E-FFRAMES-SHADER-UNIFORM-RANGE");

    // E-FFRAMES-PURE
    assert_err_code("video \"v\" do\n  set :rust, :none\n  duration seconds: 2.0\n  shader_layer :bg, sksl: \"shaders/bg.sksl\"\nend", "E-FFRAMES-PURE");
    assert_err_code("video \"v\" do\n  set :rust, :none\n  duration seconds: 2.0\n  rust \"println!()\"\nend", "E-FFRAMES-PURE");

    // E-FFRAMES-SHADER-REF (path traversal & absolute path refusal, including image:)
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :bg, rbst: \"../../etc/passwd\"\nend", "E-FFRAMES-SHADER-REF");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :bg, rbst: \"/etc/passwd\"\nend", "E-FFRAMES-SHADER-REF");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :bg, sksl: \"../secret.sksl\"\nend", "E-FFRAMES-SHADER-REF");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer \"../bad\", sksl: \"a.sksl\"\nend", "E-FFRAMES-SHADER-REF");
    assert_err_code(&format!("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :g, source: <<~RBST do\n{INLINE_IMAGE_GLASS_SHADER}\n  RBST\n    uniform :u_src, image: \"../secret.png\"\n  end\nend"), "E-FFRAMES-SHADER-REF");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :bg, sksl: \"shaders/bg.sksl\" do\n    uniform \"bad-ident!\", 1.0\n  end\nend", "E-FFRAMES-SHADER-REF");

    // E-FFRAMES-DUPLICATE
    assert_err_code("video \"v\" do\n  scene :a, duration: 1.0 do\n  end\n  scene :a, duration: 1.0 do\n  end\nend", "E-FFRAMES-DUPLICATE");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  shader_layer :bg, sksl: \"a.sksl\"\n  shader_layer :bg, sksl: \"b.sksl\"\nend", "E-FFRAMES-DUPLICATE");

    // E-FFRAMES-ENCODER (invalid crf, bitrate, preset, unknown encoder)
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  encoder :libx264, crf: 52\nend", "E-FFRAMES-ENCODER");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  encoder :libx264, crf: -1\nend", "E-FFRAMES-ENCODER");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  encoder :auto, bitrate: 0\nend", "E-FFRAMES-ENCODER");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  encoder :auto, bitrate: -100\nend", "E-FFRAMES-ENCODER");
    assert_err_code("video \"v\" do\n  duration seconds: 2.0\n  encoder :vp9\nend", "E-FFRAMES-ENCODER");
    let bad_preset = compile(
        "test.rbst",
        "video \"v\" do\n  duration seconds: 2.0\n  encoder :libx264, preset: \"slo\"\nend",
    )
    .expect_err("expected E-FFRAMES-ENCODER for unknown preset");
    assert_eq!(bad_preset.diagnostics[0].code.as_deref(), Some("E-FFRAMES-ENCODER"));
    assert!(bad_preset.suggestions.iter().any(|s| s == "slow"));
}

#[test]
fn encoder_defaults_single_macos_toml_header_and_system_fonts() {
    // 1. Default encoder (:auto) + shader_layer (SkiaCpu) + no media_dir -> single macOS header, videotoolbox + Skia, system_fonts auto-enabled
    let src = format!(
        r##"
video "hd_reel" do
  set :rust, :none
  fps 60
  size :landscape
  duration seconds: 3.0

  shader_layer :aurora, source: <<~RBST do
{INLINE_AURORA_SHADER}
  RBST
    uniform :u_speed, 1.0
  end

  shader :aurora, x: 0, y: 0, width: 1920, height: 1080
  text "Sharp HD", x: 120, y: 200, font_size: 64, fill: "#ffffff"
end
"##
    );
    let ir = compile("hd_reel.rbst", &src).expect("compile hd_reel");
    assert_eq!(ir.effective_encoder(), VideoEncoder::Auto);
    assert!(ir.effective_system_fonts());

    let files = emit_files(&ir);
    let cargo = files.get("Cargo.toml").unwrap();
    let macos_hdr = "[target.'cfg(target_os = \"macos\")'.dependencies]";
    assert_eq!(
        cargo.matches(macos_hdr).count(),
        1,
        "expected exactly one macOS target dependencies header, got:\n{cargo}"
    );
    assert!(cargo.contains("fframes = { version = \"1.4\", features = [\"videotoolbox\"] }"));
    assert!(cargo.contains("fframes_skia_renderer = { version = \"1.4\", features = [\"metal\", \"cli\"] }"));
    assert!(!cargo.contains("libav-agree-gpl"));

    let main_rs = files.get("src/main.rs").unwrap();
    assert!(main_rs.contains("load_system_fonts: true,"));
    assert!(main_rs.contains("#[cfg(target_os = \"macos\")]"));
    assert!(main_rs.contains("preferred_encoder: Some(\"h264_videotoolbox\"),"));
    assert!(main_rs.contains("color_matrix: fframes::YuvMatrix::Bt709,"));
    assert!(main_rs.contains("bitrate: Some(12_000_000),"));
    assert!(main_rs.contains("qmin: 2,"));
    assert!(main_rs.contains("qmax: 24,"));

    // 2. media_dir disables auto system_fonts unless explicitly overridden with system_fonts true
    let with_media = r##"
video "with_media" do
  duration seconds: 2.0
  media_dir "assets"
  text "Embedded", x: 40, y: 80, font_size: 32, fill: "#ffffff"
end
"##;
    let ir_media = compile("with_media.rbst", with_media).unwrap();
    assert!(!ir_media.effective_system_fonts());
    let main_media = emit_files(&ir_media).remove("src/main.rs").unwrap();
    assert!(main_media.contains("media: Some(&media),"));
    assert!(!main_media.contains("load_system_fonts: true"));

    let with_media_override = r##"
video "with_media_fonts" do
  duration seconds: 2.0
  media_dir "assets"
  system_fonts true
  text "Both", x: 40, y: 80, font_size: 32, fill: "#ffffff"
end
"##;
    let ir_override = compile("with_media_fonts.rbst", with_media_override).unwrap();
    assert!(ir_override.effective_system_fonts());
    let main_override = emit_files(&ir_override).remove("src/main.rs").unwrap();
    assert!(main_override.contains("media: Some(&media),"));
    assert!(main_override.contains("load_system_fonts: true,"));

    let disabled_fonts = r##"
video "no_sys_fonts" do
  duration seconds: 2.0
  system_fonts false
  rect x: 0, y: 0, width: 100, height: 100, fill: "#ffffff"
end
"##;
    let ir_no_fonts = compile("no_sys_fonts.rbst", disabled_fonts).unwrap();
    assert!(!ir_no_fonts.effective_system_fonts());
    let main_no_fonts = emit_files(&ir_no_fonts).remove("src/main.rs").unwrap();
    assert!(!main_no_fonts.contains("load_system_fonts: true"));
}

#[test]
fn explicit_encoder_directives_emit_expected_features_and_options() {
    // libx264 with crf & preset
    let src_264 = r##"
video "x264_clip" do
  duration seconds: 2.0
  encoder :libx264, crf: 18, preset: "slow"
  rect x: 0, y: 0, width: 100, height: 100, fill: "#ffffff"
end
"##;
    let ir_264 = compile("x264_clip.rbst", src_264).unwrap();
    assert_eq!(ir_264.effective_encoder(), VideoEncoder::Libx264);
    let files_264 = emit_files(&ir_264);
    let cargo_264 = files_264.get("Cargo.toml").unwrap();
    assert!(cargo_264.contains("\"h264\", \"libav-agree-gpl\""));
    assert!(!cargo_264.contains("videotoolbox"));
    let main_264 = files_264.get("src/main.rs").unwrap();
    assert!(main_264.contains("preferred_encoder: Some(\"libx264\"),"));
    assert!(main_264.contains("color_matrix: fframes::YuvMatrix::Bt709,"));
    assert!(main_264.contains("codec_params: Some(&[(\"crf\", \"18\"), (\"preset\", \"slow\")]),"));

    // :h265 alias -> Libx265
    let src_265 = r##"
video "x265_clip" do
  duration seconds: 2.0
  encoder :h265, crf: 20, preset: "medium"
  rect x: 0, y: 0, width: 100, height: 100, fill: "#ffffff"
end
"##;
    let ir_265 = compile("x265_clip.rbst", src_265).unwrap();
    assert_eq!(ir_265.effective_encoder(), VideoEncoder::Libx265);
    let files_265 = emit_files(&ir_265);
    let cargo_265 = files_265.get("Cargo.toml").unwrap();
    assert!(cargo_265.contains("\"h265\", \"libav-agree-gpl\""));
    assert!(!cargo_265.contains("videotoolbox"));
    let main_265 = files_265.get("src/main.rs").unwrap();
    assert!(main_265.contains("preferred_encoder: Some(\"libx265\"),"));
    assert!(main_265.contains("codec_params: Some(&[(\"crf\", \"20\"), (\"preset\", \"medium\")]),"));

    // :videotoolbox with explicit bitrate
    let src_vt = r##"
video "vt_clip" do
  duration seconds: 2.0
  encoder :videotoolbox, bitrate: 18_000_000
  rect x: 0, y: 0, width: 100, height: 100, fill: "#ffffff"
end
"##;
    let ir_vt = compile("vt_clip.rbst", src_vt).unwrap();
    assert_eq!(ir_vt.effective_encoder(), VideoEncoder::Videotoolbox);
    let files_vt = emit_files(&ir_vt);
    let cargo_vt = files_vt.get("Cargo.toml").unwrap();
    assert_eq!(cargo_vt.matches("[target.'cfg(target_os = \"macos\")'.dependencies]").count(), 1);
    assert!(cargo_vt.contains("fframes = { version = \"1.4\", features = [\"videotoolbox\"] }"));
    let main_vt = files_vt.get("src/main.rs").unwrap();
    assert!(!main_vt.contains("#[cfg(target_os = \"macos\")]"));
    assert!(main_vt.contains("preferred_encoder: Some(\"h264_videotoolbox\"),"));
    assert!(main_vt.contains("bitrate: Some(18_000_000),"));

    // :auto with custom bitrate
    let src_auto = r##"
video "auto_clip" do
  duration seconds: 2.0
  encoder :auto, bitrate: 16_000_000
  rect x: 0, y: 0, width: 100, height: 100, fill: "#ffffff"
end
"##;
    let ir_auto = compile("auto_clip.rbst", src_auto).unwrap();
    let main_auto = emit_files(&ir_auto).remove("src/main.rs").unwrap();
    assert!(main_auto.contains("#[cfg(target_os = \"macos\")]"));
    assert!(main_auto.contains("bitrate: Some(16_000_000),"));
}
