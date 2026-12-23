# fframes_dsl (`r2r-fframes`)

Native Rust programmatic video domain (`fframes_dsl`, `video` root keyword, crate `r2r-fframes`) on `r2r-core` targeting MIT-licensed [`fframes` 1.4.2](https://github.com/dmtrKovalenko/fframes).

## Features

- **Pure-DSL video specs (`set :rust, :none`):** Typed `fps`, `size` (`:landscape`, `:portrait`, `:square`, `:uhd`, or `width, height`), `duration` (`seconds:`, `frames:`, `timecode:`, `from_audio:`, or `:auto`), `scene` timelines, `audio_track`, WebVTT `captions`, and SVG/Skia primitives (`rect`, `circle`, `text`, `path`, `image`, `shader`, `lottie`, `caption_track`, `group`).
- **Upstream `fframes 1.4.2` codegen:** Emits `FFramesContext`, `Svgr`, `Color::hex`, `Overlap::Previous`, `Transform::translate`, `fframes::timeline!(at ..., animate ... => ..., fframes::animation::Easing::...)`, cached `KeyFramesAnimation<...>` fields on scene structs, and `fframes_skia_renderer` / `fframes_native_player` CLI wiring.
- **Deep `glsl_dsl` <-> `fframes_dsl` composition:** `shader_layer :name, rbst: "shaders/aurora.rbst"` (or inline `source:`) compiles `.rbst` shaders via `r2r_glsl::emit_sksl` into `shaders/<name>.sksl` with compile-time checking of uniform names, exact `vec3`/`vec4`/color/`image` (`GlslType::Shader`) types, declared ranges, built-ins (`iTime`, `iResolution`, `iTimeDelta`, `iFrame`, `u_time`, `u_res`, `u_resolution`, `u_time_delta`, `u_frame`), per-scene `uniform` overrides, and rounded-rect `rx:` `<clipPath>` clipping.
- **Smart Skia backend default:** Automatically defaults to headless CPU Skia (`:skia_cpu`) whenever `shader_layer` is declared and `backend` is omitted, and refuses explicit `backend :cpu` + `shader_layer` with `E-FFRAMES-SHADER-BACKEND`.
- **HD video encoder & system font defaults:** Emits BT.709 color matrix and 12 Mbps hardware H.264 (`h264_videotoolbox` via the `videotoolbox` feature on macOS, zero GPL) by default, with optional `encoder :auto | :videotoolbox | :h264 | :libx264 | :h265 | :libx265` (`crf:`, `bitrate:`, `preset:`) and `system_fonts true | false` (auto-enabled when `media_dir` is omitted so typography renders without missing-font warnings).
- **Portable CI & headless frame laws:** Emits `fframes/build-portable` on non-Windows native targets and generates `tests/frame_laws.rs` using `fframes::Previewer` plus `shaders_compile_sksl` SkSL compilation checks.
- **Compile-time invariants:** Enforces 15 `E-FFRAMES-*` checks (zero-geometry, FPS/dimension bounds, overlap bounds, timeline ordering, font weight `1..=1000`, safe relative shader/image paths, shader backend compatibility, and pure-DSL rules) plus deterministic `r2r-manifest.json` and opt-in `--fips`/`--pqc`.

## Quick Example

```ruby
video "launch_reel", version: "0.1.0" do
  set :rust, :none
  fps 60
  size :landscape
  background "#0B1014"
  portable true
  backend :skia_cpu

  shader_layer :aurora, rbst: "shaders/aurora.rbst" do
    uniform :u_speed, 1.4
  end

  scene :intro, duration: 4.5 do
    shader :aurora, x: 0, y: 0, width: 1920, height: 1080, rx: 32, opacity: 0.9 do
      uniform :u_speed, animate: { from: 0.8, to: 2.0, start: 0.0, stop: 4.5, easing: :ease_in_out }
    end
    text "r2r native video", x: 120, y: 116, font_size: 28, font_weight: 600, fill: "#F4F7F6" do
      animate :opacity, at: 0.0, to_time: 0.8, from: 0.0, to: 1.0, easing: :ease_out
    end
  end
end
```

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).

Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
