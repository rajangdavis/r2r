# r2r-dsp

Native Rust `r2r` compiler domain (`dsp` root, `audio` domain) for real-time audio DSP synthesis and effects graphs: lock-free standalone streaming (`cpal` + `ringbuf`), DAW plugins (`nih-plug` VST3/CLAP with optional `baseview`/`wgpu` UI scaffold), `fundsp` `AudioUnit` bridging, and optional zero-dependency `#![no_std]` embedded targets (including `r2r-zero-dsl` `over: :direct` kernel hooks).

## DSL Overview

Specifications open with a single top-level `dsp "name" do ... end` block:

```ruby
dsp "warm_saturator", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 48000
  set :channels, 2
  set :block_size, 128
  set :target, :all
  set :plugin_format, [:vst3, :clap]
  set :ui, :none
  set :denormal_flush, true

  param :drive,   type: :float, min: 1.0,  max: 24.0,    default: 4.0,    unit: :db,     curve: :linear, smooth_ms: 5.0
  param :cutoff,  type: :float, min: 80.0, max: 18000.0, default: 6000.0, unit: :hz,     curve: :log,    smooth_ms: 10.0
  param :mix,     type: :float, min: 0.0,  max: 1.0,     default: 1.0,    unit: :linear, curve: :linear, smooth_ms: 5.0
  param :bypass,  type: :bool,  default: false

  node :sat,     :tanh_drive, drive: :drive
  node :lpf,     :lowpass,    cutoff: :cutoff, q: 0.707
  node :limiter, :limiter,    threshold_db: -0.5
  node :blend,   :mix,        mix: :mix

  chain [:input, :sat, :lpf, :limiter, :blend, :output]

  law :no_nan_output
  law :bounded_output, max_abs: 1.5
  law :param_clamp
  law :cross_rate_stable
  law :bypass_identity
end
```

## Targets & Emitted Crate Structure

- `target: :embedded` — emits a genuine `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation crate (`src/lib.rs`, `src/frame.rs`, `src/graph.rs`) with optional `fundsp` (`default-features = false`) adapter.
- `target: :standalone` — adds lock-free `cpal` + `ringbuf` real-time audio driver (`src/standalone.rs`, `src/main.rs`).
- `target: :plugin` — adds `nih-plug` VST3/CLAP plugin integration (`src/plugin.rs`) and optional `baseview`/`wgpu` editor scaffold.
- `target: :all` — emits the `#![no_std]`-ready DSP core plus feature-gated `standalone`, `plugin`, and `fundsp-adapter` modules.

## Compile-Time Invariants

- `E-DSP-SYNTAX`: single `dsp` root block, valid identifiers/semver, known `set` keys and directive syntax
- `E-DSP-DUPLICATE`: unique `param`, `node`, and `law` names (rejects reserved `:input`/`:output` node names)
- `E-DSP-PARAM-RANGE`: finite ordered bounds (`min < max`), in-range defaults, positive `min` for `:log` curves, non-negative `smooth_ms`, and valid enum values/defaults
- `E-DSP-CHANNELS`: `in_channels`, `out_channels`, and node `channels` enforced to `1..=16`
- `E-DSP-BLOCK`: power-of-two `block_size` (`16..=8192`), `sample_rate` (`8000..=384000`), and bounded static delay `max_ms` (`0.5..=5000.0`)
- `E-DSP-RT-ALLOC`: fail-closed rejection of inline `rust` escapes under `set :rust, :none` and heap-allocating/blocking real-time constructs
- `E-DSP-NODE`: known node kinds, resolved route endpoints and parameter references, valid `:direct_kernel` symbols, and at least one route reaching `:output`
- `E-DSP-CYCLE`: deterministic DAG topological sort rejecting zero-delay feedback cycles (feedback edges allowed only from `:delay` nodes)
- `E-DSP-LAW`: valid law names, positive finite `max_abs` for `:bounded_output`, and required `:bypass` bool param for `:bypass_identity`

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`). Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
