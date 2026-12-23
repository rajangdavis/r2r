# r2r-midir

Native Rust `r2r` compiler domain for declarative MIDI routing, device control, SysEx protocols, and real-time harmonic analysis backed by `midir = "0.10"`.

## DSL Overview

Specifications open with a single top-level `midi "name" do ... end` block:

```ruby
midi "studio_rig", version: "0.1.0" do
  set :rust, :none
  set :ignore, :active_sensing

  input  :controller, match: "Controller"
  output :synth,      match: "Synth"
  output :virt_out,   virtual: true, name: "Studio Virtual Out"

  device :synth_a, port: :synth, channel: 1 do
    cc :cutoff, number: 74, range: 0..127
    pc :preset, range: 0..127
    sysex :handshake, hex: "F0 7E 7F 06 01 F7"
  end

  on :cc, from: :controller, channel: 1, cc: 74 do
    send_cc :synth, channel: 1, cc: 74
    forward :virt_out
  end

  analyze :harmony, from: :controller, mode: :chroma_dft, decay_ms: 250

  law :cutoff_midpoint do
    assert_cc :synth_a, :cutoff, value: 64, bytes: "B0 4A 40"
  end
end
```

## Emitted Crate Structure

Compiling a `midi` specification emits a self-contained, `#![forbid(unsafe_code)]` Rust crate:

- `Cargo.toml` — depends on `midir = "0.10"` (edition 2021)
- `src/lib.rs` — crate root exporting `protocol`, `runtime`, and optional `analysis`
- `src/protocol.rs` — `MidiChannel`, `U7`, `MidiMessage` encode/decode, strict SysEx hex validation, typed device builders, headless `MidiTransport` + `MockTransport`, route dispatcher, and generated `#[cfg(test)]` law checks
- `src/analysis.rs` — emitted when `analyze` declarations are present; zero-dependency `#[repr(C)] MidiAnalysisFrame` (12-bit pitch-class mask, 12-bin chroma, 6-harmonic $\mathbb{Z}/12\mathbb{Z}$ DFT) and `HarmonyTracker`
- `src/runtime.rs` — thread-safe cached `midir` output transport, deterministic port matching, Unix `#[cfg(unix)]` virtual port helpers, and input listener wiring
- `src/main.rs` — minimal CLI entrypoint (`--list-ports` or live runner)

## Compile-Time Invariants

- `E-MIDI-ROOT` / `E-MIDI-SYNTAX`: single `midi` root block and validated directive/keyword syntax
- `E-MIDI-PORT`: unique port names, non-empty `match:` or virtual `name:`, resolved references, and strict input/output direction checking
- `E-MIDI-CHANNEL`: channels enforced to `1..=16`
- `E-MIDI-U7`: CC numbers, values, PC programs, and range bounds enforced to `0..=127`
- `E-MIDI-RANGE`: range `min <= max` (handles both inclusive `..` and exclusive `...` Ruby ranges)
- `E-MIDI-SYSEX`: even-length hex framed by `F0`..`F7` with 7-bit (`<= 0x7F`) interior payload bytes
- `E-MIDI-DEVICE`: unique device names and unique CC/PC/SysEx names per device
- `E-MIDI-ANALYZE`: unique analysis names and positive `decay_ms` when specified
- `E-MIDI-LAW`: resolved device/control targets and valid expected hex byte sequences

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`). Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
