# r2r-audio

Native Rust `r2r` compiler domain (`audio` root, `audio` domain) for declarative real-time and offline audio DSP pipelines, STFT transient/HPSS analysis, Constant-Q Transform (CQT) pitch-class chroma + $\mathbb{Z}/12\mathbb{Z}$ DFT harmonic tracking, and lock-free `cpal` + `ringbuf` streaming.

## DSL Overview

Specifications open with a single top-level `audio "name" do ... end` block:

```ruby
audio "guitar_analyzer", version: "0.1.0" do
  set :rust, :none
  set :sample_rate, 44100
  set :channels, 1
  set :block_size, 256
  set :ring_capacity, 8192

  input      :mic,     backend: :cpal, match: "Interface", channels: 1
  output     :monitor, backend: :cpal, match: "Monitor",   channels: 2
  file_input :dry,     path: "take.wav", format: :wav
  file_output :out,    path: "out.wav"

  stft :transients, from: :mic, fft_size: 1024, hop_size: 256, window: :hann, hpss: true, low_band_hz: 70..250
  cqt  :harmony,    from: :mic, bins_per_octave: 36, min_hz: 32.7, max_hz: 4186.0, hop_size: 512

  frame :analysis, from: :harmony, stft: :transients, threshold: 0.15

  law :a440_sine do
    assert_sine_pc freq_hz: 440.0, expected_pc: 9
  end
end
```

## Emitted Crate Structure

Compiling an `audio` specification emits a self-contained, `#![forbid(unsafe_code)]` Rust crate:

- `Cargo.toml` — audio runtime stack (`cpal`, `ringbuf`, `hound`, edition 2021)
- `src/lib.rs` — crate root exporting `frame`, `spectral`, `wav`, and `runtime`
- `src/frame.rs` — zero-dependency, zero-allocation `#[repr(C)] AudioBlock<const N: usize>` and `#[repr(C)] AudioAnalysisFrame` (12-bit pitch-class mask, 12-bin chroma, 6-harmonic $\mathbb{Z}/12\mathbb{Z}$ DFT, RMS, onset strength, low-band chug energy, and bass frequency estimate)
- `src/wav.rs` — zero-dependency RIFF PCM 16-bit and IEEE float 32-bit WAV reader/writer plus deterministic synthetic signal generators
- `src/spectral.rs` — zero-dependency pure-Rust radix-2 FFT, STFT onset/low-band analyzer, sparse CQT filterbank with chroma folding & $\mathbb{Z}/12\mathbb{Z}$ DFT, `AudioPipeline`, and generated `#[cfg(test)]` law checks
- `src/runtime.rs` — lock-free `cpal` + `ringbuf::HeapRb<f32>` real-time callback driver (zero heap allocations on the audio thread) and offline file driver
- `src/main.rs` — minimal CLI entrypoint (`--list-devices`, `--wav <path>`)

## Compile-Time Invariants

- `E-AUDIO-SYNTAX`: single `audio` root block, validated directives/keywords, and fail-closed `set :rust, :none`
- `E-AUDIO-SAMPLE-RATE`: `sample_rate` enforced to `8000..=384000`
- `E-AUDIO-CHANNELS`: global and per-port `channels` enforced to `1..=8`
- `E-AUDIO-FFT-POW2`: power-of-two `block_size` (`16..=8192`), `ring_capacity` (`>= 2 * block_size`, `<= 1_048_576`), `stft.fft_size` (`64..=32768`), valid `stft.hop_size` (`1..=fft_size`), and `cqt.hop_size` (`1..=32768`)
- `E-AUDIO-NYQUIST`: all CQT and STFT frequency bounds strictly positive, ordered (`min < max`), finite, and strictly below Nyquist (`sample_rate / 2`)
- `E-AUDIO-CQT-BINS`: `bins_per_octave` in `{12, 24, 36, 48, 60, 72}` and total derived CQT bin count in `1..=512`
- `E-AUDIO-SOURCE`: resolved input sources for `stft`/`cqt`, resolved stage references for `frame`, and `threshold` in `0.0..=1.0`
- `E-AUDIO-DUPLICATE`: unique names across sources, STFT stages, CQT stages, frames, and laws
- `E-AUDIO-LAW`: valid law assertions, pitch-class bounds (`0..=11`), 12-bit masks (`0..=0x0FFF`), and sub-Nyquist test frequencies

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`). Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
