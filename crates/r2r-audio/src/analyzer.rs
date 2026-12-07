use crate::ir::{cqt_bin_count, to_snake_ident, AudioIr, LawKind, SourceKind};
use r2r_core::diagnostic::Span;
use r2r_core::{CompileError, Diagnostic};
use std::collections::{HashMap, HashSet};

fn push_err(
    diags: &mut Vec<Diagnostic>,
    source: &str,
    span: Span,
    code: &str,
    msg: impl Into<String>,
) {
    diags.push(Diagnostic::at(source, span, code, msg));
}

fn is_pow2(v: i64) -> bool {
    v > 0 && (v & (v - 1)) == 0
}

fn check_unique(
    diags: &mut Vec<Diagnostic>,
    source: &str,
    seen: &mut HashSet<String>,
    name: &str,
    kind: &str,
    span: Span,
) {
    if !seen.insert(name.to_string()) {
        push_err(
            diags,
            source,
            span,
            "E-AUDIO-DUPLICATE",
            format!("duplicate declaration name `{name}` ({kind})"),
        );
    }
}

/// Semantically validate an [`AudioIr`], collecting all compile-time invariant violations.
pub fn analyze(ir: &mut AudioIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let src = ir.source.clone();

    if !(8_000..=384_000).contains(&ir.sample_rate) {
        push_err(
            &mut diags,
            &src,
            ir.sample_rate_span,
            "E-AUDIO-SAMPLE-RATE",
            format!("sample_rate {} is out of range (expected 8000..=384000)", ir.sample_rate),
        );
    }
    let nyquist = if ir.sample_rate > 0 {
        (ir.sample_rate as f64) / 2.0
    } else {
        0.0
    };

    if !(1..=8).contains(&ir.channels) {
        push_err(
            &mut diags,
            &src,
            ir.channels_span,
            "E-AUDIO-CHANNELS",
            format!("channels {} is out of range (expected 1..=8)", ir.channels),
        );
    }

    if !(16..=8_192).contains(&ir.block_size) || !is_pow2(ir.block_size) {
        push_err(
            &mut diags,
            &src,
            ir.block_size_span,
            "E-AUDIO-FFT-POW2",
            format!("block_size {} must be a power of 2 in 16..=8192", ir.block_size),
        );
    }

    let min_ring = ir.block_size.saturating_mul(2);
    if !is_pow2(ir.ring_capacity) || ir.ring_capacity < min_ring || ir.ring_capacity > 1_048_576 {
        push_err(
            &mut diags,
            &src,
            ir.ring_capacity_span,
            "E-AUDIO-FFT-POW2",
            format!(
                "ring_capacity {} must be a power of 2 in {}..=1048576 (>= 2 * block_size)",
                ir.ring_capacity,
                min_ring.max(32)
            ),
        );
    }

    let mut seen_names = HashSet::new();
    let mut source_kinds: HashMap<String, SourceKind> = HashMap::new();
    for s in &ir.sources {
        check_unique(&mut diags, &src, &mut seen_names, &s.name, s.kind.as_str(), s.span);
        source_kinds.insert(s.name.clone(), s.kind);
        if let Some(ch) = s.channels {
            if !(1..=8).contains(&ch) {
                push_err(
                    &mut diags,
                    &src,
                    s.span,
                    "E-AUDIO-CHANNELS",
                    format!("source `{}` channels {ch} is out of range (expected 1..=8)", s.name),
                );
            }
        }
        if matches!(s.kind, SourceKind::FileInput | SourceKind::FileOutput) {
            let empty_path = s.path.as_deref().is_none_or(|p| p.trim().is_empty());
            if empty_path {
                push_err(
                    &mut diags,
                    &src,
                    s.span,
                    "E-AUDIO-SOURCE",
                    format!("file source `{}` requires a non-empty `path:`", s.name),
                );
            }
        }
    }

    let mut stft_names = HashSet::new();
    for stft in &ir.stfts {
        check_unique(&mut diags, &src, &mut seen_names, &stft.name, "stft", stft.span);
        stft_names.insert(stft.name.clone());

        match source_kinds.get(&stft.from) {
            Some(k) if k.is_input() => {}
            Some(k) => push_err(
                &mut diags,
                &src,
                stft.span,
                "E-AUDIO-SOURCE",
                format!("stft `{}` references non-input source `{}` ({})", stft.name, stft.from, k.as_str()),
            ),
            None => push_err(
                &mut diags,
                &src,
                stft.span,
                "E-AUDIO-SOURCE",
                format!("stft `{}` references undeclared input `{}`", stft.name, stft.from),
            ),
        }

        if !(64..=32_768).contains(&stft.fft_size) || !is_pow2(stft.fft_size) {
            push_err(
                &mut diags,
                &src,
                stft.span,
                "E-AUDIO-FFT-POW2",
                format!("stft `{}` fft_size {} must be a power of 2 in 64..=32768", stft.name, stft.fft_size),
            );
        }
        if stft.hop_size < 1 || (stft.fft_size > 0 && stft.hop_size > stft.fft_size) {
            push_err(
                &mut diags,
                &src,
                stft.span,
                "E-AUDIO-FFT-POW2",
                format!("stft `{}` hop_size {} must be in 1..={}", stft.name, stft.hop_size, stft.fft_size.max(1)),
            );
        }

        let (lo, hi) = stft.low_band_hz;
        if !lo.is_finite() || !hi.is_finite() || lo <= 0.0 || lo >= hi || hi >= nyquist {
            push_err(
                &mut diags,
                &src,
                stft.span,
                "E-AUDIO-NYQUIST",
                format!(
                    "stft `{}` low_band_hz {lo}..{hi} must satisfy 0 < lo < hi < Nyquist ({nyquist})",
                    stft.name
                ),
            );
        }
    }

    let mut cqt_names = HashSet::new();
    for cqt in &ir.cqts {
        check_unique(&mut diags, &src, &mut seen_names, &cqt.name, "cqt", cqt.span);
        cqt_names.insert(cqt.name.clone());

        match source_kinds.get(&cqt.from) {
            Some(k) if k.is_input() => {}
            Some(k) => push_err(
                &mut diags,
                &src,
                cqt.span,
                "E-AUDIO-SOURCE",
                format!("cqt `{}` references non-input source `{}` ({})", cqt.name, cqt.from, k.as_str()),
            ),
            None => push_err(
                &mut diags,
                &src,
                cqt.span,
                "E-AUDIO-SOURCE",
                format!("cqt `{}` references undeclared input `{}`", cqt.name, cqt.from),
            ),
        }

        if !(1..=32_768).contains(&cqt.hop_size) {
            push_err(
                &mut diags,
                &src,
                cqt.span,
                "E-AUDIO-FFT-POW2",
                format!("cqt `{}` hop_size {} must be in 1..=32768", cqt.name, cqt.hop_size),
            );
        }

        let freqs_valid = cqt.min_hz.is_finite()
            && cqt.max_hz.is_finite()
            && cqt.min_hz > 0.0
            && cqt.min_hz < cqt.max_hz
            && cqt.max_hz < nyquist;
        if !freqs_valid {
            push_err(
                &mut diags,
                &src,
                cqt.span,
                "E-AUDIO-NYQUIST",
                format!(
                    "cqt `{}` frequency bounds {}..{} must satisfy 0 < min_hz < max_hz < Nyquist ({nyquist})",
                    cqt.name, cqt.min_hz, cqt.max_hz
                ),
            );
        }

        let bpo_ok = matches!(cqt.bins_per_octave, 12 | 24 | 36 | 48 | 60 | 72);
        if !bpo_ok {
            push_err(
                &mut diags,
                &src,
                cqt.span,
                "E-AUDIO-CQT-BINS",
                format!(
                    "cqt `{}` bins_per_octave {} must be a positive multiple of 12 <= 72",
                    cqt.name, cqt.bins_per_octave
                ),
            );
        } else if freqs_valid {
            match cqt_bin_count(cqt.min_hz, cqt.max_hz, cqt.bins_per_octave) {
                Some(total) if (1..=512).contains(&total) => {}
                other => push_err(
                    &mut diags,
                    &src,
                    cqt.span,
                    "E-AUDIO-CQT-BINS",
                    format!("cqt `{}` derived bin count {:?} exceeds allowed range 1..=512", cqt.name, other),
                ),
            }
        }
    }

    for frame in &ir.frames {
        check_unique(&mut diags, &src, &mut seen_names, &frame.name, "frame", frame.span);
        if !cqt_names.contains(&frame.from) && !stft_names.contains(&frame.from) {
            push_err(
                &mut diags,
                &src,
                frame.span,
                "E-AUDIO-SOURCE",
                format!("frame `{}` references undeclared cqt/stft stage `{}`", frame.name, frame.from),
            );
        }
        if let Some(stft_ref) = &frame.stft {
            if !stft_names.contains(stft_ref) {
                push_err(
                    &mut diags,
                    &src,
                    frame.span,
                    "E-AUDIO-SOURCE",
                    format!("frame `{}` references undeclared stft `{stft_ref}`", frame.name),
                );
            }
        }
        if !frame.threshold.is_finite() || !(0.0..=1.0).contains(&frame.threshold) {
            push_err(
                &mut diags,
                &src,
                frame.span,
                "E-AUDIO-SOURCE",
                format!("frame `{}` threshold {} must be finite and in 0.0..=1.0", frame.name, frame.threshold),
            );
        }
    }

    let mut seen_law_idents = HashSet::new();
    for law in &ir.laws {
        check_unique(&mut diags, &src, &mut seen_names, &law.name, "law", law.span);
        let snake = to_snake_ident(&law.name);
        if !seen_law_idents.insert(snake.clone()) {
            push_err(
                &mut diags,
                &src,
                law.span,
                "E-AUDIO-DUPLICATE",
                format!("law `{}` collides with emitted test identifier `law_{snake}`", law.name),
            );
        }
        if law.assertions.is_empty() {
            push_err(
                &mut diags,
                &src,
                law.span,
                "E-AUDIO-LAW",
                format!("law `{}` must contain at least one assertion", law.name),
            );
            continue;
        }
        for a in &law.assertions {
            validate_law_assertion(&mut diags, &src, &law.name, a.span, &a.kind, nyquist);
        }
    }

    if !diags.is_empty() {
        return Err(CompileError::from_diagnostics(diags));
    }
    Ok(())
}

fn validate_law_assertion(
    diags: &mut Vec<Diagnostic>,
    src: &str,
    law_name: &str,
    span: Span,
    kind: &LawKind,
    nyquist: f64,
) {
    let valid_freq = |f: f64| f.is_finite() && f > 0.0 && f < nyquist;
    match kind {
        LawKind::AssertSinePc { freq_hz, expected_pc } => {
            if !valid_freq(*freq_hz) {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: freq_hz {freq_hz} must be in (0, Nyquist={nyquist})"),
                );
            }
            if !(0..=11).contains(expected_pc) {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: expected_pc {expected_pc} must be in 0..=11"),
                );
            }
        }
        LawKind::AssertTriadMask { freqs_hz, expected_mask } => {
            if freqs_hz.is_empty() {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: freqs_hz cannot be empty"),
                );
            }
            for &f in freqs_hz {
                if !valid_freq(f) {
                    push_err(
                        diags,
                        src,
                        span,
                        "E-AUDIO-LAW",
                        format!("law `{law_name}`: frequency {f} must be in (0, Nyquist={nyquist})"),
                    );
                }
            }
            if !(0..=0x0FFF).contains(expected_mask) {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: expected_mask 0x{expected_mask:X} must be a 12-bit mask (0..=0x0FFF)"),
                );
            }
        }
        LawKind::AssertSilenceZero => {}
        LawKind::AssertChugOnset { freq_hz, min_onset } => {
            if !valid_freq(*freq_hz) {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: freq_hz {freq_hz} must be in (0, Nyquist={nyquist})"),
                );
            }
            if !min_onset.is_finite() || *min_onset < 0.0 {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: min_onset {min_onset} must be finite and >= 0.0"),
                );
            }
        }
        LawKind::AssertWavRoundtrip { freq_hz } => {
            if !valid_freq(*freq_hz) {
                push_err(
                    diags,
                    src,
                    span,
                    "E-AUDIO-LAW",
                    format!("law `{law_name}`: freq_hz {freq_hz} must be in (0, Nyquist={nyquist})"),
                );
            }
        }
    }
}
