use crate::ir::{cqt_bin_count, to_pascal_case, to_snake_ident, AudioIr};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectLaw, ReflectType,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

fn field(name: &str, kind: &str, dsl_type: &str, rust_type: &str, optional: bool) -> ReflectField {
    ReflectField {
        name: name.to_string(),
        kind: kind.to_string(),
        dsl_type: dsl_type.to_string(),
        rust_type: rust_type.to_string(),
        optional,
        constraints: ConstraintSummary::default(),
    }
}

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`AudioIr`].
pub fn build_reflection(ir: &AudioIr) -> ReflectionTable {
    let mut types = vec![
        ReflectType {
            name: "AudioBlock".to_string(),
            kind: "audio_block".to_string(),
            line: ir.span.line,
            fields: vec![
                field("frame_index", "field", "u64", "u64", false),
                field("sample_rate", "field", "u32", "u32", false),
                field("channels", "field", "u16", "u16", false),
                field("len", "field", "u16", "u16", false),
                field("samples", "field", &format!("[f32; {}]", ir.block_size), &format!("[f32; {}]", ir.block_size), false),
            ],
        },
        ReflectType {
            name: "AudioAnalysisFrame".to_string(),
            kind: "analysis_frame".to_string(),
            line: ir.span.line,
            fields: vec![
                field("frame_index", "field", "u64", "u64", false),
                field("sample_rate", "field", "u32", "u32", false),
                field("pitch_class_mask", "field", "u16", "u16", false),
                field("active_count", "field", "u16", "u16", false),
                field("rms", "field", "f32", "f32", false),
                field("onset_strength", "field", "f32", "f32", false),
                field("low_chug_energy", "field", "f32", "f32", false),
                field("bass_hz", "field", "f32", "f32", false),
                field("chroma", "field", "[f32; 12]", "[f32; 12]", false),
                field("dft_re", "field", "[f32; 6]", "[f32; 6]", false),
                field("dft_im", "field", "[f32; 6]", "[f32; 6]", false),
            ],
        },
    ];
    let mut entrypoints = Vec::new();

    for src in &ir.sources {
        let mut fields = vec![field("kind", "meta", src.kind.as_str(), "&'static str", false)];
        if let Some(m) = &src.device_match {
            fields.push(field("match", "meta", m, "&'static str", true));
        }
        if let Some(p) = &src.path {
            fields.push(field("path", "meta", p, "&'static str", false));
            fields.push(field("format", "meta", src.format.as_str(), "&'static str", false));
        }
        let ch = src.channels.unwrap_or(ir.channels);
        fields.push(ReflectField {
            name: "channels".to_string(),
            kind: "meta".to_string(),
            dsl_type: ch.to_string(),
            rust_type: "u16".to_string(),
            optional: src.channels.is_none(),
            constraints: ConstraintSummary {
                min: Some("1".to_string()),
                max: Some("8".to_string()),
                ..ConstraintSummary::default()
            },
        });
        types.push(ReflectType {
            name: format!("{}Source", to_pascal_case(&src.name)),
            kind: "audio_source".to_string(),
            line: src.span.line,
            fields,
        });
        entrypoints.push(ReflectEntrypoint {
            name: format!("source_{}", to_snake_ident(&src.name)),
            kind: src.kind.as_str().to_string(),
            line: src.span.line,
            input_type: None,
            return_type: "Result<(), String>".to_string(),
            effects: vec![Effect::Io],
            declared_effects: Some(vec![Effect::Io]),
            fallible: true,
            uses_async: false,
        });
    }

    for stft in &ir.stfts {
        let fields = vec![
            field("from", "meta", &stft.from, "&'static str", false),
            field("fft_size", "meta", &stft.fft_size.to_string(), "usize", false),
            field("hop_size", "meta", &stft.hop_size.to_string(), "usize", false),
            field("window", "meta", stft.window.as_str(), "&'static str", false),
            field("hpss", "meta", if stft.hpss { "true" } else { "false" }, "bool", false),
            field(
                "low_band_hz",
                "meta",
                &format!("{}..{}", stft.low_band_hz.0, stft.low_band_hz.1),
                "(f32, f32)",
                false,
            ),
        ];
        types.push(ReflectType {
            name: format!("{}Stft", to_pascal_case(&stft.name)),
            kind: "audio_stft".to_string(),
            line: stft.span.line,
            fields,
        });
        entrypoints.push(ReflectEntrypoint {
            name: format!("stft_{}", to_snake_ident(&stft.name)),
            kind: "stft".to_string(),
            line: stft.span.line,
            input_type: Some("&[f32]".to_string()),
            return_type: "StftResult".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: false,
            uses_async: false,
        });
    }

    for cqt in &ir.cqts {
        let total_bins = cqt_bin_count(cqt.min_hz, cqt.max_hz, cqt.bins_per_octave).unwrap_or(0);
        let fields = vec![
            field("from", "meta", &cqt.from, "&'static str", false),
            field("bins_per_octave", "meta", &cqt.bins_per_octave.to_string(), "usize", false),
            field("min_hz", "meta", &format!("{:.4}", cqt.min_hz), "f32", false),
            field("max_hz", "meta", &format!("{:.4}", cqt.max_hz), "f32", false),
            field("hop_size", "meta", &cqt.hop_size.to_string(), "usize", false),
            field("total_bins", "meta", &total_bins.to_string(), "usize", false),
        ];
        types.push(ReflectType {
            name: format!("{}Cqt", to_pascal_case(&cqt.name)),
            kind: "audio_cqt".to_string(),
            line: cqt.span.line,
            fields,
        });
        entrypoints.push(ReflectEntrypoint {
            name: format!("cqt_{}", to_snake_ident(&cqt.name)),
            kind: "cqt".to_string(),
            line: cqt.span.line,
            input_type: Some("&[f32]".to_string()),
            return_type: "CqtResult".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: false,
            uses_async: false,
        });
    }

    for fr in &ir.frames {
        let mut fields = vec![
            field("from", "meta", &fr.from, "&'static str", false),
            field("threshold", "meta", &format!("{:.4}", fr.threshold), "f32", false),
        ];
        if let Some(stft) = &fr.stft {
            fields.push(field("stft", "meta", stft, "&'static str", true));
        }
        types.push(ReflectType {
            name: format!("{}Frame", to_pascal_case(&fr.name)),
            kind: "audio_frame".to_string(),
            line: fr.span.line,
            fields,
        });
        entrypoints.push(ReflectEntrypoint {
            name: format!("frame_{}", to_snake_ident(&fr.name)),
            kind: "frame".to_string(),
            line: fr.span.line,
            input_type: Some("&[f32]".to_string()),
            return_type: "AudioAnalysisFrame".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
            fallible: false,
            uses_async: false,
        });
    }

    let laws = ir
        .laws
        .iter()
        .map(|law| ReflectLaw {
            name: law.name.clone(),
            line: law.span.line,
            forall: None,
            cases: law.assertions.len().max(1) as u32,
            is_property: false,
            target_effects: vec![Effect::Pure],
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-audio".to_string(),
        domain: "audio".to_string(),
        root_keyword: "audio".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips.is_strict(),
        pqc_strict: ir.pqc.is_strict(),
        rust_items_count: 0,
        types,
        entrypoints,
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws,
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
