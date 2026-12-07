use crate::ir::{to_pascal_case, to_snake_ident, MidiIr};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectLaw,
    ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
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

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`MidiIr`].
pub fn build_reflection(ir: &MidiIr) -> ReflectionTable {
    let mut types = Vec::new();
    let mut entrypoints = Vec::new();

    for port in &ir.ports {
        let mut fields = vec![
            field("direction", "meta", port.dir.as_str(), "&'static str", false),
            field(
                "virtual",
                "meta",
                if port.is_virtual { "true" } else { "false" },
                "bool",
                false,
            ),
        ];
        if let Some(m) = &port.port_match {
            fields.push(field("match", "meta", m, "&'static str", false));
        }
        if let Some(vn) = &port.virtual_name {
            fields.push(field("virtual_name", "meta", vn, "&'static str", false));
        }
        types.push(ReflectType {
            name: format!("{}Port", to_pascal_case(&port.name)),
            kind: "midi_port".to_string(),
            line: port.span.line,
            fields,
        });
    }

    for dev in &ir.devices {
        let mut fields = vec![
            field("port", "meta", &dev.port, "&'static str", false),
            ReflectField {
                name: "channel".to_string(),
                kind: "meta".to_string(),
                dsl_type: "midi_channel".to_string(),
                rust_type: "u8".to_string(),
                optional: false,
                constraints: ConstraintSummary {
                    min: Some("1".to_string()),
                    max: Some("16".to_string()),
                    ..ConstraintSummary::default()
                },
            },
        ];
        let dev_id = to_snake_ident(&dev.name);

        for cc in &dev.ccs {
            fields.push(ReflectField {
                name: cc.name.clone(),
                kind: "cc".to_string(),
                dsl_type: format!("cc({})", cc.number),
                rust_type: "u8".to_string(),
                optional: false,
                constraints: ConstraintSummary {
                    min: Some(cc.min.to_string()),
                    max: Some(cc.max.to_string()),
                    ..ConstraintSummary::default()
                },
            });
            entrypoints.push(ReflectEntrypoint {
                name: format!("{dev_id}_{}", to_snake_ident(&cc.name)),
                kind: "device_cc".to_string(),
                line: cc.span.line,
                input_type: Some("u8".to_string()),
                return_type: "Result<[u8; 3], String>".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: Some(vec![Effect::Pure]),
                fallible: true,
                uses_async: false,
            });
        }

        for pc in &dev.pcs {
            fields.push(ReflectField {
                name: pc.name.clone(),
                kind: "pc".to_string(),
                dsl_type: "pc".to_string(),
                rust_type: "u8".to_string(),
                optional: false,
                constraints: ConstraintSummary {
                    min: Some(pc.min.to_string()),
                    max: Some(pc.max.to_string()),
                    ..ConstraintSummary::default()
                },
            });
            entrypoints.push(ReflectEntrypoint {
                name: format!("{dev_id}_{}", to_snake_ident(&pc.name)),
                kind: "device_pc".to_string(),
                line: pc.span.line,
                input_type: Some("u8".to_string()),
                return_type: "Result<[u8; 2], String>".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: Some(vec![Effect::Pure]),
                fallible: true,
                uses_async: false,
            });
        }

        for sx in &dev.sysexes {
            fields.push(field(&sx.name, "sysex", "sysex", "&'static [u8]", false));
            entrypoints.push(ReflectEntrypoint {
                name: format!("{dev_id}_{}", to_snake_ident(&sx.name)),
                kind: "device_sysex".to_string(),
                line: sx.span.line,
                input_type: None,
                return_type: "&'static [u8]".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: Some(vec![Effect::Pure]),
                fallible: false,
                uses_async: false,
            });
        }

        types.push(ReflectType {
            name: to_pascal_case(&dev.name),
            kind: "midi_device".to_string(),
            line: dev.span.line,
            fields,
        });
    }

    if !ir.analyses.is_empty() {
        let first_line = ir.analyses[0].span.line;
        types.push(ReflectType {
            name: "MidiAnalysisFrame".to_string(),
            kind: "analysis_frame".to_string(),
            line: first_line,
            fields: vec![
                field("pitch_class_mask", "field", "u16", "u16", false),
                field("active_count", "field", "u16", "u16", false),
                field("chroma", "field", "[f32; 12]", "[f32; 12]", false),
                field("dft_re", "field", "[f32; 6]", "[f32; 6]", false),
                field("dft_im", "field", "[f32; 6]", "[f32; 6]", false),
            ],
        });

        for an in &ir.analyses {
            let mut fields = vec![
                field("from", "meta", &an.from, "&'static str", false),
                field("mode", "meta", an.mode.as_str(), "&'static str", false),
            ];
            if let Some(ms) = an.decay_ms {
                fields.push(field(
                    "decay_ms",
                    "meta",
                    &ms.to_string(),
                    "i64",
                    true,
                ));
            }
            types.push(ReflectType {
                name: format!("{}Analysis", to_pascal_case(&an.name)),
                kind: "midi_analysis".to_string(),
                line: an.span.line,
                fields,
            });
        }
    }

    for (idx, route) in ir.routes.iter().enumerate() {
        entrypoints.push(ReflectEntrypoint {
            name: format!(
                "on_{}_{}_{}",
                route.event.as_str(),
                to_snake_ident(&route.from),
                idx
            ),
            kind: "route".to_string(),
            line: route.span.line,
            input_type: Some("MidiMessage".to_string()),
            return_type: "Result<usize, String>".to_string(),
            effects: vec![Effect::Io],
            declared_effects: Some(vec![Effect::Io]),
            fallible: true,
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
        compiler: "r2r-midir".to_string(),
        domain: "audio".to_string(),
        root_keyword: "midi".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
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
