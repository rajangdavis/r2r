use crate::ir::{to_pascal_ident, to_snake_ident, DspIr, DspTarget, NodeArg, ParamKind};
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

fn arg_summary(arg: &NodeArg) -> String {
    match arg {
        NodeArg::Float(v) => format!("{v:.6}"),
        NodeArg::Int(v) => v.to_string(),
        NodeArg::ParamRef(p) => format!("param:{p}"),
        NodeArg::Symbol(s) => format!(":{s}"),
        NodeArg::Bool(b) => b.to_string(),
    }
}

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`DspIr`].
pub fn build_reflection(ir: &DspIr) -> ReflectionTable {
    let formats = ir
        .plugin_formats
        .iter()
        .map(|f| f.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut types = vec![
        ReflectType {
            name: "DspConfig".to_string(),
            kind: "dsp_config".to_string(),
            line: ir.span.line,
            fields: vec![
                field("target", "meta", ir.target.as_str(), "&'static str", false),
                field("sample_rate", "meta", &ir.sample_rate.to_string(), "u32", false),
                field("in_channels", "meta", &ir.in_channels.to_string(), "u16", false),
                field("out_channels", "meta", &ir.out_channels.to_string(), "u16", false),
                field("block_size", "meta", &ir.block_size.to_string(), "usize", false),
                field("denormal_flush", "meta", &ir.denormal_flush.to_string(), "bool", false),
                field("plugin_formats", "meta", &formats, "&'static str", false),
                field("ui", "meta", ir.ui.as_str(), "&'static str", false),
            ],
        },
        ReflectType {
            name: "AudioBlock".to_string(),
            kind: "audio_block".to_string(),
            line: ir.span.line,
            fields: vec![
                field("frame_index", "field", "u64", "u64", false),
                field("sample_rate", "field", "u32", "u32", false),
                field("channels", "field", "u16", "u16", false),
                field("len", "field", "u16", "u16", false),
                field(
                    "samples",
                    "field",
                    &format!("[f32; {}]", ir.block_size),
                    &format!("[f32; {}]", ir.block_size),
                    false,
                ),
            ],
        },
    ];

    let param_fields = ir
        .params
        .iter()
        .map(|p| {
            let constraints = match p.kind {
                ParamKind::Float => ConstraintSummary {
                    min: Some(format!("{:.6}", p.min)),
                    max: Some(format!("{:.6}", p.max)),
                    ..ConstraintSummary::default()
                },
                ParamKind::Bool => ConstraintSummary {
                    min: Some("0".to_string()),
                    max: Some("1".to_string()),
                    ..ConstraintSummary::default()
                },
                ParamKind::Enum => ConstraintSummary {
                    enum_values: Some(p.enum_values.clone()),
                    ..ConstraintSummary::default()
                },
            };
            ReflectField {
                name: to_snake_ident(&p.name),
                kind: format!("{}:{}:{}", p.kind.as_str(), p.curve.as_str(), p.unit.as_str()),
                dsl_type: p.kind.as_str().to_string(),
                rust_type: "f32".to_string(),
                optional: false,
                constraints,
            }
        })
        .collect();
    types.push(ReflectType {
        name: "ParamBlock".to_string(),
        kind: "dsp_params".to_string(),
        line: ir.span.line,
        fields: param_fields,
    });

    for node in &ir.nodes {
        let mut fields = vec![field("kind", "meta", node.kind.as_str(), "&'static str", false)];
        if let crate::ir::NodeKind::DirectKernel { symbol: Some(sym) } = &node.kind {
            fields.push(field("symbol", "meta", sym, "&'static str", false));
        }
        if let Some(ch) = node.channels {
            fields.push(field("channels", "meta", &ch.to_string(), "u16", true));
        }
        for (k, v) in &node.args {
            fields.push(field(k, "arg", &arg_summary(v), "f32", false));
        }
        types.push(ReflectType {
            name: format!("{}Node", to_pascal_ident(&node.name)),
            kind: "dsp_node".to_string(),
            line: node.span.line,
            fields,
        });
    }

    let route_fields = ir
        .routes
        .iter()
        .enumerate()
        .map(|(i, r)| {
            field(
                &format!("edge_{i}"),
                if r.feedback { "feedback" } else { "route" },
                &format!("{}->{}", r.from, r.to),
                "&'static str",
                false,
            )
        })
        .collect();
    types.push(ReflectType {
        name: "SignalGraph".to_string(),
        kind: "dsp_graph".to_string(),
        line: ir.span.line,
        fields: route_fields,
    });

    let top_effect = if ir.target == DspTarget::Embedded {
        Effect::Pure
    } else {
        Effect::Io
    };
    let mut entrypoints = vec![ReflectEntrypoint {
        name: "process_block".to_string(),
        kind: "dsp_engine".to_string(),
        line: ir.span.line,
        input_type: Some("ParamBlock".to_string()),
        return_type: "AudioBlock".to_string(),
        effects: vec![top_effect],
        declared_effects: Some(vec![top_effect]),
        fallible: false,
        uses_async: false,
    }];
    if ir.target.includes_standalone() {
        entrypoints.push(ReflectEntrypoint {
            name: "run_standalone".to_string(),
            kind: "standalone".to_string(),
            line: ir.span.line,
            input_type: None,
            return_type: "Result<(), String>".to_string(),
            effects: vec![Effect::Io],
            declared_effects: Some(vec![Effect::Io]),
            fallible: true,
            uses_async: false,
        });
    }
    if ir.target.includes_plugin() {
        entrypoints.push(ReflectEntrypoint {
            name: "plugin_process".to_string(),
            kind: "plugin".to_string(),
            line: ir.span.line,
            input_type: Some("ParamBlock".to_string()),
            return_type: "ProcessStatus".to_string(),
            effects: vec![Effect::Io],
            declared_effects: Some(vec![Effect::Io]),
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
            cases: 1,
            is_property: true,
            target_effects: vec![Effect::Pure],
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-dsp".to_string(),
        domain: "audio".to_string(),
        root_keyword: "dsp".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.rust_none,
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
