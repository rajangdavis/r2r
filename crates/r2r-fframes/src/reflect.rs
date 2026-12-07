use crate::ir::VideoIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`VideoIr`].
pub fn build_reflection(ir: &VideoIr) -> ReflectionTable {
    let mut types = Vec::new();

    if let Some(ref params) = ir.params {
        let fields = params
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "param".to_string(),
                dsl_type: f.ty.as_dsl().to_string(),
                rust_type: f.ty.as_rust().to_string(),
                optional: f.default.is_some(),
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: params.name.clone(),
            kind: "params".to_string(),
            line: params.span.line,
            fields,
        });
    }

    for te in &ir.tagged_enums {
        let fields = te
            .variants
            .iter()
            .map(|v| {
                let (dsl_type, rust_type) = match &v.payload {
                    EnumPayload::Unit => ("unit".to_string(), "()".to_string()),
                    EnumPayload::Tuple(tys) => {
                        let joined = tys.iter().map(Type::rust_type).collect::<Vec<_>>().join(", ");
                        (joined.clone(), format!("({joined})"))
                    }
                    EnumPayload::Struct(fs) => {
                        let joined = fs
                            .iter()
                            .map(|(n, t)| format!("{n}: {}", t.rust_type()))
                            .collect::<Vec<_>>()
                            .join(", ");
                        (joined.clone(), format!("{{ {joined} }}"))
                    }
                };
                ReflectField {
                    name: v.name.clone(),
                    kind: "variant".to_string(),
                    dsl_type,
                    rust_type,
                    optional: false,
                    constraints: ConstraintSummary::default(),
                }
            })
            .collect();
        types.push(ReflectType {
            name: te.name.clone(),
            kind: "enum".to_string(),
            line: 1,
            fields,
        });
    }

    for nt in &ir.newtypes {
        let constraints = ConstraintSummary {
            min: nt.min_i64.map(|v| v.to_string()).or_else(|| nt.min_f64.map(|v| v.to_string())),
            max: nt.max_i64.map(|v| v.to_string()).or_else(|| nt.max_f64.map(|v| v.to_string())),
            min_length: nt.min_length.or(if nt.non_empty { Some(1) } else { None }),
            max_length: nt.max_length,
            ..ConstraintSummary::default()
        };
        types.push(ReflectType {
            name: nt.name.clone(),
            kind: "newtype".to_string(),
            line: 1,
            fields: vec![ReflectField {
                name: "inner".to_string(),
                kind: "newtype_inner".to_string(),
                dsl_type: nt.inner.as_dsl().to_string(),
                rust_type: nt.rust_repr_type().to_string(),
                optional: false,
                constraints,
            }],
        });
    }

    for sc in &ir.scenes {
        types.push(ReflectType {
            name: format!("scene:{}", sc.name),
            kind: "scene".to_string(),
            line: sc.span.line,
            fields: vec![ReflectField {
                name: "nodes".to_string(),
                kind: "scene_meta".to_string(),
                dsl_type: format!("{} nodes", sc.nodes.len()),
                rust_type: "fframes::Scene".to_string(),
                optional: sc.overlap.is_some(),
                constraints: ConstraintSummary::default(),
            }],
        });
    }

    for layer in &ir.shader_layers {
        let fields = layer
            .uniforms
            .iter()
            .map(|u| ReflectField {
                name: u.name.clone(),
                kind: "shader_uniform".to_string(),
                dsl_type: "uniform".to_string(),
                rust_type: "fframes::ShaderUniforms".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: format!("shader:{}", layer.name),
            kind: "shader_layer".to_string(),
            line: layer.span.line,
            fields,
        });
    }

    let entrypoints = vec![ReflectEntrypoint {
        name: "render_frame".to_string(),
        kind: "video_renderer".to_string(),
        line: 1,
        input_type: ir.params.as_ref().map(|p| p.name.clone()),
        return_type: "fframes::Svgr".to_string(),
        effects: vec![Effect::Pure],
        declared_effects: None,
        fallible: false,
        uses_async: false,
    }];

    let rust_items_count = ir.rust_escapes.len()
        + ir.shader_layers.iter().filter(|l| l.source.is_raw_escape()).count();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-fframes".to_string(),
        domain: "video".to_string(),
        root_keyword: "video".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count,
        types,
        entrypoints,
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: ir.resource_budget.clone(),
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
