use crate::ir::ShaderIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectHelper, ReflectType,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

/// Build a domain-neutral [`ReflectionTable`] from a typed [`ShaderIr`].
pub fn build_reflection(ir: &ShaderIr) -> ReflectionTable {
    let mut types = Vec::new();

    if !ir.uniforms.is_empty() {
        let uniform_fields = ir
            .uniforms
            .iter()
            .map(|u| {
                let (min, max) = match &u.range {
                    Some(r) => {
                        let (lo, hi) = r.format_bounds();
                        (Some(lo), Some(hi))
                    }
                    None => (None, None),
                };
                ReflectField {
                    name: u.name.clone(),
                    kind: "uniform".to_string(),
                    dsl_type: u.ty.dsl_name(),
                    rust_type: u
                        .ty
                        .rust_uniform_type()
                        .unwrap_or("()")
                        .to_string(),
                    optional: u.default.is_some(),
                    constraints: ConstraintSummary {
                        min,
                        max,
                        ..ConstraintSummary::default()
                    },
                }
            })
            .collect();
        let line = ir.uniforms.first().map_or(1, |u| u.line);
        types.push(ReflectType {
            name: "Uniforms".to_string(),
            kind: "uniform_block".to_string(),
            line,
            fields: uniform_fields,
        });
    }

    for s in &ir.structs {
        let fields = s
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "field".to_string(),
                dsl_type: f.ty.dsl_name(),
                rust_type: f
                    .ty
                    .rust_uniform_type()
                    .map(str::to_string)
                    .unwrap_or_else(|| f.ty.glsl_name()),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: s.name.clone(),
            kind: "struct".to_string(),
            line: s.line,
            fields,
        });
    }

    let mut entrypoints = Vec::new();
    if !ir.is_fragment {
        entrypoints.push(ReflectEntrypoint {
            name: "vs_main".to_string(),
            kind: "vertex".to_string(),
            line: ir.vertex_line,
            input_type: if ir.uniforms.is_empty() {
                None
            } else {
                Some("Uniforms".to_string())
            },
            return_type: "vec4".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
        if ir.fragment_body.is_some() {
            entrypoints.push(ReflectEntrypoint {
                name: "fs_main".to_string(),
                kind: "fragment".to_string(),
                line: ir.fragment_line,
                input_type: if ir.uniforms.is_empty() {
                    None
                } else {
                    Some("Uniforms".to_string())
                },
                return_type: "vec4".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: None,
                fallible: false,
                uses_async: false,
            });
        }
    }

    let helpers = ir
        .fns
        .iter()
        .map(|f| {
            let params = f
                .params
                .iter()
                .map(|p| {
                    if p.inout {
                        format!("{}: inout({})", p.name, p.ty.dsl_name())
                    } else {
                        format!("{}: {}", p.name, p.ty.dsl_name())
                    }
                })
                .collect();
            ReflectHelper {
                name: f.name.clone(),
                line: f.line,
                params,
                return_type: f.return_type.dsl_name(),
                fallible: false,
                used_in_runtime: true,
                used_in_laws: false,
                effects: vec![Effect::Pure],
                declared_effects: None,
            }
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-glsl".to_string(),
        domain: "gpu".to_string(),
        root_keyword: "shader".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count: 0,
        types,
        entrypoints,
        helpers,
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
