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

    if ir.is_compute() && !ir.is_fragment && !ir.storages.is_empty() {
        let storage_fields = ir
            .storages
            .iter()
            .map(|s| ReflectField {
                name: s.name.clone(),
                kind: s.access.as_str().to_string(),
                dsl_type: s.ty.dsl_name(),
                rust_type: s
                    .ty
                    .rust_uniform_type()
                    .map(str::to_string)
                    .unwrap_or_else(|| s.ty.glsl_name()),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        let line = ir.storages.first().map_or(1, |s| s.line);
        types.push(ReflectType {
            name: "StorageBuffers".to_string(),
            kind: "storage_block".to_string(),
            line,
            fields: storage_fields,
        });
    }

    let mut entrypoints = Vec::new();
    if !ir.is_fragment {
        if let Some(ref c) = ir.compute {
            let input_type = if !ir.uniforms.is_empty() {
                Some("Uniforms".to_string())
            } else if !ir.storages.is_empty() {
                Some("StorageBuffers".to_string())
            } else {
                None
            };
            entrypoints.push(ReflectEntrypoint {
                name: "cs_main".to_string(),
                kind: "compute".to_string(),
                line: c.line,
                input_type,
                return_type: "void".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: None,
                fallible: false,
                uses_async: false,
            });
        } else {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile;

    #[test]
    fn reflects_compute_storage_buffers_and_cs_main() {
        let src = r#"
shader "comp_ref" do
  target :wgsl
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  compute workgroup_size: [32, 1, 1] do
    out[global_invocation_id.x] = inp[global_invocation_id.x]
  end
end
"#;
        let ir = compile("comp_ref.rbst", src).expect("compile");
        let tbl = build_reflection(&ir);
        let sb = tbl.types.iter().find(|t| t.name == "StorageBuffers").expect("StorageBuffers");
        assert_eq!(sb.kind, "storage_block");
        assert_eq!(sb.fields.len(), 2);
        assert_eq!(sb.fields[0].kind, "read");
        assert_eq!(sb.fields[1].kind, "read_write");
        assert_eq!(tbl.entrypoints.len(), 1);
        assert_eq!(tbl.entrypoints[0].name, "cs_main");
        assert_eq!(tbl.entrypoints[0].kind, "compute");
        assert_eq!(tbl.entrypoints[0].return_type, "void");
        assert_eq!(tbl.entrypoints[0].input_type.as_deref(), Some("StorageBuffers"));
    }

    #[test]
    fn reflects_graphics_entrypoints_unchanged() {
        let src = r#"
shader "gfx_ref" do
  target :wgsl
  fragment do
    vec4(1.0, 0.0, 0.0, 1.0)
  end
end
"#;
        let ir = compile("gfx_ref.rbst", src).expect("compile");
        let tbl = build_reflection(&ir);
        assert!(tbl.entrypoints.iter().any(|e| e.name == "vs_main"));
        assert!(tbl.entrypoints.iter().any(|e| e.name == "fs_main"));
        assert!(!tbl.entrypoints.iter().any(|e| e.name == "cs_main"));
        assert!(!tbl.types.iter().any(|t| t.name == "StorageBuffers"));
    }
}
