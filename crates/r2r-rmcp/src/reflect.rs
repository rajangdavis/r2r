use crate::ir::McpIr;
use r2r_core::reflect::{
    ConstraintSummary, ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectField, ReflectHelper,
    ReflectLaw, ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral `ReflectionTable` from an analyzed `McpIr`.
pub fn build_reflection(ir: &McpIr) -> ReflectionTable {
    let mut types = Vec::new();

    for spec in &ir.params {
        let fields = spec
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "field".to_string(),
                dsl_type: f.dsl_type.clone(),
                rust_type: if f.optional && !f.ty.is_opt() {
                    format!("Option<{}>", f.ty.rust_type())
                } else {
                    f.ty.rust_type()
                },
                optional: f.optional || f.ty.is_opt(),
                constraints: ConstraintSummary {
                    min: f.constraints.min.clone(),
                    max: f.constraints.max.clone(),
                    min_length: f.constraints.min_length,
                    max_length: f.constraints.max_length,
                    pattern: f.constraints.pattern.clone(),
                    enum_values: f.constraints.enum_values.clone(),
                    min_items: f.constraints.min_items,
                    max_items: f.constraints.max_items,
                },
            })
            .collect();
        types.push(ReflectType {
            name: spec.name.clone(),
            kind: spec.kind.clone(),
            line: spec.line,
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
                    EnumPayload::Tuple(tys) => (
                        tys.iter().map(Type::rust_type).collect::<Vec<_>>().join(", "),
                        format!(
                            "({})",
                            tys.iter().map(Type::rust_type).collect::<Vec<_>>().join(", ")
                        ),
                    ),
                    EnumPayload::Struct(fs) => (
                        fs.iter()
                            .map(|(n, t)| format!("{n}: {}", t.rust_type()))
                            .collect::<Vec<_>>()
                            .join(", "),
                        format!(
                            "{{ {} }}",
                            fs.iter()
                                .map(|(n, t)| format!("{n}: {}", t.rust_type()))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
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
            min: nt
                .min_i64
                .map(|v| v.to_string())
                .or_else(|| nt.min_f64.map(|v| v.to_string())),
            max: nt
                .max_i64
                .map(|v| v.to_string())
                .or_else(|| nt.max_f64.map(|v| v.to_string())),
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

    for spec in &ir.structs {
        let fields = spec
            .fields
            .iter()
            .map(|(fname, ty)| ReflectField {
                name: fname.clone(),
                kind: "field".to_string(),
                dsl_type: ty.rust_type(),
                rust_type: ty.rust_type(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: spec.name.clone(),
            kind: "struct".to_string(),
            line: spec.line,
            fields,
        });
    }

    for pack in &ir.packs {
        let mut fields = Vec::new();
        let meta = [
            ("owns_tables", &pack.owns_tables),
            ("depends_on", &pack.depends_on),
            ("exports", &pack.exports),
        ];
        for (label, items) in meta {
            if !items.is_empty() {
                fields.push(ReflectField {
                    name: label.to_string(),
                    kind: "pack_meta".to_string(),
                    dsl_type: items.join("|"),
                    rust_type: format!("[{}]", items.join(", ")),
                    optional: false,
                    constraints: ConstraintSummary::default(),
                });
            }
        }
        if let Some(ref prefix) = pack.mount_prefix {
            fields.push(ReflectField {
                name: "mount_prefix".to_string(),
                kind: "pack_meta".to_string(),
                dsl_type: prefix.clone(),
                rust_type: prefix.clone(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        types.push(ReflectType {
            name: format!("pack::{}", pack.name),
            kind: "pack".to_string(),
            line: pack.line,
            fields,
        });
    }

    let mut entrypoints = Vec::new();
    for tool in &ir.tools {
        entrypoints.push(ReflectEntrypoint {
            name: tool.name.clone(),
            kind: "tool".to_string(),
            line: tool.line,
            input_type: tool.params.clone(),
            return_type: tool
                .output
                .clone()
                .unwrap_or_else(|| tool.returns.rust_type()),
            effects: tool.effects.clone(),
            declared_effects: tool.declared_effects.clone(),
            fallible: tool.body.fallible,
            uses_async: tool.body.uses_async,
        });
    }

    for res in &ir.resources {
        entrypoints.push(ReflectEntrypoint {
            name: format!("resource::{}", res.name),
            kind: if res.is_template {
                "resource_template".to_string()
            } else {
                "resource".to_string()
            },
            line: res.line,
            input_type: None,
            return_type: res.body.return_ty.rust_type(),
            effects: res.effects.clone(),
            declared_effects: res.declared_effects.clone(),
            fallible: res.body.fallible,
            uses_async: res.body.uses_async,
        });
    }

    for prompt in &ir.prompts {
        let fallible = prompt.messages.iter().any(|m| m.body.fallible);
        let uses_async = prompt.messages.iter().any(|m| m.body.uses_async);
        entrypoints.push(ReflectEntrypoint {
            name: format!("prompt::{}", prompt.name),
            kind: "prompt".to_string(),
            line: prompt.line,
            input_type: prompt.params.clone(),
            return_type: "Vec<PromptMessage>".to_string(),
            effects: prompt.effects.clone(),
            declared_effects: prompt.declared_effects.clone(),
            fallible,
            uses_async,
        });
    }

    let used_in_runtime: std::collections::BTreeSet<&str> = ir
        .tools
        .iter()
        .flat_map(|t| t.body.used_helpers.iter().map(String::as_str))
        .chain(
            ir.resources
                .iter()
                .flat_map(|r| r.body.used_helpers.iter().map(String::as_str)),
        )
        .chain(ir.prompts.iter().flat_map(|p| {
            p.messages
                .iter()
                .flat_map(|m| m.body.used_helpers.iter().map(String::as_str))
        }))
        .collect();

    let mut helpers: Vec<ReflectHelper> = ir
        .helpers
        .iter()
        .map(|h| ReflectHelper {
            name: h.name.clone(),
            line: h.line,
            params: h.arg_types.iter().map(Type::rust_type).collect(),
            return_type: h.return_ty.rust_type(),
            fallible: h.body.fallible,
            used_in_runtime: used_in_runtime.contains(h.name.as_str()),
            used_in_laws: false,
            effects: h.effects.clone(),
            declared_effects: h.declared_effects.clone(),
        })
        .collect();
    helpers.extend(r2r_core::type_defs::reflect_module_methods(&ir.modules, &ir.struct_impls));

    let externs = ir
        .externs
        .iter()
        .map(|ex| ReflectExtern {
            name: ex.name.clone(),
            line: ex.line,
            params: ex.arg_types.iter().map(Type::rust_type).collect(),
            return_type: ex.return_ty.rust_type(),
            fallible: ex.fallible,
            effects: ex.effects.clone(),
        })
        .collect();

    let crates = ir
        .crates
        .iter()
        .map(|c| ReflectCrate {
            name: c.name.clone(),
            version: c.version.clone(),
        })
        .collect();

    let laws = ir
        .laws
        .iter()
        .map(|l| ReflectLaw {
            name: l.name.clone(),
            line: l.line,
            forall: l.forall.clone(),
            cases: l.cases,
            is_property: l.is_property,
            target_effects: l.target_effects.clone(),
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-rmcp".to_string(),
        domain: "ai".to_string(),
        root_keyword: "mcp".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.options.pure_dsl,
        fips_strict: ir.options.fips_strict,
        pqc_strict: ir.options.pqc_strict,
        rust_items_count: ir.rust_items.len() + ir.rust_files.len(),
        types,
        entrypoints,
        helpers,
        externs,
        crates,
        laws,
        resource_budget: ir.resource_budget.clone(),
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
