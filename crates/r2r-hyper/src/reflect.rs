use crate::ir::HyperIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`HyperIr`].
pub fn build_reflection(ir: &HyperIr) -> ReflectionTable {
    let mut types = Vec::new();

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

    let mut effects = vec![Effect::Net, Effect::Async, Effect::Fallible];
    if ir.tls_profile().is_enabled() {
        effects.push(Effect::Crypto);
    }
    let entrypoints = vec![ReflectEntrypoint {
        name: "serve".to_string(),
        kind: "http_listener".to_string(),
        line: 1,
        input_type: None,
        return_type: "Result<(), String>".to_string(),
        effects,
        declared_effects: None,
        fallible: true,
        uses_async: true,
    }];

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-hyper".to_string(),
        domain: "web".to_string(),
        root_keyword: "http".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.config.fips_strict,
        pqc_strict: ir.config.pqc_strict,
        rust_items_count: 0,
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
