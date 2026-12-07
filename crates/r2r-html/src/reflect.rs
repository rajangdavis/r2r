use crate::ir::HtmlIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral `ReflectionTable` from an analyzed `HtmlIr`.
pub fn build_reflection(ir: &HtmlIr) -> ReflectionTable {
    let mut types = Vec::new();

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

    let mut entrypoints = Vec::new();
    for view in &ir.views {
        let input_type = if view.locals.is_empty() {
            None
        } else {
            Some(
                view.locals
                    .iter()
                    .map(|l| format!("{}: {}", l.name, l.ty.rust_param_type()))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        entrypoints.push(ReflectEntrypoint {
            name: format!("render_{}", view.name),
            kind: "view".to_string(),
            line: view.line,
            input_type,
            return_type: "String".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }

    for partial in &ir.partials {
        let input_type = if partial.locals.is_empty() {
            None
        } else {
            Some(
                partial
                    .locals
                    .iter()
                    .map(|l| format!("{}: {}", l.name, l.ty.rust_param_type()))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        entrypoints.push(ReflectEntrypoint {
            name: format!("partial::{}", partial.name),
            kind: "partial".to_string(),
            line: partial.line,
            input_type,
            return_type: "String".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-html".to_string(),
        domain: "web".to_string(),
        root_keyword: "views".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.options.pure_dsl,
        fips_strict: ir.options.fips_strict,
        pqc_strict: ir.options.pqc_strict,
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
