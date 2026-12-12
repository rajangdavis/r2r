use crate::ir::SqlIr;
use crate::model::{model_table, table_to_record_fields, ModelQueryKind};
use r2r_core::reflect::Effect;
use r2r_core::reflect::{
    ConstraintSummary, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral `ReflectionTable` from a validated `SqlIr`.
pub fn build_reflection(ir: &SqlIr) -> ReflectionTable {
    let mut types = Vec::new();

    for rec in &ir.records {
        let fields = rec
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "column".to_string(),
                dsl_type: f.dsl_type(),
                rust_type: f.rust_type(),
                optional: f.optional,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: rec.name.clone(),
            kind: "record".to_string(),
            line: rec.line,
            fields,
        });
    }

    for m in &ir.models {
        let fields = model_table(m, ir.schema.as_ref())
            .map(table_to_record_fields)
            .unwrap_or_default()
            .into_iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "column".to_string(),
                dsl_type: f.dsl_type(),
                rust_type: f.rust_type(),
                optional: f.optional,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: m.name.clone(),
            kind: "model".to_string(),
            line: m.line,
            fields,
        });
    }

    for ser in &ir.serializers {
        let fields = ser
            .attributes
            .iter()
            .map(|a| ReflectField {
                name: a.clone(),
                kind: "attribute".to_string(),
                dsl_type: "attr".to_string(),
                rust_type: "attr".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: ser.name.clone(),
            kind: "serializer".to_string(),
            line: ser.line,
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

    let mut entrypoints = Vec::new();
    for q in &ir.queries {
        let input_type = if q.args.is_empty() {
            None
        } else {
            Some(format!("{}Params", to_pascal(&q.name)))
        };
        entrypoints.push(ReflectEntrypoint {
            name: q.name.clone(),
            kind: "query".to_string(),
            line: q.line,
            input_type,
            return_type: q.returns.rust_type(),
            effects: q.effects.clone(),
            declared_effects: q.declared_effects.clone(),
            fallible: true,
            uses_async: ir.database.is_some(),
        });
    }

    for ex in &ir.executes {
        let input_type = if ex.args.is_empty() {
            None
        } else {
            Some(format!("{}Params", to_pascal(&ex.name)))
        };
        entrypoints.push(ReflectEntrypoint {
            name: ex.name.clone(),
            kind: "execute".to_string(),
            line: ex.line,
            input_type,
            return_type: "u64".to_string(),
            effects: ex.effects.clone(),
            declared_effects: ex.declared_effects.clone(),
            fallible: true,
            uses_async: ir.database.is_some(),
        });
    }

    for mq in &ir.model_queries {
        let is_write = matches!(mq.kind, ModelQueryKind::UpsertAll { .. });
        entrypoints.push(ReflectEntrypoint {
            name: mq.fn_name.clone(),
            kind: "model_query".to_string(),
            line: mq.line,
            input_type: None,
            return_type: mq.model.clone(),
            effects: vec![if is_write { Effect::DbWrite } else { Effect::DbRead }],
            declared_effects: None,
            fallible: true,
            uses_async: ir.database.is_some(),
        });
    }

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-sql".to_string(),
        domain: "web".to_string(),
        root_keyword: "sql".to_string(),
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
        laws: Vec::new(),
        resource_budget: ir.resource_budget.clone(),
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}
