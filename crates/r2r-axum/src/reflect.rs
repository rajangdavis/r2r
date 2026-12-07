use crate::ir::AxumIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectField,
    ReflectHelper, ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Build a domain-neutral [`ReflectionTable`] from a composed [`AxumIr`].
pub fn build_reflection(ir: &AxumIr) -> ReflectionTable {
    let mut types = Vec::new();

    for p in &ir.params {
        let fields = p
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: f.source.as_dsl().to_string(),
                dsl_type: f.dsl_type(),
                rust_type: f.rust_type(),
                optional: f.optional,
                constraints: ConstraintSummary {
                    min: f.min.clone(),
                    max: f.max.clone(),
                    min_length: f.min_length,
                    max_length: f.max_length,
                    pattern: f.pattern.clone(),
                    ..ConstraintSummary::default()
                },
            })
            .collect();
        types.push(ReflectType {
            name: p.name.clone(),
            kind: "params".to_string(),
            line: p.line,
            fields,
        });
    }

    for rec in &ir.sql.records {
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

    for job in &ir.jobs.jobs {
        let fields = job
            .args
            .iter()
            .map(|a| ReflectField {
                name: a.name.clone(),
                kind: "job_arg".to_string(),
                dsl_type: a.ty.as_dsl().to_string(),
                rust_type: a.ty.as_rust().to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: format!("JobArgs{}", job.name),
            kind: "job_payload".to_string(),
            line: job.line,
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
            pattern: nt.pattern.clone(),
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

    let entrypoints = ir
        .routes
        .iter()
        .map(|r| ReflectEntrypoint {
            name: format!("{} {}", r.method.as_upper(), r.path),
            kind: "route".to_string(),
            line: r.line,
            input_type: r.params.clone(),
            return_type: "axum::response::Response".to_string(),
            effects: r.inferred_effects.clone(),
            declared_effects: r.declared_effects.clone(),
            fallible: true,
            uses_async: true,
        })
        .collect();

    let mut helpers = Vec::new();
    for q in &ir.sql.queries {
        helpers.push(ReflectHelper {
            name: format!("sql::{}", q.name),
            line: q.line,
            params: q.args.iter().map(|a| format!("{}: {}", a.name, a.ty.as_rust())).collect(),
            return_type: q.returns.rust_type(),
            fallible: true,
            used_in_runtime: true,
            used_in_laws: false,
            effects: q.effects.clone(),
            declared_effects: q.declared_effects.clone(),
        });
    }
    for ex in &ir.sql.executes {
        helpers.push(ReflectHelper {
            name: format!("sql_exec::{}", ex.name),
            line: ex.line,
            params: ex.args.iter().map(|a| format!("{}: {}", a.name, a.ty.as_rust())).collect(),
            return_type: "u64".to_string(),
            fallible: true,
            used_in_runtime: true,
            used_in_laws: false,
            effects: ex.effects.clone(),
            declared_effects: ex.declared_effects.clone(),
        });
    }
    for v in &ir.html.views {
        helpers.push(ReflectHelper {
            name: format!("view::{}", v.name),
            line: v.line,
            params: v.locals.iter().map(|l| format!("{}: {}", l.name, l.ty.rust_type())).collect(),
            return_type: "String".to_string(),
            fallible: false,
            used_in_runtime: true,
            used_in_laws: false,
            effects: vec![Effect::Pure],
            declared_effects: None,
        });
    }
    for j in &ir.jobs.jobs {
        helpers.push(ReflectHelper {
            name: format!("job::{}", j.name),
            line: j.line,
            params: j.args.iter().map(|a| format!("{}: {}", a.name, a.ty.as_rust())).collect(),
            return_type: "Result<u64, String>".to_string(),
            fallible: true,
            used_in_runtime: true,
            used_in_laws: false,
            effects: j.effects.clone(),
            declared_effects: j.declared_effects.clone(),
        });
    }
    for m in &ir.jobs.mailers {
        for mail in &m.mails {
            helpers.push(ReflectHelper {
                name: format!("mail::{}::{}", m.name, mail.name),
                line: mail.line,
                params: mail.args.iter().map(|a| format!("{}: {}", a.name, a.ty.as_rust())).collect(),
                return_type: "Result<u64, String>".to_string(),
                fallible: true,
                used_in_runtime: true,
                used_in_laws: false,
                effects: mail.effects.clone(),
                declared_effects: mail.declared_effects.clone(),
            });
        }
    }

    let externs = ir
        .cmd_fns
        .iter()
        .map(|c| ReflectExtern {
            name: c.name.clone(),
            line: c.line,
            params: c.args.iter().map(|(n, t)| format!("{n}: {}", t.as_rust())).collect(),
            return_type: c.returns.as_rust().to_string(),
            fallible: true,
            effects: vec![Effect::Extern, Effect::Io],
        })
        .collect();

    let crates = ir
        .rust_crates
        .iter()
        .map(|c| ReflectCrate { name: c.name.clone(), version: c.version.clone() })
        .collect();

    let inline_rust_escapes = ir
        .routes
        .iter()
        .filter(|r| crate::reader::route_has_rust_escape(&r.body_source))
        .count();
    let rust_items_count = ir.rust_files.len()
        + usize::from(ir.hyper.custom_listener.is_some())
        + inline_rust_escapes;

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-axum".to_string(),
        domain: "web".to_string(),
        root_keyword: ir.root_keyword.clone(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count,
        types,
        entrypoints,
        helpers,
        externs,
        crates,
        laws: Vec::new(),
        resource_budget: ir.resource_budget.clone(),
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
