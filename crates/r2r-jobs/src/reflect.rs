use crate::ir::{JobsBackend, JobsIr};
use r2r_core::reflect::{
    ConstraintSummary, ReflectEntrypoint, ReflectField, ReflectType, ReflectionTable,
    REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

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

/// Build a domain-neutral `ReflectionTable` from a validated `JobsIr`.
pub fn build_reflection(ir: &JobsIr) -> ReflectionTable {
    let mut types = Vec::new();
    let mut entrypoints = Vec::new();

    for job in &ir.jobs {
        let payload_name = format!("JobArgs{}", job.name);
        let fields = job
            .args
            .iter()
            .map(|a| ReflectField {
                name: a.name.clone(),
                kind: "arg".to_string(),
                dsl_type: a.ty.as_dsl().to_string(),
                rust_type: a.ty.as_rust().to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: payload_name.clone(),
            kind: "job_args".to_string(),
            line: job.line,
            fields,
        });
        entrypoints.push(ReflectEntrypoint {
            name: job.name.clone(),
            kind: "job".to_string(),
            line: job.line,
            input_type: Some(payload_name),
            return_type: "u64".to_string(),
            effects: job.effects.clone(),
            declared_effects: job.declared_effects.clone(),
            fallible: true,
            uses_async: false,
        });
    }

    for cron in &ir.crons {
        let effects = if ir.backend != JobsBackend::Memory {
            vec![r2r_core::reflect::Effect::Io, r2r_core::reflect::Effect::DbWrite]
        } else {
            vec![r2r_core::reflect::Effect::Io]
        };
        entrypoints.push(ReflectEntrypoint {
            name: cron.name.clone(),
            kind: "cron".to_string(),
            line: cron.line,
            input_type: Some(format!("JobArgs{}", cron.job)),
            return_type: format!("schedule({}) -> {}", cron.schedule, cron.job),
            effects,
            declared_effects: None,
            fallible: true,
            uses_async: true,
        });
    }

    types.push(ReflectType {
        name: "MailTransportConfig".to_string(),
        kind: "mail_transport".to_string(),
        line: 1,
        fields: vec![ReflectField {
            name: "transport".to_string(),
            kind: "config".to_string(),
            dsl_type: ir.mail_transport.as_str().to_string(),
            rust_type: "MailTransport".to_string(),
            optional: false,
            constraints: ConstraintSummary::default(),
        }],
    });

    for mailer in &ir.mailers {
        for mail in &mailer.mails {
            let payload_name = format!("{}{}Args", mailer.name, to_pascal(&mail.name));
            let fields = mail
                .args
                .iter()
                .map(|a| ReflectField {
                    name: a.name.clone(),
                    kind: "arg".to_string(),
                    dsl_type: a.ty.as_dsl().to_string(),
                    rust_type: a.ty.as_rust().to_string(),
                    optional: false,
                    constraints: ConstraintSummary::default(),
                })
                .collect();
            types.push(ReflectType {
                name: payload_name.clone(),
                kind: "mail_args".to_string(),
                line: mail.line,
                fields,
            });
            entrypoints.push(ReflectEntrypoint {
                name: format!("{}::{}", mailer.name, mail.name),
                kind: "mail".to_string(),
                line: mail.line,
                input_type: Some(payload_name),
                return_type: "MailMessage".to_string(),
                effects: mail.effects.clone(),
                declared_effects: mail.declared_effects.clone(),
                fallible: true,
                uses_async: false,
            });
        }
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

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-jobs".to_string(),
        domain: "web".to_string(),
        root_keyword: "jobs".to_string(),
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
