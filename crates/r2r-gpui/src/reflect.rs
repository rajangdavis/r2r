use crate::ir::{UiIr, ViewKind};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectField,
    ReflectHelper, ReflectLaw, ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;

/// Render a `r2r_core::Type` in canonical DSL type notation.
pub fn format_dsl_type(ty: &Type) -> String {
    match ty {
        Type::Scalar(s) => s.as_dsl().to_string(),
        Type::List(inner) => format!("list<{}>", format_dsl_type(inner)),
        Type::Opt(inner) => format!("opt<{}>", format_dsl_type(inner)),
        Type::Map(val) => format!("map<{}>", format_dsl_type(val)),
        Type::Set(elem) => format!("set<{}>", format_dsl_type(elem)),
        Type::Result(ok, err) => {
            format!("result<{}, {}>", format_dsl_type(ok), format_dsl_type(err))
        }
        Type::Struct(name) | Type::Opaque(name) | Type::TaggedEnum(name) => name.clone(),
        Type::Secret(k) => k.as_dsl().to_string(),
        Type::Newtype { name, .. } => name.clone(),
        Type::Enum { name, .. } => name.clone(),
        Type::Nil | Type::Unit => "()".to_string(),
        Type::IntLit => "i64".to_string(),
    }
}

/// Build a domain-neutral `ReflectionTable` from a lowered `UiIr`.
pub fn build_reflection(ir: &UiIr) -> ReflectionTable {
    let mut types = Vec::new();

    if !ir.state.is_empty() {
        let mut state_fields = Vec::new();
        for f in &ir.state.fields {
            state_fields.push(ReflectField {
                name: f.name.clone(),
                kind: if f.is_theme_token { "token" } else { "field" }.to_string(),
                dsl_type: format_dsl_type(&f.ty),
                rust_type: f.ty.rust_type(),
                optional: f.ty.is_opt(),
                constraints: ConstraintSummary::default(),
            });
        }
        for l in &ir.state.lists {
            state_fields.push(ReflectField {
                name: l.name.clone(),
                kind: "list".to_string(),
                dsl_type: format!("list<{}>", l.of),
                rust_type: format!("Vec<{}>", l.of),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        for d in &ir.state.derives {
            state_fields.push(ReflectField {
                name: d.name.clone(),
                kind: "derive".to_string(),
                dsl_type: format_dsl_type(&d.ty),
                rust_type: d.ty.rust_type(),
                optional: d.ty.is_opt(),
                constraints: ConstraintSummary::default(),
            });
        }
        types.push(ReflectType {
            name: "State".to_string(),
            kind: "state".to_string(),
            line: 1,
            fields: state_fields,
        });
    }

    for rec in &ir.records {
        types.push(ReflectType {
            name: rec.name.clone(),
            kind: "record".to_string(),
            line: rec.line,
            fields: rec
                .fields
                .iter()
                .map(|f| ReflectField {
                    name: f.name.clone(),
                    kind: if f.name == rec.key { "key" } else { "field" }.to_string(),
                    dsl_type: format_dsl_type(&f.ty),
                    rust_type: f.ty.rust_type(),
                    optional: f.ty.is_opt(),
                    constraints: ConstraintSummary::default(),
                })
                .collect(),
        });
    }

    for en in &ir.tagged_enums {
        let fields = en
            .variants
            .iter()
            .map(|v| {
                let (dsl_type, rust_type) = match &v.payload {
                    EnumPayload::Unit => ("unit".to_string(), "()".to_string()),
                    EnumPayload::Tuple(tys) => (
                        format!(
                            "({})",
                            tys.iter().map(format_dsl_type).collect::<Vec<_>>().join(", ")
                        ),
                        format!(
                            "({})",
                            tys.iter().map(Type::rust_type).collect::<Vec<_>>().join(", ")
                        ),
                    ),
                    EnumPayload::Struct(fs) => (
                        format!(
                            "{{ {} }}",
                            fs.iter()
                                .map(|(n, t)| format!("{n}: {}", format_dsl_type(t)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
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
            name: en.name.clone(),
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
            min_length: nt.min_length,
            max_length: nt.max_length,
            ..ConstraintSummary::default()
        };
        types.push(ReflectType {
            name: nt.name.clone(),
            kind: "newtype".to_string(),
            line: 1,
            fields: vec![ReflectField {
                name: "value".to_string(),
                kind: "inner".to_string(),
                dsl_type: nt.inner.as_dsl().to_string(),
                rust_type: nt.rust_repr_type().to_string(),
                optional: false,
                constraints,
            }],
        });
    }

    for v in &ir.views {
        if v.kind == ViewKind::Props {
            types.push(ReflectType {
                name: v.props_struct(),
                kind: "view_props".to_string(),
                line: v.line,
                fields: v
                    .props
                    .iter()
                    .map(|p| ReflectField {
                        name: p.name.clone(),
                        kind: "prop".to_string(),
                        dsl_type: format_dsl_type(&p.ty),
                        rust_type: p.ty.rust_type(),
                        optional: p.ty.is_opt(),
                        constraints: ConstraintSummary::default(),
                    })
                    .collect(),
            });
        }
    }

    let mut entrypoints = Vec::new();
    if let Some(init) = &ir.init {
        entrypoints.push(ReflectEntrypoint {
            name: "init".to_string(),
            kind: "init".to_string(),
            line: init.line,
            input_type: None,
            return_type: "()".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }
    for a in &ir.actions {
        let input_type = if a.params.is_empty() {
            None
        } else {
            Some(
                a.params
                    .iter()
                    .map(|p| format!("{}: {}", p.name, format_dsl_type(&p.ty)))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        entrypoints.push(ReflectEntrypoint {
            name: a.name.clone(),
            kind: "action".to_string(),
            line: a.line,
            input_type,
            return_type: "()".to_string(),
            effects: a.inferred_effects.clone(),
            declared_effects: a.declared_effects.clone(),
            fallible: a.inferred_effects.contains(&Effect::Fallible),
            uses_async: a.inferred_effects.contains(&Effect::Async),
        });
    }
    let root_name = ir.root_view_name();
    for v in &ir.views {
        entrypoints.push(ReflectEntrypoint {
            name: v.name.clone(),
            kind: if v.name == root_name { "root_view" } else { "view" }.to_string(),
            line: v.line,
            input_type: if v.kind == ViewKind::Props { Some(v.props_struct()) } else { None },
            return_type: "()".to_string(),
            effects: vec![Effect::Io],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }

    let helpers = ir
        .helpers
        .iter()
        .map(|h| ReflectHelper {
            name: h.name.clone(),
            line: h.line,
            params: h
                .params
                .iter()
                .map(|(n, t)| format!("{n}: {}", format_dsl_type(t)))
                .collect(),
            return_type: format_dsl_type(&h.return_type),
            fallible: h.inferred_effects.contains(&Effect::Fallible),
            used_in_runtime: true,
            used_in_laws: false,
            effects: h.inferred_effects.clone(),
            declared_effects: h.declared_effects.clone(),
        })
        .collect();

    let externs = ir
        .externs
        .iter()
        .map(|ex| ReflectExtern {
            name: ex.name.clone(),
            line: ex.line,
            params: ex
                .params
                .iter()
                .map(|(n, t)| format!("{n}: {}", format_dsl_type(t)))
                .collect(),
            return_type: format_dsl_type(&ex.return_type),
            fallible: ex.fallible,
            effects: ex.effects.clone(),
        })
        .collect();

    let mut crates = vec![ReflectCrate {
        name: "gpui".to_string(),
        version: "0.1".to_string(),
    }];
    for c in &ir.crates {
        crates.push(ReflectCrate {
            name: c.name.clone(),
            version: c.version.clone(),
        });
    }

    let laws = ir
        .laws
        .iter()
        .map(|l| ReflectLaw {
            name: l.name.clone(),
            line: l.line,
            forall: l.forall.clone(),
            cases: l.cases,
            is_property: l.forall.is_some(),
            target_effects: Vec::new(),
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-gpui".to_string(),
        domain: "gpu".to_string(),
        root_keyword: "ui".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.options.pure_dsl,
        fips_strict: ir.options.fips_strict,
        pqc_strict: ir.options.pqc_strict,
        rust_items_count: ir.rust_items.len(),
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
