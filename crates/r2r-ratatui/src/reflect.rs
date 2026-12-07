use crate::ir::{Backend, SlotKind, TuiIr, ViewKind};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectCrate, ReflectEntrypoint, ReflectField, ReflectLaw,
    ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

/// Build a domain-neutral `ReflectionTable` from a lowered `TuiIr`.
pub fn build_reflection(ir: &TuiIr) -> ReflectionTable {
    let mut types = Vec::new();

    // State struct reflection
    let state_fields = ir
        .slots
        .iter()
        .map(|s| ReflectField {
            name: s.name.clone(),
            kind: if s.is_color_token {
                "color"
            } else {
                match s.kind {
                    SlotKind::Field => "field",
                    SlotKind::List => "list",
                    SlotKind::Derive => "derive",
                }
            }
            .to_string(),
            dsl_type: s.ty.dsl_name(),
            rust_type: s.ty.rust_type(),
            optional: false,
            constraints: ConstraintSummary::default(),
        })
        .collect();
    types.push(ReflectType {
        name: "State".to_string(),
        kind: "state".to_string(),
        line: 1,
        fields: state_fields,
    });

    // Models
    for m in &ir.models {
        types.push(ReflectType {
            name: m.name.clone(),
            kind: "model".to_string(),
            line: m.line,
            fields: m
                .fields
                .iter()
                .map(|f| ReflectField {
                    name: f.name.clone(),
                    kind: if f.name == m.key { "key" } else { "field" }.to_string(),
                    dsl_type: f.ty.dsl_name(),
                    rust_type: f.ty.rust_type(),
                    optional: false,
                    constraints: ConstraintSummary::default(),
                })
                .collect(),
        });
    }

    // View props structs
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
                        dsl_type: p.ty.dsl_name(),
                        rust_type: p.ty.rust_type(),
                        optional: false,
                        constraints: ConstraintSummary::default(),
                    })
                    .collect(),
            });
        }
    }

    // Entrypoints: actions and views
    let mut entrypoints = Vec::new();
    for a in &ir.actions {
        entrypoints.push(ReflectEntrypoint {
            name: a.name.clone(),
            kind: "action".to_string(),
            line: a.line,
            input_type: if a.params.is_empty() {
                None
            } else {
                Some(
                    a.params
                        .iter()
                        .map(|p| format!("{}: {}", p.name, p.ty.dsl_name()))
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            },
            return_type: "()".to_string(),
            effects: vec![Effect::Pure],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }
    for v in &ir.views {
        entrypoints.push(ReflectEntrypoint {
            name: v.name.clone(),
            kind: if v.name == ir.root_view {
                "root_view"
            } else {
                "view"
            }
            .to_string(),
            line: v.line,
            input_type: if v.kind == ViewKind::Props {
                Some(v.props_struct())
            } else {
                None
            },
            return_type: "()".to_string(),
            effects: vec![Effect::Io],
            declared_effects: None,
            fallible: false,
            uses_async: false,
        });
    }

    let mut crates = vec![
        ReflectCrate {
            name: "ratatui-core".to_string(),
            version: "0.1".to_string(),
        },
        ReflectCrate {
            name: "ratatui-widgets".to_string(),
            version: "0.3".to_string(),
        },
    ];
    if ir.backend == Backend::Crossterm {
        crates.push(ReflectCrate {
            name: "crossterm".to_string(),
            version: "0.29".to_string(),
        });
        crates.push(ReflectCrate {
            name: "ratatui-crossterm".to_string(),
            version: "0.1".to_string(),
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
        compiler: "r2r-ratatui".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "tui".to_string(),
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
        crates,
        laws,
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
