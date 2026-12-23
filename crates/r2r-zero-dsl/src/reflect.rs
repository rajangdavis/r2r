use crate::ir::ZeroCoreIr;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectHelper, ReflectLaw,
    ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`ZeroCoreIr`].
pub fn build_reflection(ir: &ZeroCoreIr) -> ReflectionTable {
    let mut types = Vec::new();

    for en in &ir.enums {
        let fields = en
            .variants
            .iter()
            .map(|v| ReflectField {
                name: v.clone(),
                kind: "variant".to_string(),
                dsl_type: "unit".to_string(),
                rust_type: "()".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: en.name.clone(),
            kind: "enum".to_string(),
            line: en.span.line,
            fields,
        });
    }

    for bf in &ir.bitflags {
        let fields = bf
            .flags
            .iter()
            .map(|fl| ReflectField {
                name: fl.name.clone(),
                kind: "flag".to_string(),
                dsl_type: "u64".to_string(),
                rust_type: "u64".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            })
            .collect();
        types.push(ReflectType {
            name: bf.name.clone(),
            kind: "bitflags".to_string(),
            line: bf.span.line,
            fields,
        });
    }

    for st in &ir.states {
        let fields = st
            .fields
            .iter()
            .map(|f| ReflectField {
                name: f.name.clone(),
                kind: "field".to_string(),
                dsl_type: f.ty.as_dsl(),
                rust_type: f.ty.rust_type(),
                optional: f.default.is_some(),
                constraints: ConstraintSummary {
                    min: f.min.map(|v| v.to_string()),
                    max: f.max.map(|v| v.to_string()),
                    ..ConstraintSummary::default()
                },
            })
            .collect();
        types.push(ReflectType {
            name: st.name.clone(),
            kind: "state".to_string(),
            line: st.span.line,
            fields,
        });
    }

    let reflected_effs = crate::secret_check::compute_reflected_effects(ir);

    let entrypoints = ir
        .steps
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            let effects = reflected_effs.steps[idx].clone();
            let declared_effects = if effects == vec![Effect::Pure] {
                Some(vec![Effect::Pure])
            } else {
                None
            };
            ReflectEntrypoint {
                name: format!("{}::{}", s.state, s.name),
                kind: "step".to_string(),
                line: s.span.line,
                input_type: Some(s.state.clone()),
                return_type: s
                    .returns
                    .as_ref()
                    .map(|t| t.rust_type())
                    .unwrap_or_else(|| "()".to_string()),
                effects,
                declared_effects,
                fallible: false,
                uses_async: false,
            }
        })
        .collect();

    let helpers = ir
        .fns
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let effects = reflected_effs.fns[idx].clone();
            let declared_effects = if effects == vec![Effect::Pure] {
                Some(vec![Effect::Pure])
            } else {
                None
            };
            ReflectHelper {
                name: f.name.clone(),
                line: f.span.line,
                params: f
                    .params
                    .iter()
                    .map(|p| format!("{}: {}", p.name, p.ty.rust_type()))
                    .collect(),
                return_type: f
                    .returns
                    .as_ref()
                    .map(|t| t.rust_type())
                    .unwrap_or_else(|| "()".to_string()),
                fallible: false,
                used_in_runtime: true,
                used_in_laws: !ir.laws.is_empty(),
                effects,
                declared_effects,
            }
        })
        .collect();

    let mut laws = Vec::with_capacity(ir.laws.len());
    for (law_idx, law) in ir.laws.iter().enumerate() {
        let forall = if law.forall.is_empty() {
            None
        } else {
            let forall_ty_name = format!("{}Forall", crate::ir::to_pascal_case(&law.name));
            types.push(ReflectType {
                name: forall_ty_name.clone(),
                kind: "law_forall".to_string(),
                line: law.span.line,
                fields: law
                    .forall
                    .iter()
                    .map(|p| ReflectField {
                        name: p.name.clone(),
                        kind: "forall".to_string(),
                        dsl_type: p.ty.rust_type(),
                        rust_type: p.ty.rust_type(),
                        optional: false,
                        constraints: ConstraintSummary {
                            min: p.min.map(|v| v.to_string()),
                            max: p.max.map(|v| v.to_string()),
                            ..ConstraintSummary::default()
                        },
                    })
                    .collect(),
            });
            Some(forall_ty_name)
        };
        laws.push(ReflectLaw {
            name: law.name.clone(),
            line: law.span.line,
            forall,
            cases: law.cases,
            is_property: !law.forall.is_empty(),
            target_effects: reflected_effs.laws[law_idx].clone(),
        });
    }

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-zero-dsl".to_string(),
        domain: "core".to_string(),
        root_keyword: "core".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: true,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count: 0,
        types,
        entrypoints,
        helpers,
        externs: Vec::new(),
        crates: Vec::new(),
        laws,
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
