use crate::ir::TowerIr;
use r2r_core::effects::normalize_effects;
use r2r_core::reflect::{
    Effect, ReflectEntrypoint, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`TowerIr`].
pub fn build_reflection(ir: &TowerIr) -> ReflectionTable {
    let mut entrypoints = Vec::with_capacity(ir.layers.len() + 1);
    let mut pipeline_effects: Vec<Effect> = Vec::new();

    for layer in &ir.layers {
        let effects = normalize_effects(layer.kind.inferred_effects());
        pipeline_effects.extend(effects.iter().copied());
        let declared_effects = layer.options.get("effects").map(|raw| {
            normalize_effects(
                raw.split(',')
                    .filter_map(|tok| Effect::from_dsl(tok.trim())),
            )
        });
        entrypoints.push(ReflectEntrypoint {
            name: format!("layer::{}", layer.kind.as_dsl()),
            kind: "middleware_layer".to_string(),
            line: layer.line,
            input_type: None,
            return_type: "Layer".to_string(),
            effects,
            declared_effects,
            fallible: false,
            uses_async: false,
        });
    }

    entrypoints.push(ReflectEntrypoint {
        name: "pipeline".to_string(),
        kind: "middleware_pipeline".to_string(),
        line: 1,
        input_type: None,
        return_type: "ServiceBuilder".to_string(),
        effects: normalize_effects(pipeline_effects),
        declared_effects: ir.declared_effects.clone(),
        fallible: false,
        uses_async: false,
    });

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-tower".to_string(),
        domain: "web".to_string(),
        root_keyword: "middleware".to_string(),
        unit_name: ir.name.clone(),
        version: ir.version.clone(),
        source: ir.source.clone(),
        pure_dsl: ir.pure_dsl,
        fips_strict: ir.fips_strict,
        pqc_strict: ir.pqc_strict,
        rust_items_count: 0,
        types: Vec::new(),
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
