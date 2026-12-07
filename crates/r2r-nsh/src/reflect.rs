use crate::ir::{to_pascal_ident, to_snake_ident, NshIr, ThemeToken, NSH_CRATE_VERSION};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectLaw, ReflectType,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

fn field(name: &str, kind: &str, dsl_type: &str, rust_type: &str, optional: bool) -> ReflectField {
    ReflectField {
        name: name.to_string(), kind: kind.to_string(), dsl_type: dsl_type.to_string(),
        rust_type: rust_type.to_string(), optional, constraints: ConstraintSummary::default(),
    }
}

/// Build a domain-neutral [`ReflectionTable`] from an analyzed [`NshIr`].
pub fn build_reflection(ir: &NshIr) -> ReflectionTable {
    let mut types = vec![ReflectType {
        name: "NshConfig".to_string(),
        kind: "nsh_config".to_string(),
        line: ir.span.line,
        fields: vec![
            field("nsh_version", "meta", NSH_CRATE_VERSION, "&'static str", false),
            field("target", "meta", ir.settings.target.as_str(), "&'static str", false),
            field("appearance", "meta", ir.appearance.as_str(), "&'static str", false),
            field("linux_gtk", "meta", ir.settings.linux_gtk.as_str(), "&'static str", false),
            field("net", "meta", &ir.settings.net.to_string(), "bool", false),
            field("websocket", "meta", &ir.settings.websocket.to_string(), "bool", false),
            field("app_id", "meta", &ir.app_id, "&'static str", false),
        ],
    }];

    for rec in &ir.records {
        let mut fields: Vec<ReflectField> = rec.fields.iter().map(|f| {
            let kind = if rec.key.as_deref() == Some(f.name.as_str()) { "key" } else { "field" };
            field(&to_snake_ident(&f.name), kind, &f.ty.dsl_type(), &f.ty.rust_type(), false)
        }).collect();
        if let Some(k) = &rec.key { fields.push(field("__key", "meta", k, "&'static str", false)); }
        types.push(ReflectType { name: to_pascal_ident(&rec.name), kind: "shape".to_string(), line: rec.span.line, fields });
    }

    if !ir.states.is_empty() || !ir.derives.is_empty() {
        let mut state_fields: Vec<ReflectField> = ir.states.iter()
            .map(|s| field(&to_snake_ident(&s.name), "state", &s.ty.dsl_type(), &s.ty.rust_type(), false))
            .collect();
        for d in &ir.derives {
            state_fields.push(field(&to_snake_ident(&d.name), "derive", &d.ty.dsl_type(), &d.ty.rust_type(), false));
        }
        types.push(ReflectType { name: "StoreState".to_string(), kind: "state".to_string(), line: ir.span.line, fields: state_fields });
    }

    if !ir.theme.is_empty() {
        let theme_fields = ir.theme.iter().map(|tok| match tok {
            ThemeToken::Color { name, value, .. } => field(&to_snake_ident(name), "color", value, "&'static str", false),
            ThemeToken::Size { name, value, .. } => field(&to_snake_ident(name), "size", &format!("{value:.4}"), "f64", false),
            ThemeToken::Control { name, style, track, thumb, .. } => {
                let summary = style.clone().unwrap_or_else(|| format!("{}+{}", track.as_deref().unwrap_or(""), thumb.as_deref().unwrap_or("")));
                field(&to_snake_ident(name), "control", &summary, "&'static str", false)
            }
        }).collect();
        types.push(ReflectType { name: "ThemeTokens".to_string(), kind: "theme".to_string(), line: ir.span.line, fields: theme_fields });
    }

    for v in &ir.views {
        let fields = v.props.iter().map(|p| field(&to_snake_ident(&p.name), "prop", &p.ty.dsl_type(), &p.ty.rust_type(), false)).collect();
        types.push(ReflectType { name: to_pascal_ident(&v.name), kind: "view".to_string(), line: v.span.line, fields });
    }

    let mut entrypoints = Vec::new();
    if let Some(root) = ir.effective_root_view() {
        entrypoints.push(ReflectEntrypoint {
            name: to_pascal_ident(&root.name), kind: "ui_root".to_string(), line: root.span.line,
            input_type: None, return_type: "Element".to_string(),
            effects: vec![Effect::Pure], declared_effects: Some(vec![Effect::Pure]),
            fallible: false, uses_async: false,
        });
    }
    for act in &ir.actions {
        let input_type = if act.params.is_empty() { None } else {
            Some(act.params.iter().map(|p| format!("{}:{}", p.name, p.ty.dsl_type())).collect::<Vec<_>>().join(","))
        };
        entrypoints.push(ReflectEntrypoint {
            name: to_snake_ident(&act.name), kind: "action".to_string(), line: act.span.line,
            input_type, return_type: "()".to_string(),
            effects: vec![Effect::Pure], declared_effects: Some(vec![Effect::Pure]),
            fallible: false, uses_async: false,
        });
    }

    let laws = ir.laws.iter().map(|law| ReflectLaw {
        name: law.name.clone(), line: law.span.line, forall: None,
        cases: law.steps.len().max(1) as u32, is_property: false, target_effects: vec![Effect::Pure],
    }).collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-nsh".to_string(), domain: "gpu".to_string(), root_keyword: "nsh".to_string(),
        unit_name: ir.name.clone(), version: ir.version.clone(), source: ir.source.clone(),
        pure_dsl: ir.settings.rust_none, fips_strict: ir.settings.fips.is_strict(), pqc_strict: ir.settings.pqc.is_strict(),
        rust_items_count: 0, types, entrypoints,
        helpers: Vec::new(), externs: Vec::new(), crates: Vec::new(), laws,
        resource_budget: None, schema_fp: String::new(),
    }.with_computed_fp()
}
