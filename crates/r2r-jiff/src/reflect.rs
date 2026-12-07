use crate::ir::{LawKind, RecurrenceKind, TemporalIr};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectField, ReflectLaw, ReflectType, ReflectEntrypoint,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};

/// Build a domain-neutral `ReflectionTable` from an analyzed `TemporalIr`.
pub fn build_reflection(ir: &TemporalIr) -> ReflectionTable {
    let mut types = Vec::new();
    let mut entrypoints = Vec::new();

    for tz in &ir.timezones {
        types.push(ReflectType {
            name: format!("tz::{}", tz.name),
            kind: "timezone".to_string(),
            line: tz.line,
            fields: vec![ReflectField {
                name: "iana".to_string(),
                kind: "iana".to_string(),
                dsl_type: tz.iana.clone(),
                rust_type: "&'static str".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            }],
        });
    }

    for fmt in &ir.formats {
        types.push(ReflectType {
            name: format!("format::{}", fmt.name),
            kind: "format".to_string(),
            line: fmt.line,
            fields: vec![ReflectField {
                name: "pattern".to_string(),
                kind: "strtime".to_string(),
                dsl_type: fmt.pattern.clone(),
                rust_type: "&'static str".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            }],
        });

        entrypoints.push(ReflectEntrypoint {
            name: format!("format::{}", fmt.name),
            kind: "format".to_string(),
            line: fmt.line,
            input_type: Some("Zoned".to_string()),
            return_type: "String".to_string(),
            effects: vec![Effect::Fallible],
            declared_effects: None,
            fallible: true,
            uses_async: false,
        });
    }

    for cal in &ir.calendars {
        let mut fields = Vec::new();
        if let Some(ref z) = cal.resolved_zone {
            fields.push(ReflectField {
                name: "zone".to_string(),
                kind: "zone".to_string(),
                dsl_type: z.clone(),
                rust_type: "jiff::tz::TimeZone".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        fields.push(ReflectField {
            name: "workdays".to_string(),
            kind: "workdays".to_string(),
            dsl_type: cal.workdays.join(","),
            rust_type: "&[jiff::civil::Weekday]".to_string(),
            optional: false,
            constraints: ConstraintSummary {
                enum_values: Some(cal.workdays.clone()),
                ..ConstraintSummary::default()
            },
        });
        types.push(ReflectType {
            name: cal.name.clone(),
            kind: "calendar".to_string(),
            line: cal.line,
            fields,
        });

        entrypoints.push(ReflectEntrypoint {
            name: cal.name.clone(),
            kind: "calendar".to_string(),
            line: cal.line,
            input_type: Some("Zoned".to_string()),
            return_type: "Zoned".to_string(),
            effects: vec![Effect::Fallible, Effect::Clock],
            declared_effects: None,
            fallible: true,
            uses_async: false,
        });
    }

    for sla in &ir.slas {
        let mut fields = Vec::new();
        if let Some(ref cal) = sla.calendar {
            fields.push(ReflectField {
                name: "calendar".to_string(),
                kind: "ref".to_string(),
                dsl_type: cal.clone(),
                rust_type: "Calendar".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        if let Some(ref resp) = sla.response {
            fields.push(ReflectField {
                name: "response".to_string(),
                kind: "duration".to_string(),
                dsl_type: format!("{} {}", resp.amount, resp.unit),
                rust_type: "i64".to_string(),
                optional: true,
                constraints: ConstraintSummary::default(),
            });
        }
        if let Some(ref res) = sla.resolution {
            fields.push(ReflectField {
                name: "resolution".to_string(),
                kind: "duration".to_string(),
                dsl_type: format!("{} {}", res.amount, res.unit),
                rust_type: "i64".to_string(),
                optional: true,
                constraints: ConstraintSummary::default(),
            });
        }
        types.push(ReflectType {
            name: sla.name.clone(),
            kind: "sla".to_string(),
            line: sla.line,
            fields,
        });

        entrypoints.push(ReflectEntrypoint {
            name: sla.name.clone(),
            kind: "sla".to_string(),
            line: sla.line,
            input_type: Some("Zoned".to_string()),
            return_type: "SlaStatus".to_string(),
            effects: vec![Effect::Fallible, Effect::Clock],
            declared_effects: None,
            fallible: true,
            uses_async: false,
        });
    }

    for sched in &ir.schedules {
        let mut fields = Vec::new();
        if let Some(ref z) = sched.resolved_zone {
            fields.push(ReflectField {
                name: "zone".to_string(),
                kind: "zone".to_string(),
                dsl_type: z.clone(),
                rust_type: "jiff::tz::TimeZone".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        if let Some(ref rec) = sched.recurrence {
            let rec_label = match &rec.kind {
                RecurrenceKind::Daily { at_str, .. } => format!("daily@{at_str}"),
                RecurrenceKind::Weekly { at_str, .. } => format!("weekly@{at_str}"),
                RecurrenceKind::MonthlyDay { day, at_str, .. } => {
                    format!("monthly_day({day})@{at_str}")
                }
                RecurrenceKind::MonthlyLastDay { at_str, .. } => {
                    format!("monthly_last_day@{at_str}")
                }
                RecurrenceKind::MonthlyNthWeekday {
                    weekday,
                    nth,
                    at_str,
                    ..
                } => format!("monthly_nth({weekday},{nth})@{at_str}"),
                RecurrenceKind::Hourly { interval } => format!("hourly({interval})"),
                RecurrenceKind::Minutely { interval } => format!("minutely({interval})"),
                RecurrenceKind::Cron { expr, .. } => format!("cron({expr})"),
            };
            fields.push(ReflectField {
                name: "recurrence".to_string(),
                kind: "recurrence".to_string(),
                dsl_type: rec_label,
                rust_type: "Recurrence".to_string(),
                optional: false,
                constraints: ConstraintSummary::default(),
            });
        }
        fields.push(ReflectField {
            name: "dst".to_string(),
            kind: "policy".to_string(),
            dsl_type: sched.dst.clone(),
            rust_type: "&'static str".to_string(),
            optional: false,
            constraints: ConstraintSummary::default(),
        });

        types.push(ReflectType {
            name: sched.name.clone(),
            kind: "schedule".to_string(),
            line: sched.line,
            fields,
        });

        entrypoints.push(ReflectEntrypoint {
            name: sched.name.clone(),
            kind: "schedule".to_string(),
            line: sched.line,
            input_type: Some("Zoned".to_string()),
            return_type: "Option<Zoned>".to_string(),
            effects: vec![Effect::Fallible, Effect::Clock],
            declared_effects: None,
            fallible: true,
            uses_async: false,
        });
    }

    let laws = ir
        .laws
        .iter()
        .map(|l| match &l.kind {
            LawKind::DstLaw { schedule, .. } => ReflectLaw {
                name: l.name.clone(),
                line: l.line,
                forall: Some(schedule.clone()),
                cases: 64,
                is_property: true,
                target_effects: Vec::new(),
            },
            LawKind::Unit { .. } => ReflectLaw {
                name: l.name.clone(),
                line: l.line,
                forall: None,
                cases: 1,
                is_property: false,
                target_effects: Vec::new(),
            },
        })
        .collect();

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-jiff".to_string(),
        domain: "core".to_string(),
        root_keyword: "temporal".to_string(),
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
        laws,
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}
