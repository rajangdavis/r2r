use r2r_core::gbnf::{emit_core_gbnf, emit_reflection_gbnf, validate_gbnf_syntax};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectHelper, ReflectType,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::schema_diff::{check_evolution, ChangeSeverity};

fn sample_table(pure_dsl: bool) -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: "vault".to_string(),
        version: "1.0.0".to_string(),
        source: "vault.rbst".to_string(),
        pure_dsl,
        fips_strict: true,
        pqc_strict: false,
        rust_items_count: 0,
        types: vec![ReflectType {
            name: "User".to_string(),
            kind: "struct".to_string(),
            line: 5,
            fields: vec![
                ReflectField {
                    name: "name".to_string(),
                    kind: "field".to_string(),
                    dsl_type: "string".to_string(),
                    rust_type: "String".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        min_length: Some(2),
                        max_length: Some(64),
                        pattern: Some("^[a-z0-9_]+$".to_string()),
                        ..ConstraintSummary::default()
                    },
                },
                ReflectField {
                    name: "role".to_string(),
                    kind: "field".to_string(),
                    dsl_type: "string".to_string(),
                    rust_type: "String".to_string(),
                    optional: false,
                    constraints: ConstraintSummary {
                        enum_values: Some(vec!["admin".to_string(), "member".to_string()]),
                        ..ConstraintSummary::default()
                    },
                },
                ReflectField {
                    name: "age".to_string(),
                    kind: "field".to_string(),
                    dsl_type: "i64".to_string(),
                    rust_type: "i64".to_string(),
                    optional: true,
                    constraints: ConstraintSummary {
                        min: Some("0".to_string()),
                        max: Some("150".to_string()),
                        ..ConstraintSummary::default()
                    },
                },
            ],
        }],
        entrypoints: vec![ReflectEntrypoint {
            name: "deploy".to_string(),
            kind: "command".to_string(),
            line: 20,
            input_type: Some("User".to_string()),
            return_type: "i64".to_string(),
            effects: vec![Effect::Io, Effect::Crypto],
            declared_effects: Some(vec![Effect::Io, Effect::Crypto]),
            fallible: true,
            uses_async: false,
        }],
        helpers: vec![ReflectHelper {
            name: "normalize_name".to_string(),
            line: 30,
            params: vec!["raw: string".to_string()],
            return_type: "string".to_string(),
            fallible: false,
            used_in_runtime: true,
            used_in_laws: true,
            effects: vec![Effect::Pure],
            declared_effects: Some(vec![Effect::Pure]),
        }],
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

#[test]
fn core_gbnf_is_valid_deterministic_and_supports_root_specialization() {
    let g_any = emit_core_gbnf(None);
    let g_any_2 = emit_core_gbnf(None);
    assert_eq!(g_any, g_any_2);
    let rules_any = validate_gbnf_syntax(&g_any).expect("core GBNF must be valid");
    assert!(rules_any >= 30, "expected rich rule set, got {rules_any}");
    assert!(g_any.contains(r#"root-keyword ::= "cli" | "mcp" | "application""#));
    assert!(g_any.contains(r#"scalar-type ::= ":string" | ":i32" | ":i64" | ":f64" | ":bool""#));
    assert!(g_any.contains(r#"effect-symbol ::= ":pure" | ":fallible""#));
    assert!(g_any.contains(r#"":crypto""#));
    assert!(g_any.contains(r#"":rust,""#));
    assert!(g_any.contains(r#"":fips,""#));
    assert!(g_any.contains(r#"":pqc,""#));
    assert!(g_any.contains(r#""Ok(""#));
    assert!(g_any.contains(r#""Err(""#));
    assert!(g_any.contains(r#"".select""#));
    assert!(g_any.contains(r#"".reduce""#));
    assert!(g_any.contains(r#""try!""#));

    let g_cli = emit_core_gbnf(Some("cli"));
    let rules_cli = validate_gbnf_syntax(&g_cli).expect("cli GBNF must be valid");
    assert_eq!(rules_cli, rules_any);
    assert!(g_cli.contains(r#"root-keyword ::= "cli""#));
    assert!(!g_cli.contains(r#"root-keyword ::= "cli" | "mcp""#));
}

#[test]
fn reflection_gbnf_specializes_symbols_and_respects_pure_dsl_guardrail() {
    let pure_table = sample_table(true);
    let g_pure = emit_reflection_gbnf(&pure_table);
    let rules = validate_gbnf_syntax(&g_pure).expect("pure reflection GBNF must be valid");
    assert!(rules >= 34);
    assert!(g_pure.contains(&pure_table.schema_fp));
    assert!(g_pure.contains("unit: vault | compiler: r2r-clap"));
    assert!(g_pure.contains("pure_dsl=true, fips_strict=true, pqc_strict=false"));
    assert!(g_pure.contains(r#"unit-type-name ::= "User""#));
    assert!(g_pure.contains(r#"unit-helper-name ::= "normalize_name""#));
    assert!(g_pure.contains(r#"unit-entrypoint-name ::= "deploy""#));
    assert!(g_pure.contains(r#"unit-allowed-effect ::= ":crypto" | ":io""#));
    assert!(!g_pure.contains("rust_fn"), "pure_dsl must omit rust_fn");
    assert!(!g_pure.contains("rust_crate"), "pure_dsl must omit rust_crate");

    let impure_table = sample_table(false);
    let g_impure = emit_reflection_gbnf(&impure_table);
    validate_gbnf_syntax(&g_impure).expect("non-pure reflection GBNF must be valid");
    assert!(g_impure.contains("rust_fn"));
    assert!(g_impure.contains("rust_crate"));

    // Empty table falls back cleanly to generic identifiers and still validates.
    let mut empty = sample_table(true);
    empty.types.clear();
    empty.helpers.clear();
    empty.entrypoints.clear();
    empty.root_keyword.clear();
    let g_empty = emit_reflection_gbnf(&empty);
    validate_gbnf_syntax(&g_empty).expect("empty reflection GBNF must validate");
    assert!(g_empty.contains("unit-type-name ::= pascal-ident"));
    assert!(g_empty.contains("unit-helper-name ::= ident"));
    assert!(g_empty.contains("unit-entrypoint-name ::= ident"));
    assert!(g_empty.contains(r#"unit-allowed-effect ::= ":pure""#));
}

#[test]
fn gbnf_validator_rejects_malformed_grammars() {
    assert!(validate_gbnf_syntax("item ::= \"a\"\n").unwrap_err().contains("root"));
    assert!(
        validate_gbnf_syntax("root ::= missing-rule\n")
            .unwrap_err()
            .contains("undefined non-terminal `missing-rule`")
    );
    assert!(
        validate_gbnf_syntax("root ::= \"a\"\nroot ::= \"b\"\n")
            .unwrap_err()
            .contains("duplicate rule definition `root`")
    );
    assert!(
        validate_gbnf_syntax("root ::= \"unterminated\n")
            .unwrap_err()
            .contains("unbalanced double quote")
    );
    assert!(
        validate_gbnf_syntax("root ::= (\"a\" | \"b\"\n")
            .unwrap_err()
            .contains("unbalanced `(`")
    );
    assert!(
        validate_gbnf_syntax("root ::= [a-z\n")
            .unwrap_err()
            .contains("unbalanced `[`")
    );
    assert!(
        validate_gbnf_syntax("not a rule\n")
            .unwrap_err()
            .contains("expected `<rule-name> ::= <rhs>`")
    );
}

#[test]
fn schema_evolution_identical_and_safe_additive_changes() {
    let v1 = sample_table(true);
    let same = check_evolution(&v1, &v1);
    assert!(same.identical);
    assert!(same.compatible);
    assert!(same.changes.is_empty());
    assert!(same.format_text().contains("schema evolution: IDENTICAL"));

    let mut v2 = v1.clone();
    v2.pqc_strict = true;
    v2.types[0].fields.push(ReflectField {
        name: "email".to_string(),
        kind: "field".to_string(),
        dsl_type: "string".to_string(),
        rust_type: "String".to_string(),
        optional: true,
        constraints: ConstraintSummary::default(),
    });
    v2.types[0].fields[0].constraints.min_length = Some(1);
    v2.types[0].fields[0].constraints.max_length = Some(128);
    v2.types[0].fields[0].constraints.pattern = None;
    v2.types[0].fields[1]
        .constraints
        .enum_values
        .as_mut()
        .unwrap()
        .push("auditor".to_string());
    v2.types[0].fields[2].constraints.max = Some("200".to_string());
    v2.entrypoints[0].effects = vec![Effect::Crypto];
    v2.entrypoints.push(ReflectEntrypoint {
        name: "status".to_string(),
        kind: "command".to_string(),
        line: 40,
        input_type: None,
        return_type: "bool".to_string(),
        effects: vec![Effect::Pure],
        declared_effects: None,
        fallible: false,
        uses_async: false,
    });
    v2 = v2.with_computed_fp();

    let rep = check_evolution(&v1, &v2);
    assert!(!rep.identical);
    assert!(rep.compatible, "unexpected breaking changes: {:?}", rep.changes);
    let codes: Vec<&str> = rep.changes.iter().map(|c| c.code.as_str()).collect();
    assert!(codes.contains(&"EV-POLICY-TIGHTENED"));
    assert!(codes.contains(&"EV-FIELD-ADDED-OPTIONAL"));
    assert!(codes.contains(&"EV-CONSTRAINT-RELAXED"));
    assert!(codes.contains(&"EV-EFFECT-NARROWED"));
    assert!(codes.contains(&"EV-ENTRYPOINT-ADDED"));
    assert!(rep.changes.iter().all(|c| c.severity == ChangeSeverity::Compatible));
    let txt = rep.format_text();
    assert!(txt.contains("schema evolution: COMPATIBLE"));
    assert!(txt.contains(&v1.schema_fp));
    assert!(txt.contains(&v2.schema_fp));
}

#[test]
fn schema_evolution_detects_all_breaking_changes() {
    let v1 = sample_table(true);
    let mut v2 = v1.clone();
    v2.fips_strict = false;
    v2.pure_dsl = false;
    v2.types[0].fields.push(ReflectField {
        name: "org_id".to_string(),
        kind: "field".to_string(),
        dsl_type: "i64".to_string(),
        rust_type: "i64".to_string(),
        optional: false,
        constraints: ConstraintSummary::default(),
    });
    // Tighten min_length on `name` and remove `member` from `role` enum.
    v2.types[0].fields[0].constraints.min_length = Some(5);
    v2.types[0].fields[1].constraints.enum_values = Some(vec!["admin".to_string()]);
    // Make optional `age` required and change its type.
    v2.types[0].fields[2].optional = false;
    v2.types[0].fields[2].dsl_type = "i32".to_string();
    v2.types[0].fields[2].rust_type = "i32".to_string();
    // Widen entrypoint effects and change return type.
    v2.entrypoints[0].effects.push(Effect::Net);
    v2.entrypoints[0].return_type = "string".to_string();
    v2 = v2.with_computed_fp();

    let rep = check_evolution(&v1, &v2);
    assert!(!rep.identical);
    assert!(!rep.compatible);
    let codes: Vec<&str> = rep.changes.iter().map(|c| c.code.as_str()).collect();
    assert!(codes.contains(&"EV-POLICY-RELAXED"));
    assert!(codes.contains(&"EV-FIELD-ADDED-REQUIRED"));
    assert!(codes.contains(&"EV-CONSTRAINT-TIGHTENED"));
    assert!(codes.contains(&"EV-FIELD-REQUIRED-NOW"));
    assert!(codes.contains(&"EV-FIELD-TYPE-CHANGED"));
    assert!(codes.contains(&"EV-ENTRYPOINT-SIG-CHANGED"));
    assert!(codes.contains(&"EV-EFFECT-WIDENED"));
    let txt = rep.format_text();
    assert!(txt.contains("schema evolution: BREAKING"));
    assert!(txt.contains("[BREAKING] EV-EFFECT-WIDENED (entrypoint:deploy)"));
    assert!(txt.contains("[BREAKING] EV-POLICY-RELAXED (policy:fips_strict)"));

    // Removing type, entrypoint, or changing compiler are also breaking.
    let mut v3 = v1.clone();
    v3.compiler = "r2r-rmcp".to_string();
    v3.types.clear();
    v3.entrypoints.clear();
    let rep3 = check_evolution(&v1, &v3);
    assert!(!rep3.compatible);
    let codes3: Vec<&str> = rep3.changes.iter().map(|c| c.code.as_str()).collect();
    assert!(codes3.contains(&"EV-DOMAIN-CHANGED"));
    assert!(codes3.contains(&"EV-TYPE-REMOVED"));
    assert!(codes3.contains(&"EV-ENTRYPOINT-REMOVED"));
}
