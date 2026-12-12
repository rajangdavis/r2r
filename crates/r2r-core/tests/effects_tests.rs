use r2r_core::reflect::{
    Effect, ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectHelper, ReflectLaw,
    ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::{
    crypto_capability_symbols, infer_transitive_effects, normalize_effects,
    summarize_unit_effects, BuildManifest, CompilePolicy, CompiledUnit, EffectPolicyPass,
    InvariantPass, InvariantSuite, Profiler,
};
use std::collections::{BTreeMap, BTreeSet};

fn base_table() -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: "vault".to_string(),
        version: "1.0.0".to_string(),
        source: "vault.rbst".to_string(),
        pure_dsl: true,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: 0,
        types: Vec::new(),
        entrypoints: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

fn sample_ep(name: &str, effects: Vec<Effect>, declared: Option<Vec<Effect>>) -> ReflectEntrypoint {
    ReflectEntrypoint {
        name: name.to_string(),
        kind: "command".to_string(),
        line: 5,
        input_type: None,
        return_type: "String".to_string(),
        effects,
        declared_effects: declared,
        fallible: false,
        uses_async: false,
    }
}

fn sample_helper(name: &str, effects: Vec<Effect>, declared: Option<Vec<Effect>>) -> ReflectHelper {
    ReflectHelper {
        name: name.to_string(),
        line: 12,
        params: vec!["x: i64".to_string()],
        return_type: "i64".to_string(),
        fallible: false,
        used_in_runtime: true,
        used_in_laws: false,
        effects,
        declared_effects: declared,
    }
}

#[test]
fn effect_crypto_display_from_dsl_serde_and_schema_fp() {
    assert_eq!(Effect::Crypto.to_string(), "crypto");
    assert_eq!(Effect::from_dsl("crypto"), Some(Effect::Crypto));
    assert_eq!(Effect::Proc.to_string(), "proc");
    assert_eq!(Effect::from_dsl("proc"), Some(Effect::Proc));
    assert!(Effect::Proc.is_side_effect());
    assert!(Effect::Proc.is_impure_for_law());
    assert_eq!(Effect::from_dsl("pure"), Some(Effect::Pure));
    assert_eq!(Effect::from_dsl("db_write"), Some(Effect::DbWrite));
    assert_eq!(Effect::from_dsl("unknown"), None);
    assert!(Effect::Crypto.is_side_effect());
    assert!(!Effect::Pure.is_side_effect());
    assert!(!Effect::Crypto.is_impure_for_law());
    assert!(Effect::Net.is_impure_for_law());
    assert!(Effect::Io.is_impure_for_law());
    assert!(Effect::DbWrite.is_impure_for_law());
    assert!(Effect::Elicit.is_impure_for_law());
    assert!(!Effect::Clock.is_impure_for_law());

    let json = serde_json::to_string(&Effect::Crypto).unwrap();
    assert_eq!(json, "\"crypto\"");
    assert_eq!(serde_json::from_str::<Effect>(&json).unwrap(), Effect::Crypto);

    let mut t1 = base_table();
    t1.entrypoints.push(sample_ep("seal", vec![Effect::Pure], None));
    t1 = t1.with_computed_fp();

    let mut t2 = base_table();
    t2.entrypoints.push(sample_ep("seal", vec![Effect::Crypto], Some(vec![Effect::Crypto])));
    t2 = t2.with_computed_fp();
    assert_ne!(t1.schema_fp, t2.schema_fp);
    assert!(t2.format_text().contains("[effects: crypto] [declared: crypto]"));
}

#[test]
fn normalize_and_infer_transitive_effects_handles_chains_diamonds_and_cycles() {
    assert_eq!(normalize_effects([]), vec![Effect::Pure]);
    assert_eq!(
        normalize_effects([Effect::Pure, Effect::Crypto, Effect::Io, Effect::Crypto]),
        vec![Effect::Io, Effect::Crypto]
    );

    // Chain + diamond: top -> {left, right} -> leaf(Crypto), plus cycle: cyc_a <-> cyc_b(Io)
    let mut direct: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
    direct.insert("leaf".into(), vec![Effect::Crypto]);
    direct.insert("left".into(), vec![Effect::Fallible]);
    direct.insert("right".into(), vec![Effect::Pure]);
    direct.insert("top".into(), vec![Effect::Pure]);
    direct.insert("cyc_a".into(), vec![Effect::Clock]);
    direct.insert("cyc_b".into(), vec![Effect::Io]);
    direct.insert("isolated".into(), vec![]);

    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    graph.insert("top".into(), ["left", "right"].into_iter().map(String::from).collect());
    graph.insert("left".into(), ["leaf".to_string()].into_iter().collect());
    graph.insert("right".into(), ["leaf".to_string()].into_iter().collect());
    graph.insert("cyc_a".into(), ["cyc_b".to_string()].into_iter().collect());
    graph.insert("cyc_b".into(), ["cyc_a".to_string()].into_iter().collect());

    let inferred = infer_transitive_effects(&direct, &graph);
    assert_eq!(inferred["leaf"], vec![Effect::Crypto]);
    assert_eq!(inferred["right"], vec![Effect::Crypto]);
    assert_eq!(inferred["left"], vec![Effect::Fallible, Effect::Crypto]);
    assert_eq!(inferred["top"], vec![Effect::Fallible, Effect::Crypto]);
    assert_eq!(inferred["cyc_a"], vec![Effect::Io, Effect::Clock]);
    assert_eq!(inferred["cyc_b"], vec![Effect::Io, Effect::Clock]);
    assert_eq!(inferred["isolated"], vec![Effect::Pure]);
}

#[test]
fn effect_policy_pass_enforces_pure_conflict_undeclared_and_impure_laws() {
    let pass = EffectPolicyPass;
    let policy = CompilePolicy::default();
    let files = BTreeMap::new();

    // Clean pure unit & clean declared effects pass.
    let mut clean = base_table();
    clean.entrypoints.push(sample_ep("add", vec![Effect::Pure], Some(vec![Effect::Pure])));
    clean.entrypoints.push(sample_ep("sign", vec![Effect::Pure], Some(vec![Effect::Crypto])));
    clean.helpers.push(sample_helper("hash", vec![Effect::Crypto], Some(vec![Effect::Crypto])));
    clean.laws.push(ReflectLaw {
        name: "det_law".into(),
        line: 30,
        forall: None,
        cases: 64,
        is_property: true,
        target_effects: vec![Effect::Pure, Effect::Clock],
    });
    assert!(pass.check(&clean, &files, &policy).is_ok());
    assert_eq!(summarize_unit_effects(&clean), vec![Effect::Crypto]);
    assert_eq!(crypto_capability_symbols(&clean), vec!["hash".to_string()]);

    // E-EFFECT-PURE-CONFLICT refused.
    let mut conflict = base_table();
    conflict.entrypoints.push(sample_ep(
        "mixed",
        vec![Effect::Io],
        Some(vec![Effect::Pure, Effect::Io]),
    ));
    let err = pass.check(&conflict, &files, &policy).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-PURE-CONFLICT"));

    // E-EFFECT-UNDECLARED on entrypoint (:pure calling :io/:crypto) and helper (:pure calling :extern).
    let mut undecl = base_table();
    undecl.fips_strict = true;
    undecl.entrypoints.push(sample_ep(
        "sneaky_ep",
        vec![Effect::Io, Effect::Crypto],
        Some(vec![Effect::Pure]),
    ));
    undecl.helpers.push(sample_helper(
        "sneaky_helper",
        vec![Effect::Extern],
        Some(vec![Effect::Pure]),
    ));
    let err = pass.check(&undecl, &files, &policy).unwrap_err();
    assert_eq!(err.diagnostics.len(), 2);
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err.diagnostics[0].message.contains("sneaky_ep"));
    assert!(err.diagnostics[0].message.contains("crypto"));
    assert_eq!(err.diagnostics[1].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
    assert!(err.diagnostics[1].message.contains("sneaky_helper"));

    // E-EFFECT-LAW-IMPURE refused for :net/:io/:db_write/:elicit, allowed when forbid_impure_laws=false.
    let mut impure_law = base_table();
    impure_law.laws.push(ReflectLaw {
        name: "flaky_net_law".into(),
        line: 42,
        forall: None,
        cases: 32,
        is_property: true,
        target_effects: vec![Effect::Net, Effect::DbWrite],
    });
    let err = pass.check(&impure_law, &files, &policy).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-LAW-IMPURE"));
    assert!(err.diagnostics[0].message.contains("flaky_net_law"));

    let relaxed = CompilePolicy {
        forbid_impure_laws: false,
        ..CompilePolicy::default()
    };
    assert!(pass.check(&impure_law, &files, &relaxed).is_ok());
}

#[test]
fn manifest_format_receipt_and_verify_artifacts_detect_tamper_and_missing() {
    let mut files = BTreeMap::new();
    files.insert("Cargo.toml".to_string(), "[package]\nname = \"vault\"\n".to_string());
    files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());

    // Pure receipt
    let mut pure_refl = base_table();
    pure_refl.entrypoints.push(sample_ep("calc", vec![Effect::Pure], Some(vec![Effect::Pure])));
    pure_refl = pure_refl.with_computed_fp();
    let pure_unit = CompiledUnit {
        reflection: pure_refl,
        files: files.clone(),
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 64).finish("r2r-clap", files.len(), 2),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let suite = InvariantSuite::default_universal();
    let pure_manifest = BuildManifest::from_unit(
        &pure_unit,
        &CompilePolicy { forbid_rust_escape: true, ..CompilePolicy::default() },
        &suite.pass_names(),
    );
    let pure_receipt = pure_manifest.format_receipt();
    assert!(pure_receipt.contains("Capabilities: pure (no network, no filesystem I/O, no DB writes, no external Rust escapes)"));
    assert!(pure_receipt.contains("network: NO, filesystem_io: NO, db_write: NO, crypto: NO, proc: NO, unvetted_rust_escapes: 0"));
    assert!(pure_manifest.verify_artifacts(&files).is_ok());

    // Effectful + FIPS + PQC receipt
    let mut eff_refl = base_table();
    eff_refl.pure_dsl = false;
    eff_refl.fips_strict = true;
    eff_refl.pqc_strict = true;
    eff_refl.entrypoints.push(sample_ep("seal", vec![Effect::Crypto, Effect::Io], None));
    eff_refl.externs.push(ReflectExtern {
        name: "kem_encap".into(),
        line: 20,
        params: vec![],
        return_type: "String".into(),
        fallible: true,
        effects: vec![Effect::Extern, Effect::Crypto],
    });
    eff_refl.crates.push(ReflectCrate { name: "aws-lc-rs".into(), version: "1".into() });
    eff_refl = eff_refl.with_computed_fp();
    let eff_unit = CompiledUnit {
        reflection: eff_refl,
        files: files.clone(),
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 64).finish("r2r-clap", files.len(), 2),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let eff_manifest = BuildManifest::from_unit(&eff_unit, &CompilePolicy::default(), &suite.pass_names());
    let eff_receipt = eff_manifest.format_receipt();
    assert!(eff_receipt.contains("Capabilities: extern, io, crypto"));
    assert!(eff_receipt.contains("FIPS 140-3: strict | CNSA 2.0 PQC: strict"));
    assert!(eff_receipt.contains("Crypto symbols: seal"));
    assert!(eff_receipt.contains("network: UNVERIFIED, filesystem_io: YES, db_write: UNVERIFIED, crypto: YES, proc: UNVERIFIED, unvetted_rust_escapes: unrestricted"));

    // Pure DSL effects with unrestricted escapes must NOT claim verified NO guarantees
    let mut unverified_pure = base_table();
    unverified_pure.pure_dsl = false;
    unverified_pure.entrypoints.push(sample_ep("calc", vec![Effect::Pure], None));
    unverified_pure = unverified_pure.with_computed_fp();
    let unverified_unit = CompiledUnit {
        reflection: unverified_pure,
        files: files.clone(),
        binary_files: BTreeMap::new(),
        profile: Profiler::new("vault.rbst", 64).finish("r2r-clap", files.len(), 2),
        ir_sha256: None,
        ir_sha384: None,
        provenance: None,
    };
    let unverified_manifest = BuildManifest::from_unit(&unverified_unit, &CompilePolicy::default(), &suite.pass_names());
    let unverified_receipt = unverified_manifest.format_receipt();
    assert!(unverified_receipt.contains("Capabilities: pure (DSL effects only; unvetted Rust escapes unrestricted)"));
    assert!(unverified_receipt.contains("network: UNVERIFIED, filesystem_io: UNVERIFIED, db_write: UNVERIFIED, crypto: UNVERIFIED, proc: UNVERIFIED, unvetted_rust_escapes: unrestricted"));

    // Tamper detection: 1-byte change + missing file
    let mut tampered = files.clone();
    tampered.insert("src/main.rs".to_string(), "fn main() {!}\n".to_string());
    tampered.remove("Cargo.toml");
    let errs = pure_manifest.verify_artifacts(&tampered).unwrap_err();
    assert!(errs.iter().any(|e| e.contains("missing artifact `Cargo.toml`")));
    assert!(errs.iter().any(|e| e.contains("size mismatch for `src/main.rs`")));
    assert!(errs.iter().any(|e| e.contains("sha256 mismatch for `src/main.rs`")));

    // Unexpected extra artifact injection must also fail verify_artifacts
    let mut injected = files.clone();
    injected.insert("src/extra.rs".to_string(), "pub fn backdoor() {}\n".to_string());
    let extra_errs = pure_manifest.verify_artifacts(&injected).unwrap_err();
    assert!(extra_errs.iter().any(|e| e.contains("unexpected artifact `src/extra.rs`")));
}

#[test]
fn legacy_v1_reflection_and_manifest_json_deserialize_cleanly() {
    let legacy_refl = r#"{
      "schema_version": 1,
      "dialect": "r2r-clap",
      "domain": "cli",
      "root_keyword": "cli",
      "unit_name": "legacy",
      "version": "0.1.0",
      "source": "legacy.rbst",
      "pure_dsl": true,
      "rust_items_count": 0,
      "types": [],
      "entrypoints": [{
        "name": "ping", "kind": "command", "line": 2, "input_type": null,
        "return_type": "String", "effects": ["pure"], "fallible": false, "uses_async": false
      }],
      "helpers": [{
        "name": "h1", "line": 4, "params": [], "return_type": "i64",
        "fallible": false, "used_in_runtime": true, "used_in_laws": false
      }],
      "externs": [{
        "name": "ext1", "line": 6, "params": [], "return_type": "i64", "fallible": false
      }],
      "crates": [],
      "laws": [{
        "name": "l1", "line": 8, "forall": null, "cases": 1, "is_property": false
      }],
      "schema_fp": "r2r1:00000000000000000000000000000000"
    }"#;
    let decoded_refl: ReflectionTable = serde_json::from_str(legacy_refl).unwrap();
    assert_eq!(decoded_refl.compiler, "r2r-clap");
    assert_eq!(decoded_refl.entrypoints[0].declared_effects, None);
    assert!(decoded_refl.helpers[0].effects.is_empty());
    assert_eq!(decoded_refl.helpers[0].declared_effects, None);
    assert!(decoded_refl.externs[0].effects.is_empty());
    assert!(decoded_refl.laws[0].target_effects.is_empty());

    let legacy_manifest = r#"{
      "manifest_version": 1,
      "r2r_version": "0.1.0",
      "dialect": "r2r-clap",
      "domain": "cli",
      "root_keyword": "cli",
      "unit_name": "legacy",
      "unit_version": "0.1.0",
      "source": "legacy.rbst",
      "schema_fp": "r2r1:00000000000000000000000000000000",
      "policy": { "pure_dsl": true, "fips_strict": false, "forbid_vacuous_laws": true },
      "invariants_passed": ["duplicate_symbols"],
      "laws_witness": { "total_laws": 0, "property_laws": 0, "total_cases": 0, "non_vacuous": true },
      "crates": [],
      "lockfile_present": false,
      "lockfile_audit": null,
      "artifacts": []
    }"#;
    let decoded_manifest: BuildManifest = serde_json::from_str(legacy_manifest).unwrap();
    assert_eq!(decoded_manifest.compiler, "r2r-clap");
    assert!(decoded_manifest.unit_effects.is_empty());
    assert!(decoded_manifest.crypto_symbols.is_empty());
}
