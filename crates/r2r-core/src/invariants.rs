use crate::diagnostic::{CompileError, Diagnostic, Severity, Span};
use crate::fips::{
    audit_cargo_lock, audit_cargo_lock_runtime, extract_cargo_toml_runtime_deps,
    find_banned_crate, scan_rust_source_for_banned_algos,
};
use crate::fs_util::validate_rel_path;
use crate::pqc::{
    audit_cargo_lock_pqc, audit_cargo_lock_pqc_runtime, find_banned_pqc_crate,
    scan_rust_source_for_banned_pqc_algos,
};
use crate::reflect::ReflectionTable;
use std::collections::{BTreeMap, BTreeSet};

/// Unified `set :rust, :none | :allow` escape policy across all r2r domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustEscapePolicy { None, Allow }

/// Parses a `set :rust` policy value (`"none"` or `"allow"`).
pub fn parse_rust_policy_value(s: &str) -> Option<RustEscapePolicy> {
    match s { "none" => Some(RustEscapePolicy::None), "allow" => Some(RustEscapePolicy::Allow), _ => None }
}

/// Policy knobs controlling compiler-wide invariant checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilePolicy {
    pub forbid_rust_escape: bool,
    pub forbid_vacuous_laws: bool,
    pub forbid_impure_laws: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
}

impl Default for CompilePolicy {
    fn default() -> Self {
        Self {
            forbid_rust_escape: false,
            forbid_vacuous_laws: true,
            forbid_impure_laws: true,
            fips_strict: false,
            pqc_strict: false,
        }
    }
}

/// A domain-neutral invariant pass run over reflection tables and emitted files.
pub trait InvariantPass: Send + Sync {
    fn name(&self) -> &'static str;
    fn check(
        &self,
        table: &ReflectionTable,
        files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError>;
}

fn inv_diag(source: &str, line: Option<usize>, code: &str, message: impl Into<String>) -> Diagnostic {
    let path = if source.is_empty() {
        None
    } else {
        Some(source.to_string())
    };
    let span = line.filter(|&l| l > 0).map(|l| Span {
        line: l,
        col: 1,
        end_line: l,
        end_col: 1,
    });
    Diagnostic {
        path,
        span,
        severity: Severity::Error,
        code: Some(code.to_string()),
        message: message.into(),
        fixes: Vec::new(),
        related: Vec::new(),
    }
}

/// Refuses duplicate symbol names within each reflection namespace and helper/extern collisions.
pub struct DuplicateSymbolPass;

impl InvariantPass for DuplicateSymbolPass {
    fn name(&self) -> &'static str {
        "duplicate_symbols"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        _files: &BTreeMap<String, String>,
        _policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        let mut diags = Vec::new();

        let mut seen_types = BTreeSet::new();
        for ty in &table.types {
            if !seen_types.insert(ty.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(ty.line),
                    "E-INV-DUP",
                    format!("duplicate type symbol `{}`", ty.name),
                ));
            }
        }

        let mut seen_eps = BTreeSet::new();
        for ep in &table.entrypoints {
            if !seen_eps.insert(ep.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(ep.line),
                    "E-INV-DUP",
                    format!("duplicate entrypoint symbol `{}`", ep.name),
                ));
            }
        }

        let mut seen_helpers = BTreeSet::new();
        for h in &table.helpers {
            if !seen_helpers.insert(h.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(h.line),
                    "E-INV-DUP",
                    format!("duplicate helper symbol `{}`", h.name),
                ));
            }
        }

        let mut seen_externs = BTreeSet::new();
        for ex in &table.externs {
            if !seen_externs.insert(ex.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(ex.line),
                    "E-INV-DUP",
                    format!("duplicate extern symbol `{}`", ex.name),
                ));
            }
            if seen_helpers.contains(ex.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(ex.line),
                    "E-INV-DUP",
                    format!(
                        "symbol `{}` is declared as both a helper and an extern",
                        ex.name
                    ),
                ));
            }
        }

        let mut seen_laws = BTreeSet::new();
        for law in &table.laws {
            if !seen_laws.insert(law.name.as_str()) {
                diags.push(inv_diag(
                    &table.source,
                    Some(law.line),
                    "E-INV-DUP",
                    format!("duplicate law symbol `{}`", law.name),
                ));
            }
        }

        if diags.is_empty() {
            Ok(())
        } else {
            Err(CompileError::from_diagnostics(diags))
        }
    }
}

/// Refuses property laws with zero test cases or `forall` targets referencing unknown types.
pub struct VacuousLawPass;

impl InvariantPass for VacuousLawPass {
    fn name(&self) -> &'static str {
        "vacuous_laws"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        _files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        if !policy.forbid_vacuous_laws {
            return Ok(());
        }

        let type_names: BTreeSet<&str> = table.types.iter().map(|t| t.name.as_str()).collect();
        let mut diags = Vec::new();

        for law in &table.laws {
            if law.is_property && law.cases == 0 {
                diags.push(inv_diag(
                    &table.source,
                    Some(law.line),
                    "E-INV-LAW-VACUOUS",
                    format!(
                        "property law `{}` has 0 cases and would pass vacuously",
                        law.name
                    ),
                ));
            }
            if let Some(target) = &law.forall {
                if !type_names.contains(target.as_str()) {
                    diags.push(inv_diag(
                        &table.source,
                        Some(law.line),
                        "E-INV-LAW-VACUOUS",
                        format!(
                            "law `{}` references unknown `forall` type `{target}`",
                            law.name
                        ),
                    ));
                }
            }
        }

        if diags.is_empty() {
            Ok(())
        } else {
            Err(CompileError::from_diagnostics(diags))
        }
    }
}

/// Enforces pure-DSL mode by forbidding raw Rust items, externs, and external crates.
pub struct RustEscapePolicyPass;

impl InvariantPass for RustEscapePolicyPass {
    fn name(&self) -> &'static str {
        "rust_escape_policy"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        _files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        if !(policy.forbid_rust_escape || table.pure_dsl) {
            return Ok(());
        }

        let items = table.rust_items_count;
        let externs = table.externs.len();
        let crates = table.crates.len();
        if items > 0 || externs > 0 || crates > 0 {
            let reason = if table.pure_dsl && policy.forbid_rust_escape {
                "pure-DSL mode (`set :rust, :none`) and compile policy forbid Rust escape hatches"
            } else if table.pure_dsl {
                "pure-DSL mode (`set :rust, :none`) forbids Rust escape hatches"
            } else {
                "compile policy forbids Rust escape hatches"
            };
            let msg = format!(
                "{reason}: found {items} rust_item(s), {externs} rust_fn extern(s), and {crates} rust_crate(s); remove `rust_item`/`rust_fn`/`rust_crate` or disable pure-DSL mode"
            );
            return Err(CompileError::from_diagnostic(inv_diag(
                &table.source,
                None,
                "E-INV-RUST-ESCAPE",
                msg,
            )));
        }

        Ok(())
    }
}

/// Validates emitted artifact paths, non-emptiness, and clean license headers on generated Rust.
pub struct EmittedArtifactSafetyPass;

impl InvariantPass for EmittedArtifactSafetyPass {
    fn name(&self) -> &'static str {
        "emitted_artifact_safety"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        files: &BTreeMap<String, String>,
        _policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        let mut diags = Vec::new();
        for (rel_path, content) in files {
            if let Err(err) = validate_rel_path(rel_path) {
                diags.push(inv_diag(
                    &table.source,
                    None,
                    "E-INV-ARTIFACT",
                    format!("unsafe emitted file path: {err}"),
                ));
            }
            if content.trim().is_empty() {
                diags.push(inv_diag(
                    &table.source,
                    None,
                    "E-INV-ARTIFACT",
                    format!("emitted file `{rel_path}` must not be empty"),
                ));
            }
            if rel_path.ends_with(".rs")
                && content.lines().take(5).any(|line| line.contains("AGPL"))
            {
                diags.push(inv_diag(
                    &table.source,
                    None,
                    "E-INV-ARTIFACT",
                    format!(
                        "emitted Rust file `{rel_path}` contains forbidden `AGPL` header in its first 5 lines"
                    ),
                ));
            }
        }

        if diags.is_empty() {
            Ok(())
        } else {
            Err(CompileError::from_diagnostics(diags))
        }
    }
}

struct CryptoStrictSpec {
    label: &'static str,
    crate_code: &'static str,
    lockfile_code: &'static str,
    algo_code: &'static str,
    algo_kind: &'static str,
    find_banned: fn(&str) -> Option<(&'static str, &'static str)>,
    audit_lock: fn(&str, Option<&str>) -> Vec<(String, Option<String>, String, String)>,
    scan_source: fn(&str) -> Vec<(usize, &'static str, &'static str, &'static str)>,
}

fn check_crypto_strict_pass(
    spec: &CryptoStrictSpec,
    table: &ReflectionTable,
    files: &BTreeMap<String, String>,
) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let mut reported_crates = BTreeSet::new();

    for cr in &table.crates {
        if let Some((reason, alternative)) = (spec.find_banned)(&cr.name) {
            reported_crates.insert(cr.name.trim().to_ascii_lowercase().replace('_', "-"));
            diags.push(inv_diag(
                &table.source,
                None,
                spec.crate_code,
                format!(
                    "{} forbids crate `{}` ({}): {reason}; use {alternative}",
                    spec.label, cr.name, cr.version
                ),
            ));
        }
    }

    let cargo_toml = files.get("Cargo.toml").map(String::as_str);
    if let Some(toml) = cargo_toml {
        for dep in extract_cargo_toml_runtime_deps(toml) {
            if let Some((reason, alternative)) = (spec.find_banned)(&dep) {
                let norm = dep.trim().to_ascii_lowercase().replace('_', "-");
                if reported_crates.insert(norm) {
                    diags.push(inv_diag(
                        &table.source,
                        None,
                        spec.crate_code,
                        format!(
                            "{} forbids Cargo.toml dependency `{dep}`: {reason}; use {alternative}",
                            spec.label
                        ),
                    ));
                }
            }
        }
    }

    if let Some(lock) = files.get("Cargo.lock") {
        for (crate_name, version, reason, alternative) in (spec.audit_lock)(lock, cargo_toml) {
            let ver = version.as_deref().unwrap_or("unknown");
            diags.push(inv_diag(
                &table.source,
                None,
                spec.lockfile_code,
                format!(
                    "{} forbids lockfile package `{crate_name}@{ver}`: {reason}; use {alternative}",
                    spec.label
                ),
            ));
        }
    }

    for (rel_path, content) in files {
        if !rel_path.ends_with(".rs") {
            continue;
        }
        for (line_no, token, reason, alternative) in (spec.scan_source)(content) {
            diags.push(inv_diag(
                &table.source,
                None,
                spec.algo_code,
                format!(
                    "{} forbids {} token `{token}` in emitted `{rel_path}:{line_no}`: {reason}; use {alternative}",
                    spec.label, spec.algo_kind
                ),
            ));
        }
    }

    if diags.is_empty() {
        Ok(())
    } else {
        Err(CompileError::from_diagnostics(diags))
    }
}

/// Enforces FIPS 140-3 strict mode (fail-closed) across reflected crates, runtime
/// `Cargo.toml` dependencies, runtime `Cargo.lock` closures, and emitted Rust sources.
pub struct FipsStrictPass;

impl InvariantPass for FipsStrictPass {
    fn name(&self) -> &'static str {
        "fips_strict"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        if !(policy.fips_strict || table.fips_strict) {
            return Ok(());
        }
        const SPEC: CryptoStrictSpec = CryptoStrictSpec {
            label: "FIPS 140-3 strict mode",
            crate_code: "E-FIPS-CRATE",
            lockfile_code: "E-FIPS-LOCKFILE",
            algo_code: "E-FIPS-ALGO",
            algo_kind: "non-FIPS algorithm/PRNG",
            find_banned: |name| find_banned_crate(name).map(|b| (b.reason, b.alternative)),
            audit_lock: |lock, toml| {
                let audit = match toml {
                    Some(t) => audit_cargo_lock_runtime(lock, &[t]),
                    None => audit_cargo_lock(lock),
                };
                audit.violations.into_iter().map(|v| (v.crate_name, v.version, v.reason, v.alternative)).collect()
            },
            scan_source: |src| {
                scan_rust_source_for_banned_algos(src)
                    .into_iter()
                    .map(|(line, b)| (line, b.token, b.reason, b.alternative))
                    .collect()
            },
        };
        check_crypto_strict_pass(&SPEC, table, files)
    }
}

/// Enforces Post-Quantum Cryptography (CNSA 2.0 / D10-PQC) strict mode (fail-closed)
/// across reflected crates, runtime `Cargo.toml` dependencies, runtime `Cargo.lock`
/// closures, and emitted Rust sources.
pub struct PqcStrictPass;

impl InvariantPass for PqcStrictPass {
    fn name(&self) -> &'static str {
        "pqc_strict"
    }

    fn check(
        &self,
        table: &ReflectionTable,
        files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        if !(policy.pqc_strict || table.pqc_strict) {
            return Ok(());
        }
        const SPEC: CryptoStrictSpec = CryptoStrictSpec {
            label: "PQC / CNSA 2.0 strict mode",
            crate_code: "E-PQC-CRATE",
            lockfile_code: "E-PQC-LOCKFILE",
            algo_code: "E-PQC-ALGO",
            algo_kind: "non-PQC algorithm",
            find_banned: |name| find_banned_pqc_crate(name).map(|b| (b.reason, b.alternative)),
            audit_lock: |lock, toml| {
                let audit = match toml {
                    Some(t) => audit_cargo_lock_pqc_runtime(lock, &[t]),
                    None => audit_cargo_lock_pqc(lock),
                };
                audit.violations.into_iter().map(|v| (v.crate_name, v.version, v.reason, v.alternative)).collect()
            },
            scan_source: |src| {
                scan_rust_source_for_banned_pqc_algos(src)
                    .into_iter()
                    .map(|(line, b)| (line, b.token, b.reason, b.alternative))
                    .collect()
            },
        };
        check_crypto_strict_pass(&SPEC, table, files)
    }
}

/// Ordered collection of [`InvariantPass`] implementations executed over a compilation unit.
#[derive(Default)]
pub struct InvariantSuite {
    passes: Vec<Box<dyn InvariantPass>>,
}

impl InvariantSuite {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the default compiler-wide invariant suite with all 7 built-in passes.
    pub fn default_universal() -> Self {
        let mut suite = Self::new();
        suite.add_pass(Box::new(DuplicateSymbolPass));
        suite.add_pass(Box::new(VacuousLawPass));
        suite.add_pass(Box::new(RustEscapePolicyPass));
        suite.add_pass(Box::new(EmittedArtifactSafetyPass));
        suite.add_pass(Box::new(FipsStrictPass));
        suite.add_pass(Box::new(PqcStrictPass));
        suite.add_pass(Box::new(crate::effects::EffectPolicyPass));
        suite
    }

    pub fn add_pass(&mut self, pass: Box<dyn InvariantPass>) {
        self.passes.push(pass);
    }

    pub fn pass_names(&self) -> Vec<&'static str> {
        self.passes.iter().map(|p| p.name()).collect()
    }

    pub fn run(
        &self,
        table: &ReflectionTable,
        files: &BTreeMap<String, String>,
        policy: &CompilePolicy,
    ) -> Result<(), CompileError> {
        for pass in &self.passes {
            pass.check(table, files, policy)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reflect::{
        ReflectCrate, ReflectEntrypoint, ReflectExtern, ReflectHelper, ReflectLaw, ReflectType,
        REFLECTION_SCHEMA_VERSION,
    };

    fn empty_table() -> ReflectionTable {
        ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION,
            compiler: "r2r-clap".to_string(),
            domain: "terminal".to_string(),
            root_keyword: "cli".to_string(),
            unit_name: "demo".to_string(),
            version: "0.1.0".to_string(),
            source: "demo.rbst".to_string(),
            pure_dsl: false,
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

    fn clean_files() -> BTreeMap<String, String> {
        let mut files = BTreeMap::new();
        files.insert("src/main.rs".to_string(), "// Generated by r2r\nfn main() {}\n".to_string());
        files
    }

    #[test]
    fn default_universal_registers_all_five_passes_and_accepts_clean_unit() {
        let suite = InvariantSuite::default_universal();
        assert_eq!(
            suite.pass_names(),
            vec![
                "duplicate_symbols", "vacuous_laws", "rust_escape_policy",
                "emitted_artifact_safety", "fips_strict", "pqc_strict", "effect_policy"
            ]
        );
        let mut table = empty_table();
        table.types.push(ReflectType {
            name: "Input".into(), kind: "record".into(), line: 2, fields: Vec::new(),
        });
        table.laws.push(ReflectLaw {
            name: "valid_prop".into(), line: 8, forall: Some("Input".into()),
            cases: 32, is_property: true, target_effects: Vec::new(),
        });
        assert!(suite.run(&table, &clean_files(), &CompilePolicy::default()).is_ok());
    }

    #[test]
    fn duplicate_symbol_pass_refuses_duplicates_and_helper_extern_overlap() {
        let pass = DuplicateSymbolPass;
        let policy = CompilePolicy::default();
        let files = BTreeMap::new();

        let mut t = empty_table();
        t.types.push(ReflectType { name: "A".into(), kind: "record".into(), line: 1, fields: vec![] });
        t.types.push(ReflectType { name: "A".into(), kind: "record".into(), line: 2, fields: vec![] });
        let err = pass.check(&t, &files, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-DUP"));

        let mut t_ep = empty_table();
        t_ep.entrypoints.push(ReflectEntrypoint {
            name: "run".into(), kind: "command".into(), line: 1, input_type: None,
            return_type: "()".into(), effects: vec![], declared_effects: None, fallible: false, uses_async: false,
        });
        t_ep.entrypoints.push(ReflectEntrypoint {
            name: "run".into(), kind: "command".into(), line: 5, input_type: None,
            return_type: "()".into(), effects: vec![], declared_effects: None, fallible: false, uses_async: false,
        });
        let err = pass.check(&t_ep, &files, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-DUP"));

        let mut t_overlap = empty_table();
        t_overlap.helpers.push(ReflectHelper {
            name: "compute".into(), line: 3, params: vec![], return_type: "i64".into(),
            fallible: false, used_in_runtime: true, used_in_laws: false, effects: vec![], declared_effects: None,
        });
        t_overlap.externs.push(ReflectExtern {
            name: "compute".into(), line: 4, params: vec![], return_type: "i64".into(),
            fallible: false, effects: vec![],
        });
        let err = pass.check(&t_overlap, &files, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-DUP"));
        assert!(err.diagnostics[0].message.contains("both a helper and an extern"));
    }

    #[test]
    fn vacuous_law_pass_refuses_zero_cases_and_unknown_forall() {
        let pass = VacuousLawPass;
        let files = BTreeMap::new();
        let strict = CompilePolicy::default();
        assert!(strict.forbid_vacuous_laws);

        let mut t_zero = empty_table();
        t_zero.laws.push(ReflectLaw {
            name: "empty_prop".into(), line: 10, forall: None,
            cases: 0, is_property: true, target_effects: vec![],
        });
        let err = pass.check(&t_zero, &files, &strict).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-LAW-VACUOUS"));

        let mut t_unknown = empty_table();
        t_unknown.laws.push(ReflectLaw {
            name: "bad_forall".into(), line: 12, forall: Some("GhostType".into()),
            cases: 16, is_property: true, target_effects: vec![],
        });
        let err = pass.check(&t_unknown, &files, &strict).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-LAW-VACUOUS"));

        let relaxed = CompilePolicy { forbid_vacuous_laws: false, ..CompilePolicy::default() };
        assert!(pass.check(&t_zero, &files, &relaxed).is_ok());
        assert!(pass.check(&t_unknown, &files, &relaxed).is_ok());
    }

    #[test]
    fn rust_escape_policy_pass_checks_both_policy_and_pure_dsl() {
        let pass = RustEscapePolicyPass;
        let files = BTreeMap::new();

        let mut t = empty_table();
        t.rust_items_count = 1;
        t.externs.push(ReflectExtern {
            name: "native_hash".into(), line: 5, params: vec![],
            return_type: "String".into(), fallible: false, effects: vec![],
        });
        t.crates.push(ReflectCrate { name: "blake3".into(), version: "1".into() });

        // Allowed by default when pure_dsl is false.
        assert!(pass.check(&t, &files, &CompilePolicy::default()).is_ok());

        // Refused when policy forbids rust escape.
        let strict = CompilePolicy { forbid_rust_escape: true, ..CompilePolicy::default() };
        let err = pass.check(&t, &files, &strict).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-RUST-ESCAPE"));
        assert!(err.diagnostics[0].message.contains("1 rust_item(s)"));
        assert!(err.diagnostics[0].message.contains("1 rust_fn extern(s)"));
        assert!(err.diagnostics[0].message.contains("1 rust_crate(s)"));

        // Refused when table.pure_dsl is true even under default policy.
        t.pure_dsl = true;
        let err = pass.check(&t, &files, &CompilePolicy::default()).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-RUST-ESCAPE"));
    }

    #[test]
    fn emitted_artifact_safety_pass_enforces_paths_content_and_no_agpl() {
        let pass = EmittedArtifactSafetyPass;
        let policy = CompilePolicy::default();
        let table = empty_table();

        // Bad relative path
        let mut bad_path = BTreeMap::new();
        bad_path.insert("../escape.rs".to_string(), "fn main() {}\n".to_string());
        let err = pass.check(&table, &bad_path, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-ARTIFACT"));

        // Empty content
        let mut empty_file = BTreeMap::new();
        empty_file.insert("src/empty.rs".to_string(), "   \n\t\n".to_string());
        let err = pass.check(&table, &empty_file, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-ARTIFACT"));

        // AGPL in first 5 lines of .rs
        let mut agpl_file = BTreeMap::new();
        agpl_file.insert(
            "src/lib.rs".to_string(),
            "// line 1\n// Licensed under AGPL-3.0\npub fn f() {}\n".to_string(),
        );
        let err = pass.check(&table, &agpl_file, &policy).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-INV-ARTIFACT"));
        assert!(err.diagnostics[0].message.contains("AGPL"));

        // Clean Rust file passes
        assert!(pass.check(&table, &clean_files(), &policy).is_ok());
    }

    #[test]
    fn fips_strict_pass_enforces_crates_toml_lockfile_and_emitted_algos() {
        let pass = FipsStrictPass;
        let off = CompilePolicy::default();
        let strict = CompilePolicy {
            fips_strict: true,
            ..CompilePolicy::default()
        };

        let mut bad_table = empty_table();
        bad_table.crates.push(ReflectCrate {
            name: "ed25519_dalek".to_string(),
            version: "2".to_string(),
        });

        let mut bad_files = BTreeMap::new();
        bad_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"demo\"\n[dependencies]\ned25519-dalek = \"2\"\nring = \"0.17\"\n"
                .to_string(),
        );
        bad_files.insert(
            "Cargo.lock".to_string(),
            "[[package]]\nname = \"chacha20poly1305\"\nversion = \"0.10.1\"\n".to_string(),
        );
        bad_files.insert(
            "src/main.rs".to_string(),
            "// md5::compute ignored\nfn main() { let _ = SmallRng::from_entropy(); }\n"
                .to_string(),
        );

        // Disabled by default when both policy and table have fips_strict == false.
        assert!(pass.check(&bad_table, &bad_files, &off).is_ok());

        // Enabled via policy collects all violation classes (deduplicating ed25519-dalek).
        let err = pass.check(&bad_table, &bad_files, &strict).unwrap_err();
        let codes: Vec<&str> = err
            .diagnostics
            .iter()
            .filter_map(|d| d.code.as_deref())
            .collect();
        assert_eq!(
            codes,
            vec![
                "E-FIPS-CRATE",
                "E-FIPS-CRATE",
                "E-FIPS-LOCKFILE",
                "E-FIPS-ALGO"
            ]
        );

        // Enabled via table.fips_strict even when CompilePolicy::default() is used.
        bad_table.fips_strict = true;
        assert!(pass.check(&bad_table, &bad_files, &off).is_err());

        // Clean FIPS unit with approved providers passes.
        let mut clean = empty_table();
        clean.fips_strict = true;
        clean.crates.push(ReflectCrate {
            name: "aws-lc-rs".to_string(),
            version: "1".to_string(),
        });
        let mut good_files = clean_files();
        good_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"demo\"\n[dependencies]\naws-lc-rs = \"1\"\nrustls = \"0.23\"\n"
                .to_string(),
        );
        good_files.insert(
            "Cargo.lock".to_string(),
            "[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n".to_string(),
        );
        assert!(pass.check(&clean, &good_files, &strict).is_ok());
    }

    #[test]
    fn fips_strict_pass_ignores_dev_only_proptest_and_rejects_runtime_transitive() {
        let pass = FipsStrictPass;
        let strict = CompilePolicy {
            fips_strict: true,
            ..CompilePolicy::default()
        };
        let table = empty_table();

        let lock = r#"
version = 3

[[package]]
name = "calc"
version = "0.1.0"
dependencies = [
 "clap",
 "proptest",
]

[[package]]
name = "clap"
version = "4.5.0"

[[package]]
name = "proptest"
version = "1.5.0"
dependencies = [
 "chacha20",
 "fastrand",
]

[[package]]
name = "chacha20"
version = "0.9.1"

[[package]]
name = "fastrand"
version = "2.1.0"

[[package]]
name = "my_tls"
version = "0.1.0"
dependencies = [
 "ring",
]

[[package]]
name = "ring"
version = "0.17.8"
"#;

        // proptest only in [dev-dependencies] -> PASSES
        let mut dev_only_files = clean_files();
        dev_only_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"calc\"\n[dependencies]\nclap = \"4.5\"\n[dev-dependencies]\nproptest = \"1.5\"\n"
                .to_string(),
        );
        dev_only_files.insert("Cargo.lock".to_string(), lock.to_string());
        assert!(pass.check(&table, &dev_only_files, &strict).is_ok());

        // Transitive runtime dependency to ring -> FAILS with E-FIPS-LOCKFILE
        let mut runtime_ring_files = clean_files();
        runtime_ring_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"calc\"\n[dependencies]\nclap = \"4.5\"\nmy_tls = \"0.1\"\n[dev-dependencies]\nproptest = \"1.5\"\n"
                .to_string(),
        );
        runtime_ring_files.insert("Cargo.lock".to_string(), lock.to_string());
        let err = pass
            .check(&table, &runtime_ring_files, &strict)
            .unwrap_err();
        assert_eq!(err.diagnostics.len(), 1);
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-FIPS-LOCKFILE"));
        assert!(err.diagnostics[0].message.contains("ring"));
    }

    #[test]
    fn pqc_strict_pass_enforces_crates_toml_lockfile_and_emitted_algos() {
        let pass = PqcStrictPass;
        let off = CompilePolicy::default();
        let strict = CompilePolicy {
            pqc_strict: true,
            ..CompilePolicy::default()
        };

        let mut bad_table = empty_table();
        bad_table.crates.push(ReflectCrate {
            name: "rsa".to_string(),
            version: "0.9".to_string(),
        });
        let mut bad_files = BTreeMap::new();
        bad_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"x\"\n[dependencies]\np256 = \"0.13\"\n".to_string(),
        );
        bad_files.insert(
            "Cargo.lock".to_string(),
            "[[package]]\nname = \"ed25519-dalek\"\nversion = \"2.1.0\"\n".to_string(),
        );
        bad_files.insert(
            "src/main.rs".to_string(),
            "fn main() { let _a = AES_128_GCM; let _b = Sha256::digest(b\"hi\"); let _c = X25519; }\n"
                .to_string(),
        );

        // Disabled by default when both policy and table have pqc_strict == false (even if fips_strict == true).
        let fips_only = CompilePolicy {
            fips_strict: true,
            ..CompilePolicy::default()
        };
        assert!(pass.check(&bad_table, &bad_files, &off).is_ok());
        assert!(pass.check(&bad_table, &bad_files, &fips_only).is_ok());

        // Enabled via policy.pqc_strict.
        let err = pass.check(&bad_table, &bad_files, &strict).unwrap_err();
        let codes: BTreeSet<&str> = err
            .diagnostics
            .iter()
            .filter_map(|d| d.code.as_deref())
            .collect();
        assert!(codes.contains("E-PQC-CRATE"));
        assert!(codes.contains("E-PQC-LOCKFILE"));
        assert!(codes.contains("E-PQC-ALGO"));

        // Enabled via table.pqc_strict even when CompilePolicy::default() is used.
        bad_table.pqc_strict = true;
        assert!(pass.check(&bad_table, &bad_files, &off).is_err());

        // Clean PQC unit with fips203 + hybrid X25519MLKEM768 passes.
        let mut clean = empty_table();
        clean.pqc_strict = true;
        clean.crates.push(ReflectCrate {
            name: "fips203".to_string(),
            version: "0.4".to_string(),
        });
        let mut clean_pqc_files = clean_files();
        clean_pqc_files.insert("Cargo.toml".into(), "[package]\nname = \"pqc\"\n[dependencies]\nfips203 = \"0.4\"\naws-lc-rs = \"1\"\n".into());
        clean_pqc_files.insert("Cargo.lock".into(), "[[package]]\nname = \"fips203\"\nversion = \"0.4.3\"\n\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n".into());
        clean_pqc_files.insert("src/main.rs".into(), "fn main() { let _kx = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768; }\n".into());
        assert!(pass.check(&clean, &clean_pqc_files, &strict).is_ok());
    }

    #[test]
    fn pqc_strict_pass_ignores_dev_only_proptest_and_rejects_runtime_shor_transitive() {
        let pass = PqcStrictPass;
        let strict = CompilePolicy {
            pqc_strict: true,
            ..CompilePolicy::default()
        };
        let table = empty_table();

        let lock = r#"
version = 4

[[package]]
name = "calc"
version = "0.1.0"
dependencies = [
 "clap",
 "proptest",
]

[[package]]
name = "clap"
version = "4.5.0"

[[package]]
name = "proptest"
version = "1.5.0"
dependencies = [
 "chacha20",
]

[[package]]
name = "chacha20"
version = "0.9.1"

[[package]]
name = "legacy_auth"
version = "0.1.0"
dependencies = [
 "p256",
]

[[package]]
name = "p256"
version = "0.13.2"
"#;

        // proptest only in [dev-dependencies] -> PASSES
        let mut dev_only_files = clean_files();
        dev_only_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"calc\"\n[dependencies]\nclap = \"4.5\"\n[dev-dependencies]\nproptest = \"1.5\"\n"
                .to_string(),
        );
        dev_only_files.insert("Cargo.lock".to_string(), lock.to_string());
        assert!(pass.check(&table, &dev_only_files, &strict).is_ok());

        // Transitive runtime dependency to p256 -> FAILS with E-PQC-LOCKFILE
        let mut runtime_p256_files = clean_files();
        runtime_p256_files.insert(
            "Cargo.toml".to_string(),
            "[package]\nname = \"calc\"\n[dependencies]\nclap = \"4.5\"\nlegacy_auth = \"0.1\"\n[dev-dependencies]\nproptest = \"1.5\"\n"
                .to_string(),
        );
        runtime_p256_files.insert("Cargo.lock".to_string(), lock.to_string());
        let err = pass
            .check(&table, &runtime_p256_files, &strict)
            .unwrap_err();
        assert_eq!(err.diagnostics.len(), 1);
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-PQC-LOCKFILE"));
        assert!(err.diagnostics[0].message.contains("p256"));
    }
}
