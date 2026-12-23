#![forbid(unsafe_code)]

//! Narrow-waist IR provenance attachment (`r2r build`, `r2r inspect --manifest`)
//! and Phoenix causal provenance auditing (`r2r doctor`).

use r2r_core::provenance::{CausalProvenance, IrNoticeSeverity, IrPerfNotice};
use r2r_core::{BuildManifest, CompiledUnit, DomainRegistry};
use r2r_ir::{
    eval_module_laws, ir_digest, optimize_and_analyze, EvalConfig, IrModule, DEFAULT_LAW_SEED,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const PROVENANCE_LAW_FUEL: u64 = 50_000;

/// Maps an `r2r-ir` static performance notice into `r2r-core`'s provenance notice
/// without creating a crate dependency cycle.
pub fn map_perf_notice(notice: &r2r_ir::IrPerfNotice) -> IrPerfNotice {
    let severity = match notice.severity {
        r2r_ir::IrNoticeSeverity::Info => IrNoticeSeverity::Info,
        r2r_ir::IrNoticeSeverity::Warning => IrNoticeSeverity::Warning,
    };
    IrPerfNotice {
        code: notice.code.clone(),
        severity,
        function: notice.function.clone(),
        message: notice.message.clone(),
        suggestion: notice.suggestion.clone(),
    }
}

/// Attempts to lower `source` into narrow-waist `r2r_ir::IrModule` for any
/// IR-enabled domain (`zero_core`, `r2r-axum`, `r2r-html`, `r2r-rmcp`, `r2r-compose`).
pub fn lower_spec_to_ir(path: &str, source: &str) -> Option<IrModule> {
    let root = DomainRegistry::detect_root(source).ok()??;
    match root.as_str() {
        "core" => r2r_zero_dsl::lower_to_ir(path, source).ok(),
        "application" | "server" => r2r_axum::lower_to_ir(Path::new(path), source)
            .ok()
            .map(|l| l.module),
        "views" => r2r_html::lower_to_ir(Path::new(path), source).ok(),
        "mcp" => r2r_rmcp::lower_to_ir(Path::new(path), source)
            .ok()
            .map(|l| l.module),
        "compose" => r2r_compose::compile(path, source)
            .ok()
            .and_then(|(ir, analyzed)| r2r_compose::lower_direct_capabilities(&ir, &analyzed).ok()),
        _ => None,
    }
}

/// Attaches canonical narrow-waist IR digests and `CausalProvenance` onto `unit`
/// right before `BuildManifest::from_unit(...)` when the spec lowers to `r2r-ir`.
pub fn attach_ir_provenance(path: &str, source: &str, unit: &mut CompiledUnit) {
    let Some(mut ir_mod) = lower_spec_to_ir(path, source) else {
        return;
    };
    let (_opt_stats, raw_notices) = optimize_and_analyze(&mut ir_mod);
    let digest = ir_digest(&ir_mod);
    let perf_notices: Vec<IrPerfNotice> = raw_notices.iter().map(map_perf_notice).collect();

    let laws_declared_count = ir_mod.laws.len().max(unit.reflection.laws.len()) as u64;
    let (laws_executed_count, eval_suite_digest) = if !ir_mod.laws.is_empty() {
        let cfg = EvalConfig {
            fuel: PROVENANCE_LAW_FUEL,
            ..EvalConfig::default()
        };
        let report = eval_module_laws(&ir_mod, DEFAULT_LAW_SEED, None, &cfg);
        let executed = report.laws.len() as u64;
        if report.passed && executed > 0 {
            (executed, Some(digest.sha256.clone()))
        } else {
            (executed, None)
        }
    } else {
        (0, None)
    };

    let provenance = CausalProvenance::new(
        digest.sha256.clone(),
        Some(digest.sha384.clone()),
        eval_suite_digest,
        laws_executed_count,
        None,
        perf_notices,
    )
    .with_laws_declared(laws_declared_count);

    let placeholder = CompiledUnit {
        reflection: unit.reflection.clone(), files: std::collections::BTreeMap::new(),
        binary_files: std::collections::BTreeMap::new(), profile: unit.profile.clone(),
        ir_sha256: None, ir_sha384: None, provenance: None,
    };
    *unit = std::mem::replace(unit, placeholder)
        .with_ir_provenance(Some(digest.sha256), Some(digest.sha384), Some(provenance));
}

/// A single diagnostic finding raised by the Phoenix provenance auditor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProvenanceFinding {
    pub code: String,
    pub severity: String,
    pub message: String,
}

/// Deterministic audit report over a `BuildManifest`'s causal provenance chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorProvenanceAudit {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    pub passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir_sha256: Option<String>,
    pub stale_eval: bool,
    pub laws_declared_count: u64,
    pub laws_executed_count: u64,
    pub warning_notices: usize,
    pub findings: Vec<ProvenanceFinding>,
}

/// Audits a `BuildManifest` for Phoenix causal provenance invariants:
/// missing `ir_sha256`, `stale_eval == true`, vacuous `laws_executed_count == 0`,
/// and any `Warning`-severity static IR performance notices.
pub fn audit_manifest_provenance(manifest: &BuildManifest) -> DoctorProvenanceAudit {
    let mut findings = Vec::new();
    let mut has_error = false;

    let ir_sha256 = manifest.ir_sha256.clone().filter(|s| !s.is_empty());
    if ir_sha256.is_none() {
        has_error = true;
        findings.push(ProvenanceFinding {
            code: "PROV-MISSING-IR-DIGEST".to_string(),
            severity: "error".to_string(),
            message: "manifest is missing canonical narrow-waist `ir_sha256` digest".to_string(),
        });
    }

    let (stale_eval, laws_declared_count, laws_executed_count, warning_notices) = match &manifest.provenance {
        None => {
            has_error = true;
            findings.push(ProvenanceFinding {
                code: "PROV-MISSING-PROVENANCE".to_string(),
                severity: "error".to_string(),
                message: "manifest has no `provenance` causal witness record".to_string(),
            });
            (true, 0, 0, 0)
        }
        Some(prov) => {
            let stale = prov.stale_eval || prov.is_stale_eval();
            if prov.laws_executed_count == 0 {
                has_error = true;
                findings.push(ProvenanceFinding {
                    code: "PROV-VACUOUS-LAWS".to_string(),
                    severity: "error".to_string(),
                    message: "vacuous-truth guard: `laws_executed_count == 0` in manifest provenance"
                        .to_string(),
                });
            }
            if stale {
                has_error = true;
                findings.push(ProvenanceFinding {
                    code: "PROV-STALE-EVAL".to_string(),
                    severity: "error".to_string(),
                    message: "manifest evaluation witness is stale or mismatched against `spec_ir_digest`"
                        .to_string(),
                });
            }
            let mut warn_count = 0usize;
            for notice in &prov.perf_notices {
                if notice.severity == IrNoticeSeverity::Warning {
                    warn_count += 1;
                    let fn_ctx = notice
                        .function
                        .as_deref()
                        .map(|f| format!(" (fn {f})"))
                        .unwrap_or_default();
                    findings.push(ProvenanceFinding {
                        code: notice.code.clone(),
                        severity: "warning".to_string(),
                        message: format!("{}{}: {}", notice.message, fn_ctx, notice.suggestion),
                    });
                }
            }
            (stale, prov.laws_declared_count, prov.laws_executed_count, warn_count)
        }
    };

    DoctorProvenanceAudit {
        manifest_path: None,
        passed: !has_error,
        ir_sha256,
        stale_eval,
        laws_declared_count,
        laws_executed_count,
        warning_notices,
        findings,
    }
}

fn find_local_manifest(base: &Path) -> Option<PathBuf> {
    let direct = base.join("r2r-manifest.json");
    if direct.is_file() {
        return Some(direct);
    }
    let build_dir = base.join("build");
    let entries = fs::read_dir(&build_dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path().join("r2r-manifest.json"))
        .filter(|p| p.is_file())
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}

/// Discovers an `r2r-manifest.json` in the current working directory (or `./build/*/`) 
/// and audits its causal provenance chain for `r2r doctor`.
pub fn discover_and_audit_manifest() -> Option<DoctorProvenanceAudit> {
    let cwd = std::env::current_dir().ok()?;
    let manifest_path = find_local_manifest(&cwd)?;
    let raw = fs::read_to_string(&manifest_path).ok()?;
    let manifest: BuildManifest = serde_json::from_str(&raw).ok()?;
    let mut audit = audit_manifest_provenance(&manifest);
    audit.manifest_path = Some(manifest_path.display().to_string());
    Some(audit)
}

/// Formats a `DoctorProvenanceAudit` section for `r2r doctor` plain-text output.
pub fn format_doctor_provenance_text(audit: &DoctorProvenanceAudit, out: &mut String) {
    let _ = writeln!(out, "provenance:");
    if let Some(p) = &audit.manifest_path {
        let _ = writeln!(out, "  manifest: {p}");
    }
    if audit.laws_declared_count > 0 {
        let _ = writeln!(
            out,
            "  passed: {}  stale_eval: {}  laws_declared: {}  laws_executed: {}  perf_warnings: {}",
            audit.passed, audit.stale_eval, audit.laws_declared_count, audit.laws_executed_count, audit.warning_notices
        );
    } else {
        let _ = writeln!(
            out,
            "  passed: {}  stale_eval: {}  laws_executed: {}  perf_warnings: {}",
            audit.passed, audit.stale_eval, audit.laws_executed_count, audit.warning_notices
        );
    }
    if let Some(h) = &audit.ir_sha256 {
        let _ = writeln!(out, "  ir_sha256: {h}");
    }
    for f in &audit.findings {
        let tag = if f.severity == "error" { "[fail]" } else { "[warn]" };
        let _ = writeln!(out, "    {tag} {}: {}", f.code, f.message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2r_core::invariants::CompilePolicy;
    use r2r_core::profile::Profiler;
    use r2r_core::reflect::{ReflectLaw, ReflectionTable, REFLECTION_SCHEMA_VERSION};
    use std::collections::BTreeMap;

    const SAMPLE_CORE_SPEC: &str = "core \"prov_unit\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  fn :double_u64, returns: :u64 do\n    param :x, :u64\n    body do |x|\n      x.saturating_add(x)\n    end\n  end\n  law :double_ge_input, cases: 16 do\n    forall :x, :u64, min: 0, max: 1000\n    body do |x|\n      double_u64(x) >= x\n    end\n  end\nend\n";

    const SAMPLE_CORE_NO_IR_LAWS: &str = "core \"prov_unit\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  fn :double_u64, returns: :u64 do\n    param :x, :u64\n    body do |x|\n      x.saturating_add(x)\n    end\n  end\nend\n";

    fn dummy_unit() -> CompiledUnit {
        let files = BTreeMap::from([("src/lib.rs".to_string(), "pub fn x() {}".to_string())]);
        let reflection = ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION, compiler: "r2r-zero-dsl".into(),
            domain: "core".into(), root_keyword: "core".into(), unit_name: "prov_unit".into(),
            version: "0.1.0".into(), source: "prov_unit.rbst".into(), pure_dsl: true,
            fips_strict: false, pqc_strict: false, rust_items_count: 0, types: Vec::new(),
            entrypoints: Vec::new(), helpers: Vec::new(), externs: Vec::new(), crates: Vec::new(),
            laws: Vec::new(), resource_budget: None, schema_fp: String::new(),
        }.with_computed_fp();
        let profile = Profiler::new("prov_unit.rbst", 32).finish("r2r-zero-dsl", 1, 1);
        CompiledUnit { reflection, files, binary_files: BTreeMap::new(), profile, ir_sha256: None, ir_sha384: None, provenance: None }
    }

    #[test]
    fn attach_ir_provenance_binds_fresh_digests_and_passes_audit() {
        let mut unit = dummy_unit();
        attach_ir_provenance("prov_unit.rbst", SAMPLE_CORE_SPEC, &mut unit);
        assert!(unit.ir_sha256.as_ref().is_some_and(|s| s.len() == 64));
        assert!(unit.ir_sha384.as_ref().is_some_and(|s| s.len() == 96));
        let prov = unit.provenance.as_ref().expect("provenance attached");
        assert_eq!(prov.laws_declared_count, 1);
        assert_eq!(prov.laws_executed_count, 1);
        assert!(!prov.stale_eval);

        let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
        let audit = audit_manifest_provenance(&manifest);
        assert!(audit.passed, "expected fresh manifest to pass audit: {:?}", audit.findings);
        assert!(!audit.stale_eval);
        assert_eq!(audit.laws_declared_count, 1);
        assert_eq!(audit.laws_executed_count, 1);
    }

    #[test]
    fn declared_laws_without_ir_execution_fail_closed_with_vacuous_laws() {
        let mut unit = dummy_unit();
        unit.reflection.laws.push(ReflectLaw {
            name: "declared_only".into(),
            line: 1,
            forall: None,
            cases: 16,
            is_property: true,
            target_effects: Vec::new(),
        });
        attach_ir_provenance("prov_unit.rbst", SAMPLE_CORE_NO_IR_LAWS, &mut unit);
        let prov = unit.provenance.as_ref().expect("provenance attached");
        assert_eq!(prov.laws_declared_count, 1);
        assert_eq!(prov.laws_executed_count, 0);
        assert!(prov.stale_eval);

        let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
        let audit = audit_manifest_provenance(&manifest);
        assert!(!audit.passed);
        assert!(audit.stale_eval);
        assert_eq!(audit.laws_declared_count, 1);
        assert_eq!(audit.laws_executed_count, 0);
        assert!(audit.findings.iter().any(|f| f.code == "PROV-VACUOUS-LAWS"));
    }

    #[test]
    fn audit_manifest_flags_missing_digest_stale_vacuous_and_perf_warnings() {
        let plain_manifest = BuildManifest::from_unit(&dummy_unit(), &CompilePolicy::default(), &[]);
        let plain_audit = audit_manifest_provenance(&plain_manifest);
        assert!(!plain_audit.passed);
        assert!(plain_audit.findings.iter().any(|f| f.code == "PROV-MISSING-IR-DIGEST"));

        let bad_prov = CausalProvenance::new(
            "abc123",
            Some("def456".into()),
            Some("mismatch".into()),
            0,
            None,
            vec![IrPerfNotice {
                code: "P-IR-UNUSED-CAP".into(),
                severity: IrNoticeSeverity::Warning,
                function: Some("handler".into()),
                message: "unused capability clock::now".into(),
                suggestion: "remove unused capability".into(),
            }],
        );
        let unit = dummy_unit().with_ir_provenance(
            Some("abc123".into()),
            Some("def456".into()),
            Some(bad_prov),
        );
        let manifest = BuildManifest::from_unit(&unit, &CompilePolicy::default(), &[]);
        let audit = audit_manifest_provenance(&manifest);
        assert!(!audit.passed);
        assert!(audit.stale_eval);
        assert_eq!(audit.warning_notices, 1);
        assert!(audit.findings.iter().any(|f| f.code == "PROV-VACUOUS-LAWS"));
        assert!(audit.findings.iter().any(|f| f.code == "PROV-STALE-EVAL"));
        assert!(audit.findings.iter().any(|f| f.code == "P-IR-UNUSED-CAP"));
    }
}
