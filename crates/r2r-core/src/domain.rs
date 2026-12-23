use crate::diagnostic::{CompileError, Diagnostic, Severity, Span};
use crate::invariants::{CompilePolicy, InvariantSuite};
use crate::prism_util::{as_symbol_or_string, looks_like_nsh_source, normalize_nsh_when, parse_source};
use crate::profile::{ProfileReport, Profiler};
use crate::provenance::CausalProvenance;
use crate::reflect::{ReflectionTable, REFLECTION_SCHEMA_VERSION};
use crate::types::Type;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A call handed from the shared body lowerer to a domain's `BodyExtension`.
#[derive(Debug, Clone)]
pub struct ExtCall<'a> {
    pub name: &'a str,
    pub args: Vec<(String, Type)>,
    pub kw: Vec<(String, String, Type)>,
    pub span: Span,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Mutable compilation state exposed to `BodyExtension` hooks during body lowering.
pub struct BodyExtCtx<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub env: &'a BTreeMap<String, Type>,
    pub fallible: bool,
    pub uses_async: bool,
    pub async_reason: Option<String>,
    pub uses_context: bool,
}

impl<'a> BodyExtCtx<'a> {
    pub fn new(path: &'a str, source: &'a str, env: &'a BTreeMap<String, Type>) -> Self {
        Self {
            path,
            source,
            env,
            fallible: false,
            uses_async: false,
            async_reason: None,
            uses_context: false,
        }
    }

    pub fn mark_fallible(&mut self) {
        self.fallible = true;
    }

    pub fn mark_async(&mut self, reason: impl Into<String>) {
        self.uses_async = true;
        if self.async_reason.is_none() {
            self.async_reason = Some(reason.into());
        }
    }

    pub fn mark_context(&mut self) {
        self.uses_context = true;
    }

    pub fn bad(&self, byte_start: usize, byte_end: usize, message: impl Into<String>) -> CompileError {
        Diagnostic::bad(
            self.path,
            self.source,
            byte_start,
            byte_end,
            "E-BODY",
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }
}

/// Domain-specific hooks plugged into the shared body lowerer.
pub trait BodyExtension {
    fn refused_builtin(&self, _name: &str) -> Option<&'static str> {
        None
    }

    fn handles_stmt(&self, _name: &str) -> bool {
        false
    }

    fn handles_bare_call(&self, _name: &str) -> bool {
        false
    }

    fn handles_receiver_call(&self, _name: &str) -> bool {
        false
    }

    fn lower_stmt(
        &self,
        _ctx: &mut BodyExtCtx<'_>,
        _call: &ExtCall<'_>,
    ) -> Result<Option<String>, CompileError> {
        Ok(None)
    }

    fn lower_bare_call(
        &self,
        _ctx: &mut BodyExtCtx<'_>,
        _call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        Ok(None)
    }

    fn lower_receiver_call(
        &self,
        _ctx: &mut BodyExtCtx<'_>,
        _recv_code: &str,
        _recv_ty: &Type,
        _call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        Ok(None)
    }
}

/// Default no-op `BodyExtension` used when a domain adds no extra body builtins.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopExtension;

impl BodyExtension for NoopExtension {}

/// Output of compiling a single DSL unit through the unified domain pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledUnit {
    pub reflection: ReflectionTable,
    pub files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub binary_files: BTreeMap<String, Vec<u8>>,
    pub profile: ProfileReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir_sha384: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CausalProvenance>,
}

impl CompiledUnit {
    /// Attaches canonical narrow-waist IR digests and causal provenance to this unit.
    pub fn with_ir_provenance(mut self, ir_sha256: Option<String>, ir_sha384: Option<String>, provenance: Option<CausalProvenance>) -> Self {
        self.ir_sha256 = ir_sha256; self.ir_sha384 = ir_sha384; self.provenance = provenance;
        self
    }
}

/// A compiler domain registered under a unique root DSL keyword (e.g. `cli`, `server`).
pub trait Domain: Send + Sync {
    fn root_keyword(&self) -> &'static str;
    fn domain(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn check(&self, path: &str, source: &str) -> Result<(), CompileError>;
    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError>;

    /// Optional non-blocking style/idiom linter returning `Severity::Warning` diagnostics.
    fn lint(&self, _path: &str, _source: &str) -> Vec<Diagnostic> {
        Vec::new()
    }

    /// Runs semantic checking with profiling and produces a domain reflection table.
    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        profiler.time("domain_check", || self.check(path, source))?;
        Ok(ReflectionTable {
            schema_version: REFLECTION_SCHEMA_VERSION,
            compiler: self.name().to_string(),
            domain: self.domain().to_string(),
            root_keyword: self.root_keyword().to_string(),
            unit_name: String::new(),
            version: String::new(),
            source: path.to_string(),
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
        .with_computed_fp())
    }

    /// Runs semantic checking and code emission with profiling, returning reflection and files.
    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let reflection = self.compile_check(path, source, profiler)?;
        let files = profiler.time("domain_emit", || self.emit(path, source))?;
        Ok((reflection, files))
    }

    /// Runs semantic checking and code emission with profiling, returning reflection,
    /// text files, and deterministic binary assets.
    fn compile_emit_with_binaries(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<
        (
            ReflectionTable,
            BTreeMap<String, String>,
            BTreeMap<String, Vec<u8>>,
        ),
        CompileError,
    > {
        let (reflection, files) = self.compile_emit(path, source, profiler)?;
        Ok((reflection, files, BTreeMap::new()))
    }

    /// Runs policy-aware semantic checking with profiling and produces a domain reflection table.
    fn compile_check_with_policy(
        &self,
        path: &str,
        source: &str,
        _policy: &CompilePolicy,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        self.compile_check(path, source, profiler)
    }

    /// Runs policy-aware semantic checking and code emission with profiling.
    fn compile_emit_with_binaries_and_policy(
        &self,
        path: &str,
        source: &str,
        _policy: &CompilePolicy,
        profiler: &mut Profiler,
    ) -> Result<
        (
            ReflectionTable,
            BTreeMap<String, String>,
            BTreeMap<String, Vec<u8>>,
        ),
        CompileError,
    > {
        self.compile_emit_with_binaries(path, source, profiler)
    }
}

/// Registry mapping root DSL keywords to concrete `Domain` implementations.
#[derive(Default)]
pub struct DomainRegistry {
    domains: BTreeMap<&'static str, Box<dyn Domain>>,
}

impl DomainRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a domain. Refuses duplicate root keywords with an `E-DOMAIN` error.
    pub fn register(&mut self, domain: Box<dyn Domain>) -> Result<(), CompileError> {
        let root = domain.root_keyword();
        if let Some(existing) = self.domains.get(root) {
            return Err(CompileError::from_diagnostic(Diagnostic {
                path: None,
                span: None,
                severity: crate::diagnostic::Severity::Error,
                code: Some("E-DOMAIN".to_string()),
                message: format!(
                    "root keyword `{root}` is already registered by domain `{}`",
                    existing.name()
                ),
                fixes: Vec::new(),
                related: Vec::new(),
            }));
        }
        self.domains.insert(root, domain);
        Ok(())
    }

    pub fn get_by_root(&self, root: &str) -> Option<&dyn Domain> {
        self.domains.get(root).map(|d| d.as_ref())
    }

    pub fn get_by_domain(&self, domain: &str) -> Option<&dyn Domain> {
        self.domains
            .values()
            .find(|d| d.domain() == domain)
            .map(|d| d.as_ref())
    }

    fn call_crate_is_nsh(call: &ruby_prism::CallNode<'_>) -> bool {
        let Some(args) = call.arguments() else { return false };
        for arg in args.arguments().iter() {
            let Some(kw_hash) = arg.as_keyword_hash_node() else { continue };
            for elem in kw_hash.elements().iter() {
                let Some(assoc) = elem.as_assoc_node() else { continue };
                if as_symbol_or_string(&assoc.key()).as_deref() == Some("crate") {
                    return as_symbol_or_string(&assoc.value()).as_deref() == Some("nsh");
                }
            }
        }
        false
    }

    fn extract_root(source: &str) -> Result<Option<String>, CompileError> {
        let (result, _index) = parse_source("<input>", source)?;
        let Some(program) = result.node().as_program_node() else { return Ok(None) };
        for node in program.statements().body().iter() {
            if let Some(call) = node.as_call_node() {
                if call.receiver().is_none() {
                    let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
                    if name == "ui" && Self::call_crate_is_nsh(&call) {
                        return Ok(Some("nsh".to_string()));
                    }
                    return Ok(Some(name));
                }
            }
        }
        Ok(None)
    }

    /// Parse `source` with `ruby_prism` and return the first top-level receiverless call name.
    pub fn detect_root(source: &str) -> Result<Option<String>, CompileError> {
        match Self::extract_root(source) {
            Ok(root) => Ok(root),
            Err(_) if looks_like_nsh_source(source) => {
                let normalized = normalize_nsh_when(source);
                Self::extract_root(&normalized)
            }
            Err(err) => Err(err),
        }
    }

    pub fn list(&self) -> Vec<&dyn Domain> {
        self.domains.values().map(|d| d.as_ref()).collect()
    }

    fn resolve_domain(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<&dyn Domain, CompileError> {
        let root = profiler.time("detect_root", || Self::detect_root(source))?;
        let Some(root_kw) = root else {
            return Err(Self::domain_err(
                path,
                "no top-level root DSL keyword found in source",
            ));
        };
        self.get_by_root(&root_kw).ok_or_else(|| {
            let known: Vec<&str> = self.domains.keys().copied().collect();
            let hint = if known.is_empty() {
                "no domains are registered".to_string()
            } else {
                format!("registered root keywords: {}", known.join(", "))
            };
            Self::domain_err(
                path,
                format!("unregistered root DSL keyword `{root_kw}` ({hint})"),
            )
        })
    }

    fn domain_err(path: &str, message: impl Into<String>) -> CompileError {
        CompileError::from_diagnostic(Diagnostic {
            path: if path.is_empty() {
                None
            } else {
                Some(path.to_string())
            },
            span: None,
            severity: Severity::Error,
            code: Some("E-DOMAIN".to_string()),
            message: message.into(),
            fixes: Vec::new(),
            related: Vec::new(),
        })
    }

    /// Runs non-blocking domain lint rules, returning `Severity::Warning` diagnostics.
    pub fn lint_unit(&self, path: &str, source: &str) -> Vec<Diagnostic> {
        let mut profiler = Profiler::new(path, source.len());
        match self.resolve_domain(path, source, &mut profiler) {
            Ok(domain) => domain.lint(path, source),
            Err(_) => Vec::new(),
        }
    }

    /// Runs the full check pipeline (root detection, domain check, reflection, invariants, profiling).
    pub fn check_unit(
        &self,
        path: &str,
        source: &str,
        policy: &CompilePolicy,
        suite: &InvariantSuite,
    ) -> Result<CompiledUnit, CompileError> {
        let mut profiler = Profiler::new(path, source.len());
        let domain = self.resolve_domain(path, source, &mut profiler)?;
        let reflection = domain.compile_check_with_policy(path, source, policy, &mut profiler)?;
        let files = BTreeMap::new();
        profiler.time("invariants", || suite.run(&reflection, &files, policy))?;
        let profile = profiler.finish(domain.name(), 0, 0);
        Ok(CompiledUnit { reflection, files, binary_files: BTreeMap::new(), profile, ir_sha256: None, ir_sha384: None, provenance: None })
    }

    /// Runs the full emit pipeline (root detection, domain emit, reflection, invariants, profiling).
    pub fn emit_unit(
        &self,
        path: &str,
        source: &str,
        policy: &CompilePolicy,
        suite: &InvariantSuite,
    ) -> Result<CompiledUnit, CompileError> {
        let mut profiler = Profiler::new(path, source.len());
        let domain = self.resolve_domain(path, source, &mut profiler)?;
        let (reflection, files, binary_files) =
            domain.compile_emit_with_binaries_and_policy(path, source, policy, &mut profiler)?;
        profiler.time("invariants", || suite.run(&reflection, &files, policy))?;
        let emitted_lines: usize = files.values().map(|c| c.lines().count()).sum();
        let profile = profiler.finish(
            domain.name(),
            files.len() + binary_files.len(),
            emitted_lines,
        );
        Ok(CompiledUnit { reflection, files, binary_files, profile, ir_sha256: None, ir_sha384: None, provenance: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyDomain {
        root: &'static str,
        domain: &'static str,
        name: &'static str,
    }

    impl Domain for DummyDomain {
        fn root_keyword(&self) -> &'static str {
            self.root
        }
        fn domain(&self) -> &'static str {
            self.domain
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn check(&self, _path: &str, _source: &str) -> Result<(), CompileError> {
            Ok(())
        }
        fn emit(&self, _path: &str, _source: &str) -> Result<BTreeMap<String, String>, CompileError> {
            Ok(BTreeMap::new())
        }
    }

    struct RefusingExt;
    impl BodyExtension for RefusingExt {
        fn refused_builtin(&self, name: &str) -> Option<&'static str> {
            match name {
                "elicit" => Some("CLI domain does not support `elicit`"),
                _ => None,
            }
        }
    }

    #[test]
    fn registry_dispatch_and_duplicate_refusal() {
        let mut reg = DomainRegistry::new();
        reg.register(Box::new(DummyDomain {
            root: "cli",
            domain: "terminal",
            name: "r2r-clap",
        }))
        .unwrap();
        reg.register(Box::new(DummyDomain {
            root: "server",
            domain: "ai",
            name: "r2r-rmcp",
        }))
        .unwrap();

        assert_eq!(reg.list().len(), 2);
        assert_eq!(reg.get_by_root("cli").unwrap().name(), "r2r-clap");
        assert_eq!(reg.get_by_domain("ai").unwrap().name(), "r2r-rmcp");
        assert!(reg.get_by_root("unknown").is_none());

        let dup = reg.register(Box::new(DummyDomain {
            root: "cli",
            domain: "terminal",
            name: "other-cli",
        }));
        assert!(dup.is_err());
        assert_eq!(dup.unwrap_err().diagnostics[0].code.as_deref(), Some("E-DOMAIN"));
    }

    #[test]
    fn detects_root_keyword_in_rbst() {
        let src = "# comment\ncli \"calc\", version: \"0.1.0\" do\nend\n";
        assert_eq!(DomainRegistry::detect_root(src).unwrap(), Some("cli".to_string()));
        assert_eq!(DomainRegistry::detect_root("").unwrap(), None);
        assert!(DomainRegistry::detect_root("cli \"x\" do\n").is_err());
    }

    #[test]
    fn detects_nsh_and_ui_crate_roots_without_breaking_ruby_case_when() {
        assert_eq!(DomainRegistry::detect_root("nsh \"app\" do\nend\n").unwrap(), Some("nsh".into()));
        assert_eq!(DomainRegistry::detect_root("ui \"app\", crate: :nsh do\nend\n").unwrap(), Some("nsh".into()));
        assert_eq!(DomainRegistry::detect_root("ui \"app\", crate: \"nsh\" do\nend\n").unwrap(), Some("nsh".into()));
        let nsh_when = "# hdr\nui \"app\", crate: :nsh do\n  view :main do\n    when @open do\n      text \"hi\"\n    end\n  end\nend\n";
        assert_eq!(DomainRegistry::detect_root(nsh_when).unwrap(), Some("nsh".into()));
        let nsh_short_when = "nsh \"app\" do\n  view :main do\n    when \"@open\" do\n      text \"hi\"\n    end\n  end\nend\n";
        assert_eq!(DomainRegistry::detect_root(nsh_short_when).unwrap(), Some("nsh".into()));
        assert_eq!(DomainRegistry::detect_root("ui \"app\" do\nend\n").unwrap(), Some("ui".into()));
        assert_eq!(DomainRegistry::detect_root("ui \"app\", crate: :gpui do\nend\n").unwrap(), Some("ui".into()));
        let nsh_multiline = "# frozen_string_literal: true\nui \"app\",\n  version: \"0.1.0\",\n  # comment\n  crate: :nsh do\n  view :main do\n    when @open do\n      text \"hi\"\n    end\n  end\nend\n";
        assert_eq!(DomainRegistry::detect_root(nsh_multiline).unwrap(), Some("nsh".into()));
        let nsh_quoted_do = "ui \"to do\", crate: \"nsh\" do\n  view :main do\n    when @open do\n      text \"hi\"\n    end\n  end\nend\n";
        assert_eq!(DomainRegistry::detect_root(nsh_quoted_do).unwrap(), Some("nsh".into()));
        let gpui_quoted_crate = "ui \"app\", title: \"crate: :nsh\" do\n  case x\n  when 1 then 2\n  end\nend\n";
        assert!(!looks_like_nsh_source(gpui_quoted_crate));
        assert_eq!(DomainRegistry::detect_root(gpui_quoted_crate).unwrap(), Some("ui".into()));
        let ruby_case = "cli \"app\" do\n  command :run do\n    case x\n    when 1 then 2\n    end\n  end\nend\n";
        assert_eq!(DomainRegistry::detect_root(ruby_case).unwrap(), Some("cli".into()));
    }

    #[test]
    fn body_extension_refusal_hook() {
        let ext = RefusingExt;
        assert_eq!(
            ext.refused_builtin("elicit"),
            Some("CLI domain does not support `elicit`")
        );
        assert_eq!(ext.refused_builtin("puts"), None);

        let noop = NoopExtension;
        assert_eq!(noop.refused_builtin("elicit"), None);
    }

    struct EmittingDomain {
        emit_bad_artifact: bool,
    }

    impl Domain for EmittingDomain {
        fn root_keyword(&self) -> &'static str {
            "cli"
        }
        fn domain(&self) -> &'static str {
            "terminal"
        }
        fn name(&self) -> &'static str {
            "r2r-dummy-emit"
        }
        fn check(&self, _path: &str, _source: &str) -> Result<(), CompileError> {
            Ok(())
        }
        fn emit(&self, _path: &str, _source: &str) -> Result<BTreeMap<String, String>, CompileError> {
            let mut files = BTreeMap::new();
            if self.emit_bad_artifact {
                files.insert("../bad.rs".to_string(), "fn main() {}\n".to_string());
            } else {
                files.insert("Cargo.toml".to_string(), "[package]\nname = \"calc\"\n".to_string());
                files.insert("src/main.rs".to_string(), "fn main() {}\n".to_string());
            }
            Ok(files)
        }
    }

    #[test]
    fn check_unit_and_emit_unit_run_profiling_reflection_and_invariants() {
        let mut reg = DomainRegistry::new();
        reg.register(Box::new(EmittingDomain {
            emit_bad_artifact: false,
        }))
        .unwrap();

        let src = "cli \"calc\", version: \"0.1.0\" do\nend\n";
        let policy = CompilePolicy::default();
        let suite = InvariantSuite::default_universal();

        let checked = reg.check_unit("calc.rbst", src, &policy, &suite).unwrap();
        assert_eq!(checked.reflection.compiler, "r2r-dummy-emit");
        assert_eq!(checked.reflection.domain, "terminal");
        assert_eq!(checked.reflection.root_keyword, "cli");
        assert_eq!(checked.reflection.source, "calc.rbst");
        assert!(checked.reflection.schema_fp.starts_with("r2r1:"));
        assert!(checked.files.is_empty());
        assert_eq!(checked.profile.emitted_files, 0);
        let check_phases: Vec<&str> = checked.profile.phases.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(check_phases, vec!["detect_root", "domain_check", "invariants"]);

        let emitted = reg.emit_unit("calc.rbst", src, &policy, &suite).unwrap();
        assert_eq!(emitted.files.len(), 2);
        assert_eq!(emitted.profile.emitted_files, 2);
        assert_eq!(emitted.profile.emitted_lines, 3);
        let emit_phases: Vec<&str> = emitted.profile.phases.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            emit_phases,
            vec!["detect_root", "domain_check", "domain_emit", "invariants"]
        );

        // Unregistered root returns E-DOMAIN
        let unknown = reg
            .check_unit("srv.rbst", "server \"x\" do\nend\n", &policy, &suite)
            .unwrap_err();
        assert_eq!(unknown.diagnostics[0].code.as_deref(), Some("E-DOMAIN"));

        // Missing root returns E-DOMAIN
        let empty = reg.check_unit("empty.rbst", "", &policy, &suite).unwrap_err();
        assert_eq!(empty.diagnostics[0].code.as_deref(), Some("E-DOMAIN"));

        // Invariant suite rejects unsafe emitted artifact automatically
        let mut bad_reg = DomainRegistry::new();
        bad_reg
            .register(Box::new(EmittingDomain {
                emit_bad_artifact: true,
            }))
            .unwrap();
        let inv_err = bad_reg
            .emit_unit("calc.rbst", src, &policy, &suite)
            .unwrap_err();
        assert_eq!(inv_err.diagnostics[0].code.as_deref(), Some("E-INV-ARTIFACT"));
    }

    struct PolicyObservingDomain;

    impl Domain for PolicyObservingDomain {
        fn root_keyword(&self) -> &'static str { "cli" }
        fn domain(&self) -> &'static str { "terminal" }
        fn name(&self) -> &'static str { "r2r-policy-obs" }
        fn check(&self, _path: &str, _source: &str) -> Result<(), CompileError> { Ok(()) }
        fn emit(&self, _path: &str, _source: &str) -> Result<BTreeMap<String, String>, CompileError> {
            Ok(BTreeMap::new())
        }
        fn compile_check_with_policy(
            &self,
            path: &str,
            source: &str,
            policy: &CompilePolicy,
            profiler: &mut Profiler,
        ) -> Result<ReflectionTable, CompileError> {
            let mut table = self.compile_check(path, source, profiler)?;
            table.unit_name = format!("release={}:fips={}", policy.release, policy.fips_strict);
            table.fips_strict = policy.fips_strict;
            Ok(table.with_computed_fp())
        }
        fn compile_emit_with_binaries_and_policy(
            &self,
            path: &str,
            source: &str,
            policy: &CompilePolicy,
            profiler: &mut Profiler,
        ) -> Result<(ReflectionTable, BTreeMap<String, String>, BTreeMap<String, Vec<u8>>), CompileError> {
            let table = self.compile_check_with_policy(path, source, policy, profiler)?;
            let mut files = BTreeMap::new();
            files.insert("policy.txt".to_string(), format!("release={},fips={}\n", policy.release, policy.fips_strict));
            Ok((table, files, BTreeMap::new()))
        }
    }

    #[test]
    fn domain_registry_forwards_compile_policy_to_check_and_emit_hooks() {
        let mut reg = DomainRegistry::new();
        reg.register(Box::new(PolicyObservingDomain)).unwrap();
        let src = "cli \"obs\", version: \"0.1.0\" do\nend\n";
        let suite = InvariantSuite::default_universal();
        let strict_release = CompilePolicy {
            release: true,
            fips_strict: true,
            ..CompilePolicy::default()
        };
        let checked = reg.check_unit("obs.rbst", src, &strict_release, &suite).unwrap();
        assert_eq!(checked.reflection.unit_name, "release=true:fips=true");
        let emitted = reg.emit_unit("obs.rbst", src, &strict_release, &suite).unwrap();
        assert_eq!(emitted.reflection.unit_name, "release=true:fips=true");
        assert_eq!(emitted.files["policy.txt"], "release=true,fips=true\n");
    }
}
