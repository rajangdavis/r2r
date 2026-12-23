use crate::bindings_parse::{bad_at, parse_binding_source, BindingParseConfig};
pub use crate::bindings_ty::{literal_fits, BindingLiteral, BindingTy};
use crate::diagnostic::{CompileError, Diagnostic, Span};
use crate::fragments::parent_dir;
use crate::prism_util::ParsedFile;
use crate::types::{camel_to_snake, is_snake, snake_to_camel};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

fn default_true() -> bool {
    true
}

/// One typed parameter of a binding function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingParam<T = BindingTy> {
    pub name: String,
    pub ty: T,
}

/// One field of a typed binding `record :Name do ... end` struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRecordField {
    pub name: String,
    pub ty: BindingTy,
}

/// Typed data record declared inside a binding module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRecord {
    pub name: String,
    pub fields: Vec<BindingRecordField>,
}

/// Named opaque Rust handle type declared via `opaque :Name, type_rust: "..."`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingOpaque {
    pub name: String,
    pub rust_type: String,
}

/// Boot-time pooled/shared state handle declared via `state :name, type_rust: "...", init: "..."`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingState {
    pub name: String,
    pub rust_type: String,
    pub init: String,
}

/// One binding method declared via `sig`, `rust`, and `def self.name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingFn {
    pub name: String,
    pub params: Vec<BindingParam<BindingTy>>,
    /// `None` for `.void` effects.
    pub returns: Option<BindingTy>,
    pub rust: String,
    pub effect: bool,
    pub fallible: bool,
    #[serde(default)]
    pub is_async: bool,
    pub cx: bool,
    pub background: bool,
}

/// One binding `example` unit test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingExample {
    pub method: String,
    pub args: Vec<BindingLiteral>,
    pub expect: BindingLiteral,
}

/// A Rust helper module pulled in via `rust_file "helper.rs", as: :helper_rt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRustFile {
    pub mod_name: String,
    pub path: String,
    pub source: String,
}

/// A Cargo crate dependency declared inside a binding file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingCrate {
    pub name: String,
    pub req: String,
    #[serde(default = "default_true")]
    pub default_features: bool,
    #[serde(default)]
    pub features: Vec<String>,
}

impl BindingCrate {
    /// Construct a crate dependency with default features enabled.
    pub fn new(name: impl Into<String>, req: impl Into<String>) -> Self {
        Self { name: name.into(), req: req.into(), default_features: true, features: Vec::new() }
    }

    /// Format the Cargo.toml dependency value string (inline table when features/default-features customized).
    pub fn cargo_toml_value(&self) -> String {
        if self.req.trim_start().starts_with('{') || (self.default_features && self.features.is_empty()) {
            return self.req.clone();
        }
        let mut parts = vec![format!("version = {}", self.req)];
        if !self.default_features {
            parts.push("default-features = false".to_string());
        }
        if !self.features.is_empty() {
            let feats: Vec<String> = self.features.iter().map(|f| crate::body::rust_string_literal(f)).collect();
            parts.push(format!("features = [{}]", feats.join(", ")));
        }
        format!("{{ {} }}", parts.join(", "))
    }

    /// Return the unquoted semver requirement string when not a path dependency.
    pub fn version_req(&self) -> Option<&str> {
        let s = self.req.trim();
        s.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'))
    }
}

/// Parsed and validated `bindings/<name>.{rbst,rb}` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingSpec {
    pub name: String,
    pub module_name: String,
    pub path: Option<String>,
    pub crates: Vec<BindingCrate>,
    pub rust_files: Vec<BindingRustFile>,
    #[serde(default)]
    pub states: Vec<BindingState>,
    #[serde(default)]
    pub records: Vec<BindingRecord>,
    #[serde(default)]
    pub opaques: Vec<BindingOpaque>,
    pub fns: BTreeMap<String, BindingFn>,
    pub examples: Vec<BindingExample>,
    pub connected: bool,
    pub line: usize,
}

impl BindingSpec {
    pub fn wrapper_name(&self, fn_name: &str) -> String {
        format!("{}_{fn_name}", camel_to_snake(&self.module_name))
    }

    pub fn variant_name(&self, fn_name: &str) -> String {
        snake_to_camel(&self.wrapper_name(fn_name))
    }

    pub fn find_fn(&self, name: &str) -> Option<&BindingFn> {
        self.fns.get(name)
    }

    pub fn find_record(&self, name: &str) -> Option<&BindingRecord> {
        self.records.iter().find(|r| r.name == name)
    }

    pub fn find_opaque(&self, name: &str) -> Option<&BindingOpaque> {
        self.opaques.iter().find(|o| o.name == name)
    }

    pub fn find_state(&self, name: &str) -> Option<&BindingState> {
        self.states.iter().find(|s| s.name == name)
    }

    pub fn placeholder(name: String, line: usize) -> Self {
        let module_name = snake_to_camel(&name);
        Self {
            name,
            module_name,
            path: None,
            crates: Vec::new(),
            rust_files: Vec::new(),
            states: Vec::new(),
            records: Vec::new(),
            opaques: Vec::new(),
            fns: BTreeMap::new(),
            examples: Vec::new(),
            connected: false,
            line,
        }
    }
}

/// Return true if `s` is a valid ASCII snake_case binding identifier.
pub fn is_binding_ident(s: &str) -> bool {
    is_snake(s) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate a binding identifier (`use_bindings :name`) against traversal characters.
pub fn validate_binding_name(diag_path: &str, name: &str, code: &str) -> Result<(), CompileError> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            diag_path,
            Span { line: 1, col: 1, end_line: 1, end_col: 1 },
            code,
            format!("invalid binding name `{name}`; expected ASCII identifier"),
        )));
    }
    Ok(())
}

/// Locate, containment-check, and read `bindings/<name>.rbst` (falling back to `.rb`) from candidate roots.
pub fn read_binding_file(
    name: &str,
    candidate_roots: &[PathBuf],
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    err_code: &str,
    missing_hint: &str,
) -> Result<(String, String), CompileError> {
    let chosen = candidate_roots.iter().find_map(|bdir| {
        let rbst = bdir.join(format!("{name}.rbst"));
        if rbst.is_file() {
            return Some((bdir.clone(), rbst));
        }
        let rb = bdir.join(format!("{name}.rb"));
        rb.is_file().then(|| (bdir.clone(), rb))
    });
    let Some((broot, path)) = chosen else {
        let primary = &candidate_roots[0];
        let where_msg = if primary.is_dir() {
            format!("{} has no {name}.rbst or {name}.rb", primary.display())
        } else {
            format!("there is no bindings/ folder next to the app file (expected {})", primary.display())
        };
        return Err(bad_at(
            caller_parsed,
            caller_loc,
            err_code,
            format!("no binding named {name}: {where_msg}; {missing_hint}"),
        ));
    };
    ensure_binding_contained(&broot, &path, name, caller_parsed, caller_loc, err_code)?;
    let display = path.to_string_lossy().into_owned();
    let src = std::fs::read_to_string(&path).map_err(|e| {
        bad_at(caller_parsed, caller_loc, err_code, format!("cannot read binding '{display}': {e}"))
    })?;
    Ok((display, src))
}

fn ensure_binding_contained(
    broot: &Path,
    path: &Path,
    name: &str,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    err_code: &str,
) -> Result<(), CompileError> {
    if let (Ok(cr), Ok(cp)) = (std::fs::canonicalize(broot), std::fs::canonicalize(path)) {
        if !cp.starts_with(&cr) {
            return Err(bad_at(
                caller_parsed,
                caller_loc,
                err_code,
                format!("binding '{name}' escapes bindings/ via symlink"),
            ));
        }
    }
    Ok(())
}

/// Load and parse `bindings/<name>.{rbst,rb}` relative to `caller_file_path` (falling back to `root_file_path` and app root).
#[allow(clippy::too_many_arguments)]
pub fn load_binding(
    name: &str,
    caller_file_path: &str,
    root_file_path: &str,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    line: usize,
    cfg: &BindingParseConfig,
    missing_hint: &str,
) -> Result<BindingSpec, CompileError> {
    if !is_binding_ident(name) {
        return Err(bad_at(
            caller_parsed,
            caller_loc,
            cfg.err_code,
            format!("a binding name must be snake_case (got '{name}')"),
        ));
    }
    let caller_dir = parent_dir(caller_file_path);
    let root_dir = parent_dir(root_file_path);
    let mut candidate_roots = vec![caller_dir.join("bindings")];
    if root_dir != caller_dir {
        candidate_roots.push(root_dir.join("bindings"));
    }
    if root_dir.file_name() == Some(OsStr::new("config")) {
        if let Some(app_root) = root_dir.parent() {
            let app_bindings = if app_root.as_os_str().is_empty() {
                PathBuf::from("bindings")
            } else {
                app_root.join("bindings")
            };
            if !candidate_roots.contains(&app_bindings) {
                candidate_roots.push(app_bindings);
            }
        }
    }
    let (display, src) = read_binding_file(
        name,
        &candidate_roots,
        caller_parsed,
        caller_loc,
        cfg.err_code,
        missing_hint,
    )?;
    let mut spec = parse_binding_source(name, &display, &src, cfg)?;
    spec.line = line;
    Ok(spec)
}

/// Validate that a newly loaded binding's `rust_files` and `crates` do not collide with existing bindings.
#[allow(clippy::too_many_arguments)]
pub fn check_rust_files_and_crates_collisions<'a>(
    existing: impl IntoIterator<Item = (&'a str, &'a [BindingRustFile], &'a [BindingCrate])>,
    spec_name: &str,
    spec_module_name: &str,
    rust_files: &[BindingRustFile],
    crates: &[BindingCrate],
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    err_code: &str,
) -> Result<(), CompileError> {
    let prevs: Vec<_> = existing.into_iter().collect();
    for rf in rust_files {
        for &(prev_name, prev_rfs, _) in &prevs {
            if prev_rfs.iter().any(|p| p.mod_name == rf.mod_name) {
                return Err(bad_at(
                    caller_parsed,
                    caller_loc,
                    err_code,
                    format!(
                        "binding '{spec_name}' declares rust_file module '{}', already declared by binding '{prev_name}'",
                        rf.mod_name
                    ),
                ));
            }
        }
    }
    for c in crates {
        for &(_, _, prev_crates) in &prevs {
            if let Some(other) = prev_crates.iter().find(|p| p.name == c.name && p.req != c.req) {
                return Err(bad_at(
                    caller_parsed,
                    caller_loc,
                    err_code,
                    format!(
                        "{spec_module_name} wants crate {} {}, and another binding wants {}",
                        c.name, c.req, other.req
                    ),
                ));
            }
        }
    }
    Ok(())
}
