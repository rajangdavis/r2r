use crate::bindings_parse::{bad_at, parse_binding_source, BindingParseConfig};
use crate::diagnostic::{CompileError, Diagnostic, Span};
use crate::fragments::parent_dir;
use crate::prism_util::ParsedFile;
use crate::types::{camel_to_snake, is_snake, snake_to_camel, ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Scalar or string-list type supported in DSL binding signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingTy {
    String,
    I64,
    F64,
    Bool,
    StringList,
}

impl BindingTy {
    pub fn rust_type(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "Vec<String>",
        }
    }

    pub fn dsl_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "string_list",
        }
    }

    pub fn to_core_type(self) -> Type {
        match self {
            Self::String => Type::Scalar(ScalarType::String),
            Self::I64 => Type::Scalar(ScalarType::I64),
            Self::F64 => Type::Scalar(ScalarType::F64),
            Self::Bool => Type::Scalar(ScalarType::Bool),
            Self::StringList => Type::List(Box::new(Type::Scalar(ScalarType::String))),
        }
    }
}

impl fmt::Display for BindingTy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.dsl_name())
    }
}

/// One typed parameter of a binding function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingParam<T = BindingTy> {
    pub name: String,
    pub ty: T,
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
    pub cx: bool,
    pub background: bool,
}

/// Literal argument or expected output in a binding `example`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BindingLiteral {
    String(String),
    I64(i64),
    F64(String),
    Bool(bool),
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
}

/// Parsed and validated `bindings/<name>.rb` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingSpec {
    pub name: String,
    pub module_name: String,
    pub path: Option<String>,
    pub crates: Vec<BindingCrate>,
    pub rust_files: Vec<BindingRustFile>,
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

    pub fn placeholder(name: String, line: usize) -> Self {
        let module_name = snake_to_camel(&name);
        Self {
            name,
            module_name,
            path: None,
            crates: Vec::new(),
            rust_files: Vec::new(),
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

/// Locate, containment-check, and read `bindings/<name>.rb` from candidate binding root directories.
pub fn read_binding_file(
    name: &str,
    candidate_roots: &[PathBuf],
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    err_code: &str,
    missing_hint: &str,
) -> Result<(String, String), CompileError> {
    let chosen = candidate_roots.iter().find_map(|bdir| {
        let p = bdir.join(format!("{name}.rb"));
        p.is_file().then(|| (bdir.clone(), p))
    });
    let Some((broot, path)) = chosen else {
        let primary = &candidate_roots[0];
        let where_msg = if primary.is_dir() {
            format!("{} has no {name}.rb", primary.display())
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

/// Load and parse `bindings/<name>.rb` relative to `caller_file_path` (falling back to `root_file_path`).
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
