use crate::bindings_parse::{bad_at, is_binding_ident, parse_binding_source};
use crate::fragments::parent_dir;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::ParsedFile;
use r2r_core::types::{camel_to_snake, snake_to_camel, ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

/// Scalar or string-list type supported in GPUI binding signatures.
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

/// One typed parameter of a GPUI binding function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingParam {
    pub name: String,
    pub ty: BindingTy,
}

/// One binding method declared via `sig`, `rust`, and `def self.name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingFn {
    pub name: String,
    pub params: Vec<BindingParam>,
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

/// Parsed and validated `bindings/<name>.rb` declaration (or built-in / connected module).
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

    pub fn clipboard_spec(line: usize) -> Self {
        let mut fns = BTreeMap::new();
        fns.insert(
            "write".to_string(),
            BindingFn {
                name: "write".to_string(),
                params: vec![BindingParam { name: "text".to_string(), ty: BindingTy::String }],
                returns: None,
                rust: "cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.to_string()))".to_string(),
                effect: true,
                fallible: false,
                cx: true,
                background: false,
            },
        );
        fns.insert(
            "read".to_string(),
            BindingFn {
                name: "read".to_string(),
                params: Vec::new(),
                returns: Some(BindingTy::String),
                rust: "cx.read_from_clipboard().and_then(|item| item.text()).unwrap_or_default()".to_string(),
                effect: true,
                fallible: false,
                cx: true,
                background: false,
            },
        );
        Self {
            name: "clipboard".to_string(),
            module_name: "Clipboard".to_string(),
            path: None,
            crates: Vec::new(),
            rust_files: Vec::new(),
            fns,
            examples: Vec::new(),
            connected: false,
            line,
        }
    }
}

/// Load and parse `bindings/<name>.rb` relative to the calling file (falling back to the root dir).
pub fn load_binding(
    name: &str,
    caller_file_path: &str,
    root_file_path: &str,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
    line: usize,
) -> Result<BindingSpec, CompileError> {
    if !is_binding_ident(name) {
        return Err(bad_at(caller_parsed, caller_loc, format!("a binding name must be snake_case (got '{name}')")));
    }
    let caller_dir = parent_dir(caller_file_path);
    let root_dir = parent_dir(root_file_path);
    let mut candidate_roots = vec![caller_dir.join("bindings")];
    if root_dir != caller_dir {
        candidate_roots.push(root_dir.join("bindings"));
    }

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
        return Err(bad_at(caller_parsed, caller_loc, format!("no binding named {name}: {where_msg}; `use_bindings :{name}` loads bindings/{name}.rb")));
    };

    ensure_binding_contained(&broot, &path, name, caller_parsed, caller_loc)?;
    let display = path.to_string_lossy().into_owned();
    let src = std::fs::read_to_string(&path).map_err(|e| {
        bad_at(caller_parsed, caller_loc, format!("cannot read binding '{display}': {e}"))
    })?;
    let mut spec = parse_binding_source(name, &display, &src)?;
    spec.line = line;
    Ok(spec)
}

fn ensure_binding_contained(
    broot: &Path,
    path: &Path,
    name: &str,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
) -> Result<(), CompileError> {
    if let (Ok(cr), Ok(cp)) = (std::fs::canonicalize(broot), std::fs::canonicalize(path)) {
        if !cp.starts_with(&cr) {
            return Err(bad_at(caller_parsed, caller_loc, format!("binding '{name}' escapes bindings/ via symlink")));
        }
    }
    Ok(())
}

/// Validate that a newly loaded `BindingSpec` does not collide with already-loaded bindings.
pub fn check_binding_collisions(
    existing: &[BindingSpec],
    spec: &BindingSpec,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
) -> Result<(), CompileError> {
    if existing.iter().any(|b| b.module_name == spec.module_name) {
        return Err(bad_at(caller_parsed, caller_loc, format!("binding module '{}' is already loaded", spec.module_name)));
    }
    for rf in &spec.rust_files {
        for prev in existing {
            if prev.rust_files.iter().any(|p| p.mod_name == rf.mod_name) {
                return Err(bad_at(caller_parsed, caller_loc, format!(
                    "binding '{}' declares rust_file module '{}', already declared by binding '{}'",
                    spec.name, rf.mod_name, prev.name
                )));
            }
        }
    }
    for c in &spec.crates {
        for prev in existing {
            if let Some(other) = prev.crates.iter().find(|p| p.name == c.name && p.req != c.req) {
                return Err(bad_at(caller_parsed, caller_loc, format!(
                    "{} wants crate {} {}, and another binding wants {}",
                    spec.module_name, c.name, c.req, other.req
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("r2r_gpui_bind_{tag}_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            if let Some(par) = p.parent() { std::fs::create_dir_all(par).unwrap(); }
            std::fs::write(&p, content).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn parses_pure_effect_rust_file_and_fallbacks() {
        let dir = TempDir::new("ok");
        dir.write("bindings/synth.rs", "pub fn send(ch: i64) {}\n");
        let bpath = dir.write("bindings/synth.rb", r#"module Synth
  extend T::Sig
  extend GpuiDsl::BindingDsl
  crate "serde_json", "1"
  rust_file "synth.rs", as: :synth_rt
  SCALE = 127
  def self.ruby_only_helper(x) = x * 2
  rust 'format!("{:02X}", n)'
  sig { params(n: I64).returns(String) }
  def self.hex(n) = format("%02X", n)
  example :hex, 15, expect: "0F"
  rust "synth_rt::send(ch)", effect: true
  sig { params(ch: I64).void }
  def self.send_ch(ch) = nil
  rust "synth_rt::ports()", effect: true
  sig { returns(T::Array[String]) }
  def self.ports = nil
end
"#);
        let src = std::fs::read_to_string(&bpath).unwrap();
        let spec = parse_binding_source("synth", &bpath.to_string_lossy(), &src).unwrap();
        assert_eq!(spec.module_name, "Synth");
        assert_eq!(spec.crates.len(), 1);
        assert_eq!(spec.rust_files.len(), 1);
        assert_eq!(spec.fns.len(), 3);
        assert!(!spec.fns["hex"].effect);
        assert!(spec.fns["send_ch"].effect);
        assert_eq!(spec.fns["send_ch"].returns, None);
        assert_eq!(spec.fns["ports"].returns, Some(BindingTy::StringList));
        assert_eq!(spec.examples.len(), 1);
    }

    #[test]
    fn refuses_toml_injection_crate_name() {
        let src = r#"module Evil
  extend T::Sig
  extend GpuiDsl::BindingDsl
  crate "bad]\n[evil", "1"
  rust "1"
  sig { returns(I64) }
  def self.one = 1
end
"#;
        let err = parse_binding_source("evil", "bindings/evil.rb", src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-BINDING"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_rust_file_and_binding_symlink_escape() {
        let outside = TempDir::new("sym_out");
        let secret_rs = outside.write("leak.rs", "pub fn x() {}");
        let secret_rb = outside.write("out.rb", "module Out\n  extend T::Sig\n  extend GpuiDsl::BindingDsl\n  rust \"1\"\n  sig { returns(I64) }\n  def self.one = 1\nend\n");
        let dir = TempDir::new("sym_b");
        std::fs::create_dir_all(dir.0.join("bindings")).unwrap();
        std::os::unix::fs::symlink(&secret_rs, dir.0.join("bindings/leak.rs")).unwrap();
        std::os::unix::fs::symlink(&secret_rb, dir.0.join("bindings/out.rb")).unwrap();
        let bpath = dir.write("bindings/leak.rb", r#"module Leak
  extend T::Sig
  extend GpuiDsl::BindingDsl
  rust_file "leak.rs", as: :leak_rt
  rust "1"
  sig { returns(I64) }
  def self.one = 1
end
"#);
        let src = std::fs::read_to_string(&bpath).unwrap();
        let err = parse_binding_source("leak", &bpath.to_string_lossy(), &src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-BINDING"));

        let app_src = "ui \"app\" do\n  use_bindings :out\nend\n";
        let app_path = dir.write("app.rbst", app_src);
        let pf = ParsedFile::parse(app_path.to_string_lossy().as_ref(), app_src).unwrap();
        let root_loc = pf.result().node().location();
        let err2 = load_binding("out", &app_path.to_string_lossy(), &app_path.to_string_lossy(), &pf, &root_loc, 2).unwrap_err();
        assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-GPUI-BINDING"));
    }
}
