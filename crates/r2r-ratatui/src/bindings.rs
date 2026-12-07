use crate::bindings_parse::{bad_at, is_binding_ident, parse_binding_source};
use crate::expr::{ExprCompiler, ExprVal};
use crate::ir::Ty;
use crate::reader::ParsedApp;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{as_symbol, DslCall, ParsedFile};
use r2r_core::types::camel_to_snake;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// One typed parameter of a pure binding function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingParam {
    pub name: String,
    pub ty: Ty,
}

/// One pure scalar binding method declared via sig, rust, and def self.name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingFn {
    pub name: String,
    pub params: Vec<BindingParam>,
    pub returns: Ty,
    pub rust: String,
}

/// Literal argument or expected output in a binding example.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BindingLiteral {
    String(String),
    I64(i64),
    F64(String),
    Bool(bool),
}

/// One binding example unit test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingExample {
    pub method: String,
    pub args: Vec<BindingLiteral>,
    pub expect: BindingLiteral,
}

/// A Rust helper module pulled in via rust_file "helper.rs", as: :helper_rt.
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

/// Parsed and validated bindings/<name>.rb declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingSpec {
    pub name: String,
    pub module_name: String,
    pub path: String,
    pub crates: Vec<BindingCrate>,
    pub rust_files: Vec<BindingRustFile>,
    pub fns: BTreeMap<String, BindingFn>,
    pub examples: Vec<BindingExample>,
}

impl BindingSpec {
    /// Emitted Rust wrapper function name (e.g. Calc.add -> calc_add).
    pub fn wrapper_name(&self, fn_name: &str) -> String {
        format!("{}_{fn_name}", camel_to_snake(&self.module_name))
    }

    pub fn find_fn(&self, name: &str) -> Option<&BindingFn> {
        self.fns.get(name)
    }
}

/// Validate and load one use_bindings :name declaration into ParsedApp.
pub(crate) fn read_use_bindings<'a>(
    parsed: &ParsedFile<'a>,
    app: &mut ParsedApp<'a>,
    call: &DslCall<'a>,
) -> Result<(), CompileError> {
    if !call.kw.is_empty() || call.pos.len() != 1 || call.block.is_some() {
        return Err(bad_at(
            parsed,
            &call.loc,
            "use_bindings :name takes one binding symbol",
        ));
    }
    let Some(name) = as_symbol(&call.pos[0]) else {
        return Err(bad_at(
            parsed,
            &call.pos[0].location(),
            "binding name must be a symbol like :name",
        ));
    };
    if !is_binding_ident(&name) {
        return Err(bad_at(
            parsed,
            &call.pos[0].location(),
            format!("a binding name must be snake_case (got '{name}')"),
        ));
    }

    let spec = load_binding(&name, &parsed.path, parsed, &call.pos[0].location())?;
    let loc = call.pos[0].location();

    if app.binding(&spec.module_name).is_some() {
        return Err(bad_at(
            parsed,
            &loc,
            format!("binding module '{}' is already loaded", spec.module_name),
        ));
    }
    if app.connected_mod(&spec.module_name).is_some() {
        return Err(bad_at(
            parsed,
            &loc,
            format!(
                "binding module '{}' collides with connected MCP module '{}'",
                spec.module_name, spec.module_name
            ),
        ));
    }
    if app.model(&spec.module_name).is_some() {
        return Err(bad_at(
            parsed,
            &loc,
            format!(
                "binding module '{}' collides with model '{}'",
                spec.module_name, spec.module_name
            ),
        ));
    }
    for rf in &spec.rust_files {
        for prev in &app.bindings {
            if prev.rust_files.iter().any(|p| p.mod_name == rf.mod_name) {
                return Err(bad_at(
                    parsed,
                    &loc,
                    format!(
                        "binding '{}' declares rust_file module '{}', already declared by binding '{}'",
                        spec.name, rf.mod_name, prev.name
                    ),
                ));
            }
        }
    }
    for c in &spec.crates {
        for prev in &app.bindings {
            if let Some(other) = prev.crates.iter().find(|p| p.name == c.name && p.req != c.req) {
                return Err(bad_at(
                    parsed,
                    &loc,
                    format!(
                        "{} wants crate {} {}, and another binding wants {}",
                        spec.module_name, c.name, c.req, other.req
                    ),
                ));
            }
        }
    }

    app.bindings.push(spec);
    Ok(())
}

/// Compile a pure binding call Mod.fn(args...) to its emitted Rust wrapper call.
pub(crate) fn compile_binding_call<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    call: &ruby_prism::CallNode<'a>,
    binding: &BindingSpec,
    name: &str,
    args: &[ruby_prism::Node<'a>],
) -> Result<ExprVal, CompileError> {
    if let Some(blk) = call.block() {
        return Err(compiler.bad(
            &blk.location(),
            "E-TUI-BINDING",
            "a binding function takes no block",
        ));
    }
    let Some(bfn) = binding.find_fn(name) else {
        return Err(compiler.bad_suggest(
            &call.location(),
            "E-TUI-BINDING",
            format!("{} has no method '{name}'", binding.module_name),
            name,
            binding.fns.keys().map(String::as_str),
        ));
    };
    if args.len() != bfn.params.len() {
        let plist = bfn
            .params
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let usage = format!("{}.{}({plist})", binding.module_name, bfn.name);
        return Err(compiler.bad(
            &call.location(),
            "E-TUI-BINDING",
            format!(
                "'{usage}' takes {} argument(s), got {}",
                bfn.params.len(),
                args.len()
            ),
        ));
    }
    let mut parts = Vec::with_capacity(args.len());
    for (arg, param) in args.iter().zip(bfn.params.iter()) {
        let code = compiler.typed(arg, &param.ty)?;
        if param.ty == Ty::String {
            parts.push(format!("&{code}"));
        } else {
            parts.push(code);
        }
    }
    Ok(ExprVal::new(
        format!("{}({})", binding.wrapper_name(&bfn.name), parts.join(", ")),
        bfn.returns.clone(),
        true,
    ))
}

/// Load and parse <app_dir>/bindings/<name>.rb without executing Ruby.
pub fn load_binding(
    name: &str,
    app_file_path: &str,
    caller_parsed: &ParsedFile<'_>,
    caller_loc: &ruby_prism::Location<'_>,
) -> Result<BindingSpec, CompileError> {
    let app_dir = Path::new(app_file_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root = app_dir.join("bindings");
    let path = root.join(format!("{name}.rb"));
    if !path.is_file() {
        let where_msg = if root.is_dir() {
            format!("{} has no {name}.rb", root.display())
        } else {
            format!(
                "there is no bindings/ folder next to the app file (expected {})",
                root.display()
            )
        };
        return Err(bad_at(
            caller_parsed,
            caller_loc,
            format!(
                "no binding named {name}: {where_msg}; use_bindings :{name} loads bindings/{name}.rb from the same directory as the file that uses it"
            ),
        ));
    }
    if let (Ok(canon_root), Ok(canon_path)) =
        (std::fs::canonicalize(&root), std::fs::canonicalize(&path))
    {
        if !canon_path.starts_with(&canon_root) {
            return Err(bad_at(
                caller_parsed,
                caller_loc,
                format!("binding '{name}' escapes bindings/ via symlink"),
            ));
        }
    }
    let display = path.to_string_lossy().into_owned();
    let src = std::fs::read_to_string(&path).map_err(|e| {
        bad_at(
            caller_parsed,
            caller_loc,
            format!("cannot read binding '{display}': {e}"),
        )
    })?;
    parse_binding_source(name, &display, &src)
}
