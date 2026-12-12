use crate::bindings_parse::{bad_at, parse_binding_source};
use crate::expr::{ExprCompiler, ExprVal};
use crate::ir::Ty;
use crate::reader::ParsedApp;
use r2r_core::bindings::{
    check_rust_files_and_crates_collisions, is_binding_ident, read_binding_file,
};
pub use r2r_core::bindings::{BindingCrate, BindingExample, BindingLiteral, BindingRustFile};
use r2r_core::diagnostic::CompileError;
use r2r_core::fragments::parent_dir;
use r2r_core::prism_util::{as_symbol, DslCall, ParsedFile};
use r2r_core::types::camel_to_snake;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One typed parameter of a pure binding function.
pub type BindingParam = r2r_core::bindings::BindingParam<Ty>;

/// One pure scalar binding method declared via sig, rust, and def self.name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingFn {
    pub name: String,
    pub params: Vec<BindingParam>,
    pub returns: Ty,
    pub rust: String,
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
        return Err(bad_at(parsed, &call.loc, "use_bindings :name takes one binding symbol"));
    }
    let Some(name) = as_symbol(&call.pos[0]) else {
        return Err(bad_at(parsed, &call.pos[0].location(), "binding name must be a symbol like :name"));
    };
    if !is_binding_ident(&name) {
        return Err(bad_at(parsed, &call.pos[0].location(), format!("a binding name must be snake_case (got '{name}')")));
    }

    let spec = load_binding(&name, &parsed.path, parsed, &call.pos[0].location())?;
    let loc = call.pos[0].location();

    if app.binding(&spec.module_name).is_some() {
        return Err(bad_at(parsed, &loc, format!("binding module '{}' is already loaded", spec.module_name)));
    }
    if app.connected_mod(&spec.module_name).is_some() {
        return Err(bad_at(
            parsed,
            &loc,
            format!("binding module '{}' collides with connected MCP module '{}'", spec.module_name, spec.module_name),
        ));
    }
    if app.model(&spec.module_name).is_some() {
        return Err(bad_at(
            parsed,
            &loc,
            format!("binding module '{}' collides with model '{}'", spec.module_name, spec.module_name),
        ));
    }
    check_rust_files_and_crates_collisions(
        app.bindings.iter().map(|b| (b.name.as_str(), b.rust_files.as_slice(), b.crates.as_slice())),
        &spec.name,
        &spec.module_name,
        &spec.rust_files,
        &spec.crates,
        parsed,
        &loc,
        "E-TUI-BINDING",
    )?;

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
        return Err(compiler.bad(&blk.location(), "E-TUI-BINDING", "a binding function takes no block"));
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
        let plist = bfn.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ");
        let usage = format!("{}.{}({plist})", binding.module_name, bfn.name);
        return Err(compiler.bad(
            &call.location(),
            "E-TUI-BINDING",
            format!("'{usage}' takes {} argument(s), got {}", bfn.params.len(), args.len()),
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
    let root = parent_dir(app_file_path).join("bindings");
    let hint = format!(
        "use_bindings :{name} loads bindings/{name}.rb from the same directory as the file that uses it"
    );
    let (display, src) = read_binding_file(
        name,
        &[root],
        caller_parsed,
        caller_loc,
        "E-TUI-BINDING",
        &hint,
    )?;
    parse_binding_source(name, &display, &src)
}
