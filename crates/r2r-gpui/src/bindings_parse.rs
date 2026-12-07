use crate::bindings::{
    BindingCrate, BindingExample, BindingFn, BindingLiteral, BindingParam, BindingRustFile,
    BindingSpec, BindingTy,
};
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{as_string, as_symbol, loc_byte_range, ParsedFile};
use r2r_core::types::{is_rust_kw, is_snake};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Default)]
struct PendingFn {
    sig: Option<(Vec<BindingParam>, Option<BindingTy>)>,
    rust: Option<String>,
    effect: bool,
    cx: bool,
    background: bool,
}

impl PendingFn {
    fn is_empty(&self) -> bool {
        self.sig.is_none() && self.rust.is_none()
    }
}

/// Parse a GPUI binding Ruby source file using Prism into a validated `BindingSpec`.
pub fn parse_binding_source(name: &str, path: &str, source: &str) -> Result<BindingSpec, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(bad_root(&parsed));
    };
    let top: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
    if top.len() != 1 {
        return Err(top.first()
            .map(|n| bad_at(&parsed, &n.location(), "a binding file defines exactly one module and nothing else"))
            .unwrap_or_else(|| bad_root(&parsed)));
    }
    let Some(mod_node) = top[0].as_module_node() else {
        return Err(bad_at(&parsed, &top[0].location(), "a binding file defines exactly one module and nothing else"));
    };
    let Some(const_read) = mod_node.constant_path().as_constant_read_node() else {
        return Err(bad_at(&parsed, &mod_node.constant_path().location(), "a binding's module is a plain name, such as `module Hex`"));
    };
    let module_name = String::from_utf8_lossy(const_read.name().as_slice()).into_owned();
    let mut spec = BindingSpec {
        name: name.to_string(),
        module_name,
        path: Some(path.to_string()),
        crates: Vec::new(),
        rust_files: Vec::new(),
        fns: BTreeMap::new(),
        examples: Vec::new(),
        connected: false,
        line: 1,
    };
    let mut pending = PendingFn::default();
    let mut example_locs: Vec<ruby_prism::Location<'_>> = Vec::new();

    if let Some(body) = mod_node.body().and_then(|b| b.as_statements_node()) {
        for stmt in body.body().iter() {
            if let Some(call) = stmt.as_call_node() {
                parse_binding_call(&parsed, &call, &mut spec, &mut pending, &mut example_locs)?;
            } else if let Some(def_node) = stmt.as_def_node() {
                parse_binding_def(&parsed, &def_node, &mut spec, &mut pending)?;
            } else if stmt.as_constant_write_node().is_some() && pending.is_empty() {
                continue;
            } else {
                return Err(bad_at(&parsed, &stmt.location(), "unsupported statement in a binding (allowed: extend, crate, rust_file, sig, rust, example, def self.name)"));
            }
        }
    }
    if !pending.is_empty() {
        return Err(bad_at(&parsed, &mod_node.location(), "a `sig` or `rust` line is not followed by a `def self.name`"));
    }
    if spec.fns.is_empty() {
        return Err(bad_at(&parsed, &mod_node.location(), "a binding defines at least one method"));
    }
    validate_examples(&parsed, &spec, &example_locs)?;
    Ok(spec)
}

fn validate_examples(parsed: &ParsedFile<'_>, spec: &BindingSpec, example_locs: &[ruby_prism::Location<'_>]) -> Result<(), CompileError> {
    for (ex, loc) in spec.examples.iter().zip(example_locs.iter()) {
        let Some(bfn) = spec.fns.get(&ex.method) else {
            return Err(bad_suggest_at(parsed, loc, format!("example for unknown method '{}'", ex.method), &ex.method, spec.fns.keys().map(String::as_str)));
        };
        if bfn.effect {
            return Err(bad_at(parsed, loc, format!("{}.{} is an effect, not a pure function; test it with a `law`", spec.module_name, bfn.name)));
        }
        if ex.args.len() != bfn.params.len() {
            return Err(bad_at(parsed, loc, format!("{}.{} takes {} argument(s); this example gives {}", spec.module_name, bfn.name, bfn.params.len(), ex.args.len())));
        }
        for (val, param) in ex.args.iter().zip(bfn.params.iter()) {
            if !literal_fits(val, param.ty) {
                return Err(bad_at(parsed, loc, format!("{}.{}: argument '{}' is {}, but this example gives an incompatible literal", spec.module_name, bfn.name, param.name, param.ty)));
            }
        }
        let Some(ret_ty) = bfn.returns else {
            return Err(bad_at(parsed, loc, format!("{}.{} returns void", spec.module_name, bfn.name)));
        };
        if !literal_fits(&ex.expect, ret_ty) {
            return Err(bad_at(parsed, loc, format!("{}.{} returns {ret_ty}, but this example expects an incompatible literal", spec.module_name, bfn.name)));
        }
    }
    Ok(())
}

fn parse_binding_call<'a>(
    parsed: &ParsedFile<'a>,
    call: &ruby_prism::CallNode<'a>,
    spec: &mut BindingSpec,
    pending: &mut PendingFn,
    example_locs: &mut Vec<ruby_prism::Location<'a>>,
) -> Result<(), CompileError> {
    let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    if call.receiver().is_some() {
        return Err(bad_at(parsed, &call.location(), format!("'{cname}' takes no receiver here")));
    }
    let args: Vec<ruby_prism::Node<'a>> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    match cname.as_str() {
        "extend" => {
            let ok = args.len() == 1 && matches!(
                node_slice(parsed.source, &args[0].location()),
                "T::Sig" | "R2rCore::BindingDsl" | "GpuiDsl::BindingDsl"
            );
            if !ok {
                return Err(bad_at(parsed, &call.location(), "only `extend T::Sig`, `extend GpuiDsl::BindingDsl` and `extend R2rCore::BindingDsl` are allowed"));
            }
        }
        "crate" | "rust_crate" => spec.crates.push(parse_crate_decl(parsed, call, &args)?),
        "rust_file" => spec.rust_files.push(parse_rust_file_decl(parsed, call, &args, spec)?),
        "sig" => pending.sig = Some(parse_sig(parsed, call)?),
        "rust" => parse_rust_decl(parsed, call, &args, pending)?,
        "example" => {
            spec.examples.push(parse_example(parsed, call, &args)?);
            example_locs.push(call.location());
        }
        other => {
            return Err(bad_suggest_at(parsed, &call.location(), format!("unsupported call '{other}' in a binding"), other, ["extend", "crate", "rust_file", "sig", "rust", "example"]));
        }
    }
    Ok(())
}

fn parse_rust_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], pending: &mut PendingFn) -> Result<(), CompileError> {
    let (pos, kw_opt) = match args.last().and_then(|n| n.as_keyword_hash_node()) {
        Some(kw) => (&args[..args.len() - 1], Some(kw)),
        None => (args, None),
    };
    if pos.len() != 1 {
        return Err(bad_at(parsed, &call.location(), "`rust \"expression\"` takes one string literal and optional flags (effect:, cx:, background:)"));
    }
    let Some(expr_s) = as_string(&pos[0]) else {
        return Err(bad_at(parsed, &pos[0].location(), "expected a plain string literal"));
    };
    pending.rust = Some(expr_s);
    pending.effect = false;
    pending.cx = false;
    pending.background = false;

    if let Some(kw) = kw_opt {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for el in kw.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else { return Err(bad_at(parsed, &kw.location(), "invalid keyword flag on `rust`")); };
            let Some(k) = as_symbol(&assoc.key()) else { return Err(bad_at(parsed, &kw.location(), "invalid keyword flag on `rust`")); };
            let val = if assoc.value().as_true_node().is_some() { true }
                else if assoc.value().as_false_node().is_some() { false }
                else { return Err(bad_at(parsed, &assoc.value().location(), format!("`{k}:` on `rust` must be true or false"))); };
            if !seen.insert(k.clone()) {
                return Err(bad_at(parsed, &assoc.key().location(), format!("duplicate keyword `{k}:` on `rust`")));
            }
            match k.as_str() {
                "effect" => pending.effect = val,
                "cx" => pending.cx = val,
                "background" => pending.background = val,
                _ => return Err(bad_at(parsed, &kw.location(), "`rust` takes only `effect: true`, `cx: true`, or `background: true`")),
            }
        }
        if pending.cx && !pending.effect {
            return Err(bad_at(parsed, &kw.location(), "`cx: true` requires `effect: true`"));
        }
    }
    Ok(())
}

fn parse_crate_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>]) -> Result<BindingCrate, CompileError> {
    let usage = "crate \"name\", \"version\", or crate \"name\", path: \"folder\" for a local crate";
    if args.len() != 2 { return Err(bad_at(parsed, &call.location(), usage)); }
    let Some(name) = as_string(&args[0]) else {
        return Err(bad_at(parsed, &args[0].location(), "expected a plain string literal"));
    };
    let valid_crate = !name.is_empty()
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid_crate {
        return Err(bad_at(parsed, &args[0].location(), format!("invalid crate name '{name}'")));
    }
    let Some(kw) = args[1].as_keyword_hash_node() else {
        let Some(ver) = as_string(&args[1]) else {
            return Err(bad_at(parsed, &args[1].location(), "expected a plain string literal"));
        };
        return Ok(BindingCrate { name, req: rust_string_literal(&ver) });
    };
    let elems: Vec<ruby_prism::Node<'_>> = kw.elements().iter().collect();
    let Some(assoc) = (elems.len() == 1).then(|| elems[0].as_assoc_node()).flatten() else {
        return Err(bad_at(parsed, &call.location(), usage));
    };
    if as_symbol(&assoc.key()).as_deref() != Some("path") {
        return Err(bad_at(parsed, &call.location(), usage));
    }
    let Some(rel) = as_string(&assoc.value()) else {
        return Err(bad_at(parsed, &assoc.value().location(), "expected a plain string literal"));
    };
    let base_dir = Path::new(&parsed.path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let joined = base_dir.join(&rel);
    let resolved: PathBuf = std::fs::canonicalize(&joined).unwrap_or(joined);
    let manifest = resolved.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(bad_at(parsed, &assoc.value().location(), format!("{usage}; there is no {}", manifest.display())));
    }
    Ok(BindingCrate { name, req: format!("{{ path = {} }}", rust_string_literal(&resolved.to_string_lossy())) })
}

fn parse_rust_file_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], spec: &BindingSpec) -> Result<BindingRustFile, CompileError> {
    let usage = "rust_file \"name.rs\", as: :module";
    if args.len() != 2 { return Err(bad_at(parsed, &call.location(), usage)); }
    let Some(kw) = args[1].as_keyword_hash_node() else { return Err(bad_at(parsed, &call.location(), usage)); };
    let elems: Vec<ruby_prism::Node<'_>> = kw.elements().iter().collect();
    let Some(assoc) = (elems.len() == 1).then(|| elems[0].as_assoc_node()).flatten() else {
        return Err(bad_at(parsed, &call.location(), usage));
    };
    if as_symbol(&assoc.key()).as_deref() != Some("as") { return Err(bad_at(parsed, &call.location(), usage)); }
    let Some(mod_name) = as_symbol(&assoc.value()) else { return Err(bad_at(parsed, &call.location(), usage)); };
    let Some(rel) = as_string(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), "expected a plain string literal")); };
    if !(rel.ends_with(".rs") && is_binding_ident(rel.strip_suffix(".rs").unwrap_or(""))) {
        return Err(bad_at(parsed, &args[0].location(), format!("{usage}; '{rel}' is not a plain file name")));
    }
    if !is_binding_ident(&mod_name) {
        return Err(bad_at(parsed, &assoc.value().location(), "a module name is snake_case, such as :helper_rt"));
    }
    if is_rust_kw(&mod_name) || matches!(mod_name.as_str(), "lib" | "main") {
        return Err(bad_at(parsed, &assoc.value().location(), format!("module name '{mod_name}' is reserved")));
    }
    if spec.rust_files.iter().any(|rf| rf.mod_name == mod_name) {
        return Err(bad_at(parsed, &assoc.value().location(), format!("module '{mod_name}' is named twice")));
    }
    let base_dir = Path::new(&parsed.path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let full = base_dir.join(&rel);
    if !full.is_file() {
        return Err(bad_at(parsed, &args[0].location(), format!("{usage}; there is no {}", full.display())));
    }
    if let (Ok(cb), Ok(cf)) = (std::fs::canonicalize(base_dir), std::fs::canonicalize(&full)) {
        if !cf.starts_with(&cb) {
            return Err(bad_at(parsed, &args[0].location(), format!("rust_file '{rel}' escapes bindings/ via symlink")));
        }
    }
    let source = std::fs::read_to_string(&full).map_err(|e| {
        bad_at(parsed, &args[0].location(), format!("cannot read rust_file '{}': {e}", full.display()))
    })?;
    Ok(BindingRustFile { mod_name, path: full.to_string_lossy().into_owned(), source })
}

fn parse_sig(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>) -> Result<(Vec<BindingParam>, Option<BindingTy>), CompileError> {
    let Some(stmts) = call.block().and_then(|b| b.as_block_node()).and_then(|b| b.body()).and_then(|b| b.as_statements_node()) else {
        return Err(bad_at(parsed, &call.location(), "sig needs a { params(...).returns(Type) } or { params(...).void } block"));
    };
    let list: Vec<ruby_prism::Node<'_>> = stmts.body().iter().collect();
    if list.len() != 1 {
        return Err(bad_at(parsed, &call.location(), "sig needs a single params(...).returns(Type) or void expression"));
    }
    let Some(ret_call) = list[0].as_call_node().filter(|c| matches!(c.name().as_slice(), b"returns" | b"void")) else {
        return Err(bad_at(parsed, &list[0].location(), "a sig is params(...).returns(Type) or params(...).void"));
    };
    let ret_ty = if ret_call.name().as_slice() == b"returns" {
        let ret_args: Vec<ruby_prism::Node<'_>> = ret_call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let Some(ret_node) = ret_args.first() else { return Err(bad_at(parsed, &ret_call.location(), "returns needs a type")); };
        Some(parse_sig_type(parsed, ret_node)?)
    } else {
        None
    };

    let mut params = Vec::new();
    if let Some(recv) = ret_call.receiver() {
        let Some(pcall) = recv.as_call_node().filter(|c| c.name().as_slice() == b"params" && c.receiver().is_none()) else {
            return Err(bad_at(parsed, &recv.location(), "expected params(...) before .returns or .void"));
        };
        let pargs: Vec<ruby_prism::Node<'_>> = pcall.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let Some(kw) = pargs.first().and_then(|a| a.as_keyword_hash_node()) else {
            return Err(bad_at(parsed, &recv.location(), "params needs name: Type pairs"));
        };
        for el in kw.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else { return Err(bad_at(parsed, &el.location(), "expected name: Type")); };
            let Some(pname) = as_symbol(&assoc.key()) else { return Err(bad_at(parsed, &el.location(), "expected name: Type")); };
            let pty = parse_sig_type(parsed, &assoc.value())?;
            if pty == BindingTy::StringList {
                return Err(bad_at(parsed, &assoc.value().location(), format!("argument '{pname}' cannot be T::Array[String]")));
            }
            params.push(BindingParam { name: pname, ty: pty });
        }
    }
    Ok((params, ret_ty))
}

fn parse_sig_type(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<BindingTy, CompileError> {
    let raw = node_slice(parsed.source, &node.location());
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    match compact.as_str() {
        "String" => Ok(BindingTy::String),
        "I64" => Ok(BindingTy::I64),
        "Float" => Ok(BindingTy::F64),
        "T::Boolean" => Ok(BindingTy::Bool),
        "T::Array[String]" => Ok(BindingTy::StringList),
        _ => {
            let hint = if compact == "Integer" { "; use I64 (the compiler must know the width)" }
                else if compact.starts_with("T.nilable") { "; there is no nil in GPUI bindings" }
                else { "" };
            Err(bad_at(parsed, &node.location(), format!("unsupported type '{raw}' (supported: String, Float, I64, T::Boolean, T::Array[String]){hint}")))
        }
    }
}

fn parse_binding_def(parsed: &ParsedFile<'_>, def_node: &ruby_prism::DefNode<'_>, spec: &mut BindingSpec, pending: &mut PendingFn) -> Result<(), CompileError> {
    if !def_node.receiver().is_some_and(|r| r.as_self_node().is_some()) {
        return Err(bad_at(parsed, &def_node.location(), "binding methods are written `def self.name(...)`"));
    }
    if pending.is_empty() { return Ok(()); }
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    if !is_binding_ident(&name) {
        return Err(bad_at(parsed, &def_node.location(), "a binding method's name is snake_case, without ? or ! (it names a Rust function)"));
    }
    let Some((params, returns)) = pending.sig.take() else {
        return Err(bad_at(parsed, &def_node.location(), format!("'{name}' has no sig; every binding method declares its types")));
    };
    let Some(rust) = pending.rust.take() else {
        return Err(bad_at(parsed, &def_node.location(), format!("'{name}' has no `rust \"...\"` line")));
    };
    let (effect, cx, background) = (pending.effect, pending.cx, pending.background);
    pending.effect = false;
    pending.cx = false;
    pending.background = false;

    let mut def_names = Vec::new();
    if let Some(ps) = def_node.parameters() {
        let extra = !ps.optionals().is_empty() || !ps.posts().is_empty() || !ps.keywords().is_empty()
            || ps.rest().is_some() || ps.keyword_rest().is_some() || ps.block().is_some();
        if extra { return Err(bad_at(parsed, &ps.location(), "binding methods take only plain required parameters")); }
        for req in ps.requireds().iter() {
            let Some(rp) = req.as_required_parameter_node() else {
                return Err(bad_at(parsed, &req.location(), "binding methods take only plain required parameters"));
            };
            def_names.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned());
        }
    }
    let sig_names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    let def_refs: Vec<&str> = def_names.iter().map(String::as_str).collect();
    if sig_names != def_refs {
        return Err(bad_at(parsed, &def_node.location(), format!("the sig names {sig_names:?} but '{name}' takes {def_refs:?}")));
    }
    if spec.fns.contains_key(&name) {
        return Err(bad_at(parsed, &def_node.location(), format!("'{name}' is defined twice")));
    }
    let answers = effect && !cx && matches!(returns, Some(t) if t != BindingTy::StringList);
    if background && !answers {
        return Err(bad_at(parsed, &def_node.location(), "`background: true` is for an effect that answers a scalar and does not read `cx`"));
    }
    if !effect {
        if returns.is_none() {
            return Err(bad_at(parsed, &def_node.location(), format!("'{name}' returns nothing, so it must be marked `effect: true`")));
        }
        if def_node.body().is_none() {
            return Err(bad_at(parsed, &def_node.location(), format!("'{name}' needs a Ruby body")));
        }
    }
    spec.fns.insert(name.clone(), BindingFn { name, params, returns, rust, effect, fallible: false, cx, background });
    Ok(())
}

fn parse_example(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>]) -> Result<BindingExample, CompileError> {
    let (pos, kw_opt) = match args.last().and_then(|n| n.as_keyword_hash_node()) {
        Some(kw) => (&args[..args.len() - 1], Some(kw)),
        None => (args, None),
    };
    let Some(method) = pos.first().and_then(as_symbol) else {
        return Err(bad_at(parsed, &call.location(), "an example starts with the method name as a symbol"));
    };
    let Some(kw) = kw_opt else { return Err(bad_at(parsed, &call.location(), "an example needs expect: value")); };
    let elems: Vec<ruby_prism::Node<'_>> = kw.elements().iter().collect();
    let Some(assoc) = (elems.len() == 1).then(|| elems[0].as_assoc_node()).flatten() else {
        return Err(bad_at(parsed, &call.location(), "an example needs expect: value"));
    };
    if as_symbol(&assoc.key()).as_deref() != Some("expect") {
        return Err(bad_at(parsed, &call.location(), "an example needs expect: value"));
    }
    let mut lit_args = Vec::with_capacity(pos.len().saturating_sub(1));
    for a in &pos[1..] { lit_args.push(parse_literal(parsed, a)?); }
    Ok(BindingExample { method, args: lit_args, expect: parse_literal(parsed, &assoc.value())? })
}

fn parse_literal(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>) -> Result<BindingLiteral, CompileError> {
    if let Some(s) = as_string(node) { return Ok(BindingLiteral::String(s)); }
    if node.as_true_node().is_some() { return Ok(BindingLiteral::Bool(true)); }
    if node.as_false_node().is_some() { return Ok(BindingLiteral::Bool(false)); }
    if let Some(int_node) = node.as_integer_node() {
        return Ok(BindingLiteral::I64(parse_i64_slice(parsed, &int_node.location())?));
    }
    if let Some(flt_node) = node.as_float_node() {
        return Ok(BindingLiteral::F64(node_slice(parsed.source, &flt_node.location()).replace('_', "")));
    }
    if let Some(call) = node.as_call_node() {
        if call.name().as_slice() == b"-@" && call.arguments().is_none() {
            if let Some(recv) = call.receiver() {
                if let Some(int_node) = recv.as_integer_node() {
                    return Ok(BindingLiteral::I64(parse_i64_slice(parsed, &int_node.location())?.wrapping_neg()));
                }
                if let Some(flt_node) = recv.as_float_node() {
                    let s = node_slice(parsed.source, &flt_node.location()).replace('_', "");
                    return Ok(BindingLiteral::F64(format!("-{s}")));
                }
            }
        }
    }
    Err(bad_at(parsed, &node.location(), "examples take string, number or boolean literals"))
}

fn parse_i64_slice(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>) -> Result<i64, CompileError> {
    let raw = node_slice(parsed.source, loc).replace('_', "");
    let res = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16)
    } else if let Some(bin) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
        i64::from_str_radix(bin, 2)
    } else {
        raw.parse::<i64>()
    };
    res.map_err(|_| bad_at(parsed, loc, format!("invalid integer literal '{raw}'")))
}

fn literal_fits(val: &BindingLiteral, ty: BindingTy) -> bool {
    matches!(
        (val, ty),
        (BindingLiteral::String(_), BindingTy::String)
            | (BindingLiteral::I64(_), BindingTy::I64)
            | (BindingLiteral::I64(_) | BindingLiteral::F64(_), BindingTy::F64)
            | (BindingLiteral::Bool(_), BindingTy::Bool)
    )
}

pub(crate) fn is_binding_ident(s: &str) -> bool {
    is_snake(s) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn node_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (s, e) = loc_byte_range(source, loc);
    source.get(s..e).unwrap_or("")
}

fn bad_root(parsed: &ParsedFile<'_>) -> CompileError {
    Diagnostic::bad(&parsed.path, parsed.source, 0, 0, "E-GPUI-BINDING", "a binding file defines exactly one module and nothing else", None, std::iter::empty::<&str>())
}

pub(crate) fn bad_at(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(parsed.source, loc);
    Diagnostic::bad(&parsed.path, parsed.source, s, e, "E-GPUI-BINDING", msg, None, std::iter::empty::<&str>())
}

fn bad_suggest_at<I, S>(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, msg: impl Into<String>, word: &str, candidates: I) -> CompileError
where I: IntoIterator<Item = S>, S: AsRef<str> {
    let (s, e) = loc_byte_range(parsed.source, loc);
    Diagnostic::bad(&parsed.path, parsed.source, s, e, "E-GPUI-BINDING", msg, Some(word), candidates)
}
