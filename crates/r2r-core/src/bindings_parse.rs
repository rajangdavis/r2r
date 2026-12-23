use crate::bindings::{
    is_binding_ident, BindingFn, BindingParam, BindingSpec, BindingTy,
};
use crate::bindings_decls::{
    parse_crate_decl, parse_example, parse_opaque_decl, parse_record_decl, parse_rust_file_decl,
    parse_state_decl,
};
pub use crate::bindings_ty::literal_fits;
use crate::bindings_ty::parse_sig_type;
use crate::diagnostic::{CompileError, Diagnostic};
use crate::prism_util::{as_string, as_symbol, loc_byte_range, ParsedFile};
use std::collections::{BTreeMap, BTreeSet};

/// Domain-specific rules for parsing `bindings/<name>.{rbst,rb}` files.
#[derive(Debug, Clone, Copy)]
pub struct BindingParseConfig {
    pub err_code: &'static str,
    pub extend_allowed: &'static [&'static str],
    pub extend_err_msg: &'static str,
    pub module_name_example: &'static str,
    pub allow_rust_crate_alias: bool,
    pub allow_effects: bool,
    pub allow_const_writes: bool,
    pub nilable_hint: &'static str,
    pub allow_async: bool,
    pub allow_state: bool,
    pub allow_rich_types: bool,
}

#[derive(Default)]
struct PendingFn {
    sig: Option<(Vec<BindingParam<BindingTy>>, Option<BindingTy>, bool)>,
    rust: Option<String>,
    effect: bool,
    fallible: bool,
    is_async: bool,
    cx: bool,
    background: bool,
}

impl PendingFn {
    fn is_empty(&self) -> bool {
        self.sig.is_none() && self.rust.is_none()
    }
}

/// Parse a binding Ruby source file using Prism into a validated `BindingSpec`.
pub fn parse_binding_source(
    name: &str,
    path: &str,
    source: &str,
    cfg: &BindingParseConfig,
) -> Result<BindingSpec, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(bad_root(&parsed, cfg.err_code));
    };
    let top: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
    if top.len() != 1 {
        return Err(top
            .first()
            .map(|n| bad_at(&parsed, &n.location(), cfg.err_code, "a binding file defines exactly one module and nothing else"))
            .unwrap_or_else(|| bad_root(&parsed, cfg.err_code)));
    }
    let Some(mod_node) = top[0].as_module_node() else {
        return Err(bad_at(&parsed, &top[0].location(), cfg.err_code, "a binding file defines exactly one module and nothing else"));
    };
    let Some(const_read) = mod_node.constant_path().as_constant_read_node() else {
        return Err(bad_at(
            &parsed, &mod_node.constant_path().location(), cfg.err_code,
            format!("a binding's module is a plain name, such as {}", cfg.module_name_example),
        ));
    };
    let module_name = String::from_utf8_lossy(const_read.name().as_slice()).into_owned();
    let mut spec = BindingSpec {
        name: name.to_string(),
        module_name,
        path: Some(path.to_string()),
        crates: Vec::new(),
        rust_files: Vec::new(),
        states: Vec::new(),
        records: Vec::new(),
        opaques: Vec::new(),
        fns: BTreeMap::new(),
        examples: Vec::new(),
        connected: false,
        line: 1,
    };
    let mut known_records = BTreeSet::new();
    let mut known_opaques = BTreeSet::new();
    let mut pending = PendingFn::default();
    let mut example_locs: Vec<ruby_prism::Location<'_>> = Vec::new();

    if let Some(body) = mod_node.body().and_then(|b| b.as_statements_node()) {
        for stmt in body.body().iter() {
            if let Some(call) = stmt.as_call_node() {
                parse_binding_call(
                    &parsed, &call, &mut spec, &mut pending, &mut example_locs,
                    &mut known_records, &mut known_opaques, cfg,
                )?;
            } else if let Some(def_node) = stmt.as_def_node() {
                parse_binding_def(&parsed, &def_node, &mut spec, &mut pending, cfg)?;
            } else if cfg.allow_const_writes && stmt.as_constant_write_node().is_some() && pending.is_empty() {
                continue;
            } else {
                return Err(bad_at(
                    &parsed, &stmt.location(), cfg.err_code,
                    "unsupported statement in a binding (allowed: extend, crate, rust_file, state, record, opaque, sig, rust, example, def self.name)",
                ));
            }
        }
    }
    if !pending.is_empty() {
        return Err(bad_at(&parsed, &mod_node.location(), cfg.err_code, "a `sig` or `rust` line is not followed by a `def self.name`"));
    }
    if spec.fns.is_empty() {
        return Err(bad_at(&parsed, &mod_node.location(), cfg.err_code, "a binding defines at least one method"));
    }
    validate_examples(&parsed, &spec, &example_locs, cfg)?;
    Ok(spec)
}

fn validate_examples(parsed: &ParsedFile<'_>, spec: &BindingSpec, example_locs: &[ruby_prism::Location<'_>], cfg: &BindingParseConfig) -> Result<(), CompileError> {
    for (ex, loc) in spec.examples.iter().zip(example_locs.iter()) {
        let Some(bfn) = spec.fns.get(&ex.method) else {
            return Err(bad_suggest_at(
                parsed, loc, cfg.err_code, format!("example for unknown method '{}'", ex.method),
                &ex.method, spec.fns.keys().map(String::as_str),
            ));
        };
        if bfn.effect {
            return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{} is an effect, not a pure function; test it with a `law`", spec.module_name, bfn.name)));
        }
        if bfn.is_async {
            return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{} is async and cannot use a synchronous `example`", spec.module_name, bfn.name)));
        }
        if ex.args.len() != bfn.params.len() {
            return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{} takes {} argument(s); this example gives {}", spec.module_name, bfn.name, bfn.params.len(), ex.args.len())));
        }
        for (val, param) in ex.args.iter().zip(bfn.params.iter()) {
            if !literal_fits(val, &param.ty) {
                return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{}: argument '{}' is {}, but this example gives an incompatible literal", spec.module_name, bfn.name, param.name, param.ty)));
            }
        }
        let Some(ref ret_ty) = bfn.returns else {
            return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{} returns void", spec.module_name, bfn.name)));
        };
        if !literal_fits(&ex.expect, ret_ty) {
            return Err(bad_at(parsed, loc, cfg.err_code, format!("{}.{} returns {ret_ty}, but this example expects an incompatible literal", spec.module_name, bfn.name)));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_binding_call<'a>(
    parsed: &ParsedFile<'a>,
    call: &ruby_prism::CallNode<'a>,
    spec: &mut BindingSpec,
    pending: &mut PendingFn,
    example_locs: &mut Vec<ruby_prism::Location<'a>>,
    known_records: &mut BTreeSet<String>,
    known_opaques: &mut BTreeSet<String>,
    cfg: &BindingParseConfig,
) -> Result<(), CompileError> {
    let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
    if call.receiver().is_some() {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, format!("'{cname}' takes no receiver here")));
    }
    let args: Vec<ruby_prism::Node<'a>> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
    match cname.as_str() {
        "extend" => {
            if args.len() != 1 || !cfg.extend_allowed.contains(&node_slice(parsed.source, &args[0].location())) {
                return Err(bad_at(parsed, &call.location(), cfg.err_code, cfg.extend_err_msg));
            }
        }
        "crate" => spec.crates.push(parse_crate_decl(parsed, call, &args, cfg.err_code)?),
        "rust_crate" if cfg.allow_rust_crate_alias => spec.crates.push(parse_crate_decl(parsed, call, &args, cfg.err_code)?),
        "rust_file" => spec.rust_files.push(parse_rust_file_decl(parsed, call, &args, spec, cfg.err_code)?),
        "state" => spec.states.push(parse_state_decl(parsed, call, &args, spec, cfg)?),
        "opaque" => {
            let op = parse_opaque_decl(parsed, call, &args, spec, cfg)?;
            known_opaques.insert(op.name.clone());
            spec.opaques.push(op);
        }
        "record" => {
            let rec = parse_record_decl(parsed, call, &args, spec, known_records, known_opaques, cfg)?;
            known_records.insert(rec.name.clone());
            spec.records.push(rec);
        }
        "sig" => pending.sig = Some(parse_sig(parsed, call, known_records, known_opaques, cfg)?),
        "rust" => parse_rust_decl(parsed, call, &args, pending, cfg)?,
        "example" => {
            spec.examples.push(parse_example(parsed, call, &args, cfg.err_code)?);
            example_locs.push(call.location());
        }
        other => {
            return Err(bad_suggest_at(
                parsed, &call.location(), cfg.err_code, format!("unsupported call '{other}' in a binding"),
                other, ["extend", "crate", "rust_file", "state", "record", "opaque", "sig", "rust", "example"],
            ));
        }
    }
    Ok(())
}

fn parse_rust_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], pending: &mut PendingFn, cfg: &BindingParseConfig) -> Result<(), CompileError> {
    let allow_kw = cfg.allow_effects || cfg.allow_async || cfg.allow_rich_types;
    if !allow_kw {
        if args.len() != 1 { return Err(bad_at(parsed, &call.location(), cfg.err_code, "rust \"expression\" takes one string literal")); }
        let Some(expr_s) = as_string(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), cfg.err_code, "expected a plain string literal")); };
        pending.rust = Some(expr_s);
        pending.effect = false;
        pending.fallible = false;
        pending.is_async = false;
        pending.cx = false;
        pending.background = false;
        return Ok(());
    }
    let (pos, kw_opt) = match args.last().and_then(|n| n.as_keyword_hash_node()) {
        Some(kw) => (&args[..args.len() - 1], Some(kw)),
        None => (args, None),
    };
    if pos.len() != 1 {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, "`rust \"expression\"` takes one string literal and optional keyword flags"));
    }
    let Some(expr_s) = as_string(&pos[0]) else { return Err(bad_at(parsed, &pos[0].location(), cfg.err_code, "expected a plain string literal")); };
    pending.rust = Some(expr_s);
    pending.effect = false;
    pending.fallible = false;
    pending.is_async = false;
    pending.cx = false;
    pending.background = false;
    if let Some(kw) = kw_opt {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for el in kw.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else { return Err(bad_at(parsed, &kw.location(), cfg.err_code, "invalid keyword flag on `rust`")); };
            let Some(k) = as_symbol(&assoc.key()) else { return Err(bad_at(parsed, &kw.location(), cfg.err_code, "invalid keyword flag on `rust`")); };
            let val = if assoc.value().as_true_node().is_some() { true }
                else if assoc.value().as_false_node().is_some() { false }
                else { return Err(bad_at(parsed, &assoc.value().location(), cfg.err_code, format!("`{k}:` on `rust` must be true or false"))); };
            if !seen.insert(k.clone()) { return Err(bad_at(parsed, &assoc.key().location(), cfg.err_code, format!("duplicate keyword `{k}:` on `rust`"))); }
            match k.as_str() {
                "effect" if cfg.allow_effects => pending.effect = val,
                "cx" if cfg.allow_effects => pending.cx = val,
                "background" if cfg.allow_effects => pending.background = val,
                "fallible" if cfg.allow_rich_types => pending.fallible = val,
                "async" if cfg.allow_async => pending.is_async = val,
                "async" => return Err(bad_at(parsed, &assoc.key().location(), cfg.err_code, "`async: true` is not supported in this domain")),
                _ => return Err(bad_at(parsed, &assoc.key().location(), cfg.err_code, format!("unsupported keyword `{k}:` on `rust`"))),
            }
        }
        if pending.cx && !pending.effect { return Err(bad_at(parsed, &kw.location(), cfg.err_code, "`cx: true` requires `effect: true`")); }
    }
    Ok(())
}

fn parse_sig(
    parsed: &ParsedFile<'_>,
    call: &ruby_prism::CallNode<'_>,
    known_records: &BTreeSet<String>,
    known_opaques: &BTreeSet<String>,
    cfg: &BindingParseConfig,
) -> Result<(Vec<BindingParam<BindingTy>>, Option<BindingTy>, bool), CompileError> {
    let allow_void = cfg.allow_effects || cfg.allow_rich_types;
    let Some(stmts) = call.block().and_then(|b| b.as_block_node()).and_then(|b| b.body()).and_then(|b| b.as_statements_node()) else {
        let msg = if allow_void { "sig needs a { params(...).returns(Type) } or { params(...).void } block" } else { "sig needs a { params(...).returns(Type) } block" };
        return Err(bad_at(parsed, &call.location(), cfg.err_code, msg));
    };
    let list: Vec<ruby_prism::Node<'_>> = stmts.body().iter().collect();
    if list.len() != 1 {
        let msg = if allow_void { "sig needs a single params(...).returns(Type) or void expression" } else { "sig needs a { params(...).returns(Type) } block" };
        return Err(bad_at(parsed, &call.location(), cfg.err_code, msg));
    }
    let Some(ret_call) = list[0].as_call_node().filter(|c| c.name().as_slice() == b"returns" || (allow_void && c.name().as_slice() == b"void")) else {
        let msg = if allow_void { "a sig is params(...).returns(Type) or params(...).void" } else { "a sig is params(...).returns(Type) or returns(Type)" };
        return Err(bad_at(parsed, &list[0].location(), cfg.err_code, msg));
    };
    let (ret_ty, sig_fallible) = if ret_call.name().as_slice() == b"returns" {
        let ret_args: Vec<ruby_prism::Node<'_>> = ret_call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let Some(ret_node) = ret_args.first() else { return Err(bad_at(parsed, &ret_call.location(), cfg.err_code, "returns needs a type")); };
        match parse_sig_type(parsed, ret_node, cfg, known_records, known_opaques)? {
            BindingTy::Result(inner) => (Some(*inner), true),
            other => (Some(other), false),
        }
    } else {
        (None, false)
    };
    let mut params = Vec::new();
    if let Some(recv) = ret_call.receiver() {
        let Some(pcall) = recv.as_call_node().filter(|c| c.name().as_slice() == b"params" && c.receiver().is_none()) else {
            let msg = if allow_void { "expected params(...) before .returns or .void" } else { "expected params(...) before .returns" };
            return Err(bad_at(parsed, &recv.location(), cfg.err_code, msg));
        };
        let pargs: Vec<ruby_prism::Node<'_>> = pcall.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        let Some(kw) = pargs.first().and_then(|a| a.as_keyword_hash_node()) else {
            return Err(bad_at(parsed, &recv.location(), cfg.err_code, "params needs name: Type pairs"));
        };
        for el in kw.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else { return Err(bad_at(parsed, &el.location(), cfg.err_code, "expected name: Type")); };
            let Some(pname) = as_symbol(&assoc.key()) else { return Err(bad_at(parsed, &el.location(), cfg.err_code, "expected name: Type")); };
            let pty = parse_sig_type(parsed, &assoc.value(), cfg, known_records, known_opaques)?;
            if !cfg.allow_rich_types && pty == BindingTy::StringList {
                return Err(bad_at(parsed, &assoc.value().location(), cfg.err_code, format!("argument '{pname}' cannot be T::Array[String]")));
            }
            if matches!(pty, BindingTy::Result(_)) {
                return Err(bad_at(parsed, &assoc.value().location(), cfg.err_code, format!("argument '{pname}' cannot be T::Result[...]")));
            }
            params.push(BindingParam { name: pname, ty: pty });
        }
    }
    Ok((params, ret_ty, sig_fallible))
}

fn parse_binding_def(parsed: &ParsedFile<'_>, def_node: &ruby_prism::DefNode<'_>, spec: &mut BindingSpec, pending: &mut PendingFn, cfg: &BindingParseConfig) -> Result<(), CompileError> {
    if !def_node.receiver().is_some_and(|r| r.as_self_node().is_some()) {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, "binding methods are written `def self.name(...)`"));
    }
    if pending.is_empty() { return Ok(()); }
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    if !is_binding_ident(&name) {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, "a binding method's name is snake_case, without ? or ! (it names a Rust function)"));
    }
    let Some((params, returns, sig_fallible)) = pending.sig.take() else {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("'{name}' has no sig; every binding method declares its types")));
    };
    let Some(rust) = pending.rust.take() else {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("'{name}' has no `rust \"...\"` line")));
    };
    let (effect, fallible, is_async, cx, background) = (pending.effect, pending.fallible || sig_fallible, pending.is_async, pending.cx, pending.background);
    pending.effect = false;
    pending.fallible = false;
    pending.is_async = false;
    pending.cx = false;
    pending.background = false;

    let mut def_names = Vec::new();
    if let Some(ps) = def_node.parameters() {
        let extra = !ps.optionals().is_empty() || !ps.posts().is_empty() || !ps.keywords().is_empty()
            || ps.rest().is_some() || ps.keyword_rest().is_some() || ps.block().is_some();
        if extra { return Err(bad_at(parsed, &ps.location(), cfg.err_code, "binding methods take only plain required parameters")); }
        for req in ps.requireds().iter() {
            let Some(rp) = req.as_required_parameter_node() else {
                return Err(bad_at(parsed, &req.location(), cfg.err_code, "binding methods take only plain required parameters"));
            };
            def_names.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned());
        }
    }
    let sig_names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    let def_refs: Vec<&str> = def_names.iter().map(String::as_str).collect();
    if sig_names != def_refs {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("the sig names {sig_names:?} but '{name}' takes {def_refs:?}")));
    }
    if spec.fns.contains_key(&name) { return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("'{name}' is defined twice"))); }
    let answers = effect && !cx && matches!(returns.as_ref(), Some(t) if *t != BindingTy::StringList);
    if background && !answers {
        return Err(bad_at(parsed, &def_node.location(), cfg.err_code, "`background: true` is for an effect that answers a scalar and does not read `cx`"));
    }
    if !effect && !cfg.allow_rich_types {
        if returns.is_none() { return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("'{name}' returns nothing, so it must be marked `effect: true`"))); }
        if def_node.body().is_none() { return Err(bad_at(parsed, &def_node.location(), cfg.err_code, format!("'{name}' needs a Ruby body"))); }
    }
    spec.fns.insert(name.clone(), BindingFn { name, params, returns, rust, effect, fallible, is_async, cx, background });
    Ok(())
}

pub(crate) fn node_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (s, e) = loc_byte_range(source, loc);
    source.get(s..e).unwrap_or("")
}

fn bad_root(parsed: &ParsedFile<'_>, code: &str) -> CompileError {
    Diagnostic::bad(&parsed.path, parsed.source, 0, 0, code, "a binding file defines exactly one module and nothing else", None, std::iter::empty::<&str>())
}

/// Construct a binding diagnostic at a Prism AST location.
pub fn bad_at(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(parsed.source, loc);
    Diagnostic::bad(&parsed.path, parsed.source, s, e, code, msg, None, std::iter::empty::<&str>())
}

/// Construct a binding diagnostic with fuzzy did-you-mean suggestions at a Prism AST location.
pub fn bad_suggest_at<I, S>(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>, word: &str, candidates: I) -> CompileError
where I: IntoIterator<Item = S>, S: AsRef<str> {
    let (s, e) = loc_byte_range(parsed.source, loc);
    Diagnostic::bad(&parsed.path, parsed.source, s, e, code, msg, Some(word), candidates)
}
