use crate::bindings::{
    is_binding_ident, BindingCrate, BindingExample, BindingLiteral, BindingOpaque, BindingRecord,
    BindingRecordField, BindingRustFile, BindingSpec, BindingState, BindingTy,
};
use crate::bindings_parse::{bad_at, node_slice, BindingParseConfig};
use crate::bindings_ty::parse_sig_type;
use crate::body::rust_string_literal;
use crate::diagnostic::CompileError;
use crate::prism_util::{as_string, as_symbol, ParsedFile};
use crate::types::is_rust_kw;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub(crate) fn single_kw_assoc<'a>(kw: &ruby_prism::KeywordHashNode<'a>, key: &str) -> Option<ruby_prism::AssocNode<'a>> {
    let elems: Vec<ruby_prism::Node<'a>> = kw.elements().iter().collect();
    let assoc = (elems.len() == 1).then(|| elems[0].as_assoc_node()).flatten()?;
    (as_symbol(&assoc.key()).as_deref() == Some(key)).then_some(assoc)
}

pub(crate) fn parse_crate_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], code: &str) -> Result<BindingCrate, CompileError> {
    let usage = "crate \"name\", \"version\" [, default_features: false, features: [...]], or crate \"name\", path: \"folder\"";
    if args.len() < 2 || args.len() > 3 {
        return Err(bad_at(parsed, &call.location(), code, usage));
    }
    let Some(name) = as_string(&args[0]) else {
        return Err(bad_at(parsed, &args[0].location(), code, "expected a plain string literal"));
    };
    let valid = !name.is_empty()
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(bad_at(parsed, &args[0].location(), code, format!("invalid crate name '{name}'")));
    }
    if let Some(kw) = args[1].as_keyword_hash_node() {
        if args.len() != 2 {
            return Err(bad_at(parsed, &call.location(), code, usage));
        }
        let Some(assoc) = single_kw_assoc(&kw, "path") else {
            return Err(bad_at(parsed, &call.location(), code, usage));
        };
        let Some(rel) = as_string(&assoc.value()) else {
            return Err(bad_at(parsed, &assoc.value().location(), code, "expected a plain string literal"));
        };
        let base_dir = Path::new(&parsed.path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let joined = base_dir.join(&rel);
        let resolved: PathBuf = std::fs::canonicalize(&joined).unwrap_or(joined);
        let manifest = resolved.join("Cargo.toml");
        if !manifest.is_file() {
            return Err(bad_at(parsed, &assoc.value().location(), code, format!("{usage}; there is no {}", manifest.display())));
        }
        return Ok(BindingCrate {
            name,
            req: format!("{{ path = {} }}", rust_string_literal(&resolved.to_string_lossy())),
            default_features: true,
            features: Vec::new(),
        });
    }
    let Some(ver) = as_string(&args[1]) else {
        return Err(bad_at(parsed, &args[1].location(), code, "expected a plain string literal"));
    };
    let mut default_features = true;
    let mut features = Vec::new();
    if let Some(kw_arg) = args.get(2) {
        let Some(kw) = kw_arg.as_keyword_hash_node() else {
            return Err(bad_at(parsed, &kw_arg.location(), code, usage));
        };
        let mut seen = BTreeSet::new();
        for el in kw.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else {
                return Err(bad_at(parsed, &el.location(), code, "invalid keyword on `crate`"));
            };
            let Some(k) = as_symbol(&assoc.key()) else {
                return Err(bad_at(parsed, &assoc.key().location(), code, "invalid keyword on `crate`"));
            };
            if !seen.insert(k.clone()) {
                return Err(bad_at(parsed, &assoc.key().location(), code, format!("duplicate keyword `{k}:` on `crate`")));
            }
            match k.as_str() {
                "default_features" => {
                    if assoc.value().as_true_node().is_some() {
                        default_features = true;
                    } else if assoc.value().as_false_node().is_some() {
                        default_features = false;
                    } else {
                        return Err(bad_at(parsed, &assoc.value().location(), code, "`default_features:` must be true or false"));
                    }
                }
                "features" => {
                    let Some(arr) = assoc.value().as_array_node() else {
                        return Err(bad_at(parsed, &assoc.value().location(), code, "`features:` must be an array of string literals"));
                    };
                    for item in arr.elements().iter() {
                        let Some(f) = as_string(&item) else {
                            return Err(bad_at(parsed, &item.location(), code, "`features:` elements must be string literals"));
                        };
                        let ok = !f.is_empty() && f.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b':'));
                        if !ok {
                            return Err(bad_at(parsed, &item.location(), code, format!("invalid crate feature name '{f}'")));
                        }
                        if !features.contains(&f) {
                            features.push(f);
                        }
                    }
                }
                _ => return Err(bad_at(parsed, &assoc.key().location(), code, format!("unsupported keyword `{k}:` on `crate` (allowed: default_features:, features:)"))),
            }
        }
    }
    Ok(BindingCrate { name, req: rust_string_literal(&ver), default_features, features })
}

pub(crate) fn parse_rust_file_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], spec: &BindingSpec, code: &str) -> Result<BindingRustFile, CompileError> {
    let usage = "rust_file \"name.rs\", as: :module";
    if args.len() != 2 { return Err(bad_at(parsed, &call.location(), code, usage)); }
    let Some(assoc) = args[1].as_keyword_hash_node().and_then(|kw| single_kw_assoc(&kw, "as")) else {
        return Err(bad_at(parsed, &call.location(), code, usage));
    };
    let Some(mod_name) = as_symbol(&assoc.value()) else { return Err(bad_at(parsed, &call.location(), code, usage)); };
    let Some(rel) = as_string(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), code, "expected a plain string literal")); };
    if !(rel.ends_with(".rs") && is_binding_ident(rel.strip_suffix(".rs").unwrap_or(""))) {
        return Err(bad_at(parsed, &args[0].location(), code, format!("{usage}; '{rel}' is not a plain file name")));
    }
    if !is_binding_ident(&mod_name) { return Err(bad_at(parsed, &assoc.value().location(), code, "a module name is snake_case, such as :helper_rt")); }
    if is_rust_kw(&mod_name) || matches!(mod_name.as_str(), "lib" | "main") {
        return Err(bad_at(parsed, &assoc.value().location(), code, format!("module name '{mod_name}' is reserved")));
    }
    if spec.rust_files.iter().any(|rf| rf.mod_name == mod_name) {
        return Err(bad_at(parsed, &assoc.value().location(), code, format!("module '{mod_name}' is named twice")));
    }
    let base_dir = Path::new(&parsed.path).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let full = base_dir.join(&rel);
    if !full.is_file() { return Err(bad_at(parsed, &args[0].location(), code, format!("{usage}; there is no {}", full.display()))); }
    if let (Ok(cb), Ok(cf)) = (std::fs::canonicalize(base_dir), std::fs::canonicalize(&full)) {
        if !cf.starts_with(&cb) { return Err(bad_at(parsed, &args[0].location(), code, format!("rust_file '{rel}' escapes bindings/ via symlink"))); }
    }
    let source = std::fs::read_to_string(&full).map_err(|e| bad_at(parsed, &args[0].location(), code, format!("cannot read rust_file '{}': {e}", full.display())))?;
    Ok(BindingRustFile { mod_name, path: full.to_string_lossy().into_owned(), source })
}

fn is_pascal_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    first.is_ascii_uppercase() && bytes.all(|b| b.is_ascii_alphanumeric())
}

pub(crate) fn parse_state_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], spec: &BindingSpec, cfg: &BindingParseConfig) -> Result<BindingState, CompileError> {
    if !cfg.allow_state {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, "`state` declarations are not supported in this domain"));
    }
    let usage = "state :name, type_rust: \"RustType\", init: \"expr\"";
    if args.len() != 2 { return Err(bad_at(parsed, &call.location(), cfg.err_code, usage)); }
    let Some(name) = as_symbol(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), cfg.err_code, usage)); };
    if !is_binding_ident(&name) || is_rust_kw(&name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("invalid state name '{name}'; expected non-keyword snake_case symbol")));
    }
    if spec.states.iter().any(|s| s.name == name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("duplicate state '{name}'")));
    }
    let Some(kw) = args[1].as_keyword_hash_node() else { return Err(bad_at(parsed, &args[1].location(), cfg.err_code, usage)); };
    let (mut rust_type, mut init) = (None, None);
    for el in kw.elements().iter() {
        let Some(assoc) = el.as_assoc_node() else { return Err(bad_at(parsed, &el.location(), cfg.err_code, usage)); };
        let Some(k) = as_symbol(&assoc.key()) else { return Err(bad_at(parsed, &el.location(), cfg.err_code, usage)); };
        let Some(v) = as_string(&assoc.value()).filter(|s| !s.trim().is_empty()) else {
            return Err(bad_at(parsed, &assoc.value().location(), cfg.err_code, format!("`{k}:` must be a non-empty string literal")));
        };
        match k.as_str() {
            "type_rust" => rust_type = Some(v),
            "init" => init = Some(v),
            _ => return Err(bad_at(parsed, &assoc.key().location(), cfg.err_code, usage)),
        }
    }
    let (Some(rust_type), Some(init)) = (rust_type, init) else {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, usage));
    };
    Ok(BindingState { name, rust_type, init })
}

pub(crate) fn parse_opaque_decl(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], spec: &BindingSpec, cfg: &BindingParseConfig) -> Result<BindingOpaque, CompileError> {
    if !cfg.allow_rich_types {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, "`opaque` declarations are not supported in this domain"));
    }
    let usage = "opaque :TypeName, type_rust: \"RustType\"";
    if args.len() != 2 { return Err(bad_at(parsed, &call.location(), cfg.err_code, usage)); }
    let Some(name) = as_symbol(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), cfg.err_code, usage)); };
    if !is_pascal_ident(&name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("opaque type name '{name}' must be PascalCase")));
    }
    if spec.opaques.iter().any(|o| o.name == name) || spec.records.iter().any(|r| r.name == name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("type '{name}' is declared twice")));
    }
    let Some(assoc) = args[1].as_keyword_hash_node().and_then(|kw| single_kw_assoc(&kw, "type_rust")) else {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, usage));
    };
    let Some(rust_type) = as_string(&assoc.value()).filter(|s| !s.trim().is_empty()) else {
        return Err(bad_at(parsed, &assoc.value().location(), cfg.err_code, "`type_rust:` must be a non-empty string literal"));
    };
    Ok(BindingOpaque { name, rust_type })
}

pub(crate) fn parse_record_decl(
    parsed: &ParsedFile<'_>,
    call: &ruby_prism::CallNode<'_>,
    args: &[ruby_prism::Node<'_>],
    spec: &BindingSpec,
    known_records: &BTreeSet<String>,
    known_opaques: &BTreeSet<String>,
    cfg: &BindingParseConfig,
) -> Result<BindingRecord, CompileError> {
    if !cfg.allow_rich_types {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, "`record` declarations are not supported in this domain"));
    }
    let usage = "record :RecordName do field :name, Type end";
    if args.len() != 1 { return Err(bad_at(parsed, &call.location(), cfg.err_code, usage)); }
    let Some(name) = as_symbol(&args[0]) else { return Err(bad_at(parsed, &args[0].location(), cfg.err_code, usage)); };
    if !is_pascal_ident(&name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("record name '{name}' must be PascalCase")));
    }
    if spec.records.iter().any(|r| r.name == name) || spec.opaques.iter().any(|o| o.name == name) {
        return Err(bad_at(parsed, &args[0].location(), cfg.err_code, format!("type '{name}' is declared twice")));
    }
    let Some(stmts) = call.block().and_then(|b| b.as_block_node()).and_then(|b| b.body()).and_then(|b| b.as_statements_node()) else {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, usage));
    };
    let mut fields = Vec::new();
    let mut seen_fields = BTreeSet::new();
    for stmt in stmts.body().iter() {
        let Some(fcall) = stmt.as_call_node().filter(|c| c.receiver().is_none() && c.name().as_slice() == b"field") else {
            return Err(bad_at(parsed, &stmt.location(), cfg.err_code, "only `field :name, Type` declarations are allowed inside `record`"));
        };
        let fargs: Vec<ruby_prism::Node<'_>> = fcall.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if fargs.len() != 2 { return Err(bad_at(parsed, &fcall.location(), cfg.err_code, "field expects `:name, Type`")); }
        let Some(fname) = as_symbol(&fargs[0]) else { return Err(bad_at(parsed, &fargs[0].location(), cfg.err_code, "field name must be a snake_case symbol")); };
        if !is_binding_ident(&fname) || is_rust_kw(&fname) {
            return Err(bad_at(parsed, &fargs[0].location(), cfg.err_code, format!("invalid field name '{fname}'")));
        }
        if !seen_fields.insert(fname.clone()) {
            return Err(bad_at(parsed, &fargs[0].location(), cfg.err_code, format!("duplicate field '{fname}' on record '{name}'")));
        }
        let fty = parse_sig_type(parsed, &fargs[1], cfg, known_records, known_opaques)?;
        if matches!(fty, BindingTy::Result(_)) {
            return Err(bad_at(parsed, &fargs[1].location(), cfg.err_code, "record fields cannot use T::Result[...]"));
        }
        fields.push(BindingRecordField { name: fname, ty: fty });
    }
    if fields.is_empty() {
        return Err(bad_at(parsed, &call.location(), cfg.err_code, format!("record '{name}' must define at least one field")));
    }
    Ok(BindingRecord { name, fields })
}

pub(crate) fn parse_example(parsed: &ParsedFile<'_>, call: &ruby_prism::CallNode<'_>, args: &[ruby_prism::Node<'_>], code: &str) -> Result<BindingExample, CompileError> {
    let (pos, kw_opt) = match args.last().and_then(|n| n.as_keyword_hash_node()) {
        Some(kw) => (&args[..args.len() - 1], Some(kw)),
        None => (args, None),
    };
    let Some(method) = pos.first().and_then(as_symbol) else {
        return Err(bad_at(parsed, &call.location(), code, "an example starts with the method name as a symbol"));
    };
    let Some(assoc) = kw_opt.and_then(|kw| single_kw_assoc(&kw, "expect")) else {
        return Err(bad_at(parsed, &call.location(), code, "an example needs expect: value"));
    };
    let mut lit_args = Vec::with_capacity(pos.len().saturating_sub(1));
    for a in &pos[1..] { lit_args.push(parse_literal(parsed, a, code)?); }
    Ok(BindingExample { method, args: lit_args, expect: parse_literal(parsed, &assoc.value(), code)? })
}

fn parse_literal(parsed: &ParsedFile<'_>, node: &ruby_prism::Node<'_>, code: &str) -> Result<BindingLiteral, CompileError> {
    if let Some(s) = as_string(node) { return Ok(BindingLiteral::String(s)); }
    if node.as_true_node().is_some() { return Ok(BindingLiteral::Bool(true)); }
    if node.as_false_node().is_some() { return Ok(BindingLiteral::Bool(false)); }
    if node.as_nil_node().is_some() { return Ok(BindingLiteral::Nil); }
    if let Some(int_node) = node.as_integer_node() { return Ok(BindingLiteral::I64(parse_i64_slice(parsed, &int_node.location(), code)?)); }
    if let Some(flt_node) = node.as_float_node() { return Ok(BindingLiteral::F64(node_slice(parsed.source, &flt_node.location()).replace('_', ""))); }
    if let Some(call) = node.as_call_node() {
        if call.name().as_slice() == b"-@" && call.arguments().is_none() {
            if let Some(recv) = call.receiver() {
                if let Some(int_node) = recv.as_integer_node() { return Ok(BindingLiteral::I64(parse_i64_slice(parsed, &int_node.location(), code)?.wrapping_neg())); }
                if let Some(flt_node) = recv.as_float_node() {
                    return Ok(BindingLiteral::F64(format!("-{}", node_slice(parsed.source, &flt_node.location()).replace('_', ""))));
                }
            }
        }
    }
    Err(bad_at(parsed, &node.location(), code, "examples take string, number, boolean, or nil literals"))
}

fn parse_i64_slice(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>, code: &str) -> Result<i64, CompileError> {
    let raw = node_slice(parsed.source, loc).replace('_', "");
    let res = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) { i64::from_str_radix(hex, 16) }
        else if let Some(bin) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) { i64::from_str_radix(bin, 2) }
        else { raw.parse::<i64>() };
    res.map_err(|_| bad_at(parsed, loc, code, format!("invalid integer literal '{raw}'")))
}
