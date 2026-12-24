//! Sorbet/RBS signature parsing plus module and struct-method readers.
use super::{err_loc, resolve_field_type, split_top_comma};
use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::prism_util::{as_bool, as_symbol_or_string, loc_byte_range, DslCall};
use crate::type_defs::{ParsedMethodDef, ParsedMethodSig, ParsedModuleDef, StructSpec};
use crate::types::{is_camel, is_rust_kw, is_snake, Type};
use std::collections::BTreeSet;

fn node_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (s, e) = loc_byte_range(source, loc);
    &source[s..e]
}
pub fn parse_sorbet_type<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, node: &ruby_prism::Node<'_>, resolve: &F) -> Result<Type, CompileError> {
    let raw = node_slice(source, &node.location());
    sorbet_type_str(path, source, raw.trim(), &node.location(), resolve)
}
fn sorbet_scalar(s: &str) -> Option<Type> {
    Some(match s {
        "String" => Type::string(),
        "I64" | "Integer" => Type::i64(),
        "I32" => Type::i32(),
        "F64" | "Float" => Type::f64(),
        "FsStat" => Type::Opaque("R2rFsStat".to_string()),
        "FsEntry" => Type::Opaque("R2rFsEntry".to_string()),
        "T::Boolean" | "Bool" => Type::bool(),
        "Regexp" => Type::Opaque("R2rRegex".to_string()),
        "Bytes" => Type::Opaque("Vec<u8>".to_string()),
        "StringMatcher" => Type::Opaque("R2rStringMatcher".to_string()),
        _ => return None,
    })
}
fn strip_wrap<'a>(s: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    s.strip_prefix(prefix).and_then(|r| r.strip_suffix(suffix))
}
fn sorbet_type_str<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, raw: &str, loc: &ruby_prism::Location<'_>, resolve: &F) -> Result<Type, CompileError> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(ty) = sorbet_scalar(&compact) { return Ok(ty); }
    if let Some(inner) = strip_wrap(&compact, "T.nilable(", ")") {
        let t = sorbet_type_str(path, source, inner, loc, resolve)?;
        return Ok(if matches!(t, Type::Opt(_)) { t } else { Type::opt(t) });
    }
    for pre in ["T::Array[", "Array["] {
        if let Some(inner) = strip_wrap(&compact, pre, "]") { return Ok(Type::list(sorbet_type_str(path, source, inner, loc, resolve)?)); }
    }
    for pre in ["T::Set[", "Set["] {
        if let Some(inner) = strip_wrap(&compact, pre, "]") { return Ok(Type::set(sorbet_type_str(path, source, inner, loc, resolve)?)); }
    }
    for pre in ["T::Hash[", "Hash["] {
        if let Some(inner) = strip_wrap(&compact, pre, "]") {
            let Some((k, v)) = split_top_comma(inner) else { return Err(err_loc(path, source, loc, "E-TYPEDEF", "Hash type expects two element types")) };
            if !matches!(k, "String" | "string") { return Err(err_loc(path, source, loc, "E-TYPEDEF", "Hash keys must be String")) }
            return Ok(Type::map(sorbet_type_str(path, source, v, loc, resolve)?));
        }
    }
    if let Some(ty) = resolve(&compact) { return Ok(ty); }
    if is_camel(&compact) && !is_rust_kw(&compact) { return Ok(Type::Struct(compact)); }
    Err(err_loc(path, source, loc, "E-TYPEDEF", format!("unsupported Sorbet type '{raw}'")))
}
fn call_args<'a>(call: &ruby_prism::CallNode<'a>) -> Vec<ruby_prism::Node<'a>> {
    call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default()
}
pub fn parse_sorbet_sig_call<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, call: &ruby_prism::CallNode<'_>, resolve: &F) -> Result<ParsedMethodSig, CompileError> {
    let sig_err = |loc: &ruby_prism::Location<'_>, msg: &str| err_loc(path, source, loc, "E-METHOD-SIG", msg);
    if call.receiver().is_some() || call.name().as_slice() != b"sig" { return Err(sig_err(&call.location(), "expected a sig block")); }
    let block = call.block().and_then(|b| b.as_block_node()).ok_or_else(|| sig_err(&call.location(), "sig needs a { params(...).returns(Type) } or .void block"))?;
    let body = block.body().and_then(|b| b.as_statements_node()).ok_or_else(|| sig_err(&block.location(), "sig needs a single params(...).returns(Type) or .void expression"))?;
    let stmts: Vec<ruby_prism::Node<'_>> = body.body().iter().collect();
    if stmts.len() != 1 { return Err(sig_err(&block.location(), "sig needs a single params(...).returns(Type) or .void expression")); }
    let ret_call = stmts[0].as_call_node().ok_or_else(|| sig_err(&stmts[0].location(), "sig body must be params(...).returns(Type) or .void"))?;
    let rname = ret_call.name().as_slice();
    if rname != b"returns" && rname != b"void" { return Err(sig_err(&ret_call.location(), "sig body must be params(...).returns(Type) or .void")); }
    let returns = if rname == b"returns" {
        let args = call_args(&ret_call);
        let Some(node) = args.first() else { return Err(sig_err(&ret_call.location(), "returns needs a type")) };
        Some(parse_sorbet_type(path, source, node, resolve)?)
    } else { None };
    let mut params = Vec::new();
    if let Some(recv) = ret_call.receiver() {
        let pcall = recv.as_call_node().filter(|c| c.name().as_slice() == b"params" && c.receiver().is_none())
            .ok_or_else(|| sig_err(&recv.location(), "expected params(...) before .returns or .void"))?;
        let pargs = call_args(&pcall);
        if pargs.len() != 1 { return Err(sig_err(&pcall.location(), "params needs name: Type pairs")); }
        let kw = pargs[0].as_keyword_hash_node().ok_or_else(|| sig_err(&pcall.location(), "params needs name: Type pairs"))?;
        for el in kw.elements().iter() {
            let assoc = el.as_assoc_node().ok_or_else(|| sig_err(&el.location(), "params needs name: Type pairs"))?;
            let pname = as_symbol_or_string(&assoc.key()).ok_or_else(|| sig_err(&el.location(), "params needs name: Type pairs"))?;
            params.push((Some(pname), parse_sorbet_type(path, source, &assoc.value(), resolve)?));
        }
    }
    Ok(ParsedMethodSig { params, returns })
}
pub fn parse_rbs_inline_sig<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, line: usize, text: &str, resolve: &F) -> Result<ParsedMethodSig, CompileError> {
    let body = text.trim();
    let Some((lhs, rhs)) = split_top_arrow(body) else {
        return Err(rbs_err(path, source, line, format!("RBS-inline signature '{body}' must contain '-> ReturnType'")));
    };
    let params = parse_rbs_params(path, source, line, lhs.trim(), resolve)?;
    let ret = rhs.trim();
    if ret.is_empty() { return Err(rbs_err(path, source, line, "RBS-inline signature is missing a return type")); }
    let returns = if ret == "void" { None } else { Some(parse_rbs_type(path, source, line, ret, resolve)?) };
    Ok(ParsedMethodSig { params, returns })
}
fn rbs_err(path: &str, source: &str, line: usize, msg: impl Into<String>) -> CompileError {
    let start: usize = source.split_inclusive('\n').take(line.saturating_sub(1)).map(str::len).sum();
    Diagnostic::bad(path, source, start, start, "E-METHOD-SIG", msg, None, std::iter::empty::<&str>())
}
fn split_top_arrow(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'-' if depth == 0 && b.get(i + 1) == Some(&b'>') => return Some((&s[..i], &s[i + 2..])),
            _ => {}
        }
        i += 1;
    }
    None
}
fn split_top_level(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c { '(' | '[' | '{' => depth += 1, ')' | ']' | '}' => depth -= 1, _ => {} }
        if c == sep && depth == 0 { out.push(&s[start..i]); start = i + c.len_utf8(); }
    }
    out.push(&s[start..]);
    out
}
fn split_top_colon(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b':' if depth == 0 => {
                let prev = i > 0 && b[i - 1] == b':';
                if !prev && b.get(i + 1) != Some(&b':') { return Some((&s[..i], &s[i + 1..])); }
            }
            _ => {}
        }
        i += 1;
    }
    None
}
fn parse_rbs_params<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, line: usize, lhs: &str, resolve: &F) -> Result<Vec<(Option<String>, Type)>, CompileError> {
    let inner = if lhs.starts_with('(') && lhs.ends_with(')') { &lhs[1..lhs.len() - 1] } else { lhs };
    if inner.trim().is_empty() { return Ok(Vec::new()); }
    let mut out = Vec::new();
    for part in split_top_level(inner, ',') {
        let part = part.trim();
        if part.is_empty() { continue; }
        if let Some((name, ty)) = split_top_colon(part) {
            let name = name.trim();
            if !is_snake(name) || is_rust_kw(name) {
                return Err(rbs_err(path, source, line, format!("RBS-inline parameter name '{name}' must be snake_case")));
            }
            out.push((Some(name.to_string()), parse_rbs_type(path, source, line, ty, resolve)?));
        } else {
            out.push((None, parse_rbs_type(path, source, line, part, resolve)?));
        }
    }
    Ok(out)
}
fn parse_rbs_type<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, line: usize, raw: &str, resolve: &F) -> Result<Type, CompileError> {
    let s = raw.trim();
    if s.is_empty() { return Err(rbs_err(path, source, line, "RBS-inline type is empty")); }
    if let Some(inner) = s.strip_suffix('?') {
        let t = parse_rbs_type(path, source, line, inner, resolve)?;
        return Ok(if matches!(t, Type::Opt(_)) { t } else { Type::opt(t) });
    }
    let scalar = match s {
        "String" | "string" => Some(Type::string()),
        "I64" | "Integer" | "i64" => Some(Type::i64()),
        "I32" | "i32" => Some(Type::i32()),
        "F64" | "Float" | "f64" => Some(Type::f64()),
        "bool" | "Bool" | "T::Boolean" => Some(Type::bool()),
        "Regexp" | "regexp" => Some(Type::Opaque("R2rRegex".to_string())),
        "Bytes" | "bytes" => Some(Type::Opaque("Vec<u8>".to_string())),
        "StringMatcher" | "string_matcher" => Some(Type::Opaque("R2rStringMatcher".to_string())),
        "nil" => Some(Type::Nil),
        "FsStat" | "fs_stat" => Some(Type::Opaque("R2rFsStat".to_string())),
        "FsEntry" | "fs_entry" => Some(Type::Opaque("R2rFsEntry".to_string())),
        "()" | "unit" => Some(Type::Unit),
        _ => None,
    };
    if let Some(t) = scalar { return Ok(t); }
    for pre in ["T::Array[", "Array["] {
        if let Some(inner) = strip_wrap(s, pre, "]") { return Ok(Type::list(parse_rbs_type(path, source, line, inner, resolve)?)); }
    }
    for pre in ["T::Set[", "Set["] {
        if let Some(inner) = strip_wrap(s, pre, "]") { return Ok(Type::set(parse_rbs_type(path, source, line, inner, resolve)?)); }
    }
    if let Some(inner) = strip_wrap(s, "[", "]") { return Ok(Type::list(parse_rbs_type(path, source, line, inner, resolve)?)); }
    for pre in ["T::Hash[", "Hash["] {
        if let Some(inner) = strip_wrap(s, pre, "]") {
            let Some((k, v)) = split_top_comma(inner) else { return Err(rbs_err(path, source, line, "Hash type expects two element types")) };
            if !matches!(k, "String" | "string") { return Err(rbs_err(path, source, line, "Hash keys must be String")) }
            return Ok(Type::map(parse_rbs_type(path, source, line, v, resolve)?));
        }
    }
    if let Some(t) = resolve(s) { return Ok(t); }
    if is_camel(s) && !is_rust_kw(s) { return Ok(Type::Struct(s.to_string())); }
    Err(rbs_err(path, source, line, format!("unsupported RBS-inline type '{raw}'")))
}
pub fn extract_leading_doc_and_rbs<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, def_start_byte: usize, resolve: &F) -> Result<(Vec<String>, Option<ParsedMethodSig>), CompileError> {
    let mut doc_rev: Vec<String> = Vec::new();
    let mut rbs: Option<ParsedMethodSig> = None;
    let def_line = source[..def_start_byte.min(source.len())].matches('\n').count();
    let lines: Vec<&str> = source.split('\n').collect();
    let mut idx = def_line;
    let mut can_skip_sig = true;
    while idx > 0 {
        idx -= 1;
        let t = lines.get(idx).copied().unwrap_or("").trim();
        if can_skip_sig && t.starts_with("sig") && (t.contains('{') || t.ends_with(" do")) { can_skip_sig = false; continue; }
        can_skip_sig = false;
        if t.is_empty() { break; }
        let Some(comment) = t.strip_prefix('#') else { break };
        if let Some(rbs_text) = comment.strip_prefix(':') {
            if rbs.is_some() {
                return Err(rbs_err(path, source, idx + 1, "multiple #: RBS-inline signatures above one def"));
            }
            rbs = Some(parse_rbs_inline_sig(path, source, idx + 1, rbs_text.trim(), resolve)?);
            continue;
        }
        doc_rev.push(comment.strip_prefix(' ').unwrap_or(comment).trim_end().to_string());
    }
    doc_rev.reverse();
    Ok((doc_rev, rbs))
}
fn method_name_ok(name: &str) -> bool {
    let base = name.strip_suffix('?').or_else(|| name.strip_suffix('!')).unwrap_or(name);
    is_snake(base) && !is_rust_kw(base)
}
#[allow(clippy::too_many_arguments)]
fn parse_def_node(path: &str, source: &str, unit_idx: usize, def_node: &ruby_prism::DefNode<'_>, doc: Vec<String>, sig: Option<ParsedMethodSig>, allow_self_receiver: bool, seen: &mut BTreeSet<String>, context: &str) -> Result<ParsedMethodDef, CompileError> {
    let (def_start, def_end) = loc_byte_range(source, &def_node.location());
    let line = source[..def_start].matches('\n').count() + 1;
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    if !method_name_ok(&name) {
        return Err(err_loc(path, source, &def_node.location(), "E-METHOD", format!("method '{name}' must be snake_case with an optional trailing ? or ! and not a Rust keyword")));
    }
    let is_self_def = def_node.receiver().is_some();
    if is_self_def && !allow_self_receiver {
        return Err(err_loc(path, source, &def_node.location(), "E-METHOD", format!("struct methods are written 'def {name}', not 'def self.{name}'")));
    }
    if let Some(recv) = def_node.receiver() {
        if recv.as_self_node().is_none() { return Err(err_loc(path, source, &recv.location(), "E-METHOD", "module methods are written 'def self.name'")); }
    }
    let mut params = Vec::new();
    if let Some(ps) = def_node.parameters() {
        let unsupported = !ps.optionals().is_empty() || !ps.posts().is_empty() || !ps.keywords().is_empty()
            || ps.rest().is_some() || ps.keyword_rest().is_some() || ps.block().is_some();
        if unsupported { return Err(err_loc(path, source, &ps.location(), "E-METHOD", format!("'{name}' takes only plain required parameters"))); }
        for req in ps.requireds().iter() {
            let Some(rp) = req.as_required_parameter_node() else {
                return Err(err_loc(path, source, &req.location(), "E-METHOD", "only plain required parameters are supported"));
            };
            params.push(String::from_utf8_lossy(rp.name().as_slice()).into_owned());
        }
    }
    if let Some(ref sig) = sig { validate_sig_shape(path, source, &def_node.location(), &name, sig, &params)?; }
    if !seen.insert(name.clone()) {
        return Err(err_loc(path, source, &def_node.location(), "E-METHOD", format!("duplicate method '{name}' in {context}")));
    }
    Ok(ParsedMethodDef { name, params, sig, doc, line, is_self_def, unit_idx, def_start, def_end })
}
fn validate_sig_shape(path: &str, source: &str, loc: &ruby_prism::Location<'_>, name: &str, sig: &ParsedMethodSig, params: &[String]) -> Result<(), CompileError> {
    if sig.params.len() != params.len() {
        return Err(err_loc(path, source, loc, "E-METHOD-SIG", format!("sig names {} parameter(s) but '{name}' takes {}", sig.params.len(), params.len())));
    }
    for (idx, (pname, _)) in sig.params.iter().enumerate() {
        if let Some(n) = pname {
            if n != &params[idx] {
                return Err(err_loc(path, source, loc, "E-METHOD-SIG", format!("sig parameter '{n}' does not match def parameter '{}'", params[idx])));
            }
        }
    }
    Ok(())
}
fn merge_sig(path: &str, source: &str, loc: &ruby_prism::Location<'_>, pending: Option<ParsedMethodSig>, rbs: Option<ParsedMethodSig>) -> Result<Option<ParsedMethodSig>, CompileError> {
    match (pending, rbs) {
        (Some(_), Some(_)) => Err(err_loc(path, source, loc, "E-METHOD-SIG", "a def cannot carry both a sig block and a #: RBS-inline signature")),
        (a, b) => Ok(a.or(b)),
    }
}
pub fn parse_module_node<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, unit_idx: usize, module_node: &ruby_prism::ModuleNode<'_>, resolve: &F) -> Result<ParsedModuleDef, CompileError> {
    let (start, _) = loc_byte_range(source, &module_node.location());
    let line = source[..start].matches('\n').count() + 1;
    let const_loc = module_node.constant_path().location();
    let const_read = module_node.constant_path().as_constant_read_node()
        .ok_or_else(|| err_loc(path, source, &const_loc, "E-METHOD", "module name must be a plain PascalCase constant"))?;
    let name = String::from_utf8_lossy(const_read.name().as_slice()).into_owned();
    if !is_camel(&name) || is_rust_kw(&name) {
        return Err(err_loc(path, source, &const_loc, "E-METHOD", format!("module name '{name}' must be PascalCase and not a Rust keyword")));
    }
    let (doc, rbs) = extract_leading_doc_and_rbs(path, source, start, resolve)?;
    if rbs.is_some() {
        return Err(err_loc(path, source, &module_node.location(), "E-METHOD-SIG", "a #: RBS-inline signature must precede a def, not a module"));
    }
    let mut methods = Vec::new();
    let mut pending: Option<ParsedMethodSig> = None;
    let mut seen = BTreeSet::new();
    if let Some(body) = module_node.body().and_then(|b| b.as_statements_node()) {
        for stmt in body.body().iter() {
            if let Some(call) = stmt.as_call_node() {
                let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
                if call.receiver().is_some() {
                    return Err(err_loc(path, source, &call.location(), "E-METHOD", format!("unsupported call '{cname}' inside module '{name}'")));
                }
                match cname.as_str() {
                    "extend" => {
                        let args = call_args(&call);
                        if args.len() != 1 || args[0].as_self_node().is_none() {
                            return Err(err_loc(path, source, &call.location(), "E-METHOD", "module extend is only supported as 'extend self'"));
                        }
                    }
                    "module_function" => {
                        if !call_args(&call).is_empty() || call.block().is_some() {
                            return Err(err_loc(path, source, &call.location(), "E-METHOD", "'module_function' takes no arguments and no block"));
                        }
                    }
                    "sig" => {
                        if pending.is_some() { return Err(err_loc(path, source, &call.location(), "E-METHOD-SIG", "two sigs above one def")); }
                        pending = Some(parse_sorbet_sig_call(path, source, &call, resolve)?);
                    }
                    other => {
                        return Err(err_loc(path, source, &call.location(), "E-METHOD",
                            format!("unsupported statement '{other}' inside module '{name}' (allowed: extend self, module_function, sig, def)")));
                    }
                }
                continue;
            }
            if let Some(def_node) = stmt.as_def_node() {
                let (doc, rbs) = extract_leading_doc_and_rbs(path, source, loc_byte_range(source, &def_node.location()).0, resolve)?;
                let sig = merge_sig(path, source, &def_node.location(), pending.take(), rbs)?;
                methods.push(parse_def_node(path, source, unit_idx, &def_node, doc, sig, true, &mut seen, "module")?);
                continue;
            }
            return Err(err_loc(path, source, &stmt.location(), "E-METHOD", format!("unsupported statement inside module '{name}'")));
        }
    }
    if pending.is_some() { return Err(err_loc(path, source, &module_node.location(), "E-METHOD-SIG", "a sig is not followed by a def")); }
    Ok(ParsedModuleDef { name, line, doc, unit_idx, methods })
}
fn parse_field<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, dsl: &DslCall<'_>, sname: &str, fields: &[(String, Type)], resolve: &F) -> Result<(String, Type), CompileError> {
    if dsl.block.is_some() || dsl.pos.len() != 2 {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("expected `field :name, :type` inside struct `{sname}`")));
    }
    let Some(fname) = as_symbol_or_string(&dsl.pos[0]) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", "field name must be a symbol or string"));
    };
    if !is_snake(&fname) || is_rust_kw(&fname) {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", format!("field `{fname}` must be a valid snake_case identifier")));
    }
    if fields.iter().any(|(f, _)| f == &fname) {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", format!("duplicate field `{fname}` in struct `{sname}`")));
    }
    let mut ty = resolve_field_type(path, source, &dsl.pos[1], resolve, sname)?;
    for (k, kloc, val) in &dsl.kw {
        match k.as_str() {
            "optional" => {
                let Some(is_opt) = as_bool(val) else {
                    return Err(err_loc(path, source, &val.location(), "E-TYPEDEF", format!("`optional:` on field `{fname}` in struct `{sname}` must be a boolean")));
                };
                if is_opt && !matches!(ty, Type::Opt(_)) {
                    ty = Type::opt(ty);
                }
            }
            other => {
                return Err(err_loc(path, source, kloc, "E-TYPEDEF", format!("unknown option `{other}:` on field `{fname}` in struct `{sname}`; supported: `optional:`")));
            }
        }
    }
    Ok((fname, ty))
}
pub fn parse_struct_call_with_methods<F: Fn(&str) -> Option<Type>>(path: &str, source: &str, unit_idx: usize, call: &ruby_prism::CallNode<'_>, resolve: F) -> Result<(StructSpec, Vec<ParsedMethodDef>), CompileError> {
    let index = LineIndex::new(source);
    let dsl = DslCall::from_call(call, &index, path, source)?;
    if dsl.name != "struct" || dsl.pos.len() != 1 || !dsl.kw.is_empty() {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", "struct expects one PascalCase name and a do ... end block of field calls"));
    }
    let Some(name) = as_symbol_or_string(&dsl.pos[0]) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", "struct name must be a symbol or string"));
    };
    if !is_camel(&name) || is_rust_kw(&name) {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-TYPEDEF", format!("struct name '{name}' must be PascalCase and not a Rust keyword")));
    }
    let Some(block) = dsl.block.as_ref() else {
        return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("struct '{name}' requires a `do ... end` block of field calls")));
    };
    let mut fields: Vec<(String, Type)> = Vec::new();
    let mut methods: Vec<ParsedMethodDef> = Vec::new();
    let mut pending: Option<ParsedMethodSig> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) {
        for node in stmts.body().iter() {
            if let Some(call_node) = node.as_call_node() {
                let dsl = DslCall::from_call(&call_node, &index, path, source)?;
                if dsl.name == "field" {
                    if pending.is_some() { return Err(err_loc(path, source, &dsl.loc, "E-METHOD-SIG", "a sig inside struct is not followed by a def")); }
                    let (fname, fty) = parse_field(path, source, &dsl, &name, &fields, &resolve)?;
                    fields.push((fname, fty));
                    continue;
                }
                if dsl.name == "sig" {
                    if pending.is_some() { return Err(err_loc(path, source, &dsl.loc, "E-METHOD-SIG", "two sigs above one def")); }
                    pending = Some(parse_sorbet_sig_call(path, source, &call_node, &resolve)?);
                    continue;
                }
                return Err(err_loc(path, source, &dsl.loc, "E-TYPEDEF", format!("unsupported statement '{}' inside struct '{name}'", dsl.name)));
            }
            if let Some(def_node) = node.as_def_node() {
                let (doc, rbs) = extract_leading_doc_and_rbs(path, source, loc_byte_range(source, &def_node.location()).0, &resolve)?;
                let sig = merge_sig(path, source, &def_node.location(), pending.take(), rbs)?;
                methods.push(parse_def_node(path, source, unit_idx, &def_node, doc, sig, false, &mut seen, "struct")?);
                continue;
            }
            return Err(err_loc(path, source, &node.location(), "E-TYPEDEF", format!("expected a field or def inside struct '{name}'")));
        }
    }
    if pending.is_some() { return Err(err_loc(path, source, &dsl.loc, "E-METHOD-SIG", "a sig is not followed by a def")); }
    for m in &methods {
        if fields.iter().any(|(f, _)| f == &m.name) {
            return Err(err_loc(path, source, &dsl.loc, "E-METHOD", format!("method '{}' in struct '{name}' collides with a field", m.name)));
        }
    }
    let (start, _) = loc_byte_range(source, &dsl.pos[0].location());
    let line = source[..start].matches('\n').count() + 1;
    Ok((StructSpec { name, fields, line }, methods))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn no_resolve(_: &str) -> Option<Type> { None }
    fn parse_module(src: &str) -> Result<ParsedModuleDef, CompileError> {
        let parsed = crate::prism_util::ParsedFile::parse("m.rb", src).unwrap();
        let program = parsed.result().node().as_program_node().unwrap();
        let module = program.statements().body().iter().next().unwrap().as_module_node().unwrap();
        parse_module_node("m.rb", src, 0, &module, &no_resolve)
    }
    fn parse_struct(src: &str) -> Result<(StructSpec, Vec<ParsedMethodDef>), CompileError> {
        let parsed = crate::prism_util::ParsedFile::parse("s.rb", src).unwrap();
        let program = parsed.result().node().as_program_node().unwrap();
        let call = program.statements().body().iter().next().unwrap().as_call_node().unwrap();
        parse_struct_call_with_methods("s.rb", src, 0, &call, no_resolve)
    }
    #[test]
    fn parses_sorbet_rbs_docs_and_spans() {
        let src = "module Ports\n  sig { params(canon_root: String, inv: Inventory).returns(T::Boolean) }\n  def analyze(canon_root, inv)\n  end\n  sig { params(x: T.nilable(String)).void }\n  def clear(x)\n  end\n  # Port analysis.\n  #: (canon_root: String, inv: Inventory) -> Inventory?\n  def rbs_analyze(canon_root, inv)\n  end\n  #: (String) -> bool\n  def flag?(name)\n    true\n  end\nend\n";
        let m = parse_module(src).unwrap();
        assert_eq!(m.name, "Ports");
        assert_eq!(m.methods.len(), 4);
        let sig = m.methods[0].sig.as_ref().unwrap();
        assert_eq!(sig.params[0].0.as_deref(), Some("canon_root"));
        assert_eq!(sig.params[1].1, Type::Struct("Inventory".to_string()));
        assert_eq!(sig.returns, Some(Type::bool()));
        assert_eq!(m.methods[1].sig.as_ref().unwrap().returns, None);
        assert_eq!(m.methods[1].sig.as_ref().unwrap().params[0].1, Type::opt(Type::string()));
        assert_eq!(m.methods[2].doc, vec!["Port analysis."]);
        assert_eq!(m.methods[2].sig.as_ref().unwrap().returns, Some(Type::opt(Type::Struct("Inventory".to_string()))));
        assert_eq!(m.methods[3].sig.as_ref().unwrap().params[0].0, None);
        assert_eq!(m.methods[3].sig.as_ref().unwrap().returns, Some(Type::bool()));
        assert!(src[m.methods[0].def_start..m.methods[0].def_end].contains("def analyze"));
    }
    #[test]
    fn module_accepts_extend_self_and_rejects_bad_signatures() {
        let m = parse_module("module Rails\n  extend self\n  module_function\n  def self.a(x)\n  end\n  def b(y)\n  end\nend\n").unwrap();
        assert!(m.methods[0].is_self_def);
        assert!(!m.methods[1].is_self_def);
        let cases = [
            ("module A\n  sig { returns(String) }\nend\n", "E-METHOD-SIG"),
            ("module A\n  sig { returns(String) }\n  #: () -> String\n  def x\n  end\nend\n", "E-METHOD-SIG"),
            ("module A\n  sig { params(a: String).returns(String) }\n  def x\n  end\nend\n", "E-METHOD-SIG"),
            ("module A\n  def x\n  end\n  def x\n  end\nend\n", "E-METHOD"),
            ("module A\n  #: String ->\n  def x\n  end\nend\n", "E-METHOD-SIG"),
        ];
        for (src, code) in cases {
            let err = parse_module(src).unwrap_err();
            assert_eq!(err.diagnostics[0].code.as_deref(), Some(code), "{src}\n{err}");
        }
    }
    #[test]
    fn struct_methods_and_backwards_compatible_fields() {
        let src = "struct :Inventory do\n  field :name, :string\n  # Count items.\n  #: () -> bool\n  def empty?\n    true\n  end\nend\n";
        let (spec, methods) = parse_struct(src).unwrap();
        assert_eq!(spec.fields.len(), 1);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].doc, vec!["Count items."]);
        assert!(!methods[0].is_self_def);
        assert!(parse_struct("struct :Inventory do\n  field :name, :string\n  def name\n  end\nend\n").unwrap_err().to_string().contains("collides"));
        assert!(parse_struct("struct :Inventory do\n  field :name, :string\n  def self.empty?\n  end\nend\n").unwrap_err().to_string().contains("struct methods"));
        let plain = "struct :Point do\n  field :x, :i64\n  field :y, :i64\nend\n";
        let parsed = crate::prism_util::ParsedFile::parse("p.rb", plain).unwrap();
        let call = parsed.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap().as_call_node().unwrap();
        let spec = crate::type_def_reader::parse_struct_call("p.rb", plain, &call, no_resolve).unwrap();
        assert_eq!(spec.name, "Point");
        assert_eq!(spec.fields.len(), 2);
    }
    #[test]
    fn field_optional_kw_and_validation() {
        let src = "struct :Node do\n  field :op, :UnaryOp, optional: true\n  field :flag, :bool, optional: false\n  field :tag, :\"string?\", optional: true\nend\n";
        let (spec, _) = parse_struct(src).unwrap();
        assert_eq!(spec.fields[0], ("op".into(), Type::opt(Type::Struct("UnaryOp".into()))));
        assert_eq!(spec.fields[1], ("flag".into(), Type::bool()));
        assert_eq!(spec.fields[2], ("tag".into(), Type::opt(Type::string())));
        let bad_kw = parse_struct("struct :Node do\n  field :x, :i64, bogus: true\nend\n").unwrap_err();
        assert_eq!(bad_kw.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"));
        let bad_val = parse_struct("struct :Node do\n  field :x, :i64, optional: \"yes\"\nend\n").unwrap_err();
        assert_eq!(bad_val.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"));
    }
}
