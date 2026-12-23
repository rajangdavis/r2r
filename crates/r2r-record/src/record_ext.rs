/// Record sub-query hydration, computed `def` methods, validation, and Rust emission.
use crate::util::rust_str_lit;
use crate::ir::{
    QueryReturn, QuerySpec, RecordFieldSpec, RecordHydrationSpec, RecordMethodSpec, RecordSpec,
    SqlIr,
};
use r2r_core::body::{BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::domain::NoopExtension;
use r2r_core::prism_util::{self, DslCall};
use r2r_core::type_defs::methods::method_rust_ident;
use r2r_core::types::{ScalarType, Type, RUST_KW};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn is_camel_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase()) && chars.all(|c| c.is_ascii_alphanumeric())
}

fn is_snake_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase()) && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn source_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, stop) = prism_util::loc_byte_range(source, loc);
    source.get(start..stop).unwrap_or("")
}

fn parse_list_record_arg(node: &ruby_prism::Node<'_>) -> Option<String> {
    let call = node.as_call_node()?;
    if call.receiver().is_some() || call.name().as_slice() != b"list" { return None; }
    let args: Vec<_> = call.arguments()?.arguments().iter().collect();
    if args.len() != 1 { return None; }
    let name = prism_util::as_symbol_or_string(&args[0])?;
    (is_camel_ident(&name) && !RUST_KW.contains(&name.as_str())).then_some(name)
}

fn parse_record_def(path: &str, source: &str, def_node: &ruby_prism::DefNode<'_>, index: &LineIndex, rec: &str) -> Result<RecordMethodSpec, CompileError> {
    if def_node.receiver().is_some() {
        return Err(diag_loc(path, source, index, &def_node.location(), "E-SQL-RECORD", format!("`record :{rec}` methods must be instance methods (no `def self.`)")));
    }
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    let base = name.strip_suffix('?').unwrap_or(&name);
    if !is_snake_ident(base) || RUST_KW.contains(&base) {
        return Err(diag_loc(path, source, index, &def_node.location(), "E-SQL-RECORD", format!("invalid method `{name}` on `record :{rec}`")));
    }
    let (mut params, mut seen) = (Vec::new(), BTreeSet::new());
    if let Some(ps) = def_node.parameters() {
        if !ps.optionals().is_empty() || !ps.posts().is_empty() || !ps.keywords().is_empty() || ps.rest().is_some() || ps.keyword_rest().is_some() || ps.block().is_some() {
            return Err(diag_loc(path, source, index, &ps.location(), "E-SQL-RECORD", format!("method `{name}` on `record :{rec}` takes only plain required positional parameters")));
        }
        for req in ps.requireds().iter() {
            let rp = req.as_required_parameter_node().ok_or_else(|| diag_loc(path, source, index, &req.location(), "E-SQL-RECORD", "only plain parameter names are supported on record methods"))?;
            let pname = String::from_utf8_lossy(rp.name().as_slice()).into_owned();
            if !is_snake_ident(&pname) || RUST_KW.contains(&pname.as_str()) || !seen.insert(pname.clone()) {
                return Err(diag_loc(path, source, index, &req.location(), "E-SQL-RECORD", format!("invalid or duplicate parameter `{pname}` on `record :{rec}` method `{name}`")));
            }
            params.push(pname);
        }
    }
    let def_body = def_node.body().ok_or_else(|| diag_loc(path, source, index, &def_node.location(), "E-SQL-RECORD", format!("method `{name}` on `record :{rec}` requires a body")))?;
    let body_source = source_slice(source, &def_body.location()).trim().to_string();
    if body_source.is_empty() {
        return Err(diag_loc(path, source, index, &def_body.location(), "E-SQL-RECORD", format!("method `{name}` on `record :{rec}` has an empty body")));
    }
    let line = prism_util::node_token_span(index, source, &def_node.location()).line;
    Ok(RecordMethodSpec { name, params, body_source, line })
}

/// Parse scalar fields, hydrated `list(:Rec)` fields, and `def` methods inside a `record` block.
pub fn parse_record_body(
    path: &str,
    source: &str,
    blk: &ruby_prism::BlockNode<'_>,
    index: &LineIndex,
    rec: &str,
) -> Result<(Vec<RecordFieldSpec>, Vec<RecordHydrationSpec>, Vec<RecordMethodSpec>), CompileError> {
    let Some(body) = blk.body() else { return Ok((Vec::new(), Vec::new(), Vec::new())); };
    let Some(stmts) = body.as_statements_node() else {
        return Err(diag_loc(path, source, index, &body.location(), "E-SYNTAX", format!("expected statements inside `record :{rec}`")));
    };
    let (mut fields, mut hydrated, mut methods) = (Vec::new(), Vec::new(), Vec::new());
    let (mut seen_fields, mut seen_methods, mut seen_idents) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for stmt in stmts.body().iter() {
        if let Some(def_node) = stmt.as_def_node() {
            let m = parse_record_def(path, source, &def_node, index, rec)?;
            let ident = method_rust_ident(&m.name);
            if !seen_methods.insert(m.name.clone()) || !seen_idents.insert(ident.clone()) {
                return Err(diag_loc(path, source, index, &def_node.location(), "E-SQL-RECORD", format!("duplicate method `{}` in record `{rec}`", m.name)));
            }
            if seen_fields.contains(&m.name) || seen_fields.contains(&ident) {
                return Err(diag_loc(path, source, index, &def_node.location(), "E-SQL-RECORD", format!("method `{}` collides with a field in record `{rec}`", m.name)));
            }
            methods.push(m);
            continue;
        }
        let call_node = stmt.as_call_node().ok_or_else(|| diag_loc(path, source, index, &stmt.location(), "E-SYNTAX", format!("unexpected statement inside `record :{rec}` (expected `field` or `def`)")))?;
        let child = DslCall::from_call(&call_node, index, path, source)?;
        if child.name != "field" {
            return Err(diag_loc(path, source, index, &child.loc, "E-SYNTAX", format!("unexpected `{}` inside `record :{rec}` (expected `field` or `def`)", child.name)));
        }
        let fname = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| diag_loc(path, source, index, &child.loc, "E-SYNTAX", "`field` requires a field name"))?;
        if !is_snake_ident(&fname) || RUST_KW.contains(&fname.as_str()) {
            return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("invalid field name `{fname}` in record `{rec}`")));
        }
        if !seen_fields.insert(fname.clone()) {
            return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("duplicate field `{fname}` in record `{rec}`")));
        }
        if seen_methods.contains(&fname) || seen_idents.contains(&fname) {
            return Err(diag_loc(path, source, index, &child.loc, "E-SQL-RECORD", format!("field `{fname}` collides with a method in record `{rec}`")));
        }
        let list_item = child.pos.get(1).and_then(parse_list_record_arg);
        let has_hyd_kw = child.kw_get("from").is_some() || child.kw_get("only_if").is_some();
        let line = prism_util::node_token_span(index, source, &child.loc).line;
        if list_item.is_some() || has_hyd_kw {
            let item_record = list_item.ok_or_else(|| diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("hydrated field `{fname}` in record `{rec}` requires `list(:RecordName)` type")))?;
            if child.pos.len() != 2 {
                return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("hydrated field `{fname}` takes exactly two positional arguments")));
            }
            for (k, kloc, _) in &child.kw {
                if !matches!(k.as_str(), "from" | "only_if") {
                    return Err(diag_loc(path, source, index, kloc, "E-SQL-FIELD", format!("unknown keyword `{k}` on hydrated field `{fname}`")));
                }
            }
            let from_query = child.kw_get("from").and_then(prism_util::as_symbol_or_string).ok_or_else(|| diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("hydrated field `{fname}` requires `from: :query_name`")))?;
            if !is_snake_ident(&from_query) {
                return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("invalid `from:` query name `{from_query}`")));
            }
            let only_if = match child.kw_get("only_if") {
                None => None,
                Some(v) => {
                    let flag = prism_util::as_symbol_or_string(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SQL-FIELD", "`only_if:` must be a snake_case field symbol"))?;
                    if !is_snake_ident(&flag) { return Err(diag_loc(path, source, index, &v.location(), "E-SQL-FIELD", format!("invalid `only_if:` field `{flag}`"))); }
                    Some(flag)
                }
            };
            hydrated.push(RecordHydrationSpec { name: fname, item_record, from_query, only_if, line });
        } else {
            if child.pos.len() > 2 {
                return Err(diag_loc(path, source, index, &child.loc, "E-SQL-FIELD", format!("scalar field `{fname}` takes two positional arguments")));
            }
            for (k, kloc, _) in &child.kw {
                if k != "optional" {
                    return Err(diag_loc(path, source, index, kloc, "E-SQL-FIELD", format!("unknown keyword `{k}` on scalar field `{fname}`")));
                }
            }
            let ty_name = child.pos.get(1).and_then(prism_util::as_symbol_or_string).ok_or_else(|| diag_loc(path, source, index, &child.loc, "E-SYNTAX", "`field` requires a scalar type symbol"))?;
            let ty = ScalarType::from_dsl(&ty_name).ok_or_else(|| diag_loc(path, source, index, &child.loc, "E-SQL-TYPE", format!("unsupported record field type `{ty_name}`")))?;
            let optional = match child.kw_get("optional") {
                None => false,
                Some(v) => prism_util::as_bool(v).ok_or_else(|| diag_loc(path, source, index, &v.location(), "E-SYNTAX", "`optional:` must be true or false"))?,
            };
            fields.push(RecordFieldSpec { name: fname, ty, optional, line });
        }
    }
    Ok((fields, hydrated, methods))
}

fn field_type(f: &RecordFieldSpec) -> Type {
    if f.optional { Type::opt(Type::Scalar(f.ty)) } else { Type::Scalar(f.ty) }
}

fn infer_method_param_type(name: &str) -> Type {
    if name == "id" || name.ends_with("_id") { Type::i64() } else { Type::string() }
}

fn compile_record_method(path: &str, rec: &RecordSpec, method: &RecordMethodSpec, all_records: Option<&[RecordSpec]>) -> Result<LoweredBody, CompileError> {
    let mut params: Vec<(String, Type)> = rec.fields.iter().map(|f| (f.name.clone(), field_type(f))).collect();
    params.extend(rec.hydrated_fields.iter().map(|h| (h.name.clone(), Type::list(Type::Struct(h.item_record.clone())))));
    params.extend(method.params.iter().map(|p| (p.clone(), infer_method_param_type(p))));
    let mut structs: BTreeMap<String, Vec<(String, Type)>> = BTreeMap::new();
    for r in all_records.unwrap_or(std::slice::from_ref(rec)) {
        let mut sf: Vec<(String, Type)> = r.fields.iter().map(|f| (f.name.clone(), field_type(f))).collect();
        sf.extend(r.hydrated_fields.iter().map(|h| (h.name.clone(), Type::list(Type::Struct(h.item_record.clone())))));
        structs.insert(r.name.clone(), sf);
    }
    let ext = NoopExtension;
    BodyCompiler::compile_source(BodyConfig::new(path, &method.body_source, &ext).with_params(params).with_structs(structs))
}

/// Infer the compiled return `Type` of a `record` instance method by name.
pub fn record_method_return_type(rec: &RecordSpec, method_name: &str) -> Option<Type> {
    let method = rec.methods.iter().find(|m| m.name == method_name || method_rust_ident(&m.name) == method_name)?;
    compile_record_method("<record>", rec, method, None).ok().map(|b| b.ty)
}

fn dfs_cycle<'a>(path: &str, curr: &'a str, rec_map: &BTreeMap<&'a str, &'a RecordSpec>, state: &mut BTreeMap<&'a str, u8>, diags: &mut Vec<Diagnostic>) {
    state.insert(curr, 1);
    if let Some(rec) = rec_map.get(curr) {
        for h in &rec.hydrated_fields {
            let target = h.item_record.as_str();
            match state.get(target).copied().unwrap_or(0) {
                1 => diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydration cycle detected from record `{curr}` to `{target}`"))),
                0 if rec_map.contains_key(target) => dfs_cycle(path, target, rec_map, state, diags),
                _ => {}
            }
        }
    }
    state.insert(curr, 2);
}

/// Semantically validate all record hydrations, cycle freedom, and record `def` methods.
pub fn validate_record_hydrations(path: &str, ir: &SqlIr, diags: &mut Vec<Diagnostic>) {
    let rec_map: BTreeMap<&str, &RecordSpec> = ir.records.iter().map(|r| (r.name.as_str(), r)).collect();
    let query_map: BTreeMap<&str, &QuerySpec> = ir.queries.iter().map(|q| (q.name.as_str(), q)).collect();
    for rec in &ir.records {
        for h in &rec.hydrated_fields {
            if !rec_map.contains_key(h.item_record.as_str()) {
                diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydrated field `{}` on `{}` references unknown record `{}`", h.name, rec.name, h.item_record)));
            }
            match query_map.get(h.from_query.as_str()) {
                None => diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydrated field `{}` on `{}` references unknown query `{}`", h.name, rec.name, h.from_query))),
                Some(q) => {
                    if !matches!(&q.returns, QueryReturn::ListRecord(r) if r == &h.item_record) {
                        diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydrated field `{}` on `{}` requires query `{}` to return `list(:{})`", h.name, rec.name, h.from_query, h.item_record)));
                    }
                    for arg in &q.args {
                        if !rec.fields.iter().any(|f| f.name == arg.name && f.ty == arg.ty && !f.optional) {
                            diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydrated field `{}` on `{}` requires non-optional field `{}: :{}` for query `{}`", h.name, rec.name, arg.name, arg.ty.as_dsl(), h.from_query)));
                        }
                    }
                }
            }
            if let Some(ref flag) = h.only_if {
                if !rec.fields.iter().any(|f| f.name == *flag && f.ty == ScalarType::Bool && !f.optional) {
                    diags.push(diag_line(path, h.line, "E-SQL-HYDRATE", format!("hydrated field `{}` on `{}` requires non-optional `:bool` field `{flag}` for `only_if:`", h.name, rec.name)));
                }
            }
        }
        for m in &rec.methods {
            match compile_record_method(path, rec, m, Some(&ir.records)) {
                Err(err) => diags.push(diag_line(path, m.line, "E-SQL-RECORD", format!("record `{}` method `{}` failed to compile: {err}", rec.name, m.name))),
                Ok(lowered) => {
                    if lowered.uses_async { diags.push(diag_line(path, m.line, "E-SQL-RECORD", format!("record `{}` method `{}` cannot be async", rec.name, m.name))); }
                    if lowered.fallible { diags.push(diag_line(path, m.line, "E-SQL-RECORD", format!("record `{}` method `{}` cannot be fallible", rec.name, m.name))); }
                    if !lowered.regexes.is_empty() { diags.push(diag_line(path, m.line, "E-SQL-RECORD", format!("record `{}` method `{}` cannot use regex literals", rec.name, m.name))); }
                }
            }
        }
    }
    let mut state = BTreeMap::new();
    for rec in &ir.records {
        if state.get(rec.name.as_str()).copied().unwrap_or(0) == 0 {
            dfs_cycle(path, rec.name.as_str(), &rec_map, &mut state, diags);
        }
    }
}

/// Emit `impl <Rec>` methods and custom `Serialize` for a record with declared `def` methods.
pub fn emit_record_methods_and_serialize(
    rec: &RecordSpec,
    all_records: &[RecordSpec],
    used_stdlib: &mut BTreeSet<String>,
    out: &mut String,
) {
    let _ = writeln!(out, "impl {} {{", rec.name);
    for m in &rec.methods {
        let Ok(lowered) = compile_record_method("<record>", rec, m, Some(all_records)) else { continue };
        used_stdlib.extend(lowered.stdlib_runtime.iter().cloned());
        let fn_name = method_rust_ident(&m.name);
        let mut sig = String::from("&self");
        for p in &m.params {
            let _ = write!(sig, ", {p}: {}", infer_method_param_type(p).rust_param_type());
        }
        let _ = writeln!(out, "    #[allow(dead_code, unused_variables)]");
        let _ = writeln!(out, "    pub fn {fn_name}({sig}) -> {} {{", lowered.ty.rust_type());
        let pset: BTreeSet<&str> = m.params.iter().map(String::as_str).collect();
        for f in &rec.fields {
            if pset.contains(f.name.as_str()) { continue; }
            let mk = if lowered.mutated_params.contains(&f.name) { "mut " } else { "" };
            let suffix = if f.ty == ScalarType::String { ".clone()" } else { "" };
            let _ = writeln!(out, "        let {mk}{} = self.{}{suffix};", f.name, f.name);
        }
        for h in &rec.hydrated_fields {
            if pset.contains(h.name.as_str()) { continue; }
            let mk = if lowered.mutated_params.contains(&h.name) { "mut " } else { "" };
            let _ = writeln!(out, "        let {mk}{} = self.{}.clone();", h.name, h.name);
        }
        for p in &m.params {
            let mk = if lowered.mutated_params.contains(p) { "mut " } else { "" };
            if infer_method_param_type(p) == Type::string() {
                let _ = writeln!(out, "        let {mk}{p} = {p}.to_string();");
            } else if !mk.is_empty() {
                let _ = writeln!(out, "        let mut {p} = {p};");
            }
        }
        let _ = writeln!(out, "        {}", lowered.code);
        let _ = writeln!(out, "    }}");
    }
    let _ = writeln!(out, "}}\n");
    let zero_arg: Vec<&RecordMethodSpec> = rec.methods.iter().filter(|m| m.params.is_empty()).collect();
    let count = rec.fields.len() + rec.hydrated_fields.len() + zero_arg.len();
    let mk = if count == 0 { "" } else { "mut " };
    let _ = writeln!(out, "impl Serialize for {} {{", rec.name);
    let _ = writeln!(out, "    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {{");
    let _ = writeln!(out, "        use serde::ser::SerializeStruct;");
    let _ = writeln!(out, "        let {mk}state = serializer.serialize_struct({}, {count})?;", rust_str_lit(&rec.name));
    for f in &rec.fields { let _ = writeln!(out, "        state.serialize_field({}, &self.{})?;", rust_str_lit(&f.name), f.name); }
    for h in &rec.hydrated_fields { let _ = writeln!(out, "        state.serialize_field({}, &self.{})?;", rust_str_lit(&h.name), h.name); }
    for m in &zero_arg { let _ = writeln!(out, "        state.serialize_field({}, &self.{}())?;", rust_str_lit(&m.name), method_rust_ident(&m.name)); }
    let _ = writeln!(out, "        state.end()\n    }}\n}}\n");
}

