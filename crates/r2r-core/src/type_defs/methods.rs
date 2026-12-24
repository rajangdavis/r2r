//! Lowered module/struct-method IR, deterministic Rust emitters, and reflection.
use crate::effects::mask_to_effects;
use crate::reflect::ReflectHelper;
use crate::types::{camel_to_snake, is_rust_kw, rust_local_ident, ScalarType, Type};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
mod effect_mask_serde {
    use r2r_zero::EffectMask;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(mask: &EffectMask, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_u16(mask.bits())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<EffectMask, D::Error> {
        u16::deserialize(de).map(EffectMask::from_bits_truncate)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMethodSig {
    pub params: Vec<(Option<String>, Type)>,
    pub returns: Option<Type>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMethodDef {
    pub name: String,
    pub params: Vec<String>,
    pub sig: Option<ParsedMethodSig>,
    pub doc: Vec<String>,
    pub line: usize,
    pub is_self_def: bool,
    pub unit_idx: usize,
    pub def_start: usize,
    pub def_end: usize,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModuleDef {
    pub name: String,
    pub line: usize,
    pub doc: Vec<String>,
    pub unit_idx: usize,
    pub methods: Vec<ParsedMethodDef>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSig {
    pub params: Vec<(String, Type)>,
    pub returns: Type,
    pub fallible: bool,
    pub is_async: bool,
    pub mutates_self: bool,
    pub mutated_params: BTreeSet<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoweredMethod {
    pub name: String,
    pub params: Vec<(String, Type)>,
    pub returns: Type,
    pub doc: Vec<String>,
    pub line: usize,
    pub mutates_self: bool,
    pub body_code: String,
    pub fallible: bool,
    pub uses_async: bool,
    pub async_reason: Option<String>,
    pub checked_ops: BTreeSet<String>,
    pub regexes: Vec<(String, String)>,
    pub used_helpers: BTreeSet<String>,
    pub used_externs: BTreeSet<String>,
    pub used_modules: BTreeSet<(String, String)>,
    pub used_struct_methods: BTreeSet<(String, String)>,
    #[serde(with = "effect_mask_serde")]
    pub inferred_effects: r2r_zero::EffectMask,
    pub stdlib_runtime: BTreeSet<String>,
    pub uses_sqlite_runtime: bool,
    #[serde(default)]
    pub mutated_params: BTreeSet<String>,
    #[serde(default)]
    pub borrow_only_params: BTreeSet<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructImplSpec {
    pub struct_name: String,
    pub methods: Vec<LoweredMethod>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSpec {
    pub name: String,
    pub line: usize,
    pub doc: Vec<String>,
    pub methods: Vec<LoweredMethod>,
}
pub fn method_rust_ident(name: &str) -> String {
    let base = if let Some(b) = name.strip_suffix('?') {
        format!("{b}_q")
    } else if let Some(b) = name.strip_suffix('!') {
        format!("{b}_bang")
    } else {
        name.to_string()
    };
    if is_rust_kw(&base) { rust_local_ident(&base) } else { base }
}
pub fn module_rust_ident(camel: &str) -> String {
    let snake = camel_to_snake(camel);
    let snake = if snake.is_empty() { "_rb_module".to_string() } else { snake };
    if is_rust_kw(&snake) { rust_local_ident(&snake) } else { snake }
}
pub fn emit_doc_comments(doc: &[String], indent: &str) -> String {
    let mut out = String::new();
    for line in doc {
        if line.is_empty() { out.push_str(&format!("{indent}///\n")); }
        else { out.push_str(&format!("{indent}/// {line}\n")); }
    }
    out
}
fn is_mutation_suffix(rest: &str) -> bool {
    if rest.starts_with("=>") || rest.starts_with("==") || rest.starts_with("!=")
        || rest.starts_with("<=") || rest.starts_with(">=") {
        return false;
    }
    for op in ["=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>="] {
        if rest.starts_with(op) { return true; }
    }
    const CALLS: &[&str] = &[
        ".push(", ".push_str(", ".insert(", ".extend(", ".extend_from_slice(", ".retain(", ".truncate(", ".clear(",
        ".pop(", ".remove(", ".sort(", ".sort_by(", ".sort_unstable(", ".dedup(", ".dedup_by(",
        ".reverse(", ".swap(", ".append(", ".drain(", ".fill(", ".rotate_left(", ".rotate_right(",
        ".splice(", ".resize(",
    ];
    CALLS.iter().any(|c| rest.starts_with(c))
}
fn field_mutation_suffix(rest: &str) -> bool {
    let Some(after_dot) = rest.strip_prefix('.') else { return false };
    let field_len = after_dot.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    if field_len == 0 { return false; }
    let tail = &after_dot[field_len..];
    if tail.starts_with(" = ") { return true; }
    let Some(after) = tail.strip_prefix('.') else { return false };
    let method_len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    matches!(&after[..method_len],
        "push" | "push_str" | "insert" | "extend" | "extend_from_slice" | "clear" | "retain" | "remove"
        | "truncate" | "sort" | "sort_by" | "dedup" | "reverse" | "append" | "resize"
        | "splice" | "swap")
        && after[method_len..].starts_with('(')
}
fn is_ident_char(c: char) -> bool { c.is_ascii_alphanumeric() || c == '_' }
fn mask_string_literals(src: &str) -> String {
    let cs: Vec<char> = src.chars().collect();
    let (n, mut out, mut i) = (cs.len(), String::with_capacity(src.len()), 0);
    while i < n {
        let c = cs[i];
        if c == 'r' && (i == 0 || !is_ident_char(cs[i - 1]) || (cs[i - 1] == 'b' && (i == 1 || !is_ident_char(cs[i - 2])))) {
            let mut k = 0;
            while i + 1 + k < n && cs[i + 1 + k] == '#' { k += 1; }
            if i + 1 + k < n && cs[i + 1 + k] == '"' {
                out.push('r');
                for _ in 0..k { out.push('#'); }
                out.push('"');
                i += 2 + k;
                while i < n {
                    if cs[i] == '"' && i + k < n && (1..=k).all(|d| cs[i + d] == '#') {
                        out.push('"');
                        for _ in 0..k { out.push('#'); }
                        i += 1 + k;
                        break;
                    }
                    out.push(' '); i += 1;
                }
                continue;
            }
        }
        if c == '"' {
            out.push('"'); i += 1;
            while i < n {
                if cs[i] == '\\' {
                    out.push(' '); i += 1;
                    if i < n { out.push(' '); i += 1; }
                } else if cs[i] == '"' { out.push('"'); i += 1; break; } else { out.push(' '); i += 1; }
            }
            continue;
        }
        if c == '\'' {
            if i + 2 < n && cs[i + 1] != '\'' && cs[i + 1] != '\\' && cs[i + 2] == '\'' { out.push_str("' '"); i += 3; continue; }
            if i + 3 < n && cs[i + 1] == '\\' {
                let mut j = i + 3;
                while j < n && j <= i + 13 && cs[j] != '\'' && cs[j] != '\n' { j += 1; }
                if j < n && cs[j] == '\'' { out.push_str("' '"); i = j + 1; continue; }
            }
        }
        out.push(c); i += 1;
    }
    out
}
pub fn method_param_is_mutated(body: &str, name: &str) -> bool {
    let masked = mask_string_literals(body);
    let body = masked.as_str();
    let mut idents = vec![name.to_string()];
    let local = rust_local_ident(name);
    if local != name { idents.push(local); }
    if !name.starts_with("r#") { idents.push(format!("r#{name}")); }
    let bytes = body.as_bytes();
    idents.iter().any(|id| {
        body.match_indices(id.as_str()).any(|(start, _)| {
            let prev_ok = start == 0 || {
                let pb = bytes[start - 1];
                !(pb.is_ascii_alphanumeric() || pb == b'_' || pb == b'.')
            };
            if !prev_ok { return false; }
            let rest = &body[start + id.len()..];
            if let Some(&first) = rest.as_bytes().first() {
                if first.is_ascii_alphanumeric() || first == b'_' { return false; }
            }
            let before = body[..start].trim_end();
            if before.ends_with("let") || before.ends_with("let mut") { return false; }
            let r = rest.trim_start();
            let r = if let Some(after) = r.strip_prefix('[') {
                match after.find(']') { Some(i) => after[i + 1..].trim_start(), None => return false }
            } else { r };
            is_mutation_suffix(r) || field_mutation_suffix(r)
        })
    })
}
fn strip_one_outer_paren(s: &str) -> &str {
    let t = s.trim();
    if !(t.starts_with('(') && t.ends_with(')')) { return t; }
    let bytes = t.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    let mut in_str = false;
    let mut in_char = false;
    let mut has_top_comma = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' { i += 2; continue; }
            if b == b'"' { in_str = false; }
            i += 1;
            continue;
        }
        if in_char {
            if b == b'\\' { i += 2; continue; }
            if b == b'\'' { in_char = false; }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'\'' => {
                let is_char_lit = (i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'')
                    || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
                if is_char_lit { in_char = true; }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && i + 1 != bytes.len() { return t; }
            }
            b',' if depth == 1 => has_top_comma = true,
            _ => {}
        }
        i += 1;
    }
    if depth != 0 || has_top_comma { return t; }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() { return t; }
    inner
}
pub(crate) fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let next = strip_one_outer_paren(s);
        if next.len() == s.len() { return next; }
        s = next;
    }
}
pub fn format_method_body(body_code: &str, fallible: bool) -> Vec<String> {
    let lines: Vec<&str> = body_code.lines().collect();
    if lines.is_empty() {
        return vec![if fallible { "Ok(())".to_string() } else { "()".to_string() }];
    }
    if lines.len() == 1 {
        let expr = strip_outer_parens(lines[0]);
        return vec![if fallible { format!("Ok({expr})") } else { expr.to_string() }];
    }
    let mut out = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        if fallible && i == 0 { out.push(format!("Ok({line}")); }
        else if fallible && i + 1 == lines.len() { out.push(format!("{line})")); }
        else { out.push((*line).to_string()); }
    }
    out
}
fn body_returns_result(body: &str) -> bool {
    let t = body.trim_end();
    if t.starts_with("Ok(") || t.starts_with("Err(") { return true; }
    t.lines().last().is_some_and(|l| {
        let s = l.trim();
        s.starts_with("Ok(") || s.starts_with("Err(") || s.starts_with("return ")
    })
}
fn wrap_ok(m: &LoweredMethod) -> bool {
    m.fallible && !matches!(m.returns, Type::Result(_, _)) && !body_returns_result(&m.body_code)
}
fn return_rust(ty: &Type, fallible: bool) -> String {
    let base = ty.rust_type();
    if fallible && !matches!(ty, Type::Result(_, _)) { format!("Result<{base}, String>") } else { base }
}
fn rebind_stmt(ty: &Type, ident: &str, needs_mut: bool) -> Option<String> {
    let m = if needs_mut { "mut " } else { "" };
    match ty {
        Type::Scalar(ScalarType::String) | Type::Enum { scalar: ScalarType::String, .. } =>
            Some(format!("let {m}{ident} = {ident}.to_string();")),
        Type::List(_) => Some(format!("let {m}{ident} = {ident}.to_vec();")),
        Type::Opt(inner) => match inner.as_ref() {
            Type::Scalar(ScalarType::String) | Type::Enum { scalar: ScalarType::String, .. } =>
                Some(format!("let {m}{ident} = {ident}.map(str::to_string);")),
            Type::List(_) => Some(format!("let {m}{ident} = {ident}.map(|v| v.to_vec());")),
            Type::Opaque(n) if n == "Vec<u8>" => Some(format!("let {m}{ident} = {ident}.map(|v| v.to_vec());")),
            t if t.is_copy_value() => None,
            _ => Some(format!("let {m}{ident} = {ident}.cloned();")),
        },
        Type::Opaque(n) if n == "Vec<u8>" => Some(format!("let {m}{ident} = {ident}.to_vec();")),
        Type::Map(_) | Type::Set(_) | Type::Struct(_) | Type::TaggedEnum(_) | Type::Opaque(_) | Type::Result(_, _) =>
            Some(format!("let {m}{ident} = {ident}.clone();")),
        Type::Newtype { inner: ScalarType::String, .. } => Some(format!("let {m}{ident} = {ident}.clone();")),
        _ => None,
    }
}
fn param_emit_type(_m: &LoweredMethod, _pname: &str, pty: &Type) -> String {
    pty.rust_param_type()
}
fn push_method_body(out: &mut Vec<String>, m: &LoweredMethod, indent: &str, is_self: bool, vis: &str) {
    for line in emit_doc_comments(&m.doc, indent).lines() { out.push(line.to_string()); }
    out.push(format!("{indent}#[allow(dead_code)]"));
    let mut sig = format!("{indent}{vis}");
    if m.uses_async { sig.push_str("async "); }
    sig.push_str("fn ");
    sig.push_str(&method_rust_ident(&m.name));
    let mut first = !is_self;
    if is_self {
        sig.push_str(if m.mutates_self { "(&mut self" } else { "(&self" });
    } else {
        sig.push('(');
    }
    for (pname, pty) in &m.params {
        let sep = if first { "" } else { ", " };
        sig.push_str(&format!("{sep}{}: {}", rust_local_ident(pname), param_emit_type(m, pname, pty)));
        first = false;
    }
    sig.push_str(") -> ");
    sig.push_str(&return_rust(&m.returns, m.fallible));
    sig.push_str(" {");
    out.push(sig);
    for (pname, pty) in &m.params {
        let mutated = m.mutated_params.contains(pname) || method_param_is_mutated(&m.body_code, pname);
        if !mutated && m.borrow_only_params.contains(pname) { continue; }
        let ident = rust_local_ident(pname);
        if let Some(stmt) = rebind_stmt(pty, &ident, mutated) {
            out.push(format!("{indent}    {stmt}"));
        } else if mutated {
            out.push(format!("{indent}    let mut {ident} = {ident};"));
        }
    }
    for line in format_method_body(&m.body_code, wrap_ok(m)) {
        if line.is_empty() { out.push(String::new()); }
        else { out.push(format!("{indent}    {line}")); }
    }
    out.push(format!("{indent}}}"));
}
pub fn emit_struct_impl_rust(spec: &StructImplSpec) -> String {
    let mut out = vec![format!("impl {} {{", spec.struct_name)];
    for m in &spec.methods { push_method_body(&mut out, m, "    ", true, "pub "); }
    out.push("}".to_string());
    out.join("\n")
}
pub fn emit_module_rust(spec: &ModuleSpec) -> String {
    let ident = module_rust_ident(&spec.name);
    let mut out: Vec<String> = emit_doc_comments(&spec.doc, "").lines().map(str::to_string).collect();
    out.push("#[allow(dead_code, unused_imports)]".to_string());
    out.push(format!("pub(crate) mod {ident} {{"));
    out.push("    use super::*;".to_string());
    for m in &spec.methods { push_method_body(&mut out, m, "    ", false, "pub(crate) "); }
    out.push("}".to_string());
    out.join("\n")
}
fn type_dsl(ty: &Type) -> String {
    match ty {
        Type::Scalar(s) => s.as_dsl().to_string(),
        Type::List(i) => format!("list<{}>", type_dsl(i)),
        Type::Opt(i) => format!("opt<{}>", type_dsl(i)),
        Type::Map(v) => format!("map<{}>", type_dsl(v)),
        Type::Set(e) => format!("set<{}>", type_dsl(e)),
        Type::Struct(n) | Type::Opaque(n) | Type::TaggedEnum(n) => n.clone(),
        Type::Enum { scalar, .. } => scalar.as_dsl().to_string(),
        Type::Result(a, b) => format!("result<{}, {}>", type_dsl(a), type_dsl(b)),
        Type::Newtype { name, inner } => format!("newtype:{name}({})", inner.as_dsl()),
        Type::Secret(k) => k.as_dsl().to_string(),
        Type::Nil => "nil".to_string(),
        Type::Unit => "()".to_string(),
        Type::IntLit => "i64".to_string(),
    }
}
fn reflect_helper(name: String, m: &LoweredMethod) -> ReflectHelper {
    let ret = type_dsl(&m.returns);
    ReflectHelper {
        name,
        line: m.line,
        params: m.params.iter().map(|(n, t)| format!("{n}: {}", type_dsl(t))).collect(),
        return_type: if m.fallible && !matches!(m.returns, Type::Result(_, _)) {
            format!("result<{ret}, string>")
        } else {
            ret
        },
        fallible: m.fallible,
        used_in_runtime: true,
        used_in_laws: false,
        effects: mask_to_effects(m.inferred_effects),
        declared_effects: None,
    }
}
pub fn reflect_module_methods(modules: &[ModuleSpec], impls: &[StructImplSpec]) -> Vec<ReflectHelper> {
    let mut out = Vec::new();
    for m in modules {
        for method in &m.methods {
            out.push(reflect_helper(format!("{}.{}", m.name, method.name), method));
        }
    }
    for s in impls {
        for method in &s.methods {
            out.push(reflect_helper(format!("{}#{}", s.struct_name, method.name), method));
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reflect::Effect;
    fn lowered(name: &str, params: Vec<(&str, Type)>, returns: Type, body: &str) -> LoweredMethod {
        LoweredMethod {
            name: name.to_string(),
            params: params.into_iter().map(|(n, t)| (n.to_string(), t)).collect(),
            returns, doc: vec![], line: 1, mutates_self: false, body_code: body.to_string(),
            fallible: false, uses_async: false, async_reason: None,
            checked_ops: BTreeSet::new(), regexes: vec![], used_helpers: BTreeSet::new(),
            used_externs: BTreeSet::new(), used_modules: BTreeSet::new(),
            used_struct_methods: BTreeSet::new(), inferred_effects: r2r_zero::EffectMask::EMPTY,
            stdlib_runtime: BTreeSet::new(), uses_sqlite_runtime: false,
            mutated_params: BTreeSet::new(), borrow_only_params: BTreeSet::new(),
        }
    }
    fn inventory() -> StructImplSpec {
        StructImplSpec {
            struct_name: "Inventory".to_string(),
            methods: vec![
                lowered("empty?", vec![], Type::bool(), "self.items.is_empty()"),
                lowered("tally", vec![("names", Type::list(Type::string()))], Type::i64(),
                    "names.push(\"x\".to_string());\nnames.len() as i64"),
                {
                    let mut m = lowered("save", vec![], Type::i64(), "self.items.len() as i64");
                    m.fallible = true;
                    m
                },
                {
                    let mut m = lowered("reload", vec![], Type::Unit, "self.items = Vec::new();");
                    m.uses_async = true;
                    m.mutates_self = true;
                    m
                },
            ],
        }
    }
    fn port_rails() -> ModuleSpec {
        ModuleSpec {
            name: "PortRails".to_string(),
            line: 1,
            doc: vec!["Port helpers.".to_string()],
            methods: vec![
                lowered("analyze", vec![("canon_root", Type::string())], Type::i64(),
                    "canon_root.len() as i64"),
                {
                    let mut m = lowered("probe", vec![], Type::bool(), "true");
                    m.inferred_effects = r2r_zero::EffectMask::FALLIBLE;
                    m.fallible = true;
                    m
                },
            ],
        }
    }
    #[test]
    fn idents_and_docs() {
        assert_eq!(method_rust_ident("empty?"), "empty_q");
        assert_eq!(method_rust_ident("save!"), "save_bang");
        assert_eq!(method_rust_ident("match"), "r#match");
        assert_eq!(method_rust_ident("plain"), "plain");
        assert_eq!(module_rust_ident("PortRails"), "port_rails");
        assert_eq!(module_rust_ident("PortHTML"), "port_html");
        assert_eq!(emit_doc_comments(&["one".to_string(), String::new()], "  "), "  /// one\n  ///\n");
    }
    #[test]
    fn detects_mutated_borrowed_params() {
        assert!(method_param_is_mutated("names.push(\"x\".to_string());", "names"));
        assert!(method_param_is_mutated("count += 1", "count"));
        assert!(method_param_is_mutated("r#match = 1;", "match"));
        assert!(method_param_is_mutated("xs.sort();", "xs"));
        assert!(method_param_is_mutated("inv.count = 1;", "inv"));
        assert!(method_param_is_mutated("inv.items.push(x);", "inv"));
        assert!(!method_param_is_mutated("let y = count + 1;", "count"));
        assert!(!method_param_is_mutated("names.len()", "name"));
    }
    #[test]
    fn emits_struct_impl_and_module_shapes() {
        let rs = emit_struct_impl_rust(&inventory());
        assert!(rs.contains("impl Inventory {"));
        assert!(rs.contains("pub fn empty_q(&self) -> bool {"));
        assert!(rs.contains("pub fn tally(&self, names: &[String]) -> i64 {"));
        assert!(rs.contains("let mut names = names.to_vec();"));
        assert!(rs.contains("pub fn save(&self) -> Result<i64, String> {"));
        assert!(rs.contains("        Ok(self.items.len() as i64)"));
        assert!(rs.contains("pub async fn reload(&mut self) -> () {"));
        let m = emit_module_rust(&port_rails());
        assert!(m.starts_with("/// Port helpers.\n#[allow(dead_code, unused_imports)]\npub(crate) mod port_rails {"));
        assert!(m.contains("    use super::*;"));
        assert!(m.contains("    pub(crate) fn analyze(canon_root: &str) -> i64 {"));
    }
    #[test]
    fn emits_mut_rebind_for_mutated_struct_params() {
        let mut m = lowered("bump", vec![("inv", Type::Struct("Inventory".to_string()))], Type::i64(), "1");
        m.mutated_params.insert("inv".to_string());
        let rs = emit_module_rust(&ModuleSpec { name: "Ops".to_string(), line: 1, doc: vec![], methods: vec![m] });
        assert!(rs.contains("fn bump(inv: &Inventory) -> i64 {"));
        assert!(rs.contains("let mut inv = inv.clone();"));
    }
    #[test]
    fn reflects_module_and_struct_methods() {
        let helpers = reflect_module_methods(&[port_rails()], &[inventory()]);
        assert_eq!(helpers[0].name, "PortRails.analyze");
        assert_eq!(helpers[0].params, vec!["canon_root: string".to_string()]);
        assert_eq!(helpers[0].return_type, "i64");
        assert!(helpers[0].used_in_runtime);
        assert_eq!(helpers[0].effects, vec![Effect::Pure]);
        assert_eq!(helpers[1].return_type, "result<bool, string>");
        assert_eq!(helpers[1].effects, vec![Effect::Fallible]);
        let names: Vec<&str> = helpers.iter().map(|h| h.name.as_str()).collect();
        assert!(names.contains(&"Inventory#empty?"));
        assert!(names.contains(&"Inventory#tally"));
    }
    #[test]
    fn strip_outer_parens_handles_strings_tuples_and_unit() {
        assert_eq!(strip_outer_parens("(a == b)"), "a == b");
        assert_eq!(strip_outer_parens("((a + b))"), "a + b");
        assert_eq!(strip_outer_parens("()"), "()");
        assert_eq!(strip_outer_parens("(a, b)"), "(a, b)");
        assert_eq!(strip_outer_parens("(a + b) * c"), "(a + b) * c");
        assert_eq!(strip_outer_parens("(s == \")\" || s == \"(\")"), "s == \")\" || s == \"(\"");
        assert_eq!(strip_outer_parens("(ch == ')')"), "ch == ')'");
        assert_eq!(format_method_body("(self.items.is_empty())", false), vec!["self.items.is_empty()"]);
        assert_eq!(format_method_body("()", true), vec!["Ok(())"]);
    }
    #[test]
    fn rustc_accepts_emitted_impl_and_module() {
        let mut src = String::from("#[derive(Default)]\npub struct Inventory { pub items: Vec<String> }\n\n");
        src.push_str(&emit_struct_impl_rust(&inventory()));
        src.push_str("\n\n");
        src.push_str(&emit_module_rust(&port_rails()));
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        let rs = dir.join(format!("r2r_methods_live_{pid}.rs"));
        let out = dir.join(format!("r2r_methods_live_{pid}.rmeta"));
        std::fs::write(&rs, &src).expect("write emitted rs");
        let compile = std::process::Command::new("rustc")
            .args(["--edition", "2021", "--crate-type", "lib", "--emit=metadata", "-D", "warnings"])
            .arg(&rs).arg("-o").arg(&out).output().expect("invoke rustc");
        let _ = std::fs::remove_file(&rs);
        let _ = std::fs::remove_file(&out);
        let stderr = String::from_utf8_lossy(&compile.stderr);
        assert!(compile.status.success() && stderr.is_empty(),
            "rustc rejected emitted method code (status={}):\n{stderr}\n--- source ---\n{src}", compile.status);
    }
    #[test]
    fn mask_string_literals_handles_char_raw_and_escaped_strings() {
        assert!(!method_param_is_mutated(r#"format!("app={app} WHERE app = 1")"#, "app"));
        assert!(!method_param_is_mutated(r##"let s = r#"hello "world" app = 1"#;"##, "app"));
        assert!(!method_param_is_mutated(r##"let b = br#"app.push('x')"#;"##, "app"));
        assert!(method_param_is_mutated(r#"let s = r"\"; app.push('x');"#, "app"));
        assert!(method_param_is_mutated(r#"if c == '"' { app.push('x'); }"#, "app"));
        assert!(method_param_is_mutated(r#"if c == '\'' { app.push('x'); }"#, "app"));
        assert!(method_param_is_mutated(r#"let _: &'a str = s; app.push('x');"#, "app"));
    }
}
