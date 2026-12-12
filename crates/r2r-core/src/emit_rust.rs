//! Shared structured Rust source code builder and composition rewrite helpers.
//!
//! Provides deterministic, warning-free Rust emission primitives (`RustWriter`,
//! `RustStruct`, `RustEnum`, `RustFn`, `RustMatch`, `RustModule`) so domains
//! and intermediate representations avoid ad-hoc string templating.

/// Indentation-tracking deterministic Rust source writer (4-space indents).
#[derive(Debug, Clone, Default)]
pub struct RustWriter {
    buf: String,
    indent: usize,
}

impl RustWriter {
    pub fn new() -> Self { Self::default() }

    /// Emit a single line at the current indentation level.
    pub fn line(&mut self, text: impl AsRef<str>) -> &mut Self {
        let s = text.as_ref();
        if s.is_empty() {
            self.buf.push('\n');
        } else {
            for _ in 0..self.indent { self.buf.push_str("    "); }
            self.buf.push_str(s);
            self.buf.push('\n');
        }
        self
    }

    /// Emit a blank line.
    pub fn blank(&mut self) -> &mut Self { self.buf.push('\n'); self }

    /// Emit `///` doc comments (supports multi-line input).
    pub fn doc(&mut self, text: impl AsRef<str>) -> &mut Self {
        for l in text.as_ref().lines() {
            if l.is_empty() { self.line("///"); } else { self.line(format!("/// {l}")); }
        }
        self
    }

    /// Emit an outer attribute (`#[...]`). Accepts either `derive(Debug)` or `#[derive(Debug)]`.
    pub fn attr(&mut self, attr: impl AsRef<str>) -> &mut Self {
        let s = attr.as_ref().trim();
        if s.starts_with("#[") { self.line(s) } else { self.line(format!("#[{s}]")) }
    }

    /// Emit an inner crate/module attribute (`#![...]`).
    pub fn inner_attr(&mut self, attr: impl AsRef<str>) -> &mut Self {
        let s = attr.as_ref().trim();
        if s.starts_with("#![") { self.line(s) } else { self.line(format!("#![{s}]")) }
    }

    /// Emit `<header> { ... }` with an indented body.
    pub fn block(&mut self, header: impl AsRef<str>, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.line(format!("{} {{", header.as_ref()));
        self.indent(f);
        self.line("}")
    }

    /// Execute `f` with one additional level of indentation.
    pub fn indent(&mut self, f: impl FnOnce(&mut Self)) -> &mut Self {
        self.indent += 1;
        f(self);
        self.indent -= 1;
        self
    }

    /// Emit a multi-line raw Rust snippet indented at the current level.
    pub fn raw_indented(&mut self, raw: &str) -> &mut Self {
        for l in raw.lines() {
            if l.trim().is_empty() { self.blank(); } else { self.line(l); }
        }
        self
    }

    pub fn as_str(&self) -> &str { &self.buf }
    pub fn into_string(self) -> String { self.buf }
}

/// Field definition for [`RustStruct`] or struct variants of [`RustEnum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustField {
    pub vis: &'static str,
    pub name: String,
    pub ty: String,
    pub attrs: Vec<String>,
    pub doc: Option<String>,
}

impl RustField {
    pub fn new(name: impl Into<String>, ty: impl Into<String>) -> Self {
        Self { vis: "", name: name.into(), ty: ty.into(), attrs: Vec::new(), doc: None }
    }
    pub fn pub_field(name: impl Into<String>, ty: impl Into<String>) -> Self { Self::new(name, ty).vis("pub") }
    pub fn vis(mut self, vis: &'static str) -> Self { self.vis = vis; self }
    pub fn attr(mut self, attr: impl Into<String>) -> Self { self.attrs.push(attr.into()); self }
    pub fn doc(mut self, doc: impl Into<String>) -> Self { self.doc = Some(doc.into()); self }

    pub fn emit(&self, w: &mut RustWriter) {
        if let Some(d) = &self.doc { w.doc(d); }
        for a in &self.attrs { w.attr(a); }
        if self.vis.is_empty() {
            w.line(format!("{}: {},", self.name, self.ty));
        } else {
            w.line(format!("{} {}: {},", self.vis, self.name, self.ty));
        }
    }
}

fn emit_type_header(w: &mut RustWriter, doc: &Option<String>, derives: &[String], repr: &Option<String>, attrs: &[String]) {
    if let Some(d) = doc { w.doc(d); }
    if !derives.is_empty() { w.attr(format!("derive({})", derives.join(", "))); }
    if let Some(r) = repr { w.attr(format!("repr({r})")); }
    for a in attrs { w.attr(a); }
}

fn vis_prefix(vis: &str) -> String {
    if vis.is_empty() { String::new() } else { format!("{vis} ") }
}

/// Structured Rust `struct` builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustStruct {
    pub vis: &'static str,
    pub name: String,
    pub generics: Option<String>,
    pub doc: Option<String>,
    pub derives: Vec<String>,
    pub repr: Option<String>,
    pub attrs: Vec<String>,
    pub fields: Vec<RustField>,
}

impl RustStruct {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            vis: "pub", name: name.into(), generics: None, doc: None,
            derives: Vec::new(), repr: None, attrs: Vec::new(), fields: Vec::new(),
        }
    }
    pub fn vis(mut self, vis: &'static str) -> Self { self.vis = vis; self }
    pub fn generics(mut self, generics: impl Into<String>) -> Self { self.generics = Some(generics.into()); self }
    pub fn doc(mut self, doc: impl Into<String>) -> Self { self.doc = Some(doc.into()); self }
    pub fn derive(mut self, derive: impl Into<String>) -> Self { self.derives.push(derive.into()); self }
    pub fn derives<I, S>(mut self, derives: I) -> Self where I: IntoIterator<Item = S>, S: Into<String> {
        self.derives.extend(derives.into_iter().map(Into::into));
        self
    }
    pub fn repr(mut self, repr: impl Into<String>) -> Self { self.repr = Some(repr.into()); self }
    pub fn attr(mut self, attr: impl Into<String>) -> Self { self.attrs.push(attr.into()); self }
    pub fn field(mut self, field: RustField) -> Self { self.fields.push(field); self }
    pub fn pub_field(self, name: impl Into<String>, ty: impl Into<String>) -> Self {
        self.field(RustField::pub_field(name, ty))
    }

    pub fn emit(&self, w: &mut RustWriter) {
        emit_type_header(w, &self.doc, &self.derives, &self.repr, &self.attrs);
        let header = format!("{}struct {}{}", vis_prefix(self.vis), self.name, self.generics.as_deref().unwrap_or(""));
        w.block(header, |w| { for f in &self.fields { f.emit(w); } });
    }
}

/// Variant payload shape for [`RustEnum`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustVariant {
    Unit(String),
    Tuple(String, Vec<String>),
    Struct(String, Vec<RustField>),
}

impl RustVariant {
    pub fn unit(name: impl Into<String>) -> Self { Self::Unit(name.into()) }
    pub fn tuple<I, S>(name: impl Into<String>, types: I) -> Self where I: IntoIterator<Item = S>, S: Into<String> {
        Self::Tuple(name.into(), types.into_iter().map(Into::into).collect())
    }
    pub fn struct_variant(name: impl Into<String>, fields: Vec<RustField>) -> Self { Self::Struct(name.into(), fields) }

    pub fn emit(&self, w: &mut RustWriter) {
        match self {
            Self::Unit(name) => { w.line(format!("{name},")); }
            Self::Tuple(name, tys) => { w.line(format!("{name}({}),", tys.join(", "))); }
            Self::Struct(name, fields) => {
                w.line(format!("{name} {{"));
                w.indent(|w| { for f in fields { f.emit(w); } });
                w.line("},");
            }
        }
    }
}

/// Structured Rust `enum` builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustEnum {
    pub vis: &'static str,
    pub name: String,
    pub generics: Option<String>,
    pub doc: Option<String>,
    pub derives: Vec<String>,
    pub repr: Option<String>,
    pub attrs: Vec<String>,
    pub variants: Vec<RustVariant>,
}

impl RustEnum {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            vis: "pub", name: name.into(), generics: None, doc: None,
            derives: Vec::new(), repr: None, attrs: Vec::new(), variants: Vec::new(),
        }
    }
    pub fn vis(mut self, vis: &'static str) -> Self { self.vis = vis; self }
    pub fn generics(mut self, generics: impl Into<String>) -> Self { self.generics = Some(generics.into()); self }
    pub fn doc(mut self, doc: impl Into<String>) -> Self { self.doc = Some(doc.into()); self }
    pub fn derives<I, S>(mut self, derives: I) -> Self where I: IntoIterator<Item = S>, S: Into<String> {
        self.derives.extend(derives.into_iter().map(Into::into));
        self
    }
    pub fn repr(mut self, repr: impl Into<String>) -> Self { self.repr = Some(repr.into()); self }
    pub fn attr(mut self, attr: impl Into<String>) -> Self { self.attrs.push(attr.into()); self }
    pub fn variant(mut self, variant: RustVariant) -> Self { self.variants.push(variant); self }

    pub fn emit(&self, w: &mut RustWriter) {
        emit_type_header(w, &self.doc, &self.derives, &self.repr, &self.attrs);
        let header = format!("{}enum {}{}", vis_prefix(self.vis), self.name, self.generics.as_deref().unwrap_or(""));
        w.block(header, |w| { for v in &self.variants { v.emit(w); } });
    }
}

/// Structured Rust `fn` builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustFn {
    pub vis: &'static str,
    pub is_async: bool,
    pub is_const: bool,
    pub attrs: Vec<String>,
    pub doc: Option<String>,
    pub name: String,
    pub generics: Option<String>,
    pub params: Vec<(String, String)>,
    pub ret: Option<String>,
    pub body_lines: Vec<String>,
}

impl RustFn {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            vis: "pub", is_async: false, is_const: false, attrs: Vec::new(), doc: None,
            name: name.into(), generics: None, params: Vec::new(), ret: None, body_lines: Vec::new(),
        }
    }
    pub fn vis(mut self, vis: &'static str) -> Self { self.vis = vis; self }
    pub fn async_fn(mut self) -> Self { self.is_async = true; self }
    pub fn const_fn(mut self) -> Self { self.is_const = true; self }
    pub fn attr(mut self, attr: impl Into<String>) -> Self { self.attrs.push(attr.into()); self }
    pub fn doc(mut self, doc: impl Into<String>) -> Self { self.doc = Some(doc.into()); self }
    pub fn generics(mut self, generics: impl Into<String>) -> Self { self.generics = Some(generics.into()); self }
    pub fn param(mut self, name: impl Into<String>, ty: impl Into<String>) -> Self {
        self.params.push((name.into(), ty.into()));
        self
    }
    pub fn ret(mut self, ret: impl Into<String>) -> Self { self.ret = Some(ret.into()); self }
    pub fn line(mut self, line: impl Into<String>) -> Self { self.body_lines.push(line.into()); self }
    pub fn body_lines<I, S>(mut self, lines: I) -> Self where I: IntoIterator<Item = S>, S: Into<String> {
        self.body_lines.extend(lines.into_iter().map(Into::into));
        self
    }

    fn signature_header(&self) -> String {
        let vis = vis_prefix(self.vis);
        let c = if self.is_const { "const " } else { "" };
        let a = if self.is_async { "async " } else { "" };
        let gen = self.generics.as_deref().unwrap_or("");
        let params = self.params.iter()
            .map(|(n, t)| if t.is_empty() { n.clone() } else { format!("{n}: {t}") })
            .collect::<Vec<_>>().join(", ");
        match &self.ret {
            Some(r) => format!("{vis}{c}{a}fn {}{gen}({params}) -> {r}", self.name),
            None => format!("{vis}{c}{a}fn {}{gen}({params})", self.name),
        }
    }

    pub fn emit(&self, w: &mut RustWriter) {
        self.emit_with_body(w, |w| { for l in &self.body_lines { w.raw_indented(l); } });
    }

    pub fn emit_with_body(&self, w: &mut RustWriter, body: impl FnOnce(&mut RustWriter)) {
        if let Some(d) = &self.doc { w.doc(d); }
        for a in &self.attrs { w.attr(a); }
        w.block(self.signature_header(), body);
    }
}

/// Structured Rust `match` expression builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustMatch {
    pub scrutinee: String,
    pub arms: Vec<(String, String, bool)>,
}

impl RustMatch {
    pub fn new(scrutinee: impl Into<String>) -> Self { Self { scrutinee: scrutinee.into(), arms: Vec::new() } }
    pub fn arm(mut self, pattern: impl Into<String>, expr: impl Into<String>) -> Self {
        let body = expr.into();
        let is_block = body.contains('\n');
        self.arms.push((pattern.into(), body, is_block));
        self
    }
    pub fn arm_block(mut self, pattern: impl Into<String>, body: impl Into<String>) -> Self {
        self.arms.push((pattern.into(), body.into(), true));
        self
    }
    pub fn emit(&self, w: &mut RustWriter) {
        w.block(format!("match {}", self.scrutinee), |w| {
            for (pat, body, is_block) in &self.arms {
                if *is_block {
                    w.block(format!("{pat} =>"), |w| { w.raw_indented(body); });
                } else {
                    w.line(format!("{pat} => {body},"));
                }
            }
        });
    }
}

/// Top-level Rust module builder with compose-mode inner-attribute stripping
/// and local `crate::` -> `super::` import rewriting.
#[derive(Debug, Clone, Default)]
pub struct RustModule {
    pub header: Option<String>,
    pub inner_attrs: Vec<String>,
    pub compose_mode: bool,
    pub local_mods: Vec<String>,
    pub mods: Vec<String>,
    pub uses: Vec<String>,
    pub body: String,
}

impl RustModule {
    pub fn new() -> Self { Self::default() }
    pub fn header(mut self, comment: impl Into<String>) -> Self { self.header = Some(comment.into()); self }
    pub fn inner_attr(mut self, attr: impl Into<String>) -> Self { self.inner_attrs.push(attr.into()); self }
    pub fn compose_mode(mut self, enabled: bool) -> Self { self.compose_mode = enabled; self }
    pub fn local_mod(mut self, name: impl Into<String>) -> Self { self.local_mods.push(name.into()); self }
    pub fn local_mods<I, S>(mut self, mods: I) -> Self where I: IntoIterator<Item = S>, S: Into<String> {
        self.local_mods.extend(mods.into_iter().map(Into::into));
        self
    }
    pub fn mod_decl(mut self, decl: impl Into<String>) -> Self {
        let s = decl.into();
        let t = s.trim();
        self.mods.push(if t.ends_with(';') { t.to_string() } else { format!("pub mod {t};") });
        self
    }
    pub fn use_path(mut self, path: impl Into<String>) -> Self {
        let s = path.into();
        let t = s.trim();
        self.uses.push(if t.starts_with("use ") && t.ends_with(';') { t.to_string() } else { format!("use {t};") });
        self
    }
    pub fn items(mut self, f: impl FnOnce(&mut RustWriter)) -> Self {
        let mut w = RustWriter::new();
        f(&mut w);
        if !self.body.is_empty() && !self.body.ends_with("\n\n") {
            if !self.body.ends_with('\n') { self.body.push('\n'); }
            self.body.push('\n');
        }
        self.body.push_str(w.as_str());
        self
    }

    pub fn emit(&self) -> String {
        let mut w = RustWriter::new();
        if let Some(hdr) = &self.header {
            for l in hdr.lines() {
                if l.starts_with("//") { w.line(l); } else if l.is_empty() { w.line("//"); } else { w.line(format!("// {l}")); }
            }
            w.blank();
        }
        if !self.compose_mode && !self.inner_attrs.is_empty() {
            for a in &self.inner_attrs { w.inner_attr(a); }
            w.blank();
        }
        if !self.mods.is_empty() { for m in &self.mods { w.line(m); } w.blank(); }
        if !self.uses.is_empty() { for u in &self.uses { w.line(u); } w.blank(); }
        if !self.body.is_empty() { w.buf.push_str(&self.body); }
        let mut out = w.into_string();
        if self.compose_mode {
            out = strip_inner_crate_attrs(&out);
            if !self.local_mods.is_empty() {
                let refs: Vec<&str> = self.local_mods.iter().map(String::as_str).collect();
                out = rewrite_crate_root_imports(&out, &refs);
            }
        }
        out
    }
}

/// Strip crate-level inner attributes (`#![...]`, single- or multi-line) so a
/// standalone crate `lib.rs` can be embedded as `mod <part>/mod.rs`.
pub fn strip_inner_crate_attrs(src: &str) -> String {
    let had_trailing_nl = src.ends_with('\n');
    let mut kept = Vec::new();
    let mut depth: usize = 0;
    for line in src.lines() {
        if depth > 0 {
            for b in line.bytes() {
                if b == b'[' { depth += 1; } else if b == b']' { depth = depth.saturating_sub(1); }
            }
            continue;
        }
        if let Some(rest) = line.trim_start().strip_prefix("#![") {
            let mut d: usize = 1;
            for b in rest.bytes() {
                if b == b'[' { d += 1; } else if b == b']' { d = d.saturating_sub(1); }
            }
            depth = d;
            continue;
        }
        kept.push(line);
    }
    let mut out = kept.join("\n");
    if had_trailing_nl && !out.is_empty() { out.push('\n'); }
    out
}

/// Rewrite `crate::<mod>` references to `<replacement><mod>` for registered local
/// sibling module prefixes, skipping line/block comments, char literals, normal
/// strings, raw strings, and identifier suffixes such as `my_crate::`.
pub fn rewrite_crate_imports(src: &str, local_mods: &[&str], replacement: &str) -> String {
    if local_mods.is_empty() { return src.to_string(); }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            out.push_str(&src[start..i]);
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' { depth += 1; i += 2; }
                else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' { depth -= 1; i += 2; }
                else { i += 1; }
            }
            out.push_str(&src[start..i]);
            continue;
        }
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident {
            if let Some(end) = scan_raw_string(bytes, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
        }
        if bytes[i] == b'\'' {
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                out.push_str(&src[i..i + 4]);
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] != b'\'' && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.push_str(&src[i..i + 3]);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() { i += 2; continue; }
                if bytes[i] == b'"' { i += 1; break; }
                i += 1;
            }
            out.push_str(&src[start..i]);
            continue;
        }
        if !prev_is_ident && src[i..].starts_with("crate::") {
            let after = &src[i + 7..];
            let rewrite = if let Some(rest) = after.strip_prefix('{') {
                braced_all_local(rest, local_mods)
            } else {
                let len = after.bytes().take_while(|&b| is_ident_byte(b)).count();
                let ident = &after[..len];
                !ident.is_empty() && local_mods.contains(&ident)
            };
            if rewrite {
                out.push_str(replacement);
                i += 7;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Rewrite `crate::<mod>` references to `super::<mod>` for registered local
/// sibling module prefixes, skipping comments and string literals.
pub fn rewrite_crate_root_imports(src: &str, local_mods: &[&str]) -> String {
    rewrite_crate_imports(src, local_mods, "super::")
}

/// Rewrite `crate::<mod>` references to `self::<mod>` for code living in a
/// root module, skipping comments and string literals.
pub fn rewrite_crate_to_self(src: &str, local_mods: &[&str]) -> String {
    rewrite_crate_imports(src, local_mods, "self::")
}

fn scan_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = if bytes[i] == b'r' {
        i + 1
    } else if matches!(bytes[i], b'b' | b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
        i + 2
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' { hashes += 1; j += 1; }
    if j >= bytes.len() || bytes[j] != b'"' { return None; }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while matched < hashes && k < bytes.len() && bytes[k] == b'#' { matched += 1; k += 1; }
            if matched == hashes { return Some(k); }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn is_ident_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' }

fn braced_all_local(rest: &str, local_mods: &[&str]) -> bool {
    let Some(close) = rest.find('}') else { return false; };
    let mut count = 0;
    for item in rest[..close].split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() { continue; }
        let len = trimmed.bytes().take_while(|&b| is_ident_byte(b)).count();
        let ident = &trimmed[..len];
        if ident.is_empty() || !local_mods.contains(&ident) { return false; }
        count += 1;
    }
    count > 0
}

#[cfg(test)]
mod tests {
    use super::{rewrite_crate_imports, rewrite_crate_root_imports, rewrite_crate_to_self};

    #[test]
    fn rewrite_crate_imports_handles_strings_raw_strings_comments_and_idents() {
        let src = concat!(
            "use crate::foo::A;\n",
            "use crate::{foo, bar};\n",
            "use my_crate::foo::B;\n",
            "// crate::foo in line comment\n",
            "/* crate::foo /* nested crate::foo */ */\n",
            "let s = \"crate::foo\\\"still crate::foo\";\n",
            "let r = r#\"crate::foo \"quote\"\"#;\n",
            "let q = '\"'; use crate::foo::C;\n",
        );
        let to_self = rewrite_crate_to_self(src, &["foo", "bar"]);
        assert!(to_self.contains("use self::foo::A;"));
        assert!(to_self.contains("use self::{foo, bar};"));
        assert!(to_self.contains("use my_crate::foo::B;"));
        assert!(to_self.contains("// crate::foo in line comment"));
        assert!(to_self.contains("/* crate::foo /* nested crate::foo */ */"));
        assert!(to_self.contains("let s = \"crate::foo\\\"still crate::foo\";"));
        assert!(to_self.contains("let r = r#\"crate::foo \"quote\"\"#;"));
        assert!(to_self.contains("let q = '\"'; use self::foo::C;"));
        let to_super = rewrite_crate_root_imports("use crate::foo::X;", &["foo"]);
        assert_eq!(to_super, "use super::foo::X;");
        assert_eq!(rewrite_crate_imports("use crate::foo::X;", &["foo"], "pkg::"), "use pkg::foo::X;");
    }
}
