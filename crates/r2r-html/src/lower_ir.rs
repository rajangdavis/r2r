//! Lowering of r2r-html HtmlIr template units into a validated narrow-waist r2r_ir::IrModule.
//!
//! Naming contract (locked for r2r-cli): views lower to render_<name>, partials to partial_<name>
//! and layouts to layout_<name>(yield_body: Str, <locals...>, slot_<name>: Str...). r2r-ir has no
//! Str + Str operator, so fragments accumulate through the variadic, pure html::concat capability;
//! escaping/asset/translation/CSRF resolve through their matching html::* capabilities.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::types::{ScalarType, Type};
use r2r_ir::{
    validate_module, ArithMode, BinOp, CapabilityDecl, CapabilityId, EffectMask, IrError, IrExpr, IrFn, IrLit,
    IrModule, IrParam, IrStmt, IrType, UnaryOp, CAP_HTML_ASSET_PATH, CAP_HTML_CONCAT, CAP_HTML_CSRF_TOKEN,
    CAP_HTML_ESCAPE, CAP_HTML_TRANSLATE,
};

use crate::emit_helpers::{build_importmap_html, html_escape_static};
use crate::ir::{sanitize_ident, AttrSegment, BlockTagAttr, BlockTagKind, HtmlIr, LayoutSpec, PartialSpec, SignedHelperKind, TagAttr, TagAttrValue, TemplateNode, ViewSpec};
use crate::template_block_tags::signed_helper_var;
use crate::locales::{resolve_translation_key, split_template_segments, TranslationSegment};
use crate::reader::read_html;
use crate::template::{split_parent_prefix, var_root};

/// Deterministic, fail-closed upper bound for '{% for %}' lowering.
const MAX_LOOP_ITERS: u64 = 4096;

/// Lowers one analysed r2r-html unit into a validated Tier-0 IrModule.
pub fn lower_html_ir(ir: &HtmlIr) -> Result<IrModule, CompileError> {
    let mut lowerer = Lowerer { ir, caps: BTreeSet::new(), fresh: 0 };
    let mut functions: Vec<IrFn> = Vec::new();
    for layout in &ir.layouts { functions.push(lowerer.lower_layout(layout)); }
    for partial in &ir.partials { functions.push(lowerer.lower_partial(partial)); }
    for view in &ir.views { functions.push(lowerer.lower_view(view)); }
    let mut module = IrModule::new(ir.name.clone(), "web");
    for &id in &lowerer.caps { module.capabilities.push(capability_decl(id)); }
    let effects = module.capabilities.iter().fold(EffectMask::EMPTY, |acc, cap| acc.union(cap.effects));
    for function in &mut functions { function.effects = effects; }
    module.functions = functions;
    validate_module(&module).map_err(|errors| to_compile_error(ir, errors))?;
    Ok(module)
}

/// Parses an r2r-html views unit from source and lowers it to a validated Tier-0 IrModule.
pub fn lower_to_ir(path: &Path, source: &str) -> Result<IrModule, CompileError> {
    let ir = read_html(&path.to_string_lossy(), source)?;
    lower_html_ir(&ir)
}

fn capability_decl(id: &'static str) -> CapabilityDecl {
    let (provider, op) = id.split_once("::").unwrap_or(("html", id));
    let takes = match id {
        CAP_HTML_ESCAPE | CAP_HTML_ASSET_PATH => vec![IrType::Str],
        CAP_HTML_TRANSLATE | CAP_HTML_CONCAT => vec![IrType::Str, IrType::Str],
        _ => Vec::new(),
    };
    CapabilityDecl {
        id: CapabilityId::new(id), provider: provider.to_string(), op: op.to_string(),
        takes, gives: IrType::Str, effects: EffectMask::EMPTY, doc: None,
    }
}

fn to_compile_error(ir: &HtmlIr, errors: Vec<IrError>) -> CompileError {
    let line = ir.views.first().map(|view| view.line).unwrap_or(1).max(1);
    let span = Span { line, col: 1, end_line: line, end_col: 1 };
    let diagnostics = errors.into_iter().map(|err| {
        Diagnostic::at(&ir.source, span, err.code, format!("{}: {}", err.location, err.message))
    }).collect();
    CompileError::from_diagnostics(diagnostics)
}

/// Maps an r2r-core type onto the closed r2r-ir type universe.
fn lower_type(ty: &Type) -> IrType {
    match ty {
        Type::Scalar(ScalarType::String) => IrType::Str,
        Type::Scalar(ScalarType::Bool) => IrType::Bool,
        Type::Scalar(ScalarType::I32) => IrType::I32,
        Type::Scalar(ScalarType::I64) | Type::IntLit => IrType::I64,
        Type::Scalar(ScalarType::F64) => IrType::F64,
        Type::List(inner) => IrType::Vec(Box::new(lower_type(inner))),
        Type::Opt(inner) => IrType::Option(Box::new(lower_type(inner))),
        Type::Map(value) => IrType::Map(Box::new(IrType::Str), Box::new(lower_type(value))),
        Type::Set(elem) => IrType::Vec(Box::new(lower_type(elem))),
        Type::Result(ok, err) => IrType::Result { ok: Box::new(lower_type(ok)), err: Box::new(lower_type(err)) },
        Type::Struct(name) | Type::TaggedEnum(name) | Type::Opaque(name) => IrType::Named(name.clone()),
        Type::Secret(k) => IrType::Named(k.rust_type().to_string()),
        Type::Enum { name, .. } | Type::Newtype { name, .. } => IrType::Named(name.clone()),
        Type::Nil | Type::Unit => IrType::Unit,
    }
}

fn view_fn_name(name: &str) -> String { format!("render_{}", sanitize_ident(name)) }
fn partial_fn_name(name: &str) -> String { format!("partial_{}", sanitize_ident(name)) }
fn layout_fn_name(name: &str) -> String { format!("layout_{}", sanitize_ident(name)) }
fn slot_param(slot: &str) -> String { format!("slot_{}", sanitize_ident(slot)) }

#[derive(Clone)]
struct LowerLoopScope {
    item: String,
    rust_var: String,
    idx_var: String,
    len_var: String,
}

/// Lowers `item.author.username`, `../var`, and `loop.*` paths into Tier-0 IR expressions.
fn var_expr(path: &str, ctx: &NodeCtx) -> IrExpr {
    if let Some(field) = path.strip_prefix("loop.") {
        if let Some(top) = ctx.loop_scopes.last() {
            return match field {
                "index" => IrExpr::Binary { op: BinOp::Add(ArithMode::Saturating), lhs: Box::new(IrExpr::Var(top.idx_var.clone())), rhs: Box::new(IrExpr::Lit(IrLit::I64(1))) },
                "index0" => IrExpr::Var(top.idx_var.clone()),
                "first" => IrExpr::Binary { op: BinOp::Eq, lhs: Box::new(IrExpr::Var(top.idx_var.clone())), rhs: Box::new(IrExpr::Lit(IrLit::I64(0))) },
                "last" => IrExpr::Binary {
                    op: BinOp::Eq,
                    lhs: Box::new(IrExpr::Binary { op: BinOp::Add(ArithMode::Saturating), lhs: Box::new(IrExpr::Var(top.idx_var.clone())), rhs: Box::new(IrExpr::Lit(IrLit::I64(1))) }),
                    rhs: Box::new(IrExpr::Var(top.len_var.clone())),
                },
                "length" => IrExpr::Var(top.len_var.clone()),
                _ => IrExpr::Lit(IrLit::Str(String::new())),
            };
        }
    }
    let (climb, rest) = split_parent_prefix(path);
    let mut segments = rest.split('.');
    let root = segments.next().unwrap_or(rest);
    let visible = ctx.loop_scopes.len().saturating_sub(climb);
    let resolved_root = ctx.loop_scopes[..visible]
        .iter()
        .rev()
        .find(|s| s.item == root)
        .map(|s| s.rust_var.clone())
        .unwrap_or_else(|| root.to_string());
    let mut expr = IrExpr::Var(resolved_root);
    for segment in segments {
        expr = IrExpr::Field { base: Box::new(expr), field: segment.to_string() };
    }
    expr
}

fn collect_slots(nodes: &[TemplateNode]) -> BTreeSet<String> {
    let mut slots = BTreeSet::new();
    for node in nodes {
        match node {
            TemplateNode::YieldSlot { slot, .. } => { slots.insert(slot.clone()); }
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                slots.extend(collect_slots(then_branch));
                slots.extend(collect_slots(else_branch));
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. } | TemplateNode::CacheBlock { body, .. } => slots.extend(collect_slots(body)),
            _ => {}
        }
    }
    slots
}



/// Scope available while lowering a template node list.
struct NodeCtx {
    scope_kind: &'static str,
    scope_name: String,
    yield_var: Option<&'static str>,
    locals: BTreeMap<String, Type>,
    loop_scopes: Vec<LowerLoopScope>,
}

impl NodeCtx {
    fn with_loop(&self, locals: BTreeMap<String, Type>, scope: LowerLoopScope) -> Self {
        let mut loop_scopes = self.loop_scopes.clone();
        loop_scopes.push(scope);
        Self { scope_kind: self.scope_kind, scope_name: self.scope_name.clone(), yield_var: self.yield_var, locals, loop_scopes }
    }
}

struct Lowerer<'a> {
    ir: &'a HtmlIr,
    caps: BTreeSet<&'static str>,
    fresh: usize,
}

impl Lowerer<'_> {
    fn cap(&mut self, id: &'static str, args: Vec<IrExpr>) -> IrExpr {
        self.caps.insert(id);
        IrExpr::CapCall { cap: CapabilityId::new(id), args }
    }

    /// Concatenates fragments through balanced html::concat calls (depth O(log n)).
    fn concat(&mut self, parts: Vec<IrExpr>) -> IrExpr {
        let mut layer = parts;
        if layer.is_empty() { return IrExpr::Lit(IrLit::Str(String::new())); }
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len() / 2 + 1);
            let mut iter = layer.into_iter();
            while let Some(left) = iter.next() {
                match iter.next() {
                    Some(right) => next.push(self.cap(CAP_HTML_CONCAT, vec![left, right])),
                    None => next.push(left),
                }
            }
            layer = next;
        }
        layer.pop().expect("concat layer is non-empty")
    }

    fn append(&mut self, out: &str, piece: IrExpr, stmts: &mut Vec<IrStmt>) {
        let value = self.concat(vec![IrExpr::Var(out.to_string()), piece]);
        stmts.push(IrStmt::Assign { target: out.to_string(), value });
    }

    fn fresh_name(&mut self, prefix: &str) -> String {
        self.fresh += 1;
        format!("__{prefix}{}", self.fresh)
    }

    fn new_str_local(name: &str) -> IrStmt {
        IrStmt::Let { name: name.to_string(), mutable: true, ty: Some(IrType::Str), value: IrExpr::Lit(IrLit::Str(String::new())) }
    }

    fn render_body(&mut self, nodes: &[TemplateNode], ctx: &NodeCtx) -> Vec<IrStmt> {
        let mut stmts = vec![Self::new_str_local("out")];
        self.lower_nodes(nodes, "out", ctx, &mut stmts);
        stmts.push(IrStmt::Return(Some(IrExpr::Var("out".to_string()))));
        stmts
    }

    /// Resolves the r2r-core type of every layout parameter from the first view selecting it.
    fn layout_param_types(&self, layout: &LayoutSpec) -> BTreeMap<String, Type> {
        let mut types: BTreeMap<String, Type> = BTreeMap::new();
        for view in &self.ir.views {
            if !self.ir.resolved_layout(view).is_some_and(|l| l.name == layout.name) { continue; }
            for name in &layout.referenced_vars {
                if let Some(local) = view.locals.iter().find(|local| &local.name == name) {
                    types.entry(name.clone()).or_insert_with(|| local.ty.clone());
                }
            }
        }
        for name in &layout.referenced_vars { types.entry(name.clone()).or_insert_with(Type::string); }
        types
    }

    fn make_fn(&mut self, name: String, params: Vec<IrParam>, body: Vec<IrStmt>, doc: String) -> IrFn {
        IrFn { name, public: true, params, ret: IrType::Str, effects: EffectMask::EMPTY, body, doc: Some(doc), mut_self_state: None }
    }

    fn lower_layout(&mut self, layout: &LayoutSpec) -> IrFn {
        let param_types = self.layout_param_types(layout);
        let slots = collect_slots(&layout.nodes);
        let mut params = vec![IrParam::new("yield_body", IrType::Str)];
        for name in &layout.referenced_vars {
            if !slots.contains(name) {
                params.push(IrParam::new(name.clone(), param_types.get(name).map_or(IrType::Str, lower_type)));
            }
        }
        for slot in &slots { params.push(IrParam::new(slot_param(slot), IrType::Str)); }
        let ctx = NodeCtx { scope_kind: "layout", scope_name: layout.name.clone(), yield_var: Some("yield_body"), locals: param_types, loop_scopes: Vec::new() };
        let body = self.render_body(&layout.nodes, &ctx);
        self.make_fn(layout_fn_name(&layout.name), params, body, format!("Tier-0 layout {} lowered from r2r-html", layout.name))
    }

    fn lower_partial(&mut self, partial: &PartialSpec) -> IrFn {
        let params = partial.locals.iter().map(|l| IrParam::new(l.name.clone(), lower_type(&l.ty))).collect();
        let locals = partial.locals.iter().map(|l| (l.name.clone(), l.ty.clone())).collect();
        let ctx = NodeCtx { scope_kind: "partial", scope_name: partial.name.clone(), yield_var: None, locals, loop_scopes: Vec::new() };
        let body = self.render_body(&partial.nodes, &ctx);
        self.make_fn(partial_fn_name(&partial.name), params, body, format!("Tier-0 partial {} lowered from r2r-html", partial.name))
    }

    fn lower_view(&mut self, view: &ViewSpec) -> IrFn {
        let params = view.locals.iter().map(|l| IrParam::new(l.name.clone(), lower_type(&l.ty))).collect();
        let locals: BTreeMap<String, Type> = view.locals.iter().map(|l| (l.name.clone(), l.ty.clone())).collect();
        let ctx = NodeCtx { scope_kind: "view", scope_name: view.name.clone(), yield_var: None, locals: locals.clone(), loop_scopes: Vec::new() };
        let mut stmts = vec![Self::new_str_local("out")];
        self.lower_nodes(&view.nodes, "out", &ctx, &mut stmts);
        let layout = self.ir.resolved_layout(view).map(|l| (l.name.clone(), l.referenced_vars.iter().cloned().collect::<BTreeSet<String>>(), collect_slots(&l.nodes)));
        match layout {
            None => stmts.push(IrStmt::Return(Some(IrExpr::Var("out".to_string())))),
            Some((layout_name, referenced, slots)) => {
                let mut contents = BTreeMap::new();
                crate::emit_slots::collect_slots_ast(self.ir, &view.nodes, &mut contents);
                let mut args = vec![IrExpr::Var("out".to_string())];
                for name in &referenced {
                    if slots.contains(name) { continue; }
                    args.push(if locals.contains_key(name) { IrExpr::Var(name.clone()) } else { IrExpr::Lit(IrLit::Str(String::new())) });
                }
                for slot in &slots {
                    let var = format!("__slot_{}", sanitize_ident(slot));
                    stmts.push(Self::new_str_local(&var));
                    if let Some(body) = contents.get(slot) { self.lower_nodes(body, &var, &ctx, &mut stmts); }
                    args.push(IrExpr::Var(var));
                }
                stmts.push(IrStmt::Return(Some(IrExpr::Call { func: layout_fn_name(&layout_name), args })));
            }
        }
        self.make_fn(view_fn_name(&view.name), params, stmts, format!("Tier-0 view {} lowered from r2r-html", view.name))
    }

    fn lower_nodes(&mut self, nodes: &[TemplateNode], out: &str, ctx: &NodeCtx, stmts: &mut Vec<IrStmt>) {
        for node in nodes { self.lower_node(node, out, ctx, stmts); }
    }

    fn lower_image_tag(&mut self, logical: &str, attrs: &[TagAttr], out: &str, ctx: &NodeCtx, stmts: &mut Vec<IrStmt>) {
        let mut parts = Vec::new();
        let mut head = String::from("<img");
        for attr in attrs {
            match &attr.value {
                TagAttrValue::Static(v) => head.push_str(&format!(" {}=\"{}\"", attr.name, html_escape_static(v))),
                TagAttrValue::Bool(true) => head.push_str(&format!(" {}=\"{}\"", attr.name, attr.name)),
                TagAttrValue::Bool(false) => {}
                TagAttrValue::Var(v) => {
                    head.push_str(&format!(" {}=\"", attr.name));
                    parts.push(IrExpr::Lit(IrLit::Str(std::mem::take(&mut head))));
                    parts.push(self.cap(CAP_HTML_ESCAPE, vec![var_expr(v, ctx)]));
                    head.push('"');
                }
            }
        }
        head.push_str(" src=\"");
        parts.push(IrExpr::Lit(IrLit::Str(head)));
        parts.push(self.cap(CAP_HTML_ASSET_PATH, vec![IrExpr::Lit(IrLit::Str(logical.to_string()))]));
        parts.push(IrExpr::Lit(IrLit::Str("\" />".to_string())));
        let img = self.concat(parts);
        self.append(out, img, stmts);
    }

    fn lower_signed_helper(&mut self, kind: &SignedHelperKind, ctx: &NodeCtx) -> IrExpr {
        signed_helper_var(kind).map_or_else(|| IrExpr::Lit(IrLit::Str(String::new())), |v| self.cap(CAP_HTML_ESCAPE, vec![var_expr(v, ctx)]))
    }
    fn push_attr_segs(&mut self, segs: &[AttrSegment], tail: &mut String, parts: &mut Vec<IrExpr>, ctx: &NodeCtx) {
        for seg in segs {
            match seg {
                AttrSegment::Lit(s) => tail.push_str(&html_escape_static(s)),
                AttrSegment::Expr(n) => {
                    if !tail.is_empty() { parts.push(IrExpr::Lit(IrLit::Str(std::mem::take(tail)))); }
                    match n.as_ref() {
                        TemplateNode::EscapedVar { name, .. } | TemplateNode::RawVar { name, .. } | TemplateNode::SanitizedVar { name, .. } => parts.push(self.cap(CAP_HTML_ESCAPE, vec![var_expr(name, ctx)])),
                        TemplateNode::SignedHelper { kind, .. } => parts.push(self.lower_signed_helper(kind, ctx)),
                        TemplateNode::AssetPath { logical, .. } => parts.push(self.cap(CAP_HTML_ASSET_PATH, vec![IrExpr::Lit(IrLit::Str(logical.clone()))])),
                        _ => {}
                    }
                }
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn lower_block_tag(&mut self, kind: BlockTagKind, path: &[AttrSegment], attrs: &[BlockTagAttr], method: Option<&str>, multipart: bool, accept_charset: Option<&str>, body: &[TemplateNode], out: &str, ctx: &NodeCtx, stmts: &mut Vec<IrStmt>) {
        let (mut parts, mut tail) = (Vec::new(), String::new());
        let push_attrs = |this: &mut Self, p: &mut Vec<IrExpr>, t: &mut String| for a in attrs { match a { BlockTagAttr::Static { name, segments } => { t.push_str(&format!(" {name}=\"")); this.push_attr_segs(segments, t, p, ctx); t.push('"'); } BlockTagAttr::Bool { name, value: true } => t.push_str(&format!(" {name}=\"{name}\"")), BlockTagAttr::Bool { value: false, .. } => {} } };
        let close = match kind {
            BlockTagKind::LinkTo => { tail.push_str("<a"); push_attrs(self, &mut parts, &mut tail); tail.push_str(" href=\""); self.push_attr_segs(path, &mut tail, &mut parts, ctx); tail.push_str("\">"); "</a>" }
            BlockTagKind::ButtonTo => { let verb = method.unwrap_or("post"); tail.push_str(&format!("<form class=\"button_to\" method=\"{}\" action=\"", if verb == "get" { "get" } else { "post" })); self.push_attr_segs(path, &mut tail, &mut parts, ctx); tail.push_str("\">"); if verb != "get" && verb != "post" { tail.push_str(&format!("<input type=\"hidden\" name=\"_method\" value=\"{verb}\">")); } tail.push_str("<button"); push_attrs(self, &mut parts, &mut tail); tail.push_str(" type=\"submit\">"); "</button></form>" }
            BlockTagKind::FormWith => { tail.push_str("<form"); push_attrs(self, &mut parts, &mut tail); let has = |n: &str| attrs.iter().any(|a| matches!(a, BlockTagAttr::Static { name, .. } if name == n)); if !path.is_empty() && !has("action") { tail.push_str(" action=\""); self.push_attr_segs(path, &mut tail, &mut parts, ctx); tail.push('"'); } if let Some(ac) = accept_charset { if !has("accept-charset") { tail.push_str(&format!(" accept-charset=\"{}\"", html_escape_static(ac))); } } if multipart && !has("enctype") { tail.push_str(" enctype=\"multipart/form-data\""); } if let Some(m) = method { if !has("method") { tail.push_str(&format!(" method=\"{}\"", html_escape_static(m))); } } tail.push('>'); "</form>" }
        };
        if !tail.is_empty() { parts.push(IrExpr::Lit(IrLit::Str(tail))); }
        let open = self.concat(parts); self.append(out, open, stmts); self.lower_nodes(body, out, ctx, stmts); self.append(out, IrExpr::Lit(IrLit::Str(close.into())), stmts);
    }

    fn lower_node(&mut self, node: &TemplateNode, out: &str, ctx: &NodeCtx, stmts: &mut Vec<IrStmt>) {
        match node {
            TemplateNode::Literal(text) => if !text.is_empty() { self.append(out, IrExpr::Lit(IrLit::Str(text.clone())), stmts); },
            TemplateNode::EscapedVar { name, .. } | TemplateNode::SanitizedVar { name, .. }
            | TemplateNode::SanitizedProfileVar { name, .. } | TemplateNode::EditableProfileVar { name, .. } => {
                let escaped = self.cap(CAP_HTML_ESCAPE, vec![var_expr(name, ctx)]);
                self.append(out, escaped, stmts);
            }
            TemplateNode::RawVar { name, .. } => self.append(out, var_expr(name, ctx), stmts),
            TemplateNode::Yield { .. } => {
                let value = ctx.yield_var.map_or_else(|| IrExpr::Lit(IrLit::Str(String::new())), |n| IrExpr::Var(n.to_string()));
                self.append(out, value, stmts);
            }
            TemplateNode::YieldSlot { slot, .. } => self.append(out, IrExpr::Var(slot_param(slot)), stmts),
            TemplateNode::ContentFor { .. } | TemplateNode::Args { .. } => {}
            TemplateNode::AssetPath { logical, .. } => {
                let path = self.cap(CAP_HTML_ASSET_PATH, vec![IrExpr::Lit(IrLit::Str(logical.clone()))]);
                self.append(out, path, stmts);
            }
            TemplateNode::ImageTag { logical, attrs, .. } => self.lower_image_tag(logical, attrs, out, ctx, stmts),
            TemplateNode::ImportmapTags { .. } => {
                self.append(out, IrExpr::Lit(IrLit::Str(build_importmap_html(&self.ir.options))), stmts);
            }
            TemplateNode::CsrfToken { .. } => {
                let token = self.cap(CAP_HTML_CSRF_TOKEN, Vec::new());
                self.append(out, token, stmts);
            }
            TemplateNode::SignedHelper { kind, .. } => {
                let piece = self.lower_signed_helper(kind, ctx);
                self.append(out, piece, stmts);
            }
            TemplateNode::BlockTag { kind, path, attrs, method, multipart, accept_charset, body, .. } => {
                self.lower_block_tag(*kind, path, attrs, method.as_deref(), *multipart, accept_charset.as_deref(), body, out, ctx, stmts);
            }
            TemplateNode::If { cond, empty_check, then_branch, else_branch, .. } => {
                let (mut then_body, mut else_body) = (Vec::new(), Vec::new());
                self.lower_nodes(then_branch, out, ctx, &mut then_body);
                self.lower_nodes(else_branch, out, ctx, &mut else_body);
                let cond_ir = if *empty_check {
                    match (!cond.contains('.')).then(|| ctx.locals.get(var_root(cond))).flatten() {
                        Some(Type::Opt(_)) => IrExpr::MethodCall { receiver: Box::new(var_expr(cond, ctx)), method: "is_none".to_string(), args: Vec::new() },
                        Some(Type::Scalar(ScalarType::Bool | ScalarType::I32 | ScalarType::I64 | ScalarType::F64)) => IrExpr::Lit(IrLit::Bool(false)),
                        _ => IrExpr::MethodCall { receiver: Box::new(var_expr(cond, ctx)), method: "is_empty".to_string(), args: Vec::new() },
                    }
                } else if cond.starts_with("loop.") {
                    var_expr(cond, ctx)
                } else {
                    match (!cond.contains('.')).then(|| ctx.locals.get(var_root(cond))).flatten() {
                        Some(Type::Scalar(ScalarType::Bool)) => var_expr(cond, ctx),
                        Some(Type::Scalar(ScalarType::I32)) => IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(var_expr(cond, ctx)), rhs: Box::new(IrExpr::Lit(IrLit::I32(0))) },
                        Some(Type::Scalar(ScalarType::I64) | Type::IntLit) => IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(var_expr(cond, ctx)), rhs: Box::new(IrExpr::Lit(IrLit::I64(0))) },
                        Some(Type::Scalar(ScalarType::F64)) => IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(var_expr(cond, ctx)), rhs: Box::new(IrExpr::Lit(IrLit::F64(0.0))) },
                        Some(Type::Opt(_)) => IrExpr::MethodCall { receiver: Box::new(var_expr(cond, ctx)), method: "is_some".to_string(), args: Vec::new() },
                        Some(Type::List(_)) | Some(Type::Map(_)) => IrExpr::Unary { op: UnaryOp::Not, expr: Box::new(IrExpr::MethodCall { receiver: Box::new(var_expr(cond, ctx)), method: "is_empty".to_string(), args: Vec::new() }) },
                        _ => {
                            let v = var_expr(cond, ctx);
                            let not_empty = IrExpr::Unary { op: UnaryOp::Not, expr: Box::new(IrExpr::MethodCall { receiver: Box::new(v.clone()), method: "is_empty".to_string(), args: Vec::new() }) };
                            let not_false = IrExpr::Binary { op: BinOp::Ne, lhs: Box::new(v), rhs: Box::new(IrExpr::Lit(IrLit::Str("false".to_string()))) };
                            IrExpr::Binary { op: BinOp::And, lhs: Box::new(not_empty), rhs: Box::new(not_false) }
                        }
                    }
                };
                stmts.push(IrStmt::If { cond: cond_ir, then_body, else_body });
            }
            TemplateNode::IfSound { var: cond, then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { var: cond, then_branch, else_branch, .. } => {
                let (mut then_body, mut else_body) = (Vec::new(), Vec::new());
                self.lower_nodes(then_branch, out, ctx, &mut then_body);
                self.lower_nodes(else_branch, out, ctx, &mut else_body);
                stmts.push(IrStmt::If { cond: var_expr(cond, ctx), then_body, else_body });
            }
            TemplateNode::IfEq { var, literal, negated, rhs_is_var, then_branch, else_branch, .. } => {
                let op = if *negated { BinOp::Ne } else { BinOp::Eq };
                let rhs = if *rhs_is_var { var_expr(literal, ctx) } else { IrExpr::Lit(IrLit::Str(literal.clone())) };
                let cond = IrExpr::Binary { op, lhs: Box::new(var_expr(var, ctx)), rhs: Box::new(rhs) };
                let (mut then_body, mut else_body) = (Vec::new(), Vec::new());
                self.lower_nodes(then_branch, out, ctx, &mut then_body);
                self.lower_nodes(else_branch, out, ctx, &mut else_body);
                stmts.push(IrStmt::If { cond, then_body, else_body });
            }
            TemplateNode::For { item, list, body, .. } => self.lower_for(item, list, body, out, ctx, stmts),
            TemplateNode::PartialCall { name, args, .. } => {
                let call = self.lower_partial_call(name, args, ctx);
                self.append(out, call, stmts);
            }
            TemplateNode::Translate { key, args, .. } => {
                let value = self.lower_translate(key, args, ctx);
                self.append(out, value, stmts);
            }
            TemplateNode::Localize { expr, .. } => {
                let v = self.lower_value(expr, &Type::string(), ctx);
                let esc = self.cap(CAP_HTML_ESCAPE, vec![v]);
                self.append(out, esc, stmts);
            }
            TemplateNode::FormField { field, .. } => {
                self.append(out, IrExpr::Lit(IrLit::Str(format!("<input name=\"{field}\">"))), stmts);
            }
            TemplateNode::ViewHelper { args, .. } => {
                let v = args.first().map_or_else(|| IrExpr::Lit(IrLit::Str(String::new())), |a| self.lower_value(a, &Type::string(), ctx));
                let esc = self.cap(CAP_HTML_ESCAPE, vec![v]);
                self.append(out, esc, stmts);
            }
            TemplateNode::TurboFrameTag { id_expr, body, .. } => {
                let idv = self.lower_value(id_expr, &Type::string(), ctx);
                let esc_id = self.cap(CAP_HTML_ESCAPE, vec![idv]);
                let open = self.concat(vec![IrExpr::Lit(IrLit::Str("<turbo-frame id=\"".into())), esc_id, IrExpr::Lit(IrLit::Str("\">".into()))]);
                self.append(out, open, stmts); self.lower_nodes(body, out, ctx, stmts);
                self.append(out, IrExpr::Lit(IrLit::Str("</turbo-frame>".into())), stmts);
            }
            TemplateNode::TurboStreamFrom { channel, .. } => {
                let ch = self.lower_value(channel, &Type::string(), ctx);
                let esc_ch = self.cap(CAP_HTML_ESCAPE, vec![ch]);
                let tag = self.concat(vec![IrExpr::Lit(IrLit::Str("<turbo-cable-stream-source channel=\"Turbo::StreamsChannel\" signed-stream-name=\"".into())), esc_ch, IrExpr::Lit(IrLit::Str("\"></turbo-cable-stream-source>".into()))]);
                self.append(out, tag, stmts);
            }
            TemplateNode::CacheBlock { body, .. } => self.lower_nodes(body, out, ctx, stmts),
        }
    }

    fn lower_for(&mut self, item: &str, list: &str, body: &[TemplateNode], out: &str, ctx: &NodeCtx, stmts: &mut Vec<IrStmt>) {
        let element = match ctx.locals.get(var_root(list)) {
            Some(Type::List(inner)) => Some((**inner).clone()),
            _ => None,
        };
        let sequence = if element.is_some() { var_expr(list, ctx) } else { IrExpr::ArrayLit(vec![var_expr(list, ctx)]) };
        let loop_var = self.fresh_name("i");
        let len_var = self.fresh_name("len");
        let acc = self.fresh_name("acc");
        let shadows = ctx.locals.contains_key(item) || ctx.loop_scopes.iter().any(|s| s.item == item);
        let rust_var = if shadows { self.fresh_name(item) } else { item.to_string() };
        let len_expr = IrExpr::MethodCall { receiver: Box::new(sequence.clone()), method: "len".to_string(), args: Vec::new() };
        stmts.push(IrStmt::Let { name: len_var.clone(), mutable: false, ty: Some(IrType::I64), value: len_expr });
        let mut inner_locals = ctx.locals.clone();
        inner_locals.insert(item.to_string(), element.clone().unwrap_or_else(Type::string));
        let inner_ctx = ctx.with_loop(inner_locals, LowerLoopScope { item: item.to_string(), rust_var: rust_var.clone(), idx_var: loop_var.clone(), len_var: len_var.clone() });
        let mut body_stmts = vec![IrStmt::Let {
            name: rust_var, mutable: false, ty: element.as_ref().map(lower_type),
            value: IrExpr::Index { base: Box::new(sequence), index: Box::new(IrExpr::Var(loop_var.clone())) },
        }];
        self.lower_nodes(body, &acc, &inner_ctx, &mut body_stmts);
        body_stmts.push(IrStmt::Expr(IrExpr::Var(acc.clone())));
        let fold = IrExpr::Fold {
            start: Box::new(IrExpr::Lit(IrLit::I64(0))), end: Box::new(IrExpr::Var(len_var)),
            inclusive: false, max_iters: MAX_LOOP_ITERS, init: Box::new(IrExpr::Lit(IrLit::Str(String::new()))),
            acc_var: acc, item_var: loop_var, body: body_stmts,
        };
        let value = self.concat(vec![IrExpr::Var(out.to_string()), fold]);
        stmts.push(IrStmt::Assign { target: out.to_string(), value });
    }

    fn lower_partial_call(&mut self, name: &str, args: &[(String, String)], ctx: &NodeCtx) -> IrExpr {
        let (func, locals) = match self.ir.find_partial(name) {
            Some(p) => (partial_fn_name(&p.name), p.locals.iter().map(|l| (l.name.clone(), l.ty.clone())).collect::<Vec<_>>()),
            None => (partial_fn_name(name), Vec::new()),
        };
        let call_args = locals.iter().map(|(local_name, ty)| {
            let raw = args.iter().find(|(k, _)| k == local_name).map_or("", |(_, v)| v.as_str());
            self.lower_value(raw, ty, ctx)
        }).collect();
        IrExpr::Call { func, args: call_args }
    }

    fn lower_value(&mut self, raw: &str, ty: &Type, ctx: &NodeCtx) -> IrExpr {
        let _ = ty;
        let trimmed = raw.trim();
        if let Some(unquoted) = crate::template::unquote_literal(trimmed) { return IrExpr::Lit(IrLit::Str(unquoted)); }
        match trimmed {
            "true" => return IrExpr::Lit(IrLit::Bool(true)),
            "false" => return IrExpr::Lit(IrLit::Bool(false)),
            _ => {}
        }
        match trimmed.parse::<i64>() {
            Ok(int) => IrExpr::Lit(IrLit::I64(int)),
            Err(_) => var_expr(trimmed, ctx),
        }
    }

    fn lower_translate(&mut self, key: &str, args: &[(String, String)], ctx: &NodeCtx) -> IrExpr {
        let resolved = resolve_translation_key(ctx.scope_kind, &ctx.scope_name, key);
        let locale = if self.ir.locales.default_locale.is_empty() { "en".to_string() } else { self.ir.locales.default_locale.clone() };
        let template = self.ir.locales.locales.get(&locale).and_then(|c| c.get(&resolved)).cloned();
        let segments = template.as_deref().and_then(|t| split_template_segments(t).ok())
            .filter(|segs| segs.iter().any(|s| matches!(s, TranslationSegment::Placeholder(_))));
        match segments {
            Some(segments) => {
                let mut parts = Vec::with_capacity(segments.len());
                for segment in segments {
                    let value = match segment {
                        TranslationSegment::Literal(text) => IrExpr::Lit(IrLit::Str(text.to_string())),
                        TranslationSegment::Placeholder(name) => {
                            let raw = args.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v.as_str());
                            self.lower_value(raw, &Type::string(), ctx)
                        }
                    };
                    parts.push(self.cap(CAP_HTML_ESCAPE, vec![value]));
                }
                self.concat(parts)
            }
            None => {
                let translated = self.cap(CAP_HTML_TRANSLATE, vec![IrExpr::Lit(IrLit::Str(locale)), IrExpr::Lit(IrLit::Str(resolved))]);
                self.cap(CAP_HTML_ESCAPE, vec![translated])
            }
        }
    }
}
