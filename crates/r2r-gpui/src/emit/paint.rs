use crate::emit::expr::{compile_expr, ExprEnv};
use crate::emit::sanitize_ident;
use crate::emit::styles::emit_attr_methods;
use crate::emit::views::ViewEmitCtx;
use crate::ir::ThemeTokenKind;
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

const PAINT_HELPERS: &str = r#"#[allow(dead_code)]
fn __paint_color(color: i64, alpha: i64) -> gpui::Hsla {
    let mut c = gpui::Hsla::from(gpui::rgb((color & 0x00ff_ffff) as u32));
    c.a = alpha.clamp(0, 100) as f32 / 100.0;
    c
}
#[allow(dead_code, clippy::too_many_arguments)]
fn __paint_rect(window: &mut gpui::Window, b: gpui::Bounds<gpui::Pixels>, x: f64, y: f64, w: f64, h: f64, color: i64, alpha: i64) {
    let at = gpui::point(b.origin.x + gpui::px(x as f32), b.origin.y + gpui::px(y as f32));
    window.paint_quad(gpui::fill(gpui::Bounds::new(at, gpui::size(gpui::px(w as f32), gpui::px(h as f32))), __paint_color(color, alpha)));
}
#[allow(dead_code, clippy::too_many_arguments)]
fn __paint_circle(window: &mut gpui::Window, b: gpui::Bounds<gpui::Pixels>, cx: f64, cy: f64, r: f64, color: i64, alpha: i64) {
    let at = |x: f64, y: f64| gpui::point(b.origin.x + gpui::px(x as f32), b.origin.y + gpui::px(y as f32));
    let (rr, mut p) = (gpui::point(gpui::px(r as f32), gpui::px(r as f32)), gpui::PathBuilder::fill());
    p.move_to(at(cx, cy - r)); p.arc_to(rr, gpui::px(0.0), false, true, at(cx, cy + r));
    p.arc_to(rr, gpui::px(0.0), false, true, at(cx, cy - r)); p.close();
    if let Ok(path) = p.build() { window.paint_path(path, __paint_color(color, alpha)); }
}
#[allow(dead_code, clippy::too_many_arguments)]
fn __paint_triangle(window: &mut gpui::Window, b: gpui::Bounds<gpui::Pixels>, x1: f64, y1: f64, x2: f64, y2: f64, x3: f64, y3: f64, color: i64, alpha: i64) {
    let at = |x: f64, y: f64| gpui::point(b.origin.x + gpui::px(x as f32), b.origin.y + gpui::px(y as f32));
    let mut p = gpui::PathBuilder::fill();
    p.move_to(at(x1, y1)); p.line_to(at(x2, y2)); p.line_to(at(x3, y3)); p.close();
    if let Ok(path) = p.build() { window.paint_path(path, __paint_color(color, alpha)); }
}
#[allow(dead_code, clippy::too_many_arguments)]
fn __paint_line(window: &mut gpui::Window, b: gpui::Bounds<gpui::Pixels>, x1: f64, y1: f64, x2: f64, y2: f64, width: f64, color: i64, alpha: i64) {
    let at = |x: f64, y: f64| gpui::point(b.origin.x + gpui::px(x as f32), b.origin.y + gpui::px(y as f32));
    let mut p = gpui::PathBuilder::stroke(gpui::px(width as f32));
    p.move_to(at(x1, y1)); p.line_to(at(x2, y2));
    if let Ok(path) = p.build() { window.paint_path(path, __paint_color(color, alpha)); }
}
"#;

/// Emit GPUI 0.2.2 canvas draw helpers (`__paint_color`, `__paint_rect`, `__paint_circle`, `__paint_triangle`, `__paint_line`).
pub(crate) fn emit_paint_helpers(out: &mut String) { out.push_str(PAINT_HELPERS); }

/// Lower a `paint` block into a GPUI 0.2.2 `gpui::canvas(...)` element with draw primitives and styles.
pub(crate) fn emit_paint_node(out: &mut String, attrs: &BTreeMap<String, String>, body_src: &str, ctx: &ViewEmitCtx<'_>, depth: usize) {
    let (pad, cpad) = ("    ".repeat(depth), "    ".repeat(depth + 1));
    let raw: Vec<&str> = attrs.get("__params").map(|s| s.split(',').map(str::trim).filter(|p| !p.is_empty()).collect()).unwrap_or_default();
    let pw = raw.first().copied().filter(|p| *p != "_").map(sanitize_ident).unwrap_or_else(|| "__pw".to_string());
    let ph = raw.get(1).copied().filter(|p| *p != "_").map(sanitize_ident).unwrap_or_else(|| "__ph".to_string());
    let (snap_bind, paint_state_var) = if ctx.state_var.is_empty() { (None, "") }
        else { (Some(format!("let __snap = {}.clone();", ctx.state_var)), "__snap") };

    let _ = writeln!(out, "{pad}({{");
    if let Some(ref sb) = snap_bind { let _ = writeln!(out, "{cpad}{sb}"); }
    let mut seen = BTreeSet::new();
    for (pname, _) in &ctx.params {
        if pname != &pw && pname != &ph && seen.insert(pname.as_str()) && ident_in_source(body_src, pname) {
            let _ = writeln!(out, "{cpad}let {pname} = {pname}.clone();");
        }
    }
    let _ = writeln!(out, "{cpad}gpui::canvas(|_b, _w, _cx| {{}}, move |__b: gpui::Bounds<gpui::Pixels>, (), window: &mut gpui::Window, _cx: &mut gpui::App| {{");
    let _ = writeln!(out, "{cpad}    let ({pw}, {ph}) = (f32::from(__b.size.width) as f64, f32::from(__b.size.height) as f64);");
    let _ = writeln!(out, "{cpad}    let _ = ({pw}, {ph}, &window{});", if snap_bind.is_some() { ", &__snap" } else { "" });

    let trimmed = body_src.trim();
    if !trimmed.is_empty() {
        let parsed = ruby_prism::parse(trimmed.as_bytes());
        if let Some(prog) = parsed.node().as_program_node() {
            let mut scope: Vec<(String, Type)> = ctx.params.iter().filter(|(n, _)| n != &pw && n != &ph).cloned().collect();
            scope.extend([(pw, Type::Scalar(ScalarType::F64)), (ph, Type::Scalar(ScalarType::F64))]);
            let declared: BTreeSet<String> = scope.iter().map(|(n, _)| n.clone()).collect();
            let (mut counts, mut mut_locals) = (BTreeMap::new(), BTreeSet::new());
            scan_writes(&prog.statements().as_node(), &mut counts, &mut mut_locals);
            for (name, cnt) in counts { if cnt > 1 || declared.contains(&name) { mut_locals.insert(name); } }
            let env = ExprEnv {
                ir: ctx.ir, state_var: paint_state_var, comp_states: ctx.comp_states,
                track_dirty: false, allow_effects: false, law_mode: false, law_name: None,
            };
            let mut lower = PaintLower { in_component: ctx.in_component, env, scope, declared, mut_locals };
            for stmt in prog.statements().body().iter() { lower.emit_stmt(out, &stmt, depth + 2); }
        }
    }
    let _ = writeln!(out, "{cpad}}})
{pad}}})");
    emit_attr_methods(out, attrs, &ctx.style_ctx(), &cpad, false);
}

struct PaintLower<'a> {
    in_component: bool,
    env: ExprEnv<'a>,
    scope: Vec<(String, Type)>,
    declared: BTreeSet<String>,
    mut_locals: BTreeSet<String>,
}

impl<'a> PaintLower<'a> {
    fn emit_stmt(&mut self, out: &mut String, node: &ruby_prism::Node<'_>, indent: usize) {
        let pad = "    ".repeat(indent);
        if let Some(lv) = node.as_local_variable_write_node() {
            let name = String::from_utf8_lossy(lv.name().as_slice()).into_owned();
            let val = compile_expr(&self.env, node_src(&lv.value()), None, &self.scope);
            let ty = infer_local_ty(&lv.value(), &val, &self.scope);
            set_scope_ty(&mut self.scope, &name, ty);
            if self.declared.insert(name.clone()) {
                let _ = writeln!(out, "{pad}{} {name} = {val};", if self.mut_locals.contains(&name) { "let mut" } else { "let" });
            } else { let _ = writeln!(out, "{pad}{name} = {val};"); }
            return;
        }
        if let Some(lv) = node.as_local_variable_operator_write_node() {
            let (name, op) = (String::from_utf8_lossy(lv.name().as_slice()), String::from_utf8_lossy(lv.binary_operator().as_slice()));
            let _ = writeln!(out, "{pad}{name} {op}= {};", compile_expr(&self.env, node_src(&lv.value()), None, &self.scope));
            return;
        }
        if let Some(ifn) = node.as_if_node() { self.emit_if(out, &ifn, indent, false); return; }
        if let Some(un) = node.as_unless_node() {
            let cond = compile_expr(&self.env, node_src(&un.predicate()), Some(&Type::Scalar(ScalarType::Bool)), &self.scope);
            let _ = writeln!(out, "{pad}if !({cond}) {{");
            self.emit_scoped_stmts(out, un.statements(), indent + 1);
            if let Some(els) = un.else_clause() { let _ = writeln!(out, "{pad}}} else {{"); self.emit_scoped_stmts(out, els.statements(), indent + 1); }
            let _ = writeln!(out, "{pad}}}");
            return;
        }
        if let Some(call) = node.as_call_node() {
            if self.try_emit_draw(out, &call, &pad) || self.try_emit_times(out, &call, indent) { return; }
        }
        let expr = compile_expr(&self.env, node_src(node), None, &self.scope);
        if !expr.is_empty() && expr != "()" { let _ = writeln!(out, "{pad}let _ = {expr};"); }
    }

    fn emit_if(&mut self, out: &mut String, ifn: &ruby_prism::IfNode<'_>, indent: usize, is_elsif: bool) {
        let pad = "    ".repeat(indent);
        let cond = compile_expr(&self.env, node_src(&ifn.predicate()), Some(&Type::Scalar(ScalarType::Bool)), &self.scope);
        let _ = writeln!(out, "{pad}{} {cond} {{", if is_elsif { "} else if" } else { "if" });
        self.emit_scoped_stmts(out, ifn.statements(), indent + 1);
        if let Some(sub) = ifn.subsequent() {
            if let Some(elif) = sub.as_if_node() { self.emit_if(out, &elif, indent, true); return; }
            if let Some(els) = sub.as_else_node() { let _ = writeln!(out, "{pad}}} else {{"); self.emit_scoped_stmts(out, els.statements(), indent + 1); }
        }
        let _ = writeln!(out, "{pad}}}");
    }

    fn emit_scoped_stmts(&mut self, out: &mut String, stmts: Option<ruby_prism::StatementsNode<'_>>, indent: usize) {
        let Some(s) = stmts else { return; };
        let (saved_scope, saved_decl) = (self.scope.clone(), self.declared.clone());
        for n in s.body().iter() { self.emit_stmt(out, &n, indent); }
        (self.scope, self.declared) = (saved_scope, saved_decl);
    }

    fn try_emit_times(&mut self, out: &mut String, call: &ruby_prism::CallNode<'_>, indent: usize) -> bool {
        if call.name().as_slice() != b"times" { return false; }
        let (Some(recv), Some(blk)) = (call.receiver(), call.block().and_then(|b| b.as_block_node())) else { return false; };
        let pad = "    ".repeat(indent);
        let n = compile_expr(&self.env, node_src(&recv), Some(&Type::Scalar(ScalarType::I64)), &self.scope);
        let ivar = blk.parameters().and_then(|p| p.as_block_parameters_node()).and_then(|bp| bp.parameters())
            .and_then(|ps| ps.requireds().iter().next()).and_then(|r| r.as_required_parameter_node())
            .map_or_else(|| "_".to_string(), |rp| String::from_utf8_lossy(rp.name().as_slice()).into_owned());
        let _ = writeln!(out, "{pad}for {ivar} in 0..({n}) {{");
        let (saved_scope, saved_decl) = (self.scope.clone(), self.declared.clone());
        if ivar != "_" { set_scope_ty(&mut self.scope, &ivar, Type::Scalar(ScalarType::I64)); self.declared.insert(ivar); }
        if let Some(body) = blk.body().and_then(|b| b.as_statements_node()) { for s in body.body().iter() { self.emit_stmt(out, &s, indent + 1); } }
        (self.scope, self.declared) = (saved_scope, saved_decl);
        let _ = writeln!(out, "{pad}}}");
        true
    }

    fn try_emit_draw(&self, out: &mut String, call: &ruby_prism::CallNode<'_>, pad: &str) -> bool {
        if call.receiver().is_some() || call.block().is_some() { return false; }
        let (helper, nf) = match call.name().as_slice() {
            b"rect" => ("__paint_rect", 4usize), b"circle" => ("__paint_circle", 3usize),
            b"triangle" => ("__paint_triangle", 6usize), b"line" => ("__paint_line", 5usize),
            _ => return false,
        };
        let args: Vec<ruby_prism::Node<'_>> = call.arguments().map(|a| a.arguments().iter().collect()).unwrap_or_default();
        if args.len() < nf + 1 { return false; }
        let (f64_ty, i64_ty) = (Type::Scalar(ScalarType::F64), Type::Scalar(ScalarType::I64));
        let mut parts: Vec<String> = args[..nf].iter().map(|a| compile_expr(&self.env, node_src(a), Some(&f64_ty), &self.scope)).collect();
        parts.push(self.lower_color(&args[nf]));
        parts.push(args.get(nf + 1).map_or_else(|| "100i64".to_string(), |a| compile_expr(&self.env, node_src(a), Some(&i64_ty), &self.scope)));
        let _ = writeln!(out, "{pad}{helper}(window, __b, {});", parts.join(", "));
        true
    }

    fn lower_color(&self, node: &ruby_prism::Node<'_>) -> String {
        let raw = node_src(node).trim();
        if let Some(sym) = raw.strip_prefix(':') {
            if !self.in_component && !self.env.state_var.is_empty() {
                if let Some(f) = self.env.ir.state.fields.iter().find(|f| f.name == sym && matches!(f.ty, Type::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64))) {
                    return format!("({}.{} as i64)", self.env.state_var, f.name);
                }
            }
            for th in &self.env.ir.themes {
                if let Some(tok) = th.tokens.iter().find(|t| t.name == sym && t.kind == ThemeTokenKind::Color) {
                    return format!("(super::types::theme_{}::{} as i64)", sanitize_ident(&th.name), sanitize_ident(&tok.name).to_ascii_uppercase());
                }
            }
            return "0x888888i64".to_string();
        }
        compile_expr(&self.env, raw, Some(&Type::Scalar(ScalarType::I64)), &self.scope)
    }
}

fn node_src<'pr>(node: &ruby_prism::Node<'pr>) -> &'pr str { std::str::from_utf8(node.location().as_slice()).unwrap_or("") }
fn set_scope_ty(scope: &mut Vec<(String, Type)>, name: &str, ty: Type) {
    if let Some((_, existing)) = scope.iter_mut().find(|(n, _)| n == name) { *existing = ty; } else { scope.push((name.to_string(), ty)); }
}

fn infer_local_ty(node: &ruby_prism::Node<'_>, lowered: &str, scope: &[(String, Type)]) -> Type {
    if node.as_float_node().is_some() { return Type::Scalar(ScalarType::F64); }
    if node.as_integer_node().is_some() { return Type::Scalar(ScalarType::I64); }
    if node.as_true_node().is_some() || node.as_false_node().is_some() { return Type::Scalar(ScalarType::Bool); }
    if let Some(lv) = node.as_local_variable_read_node() {
        let nm = String::from_utf8_lossy(lv.name().as_slice());
        if let Some((_, t)) = scope.iter().find(|(n, _)| n == nm.as_ref()) { return t.clone(); }
    }
    if lowered.contains("f64") || lowered.contains(".sin()") || lowered.contains(".cos()") || lowered.contains(".sqrt()") { Type::Scalar(ScalarType::F64) }
    else if matches!(lowered, "true" | "false") || lowered.contains("==") || lowered.contains("!=") || lowered.contains("&&") || lowered.contains("||") { Type::Scalar(ScalarType::Bool) }
    else { Type::Scalar(ScalarType::I64) }
}

fn ident_in_source(src: &str, ident: &str) -> bool {
    if ident.is_empty() { return false; }
    let (bytes, is_id, mut start) = (src.as_bytes(), |b: u8| b.is_ascii_alphanumeric() || b == b'_', 0);
    while let Some(pos) = src[start..].find(ident) {
        let (abs, end) = (start + pos, start + pos + ident.len());
        if (abs == 0 || !is_id(bytes[abs - 1])) && (end == bytes.len() || !is_id(bytes[end])) { return true; }
        start = abs + 1;
    }
    false
}

fn scan_writes(node: &ruby_prism::Node<'_>, counts: &mut BTreeMap<String, usize>, op_written: &mut BTreeSet<String>) {
    if let Some(lv) = node.as_local_variable_write_node() {
        *counts.entry(String::from_utf8_lossy(lv.name().as_slice()).into_owned()).or_insert(0) += 1;
        scan_writes(&lv.value(), counts, op_written);
    } else if let Some(lv) = node.as_local_variable_operator_write_node() {
        op_written.insert(String::from_utf8_lossy(lv.name().as_slice()).into_owned());
        scan_writes(&lv.value(), counts, op_written);
    } else if let Some(stmts) = node.as_statements_node() { for s in stmts.body().iter() { scan_writes(&s, counts, op_written); } }
    else if let Some(ifn) = node.as_if_node() {
        if let Some(s) = ifn.statements() { scan_writes(&s.as_node(), counts, op_written); }
        if let Some(sub) = ifn.subsequent() { scan_writes(&sub, counts, op_written); }
    } else if let Some(els) = node.as_else_node() { if let Some(s) = els.statements() { scan_writes(&s.as_node(), counts, op_written); } }
    else if let Some(un) = node.as_unless_node() {
        if let Some(s) = un.statements() { scan_writes(&s.as_node(), counts, op_written); }
        if let Some(e) = un.else_clause() { scan_writes(&e.as_node(), counts, op_written); }
    } else if let Some(body) = node.as_call_node().and_then(|c| c.block()).and_then(|b| b.as_block_node()).and_then(|b| b.body()) {
        scan_writes(&body, counts, op_written);
    }
}
