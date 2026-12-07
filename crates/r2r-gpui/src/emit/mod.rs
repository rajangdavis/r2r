pub mod cargo;
pub mod components;
pub mod composed;
mod effects;
pub mod expr;
pub mod invariants;
pub mod laws;
pub(crate) mod lsp;
pub(crate) mod paint;
pub mod runtime;
pub mod state;
pub mod styles;
pub mod transitions;
pub(crate) mod keys;
pub(crate) mod text_marks;
pub mod views;
mod views_controls;

pub use composed::{part_files, GpuiPartFiles};

use crate::ir::{ThemeTokenKind, UiIr, ViewNode};
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(crate) const TEXT_INPUT_RS: &str = include_str!("../../assets/text_input.rs");
pub(crate) const TEXT_AREA_RS: &str = include_str!("../../assets/text_area.rs");
pub(crate) const LSP_CLIENT_RS: &str = include_str!("../../assets/lsp_client.rs");

/// Emit a complete, deterministic Rust GPUI 0.2.2 crate for `ir`.
pub fn files(ir: &UiIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), cargo::emit_cargo_toml(ir));
    out.insert("src/types.rs".to_string(), emit_types_rs(ir));
    if has_bindings_module(ir) {
        out.insert("src/bindings.rs".to_string(), state::emit_bindings_rs(ir));
    }
    out.insert("src/state.rs".to_string(), state::emit_state_rs(ir));
    if !ir.components.is_empty() {
        out.insert("src/components.rs".to_string(), components::emit_components_rs(ir));
    }
    if uses_text_input(ir) {
        out.insert("src/text_input.rs".to_string(), TEXT_INPUT_RS.to_string());
    }
    if uses_text_area(ir) {
        out.insert("src/text_area.rs".to_string(), TEXT_AREA_RS.to_string());
    }
    if !ir.servers.is_empty() {
        out.insert("src/lsp.rs".to_string(), LSP_CLIENT_RS.to_string());
    }
    out.insert("src/views.rs".to_string(), views::emit_views_rs(ir));
    out.insert("src/runtime.rs".to_string(), runtime::emit_runtime_rs(ir, false));
    if laws::has_laws_or_examples(ir) {
        out.insert("src/laws.rs".to_string(), laws::emit_laws_rs_for(ir, false));
    }
    out.insert("src/main.rs".to_string(), emit_main_rs(ir));
    out
}

/// Emit a standalone, zero-external-dep headless Rust state/law crate verifiable via `rustc --test -D warnings`.
pub fn state_crate_files(ir: &UiIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), cargo::emit_state_cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), emit_state_lib_rs(ir));
    out.insert("src/types.rs".to_string(), emit_types_rs(ir));
    if has_bindings_module(ir) {
        out.insert("src/bindings.rs".to_string(), state::emit_bindings_rs(ir));
    }
    out.insert("src/state.rs".to_string(), state::emit_state_rs(ir));
    out.insert("src/laws.rs".to_string(), laws::emit_laws_rs(ir));
    out
}

pub(crate) fn has_bindings_module(ir: &UiIr) -> bool {
    ir.bindings.iter().any(|b| !b.connected)
}

pub(crate) fn uses_text_input(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| has_input_kind(&v.nodes, &["text_input", "input"]))
        || ir.components.iter().any(|c| has_input_kind(&c.nodes, &["text_input", "input"]))
}

pub(crate) fn uses_text_area(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| has_input_kind(&v.nodes, &["text_area", "textarea"]))
        || ir.components.iter().any(|c| has_input_kind(&c.nodes, &["text_area", "textarea"]))
}

pub(crate) fn uses_svg(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| has_component_call(&v.nodes, "svg"))
        || ir.components.iter().any(|c| has_component_call(&c.nodes, "svg"))
}

pub(crate) fn uses_select(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| has_input_kind(&v.nodes, &["select"]))
}

pub(crate) fn uses_dialog(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| has_container_tag(&v.nodes, "dialog"))
}

pub(crate) fn uses_color_picker(ir: &UiIr) -> bool {
    let has_custom = ir.components.iter().any(|c| c.snake_name() == "color_picker" || c.name == "ColorPicker");
    !has_custom && ir.views.iter().any(|v| has_input_kind(&v.nodes, &["color_picker"]))
}

pub(crate) fn uses_on_width(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| nodes_have_attr(&v.nodes, "on_width"))
}

fn nodes_have_attr(nodes: &[ViewNode], key: &str) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Container { attrs, children, .. } => attrs.contains_key(key) || nodes_have_attr(children, key),
        ViewNode::List { attrs, children, .. } | ViewNode::ComponentCall { attrs, children, .. } => {
            attrs.contains_key(key) || nodes_have_attr(children, key)
        }
        ViewNode::If { then_nodes, else_nodes, .. } => nodes_have_attr(then_nodes, key) || nodes_have_attr(else_nodes, key),
        _ => false,
    })
}

pub(crate) fn virtual_list_key_types(ir: &UiIr) -> Vec<String> {
    fn collect(ir: &UiIr, nodes: &[ViewNode], out: &mut Vec<String>) {
        for n in nodes {
            match n {
                ViewNode::List { source_expr, virtualized, children, .. } => {
                    if *virtualized {
                        let kty = source_expr.trim().strip_prefix('@')
                            .and_then(|ln| ir.state.lists.iter().find(|l| l.name == ln))
                            .and_then(|l| ir.records.iter().find(|r| r.name == l.of))
                            .and_then(|r| if r.key.is_empty() { r.fields.first() } else { r.field(&r.key) })
                            .map_or_else(|| "i64".to_string(), |f| f.ty.rust_type());
                        out.push(kty);
                    }
                    collect(ir, children, out);
                }
                ViewNode::Container { children, .. } | ViewNode::ComponentCall { children, .. } => collect(ir, children, out),
                ViewNode::If { then_nodes, else_nodes, .. } => { collect(ir, then_nodes, out); collect(ir, else_nodes, out); }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for v in &ir.views { collect(ir, &v.nodes, &mut out); }
    out
}

pub(crate) fn nodes_have_paint(nodes: &[ViewNode]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Paint { .. } => true,
        ViewNode::Container { children, .. }
        | ViewNode::List { children, .. }
        | ViewNode::ComponentCall { children, .. } => nodes_have_paint(children),
        ViewNode::If { then_nodes, else_nodes, .. } => {
            nodes_have_paint(then_nodes) || nodes_have_paint(else_nodes)
        }
        _ => false,
    })
}

fn has_container_tag(nodes: &[ViewNode], target: &str) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Container { tag, children, .. } => {
            tag == target || has_container_tag(children, target)
        }
        ViewNode::List { children, .. } | ViewNode::ComponentCall { children, .. } => {
            has_container_tag(children, target)
        }
        ViewNode::If { then_nodes, else_nodes, .. } => {
            has_container_tag(then_nodes, target) || has_container_tag(else_nodes, target)
        }
        _ => false,
    })
}

fn has_component_call(nodes: &[ViewNode], target: &str) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::ComponentCall { name, children, .. } => {
            name == target || has_component_call(children, target)
        }
        ViewNode::Container { children, .. } | ViewNode::List { children, .. } => {
            has_component_call(children, target)
        }
        ViewNode::If { then_nodes, else_nodes, .. } => {
            has_component_call(then_nodes, target) || has_component_call(else_nodes, target)
        }
        _ => false,
    })
}

fn has_input_kind(nodes: &[ViewNode], kinds: &[&str]) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Input { kind, .. } => kinds.contains(&kind.as_str()),
        ViewNode::Container { children, .. }
        | ViewNode::List { children, .. }
        | ViewNode::ComponentCall { children, .. } => has_input_kind(children, kinds),
        ViewNode::If { then_nodes, else_nodes, .. } => {
            has_input_kind(then_nodes, kinds) || has_input_kind(else_nodes, kinds)
        }
        _ => false,
    })
}

pub(crate) fn count_virtual_lists(nodes: &[ViewNode]) -> usize {
    nodes.iter().map(|node| match node {
        ViewNode::List { virtualized, children, .. } => usize::from(*virtualized) + count_virtual_lists(children),
        ViewNode::Container { children, .. } | ViewNode::ComponentCall { children, .. } => count_virtual_lists(children),
        ViewNode::If { then_nodes, else_nodes, .. } => count_virtual_lists(then_nodes) + count_virtual_lists(else_nodes),
        _ => 0,
    }).sum()
}

pub(crate) fn ir_uses_frame_ms(ir: &UiIr) -> bool {
    ir.views.iter().any(|v| nodes_mention_ident(&v.nodes, "frame_ms"))
        || ir.components.iter().any(|c| nodes_mention_ident(&c.nodes, "frame_ms"))
}

pub(crate) fn nodes_mention_ident(nodes: &[ViewNode], ident: &str) -> bool {
    nodes.iter().any(|n| match n {
        ViewNode::Container { attrs, children, .. } => attrs.values().any(|v| v.contains(ident)) || nodes_mention_ident(children, ident),
        ViewNode::Text { expr, attrs, .. } => expr.contains(ident) || attrs.values().any(|v| v.contains(ident)),
        ViewNode::Button { label, attrs, .. } => label.contains(ident) || attrs.values().any(|v| v.contains(ident)),
        ViewNode::Input { attrs, .. } => attrs.values().any(|v| v.contains(ident)),
        ViewNode::List { source_expr, attrs, children, .. } => source_expr.contains(ident) || attrs.values().any(|v| v.contains(ident)) || nodes_mention_ident(children, ident),
        ViewNode::If { cond_expr, then_nodes, else_nodes, .. } => cond_expr.contains(ident) || nodes_mention_ident(then_nodes, ident) || nodes_mention_ident(else_nodes, ident),
        ViewNode::ComponentCall { args, attrs, children, .. } => args.iter().any(|a| a.contains(ident)) || attrs.values().any(|v| v.contains(ident)) || nodes_mention_ident(children, ident),
        ViewNode::Paint { attrs, body_src, .. } => body_src.contains(ident) || attrs.values().any(|v| v.contains(ident)),
    })
}

fn emit_state_lib_rs(ir: &UiIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-gpui for '{}' (headless state crate)", ir.name);
    let _ = writeln!(out, "pub mod types;");
    if has_bindings_module(ir) {
        let _ = writeln!(out, "pub mod bindings;");
    }
    let _ = writeln!(out, "pub mod state;");
    let _ = writeln!(out, "#[cfg(test)]");
    let _ = writeln!(out, "mod laws;");
    out
}

pub(crate) fn emit_types_rs(ir: &UiIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-gpui for '{}'", ir.name);
    let _ = writeln!(out, "#![allow(dead_code)]\n");

    for rec in &ir.records {
        let has_f64 = rec.fields.iter().any(|f| f.ty.rust_type().contains("f64"));
        let derives = if has_f64 { "Debug, Clone, PartialEq, Default" } else { "Debug, Clone, PartialEq, Eq, Default" };
        let _ = writeln!(out, "#[derive({derives})]\npub struct {} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "    pub {}: {},", f.name, f.ty.rust_type());
        }
        let _ = writeln!(out, "}}\n");
    }
    for en in &ir.tagged_enums {
        let _ = writeln!(out, "{}\n", emit_tagged_enum_rust(en));
    }
    for nt in &ir.newtypes {
        let _ = writeln!(out, "{}\n", emit_newtype_rust(nt));
    }
    for th in &ir.themes {
        let mod_name = sanitize_ident(&th.name);
        let _ = writeln!(out, "pub mod theme_{mod_name} {{");
        for tok in &th.tokens {
            let cname = sanitize_ident(&tok.name).to_ascii_uppercase();
            match tok.kind {
                ThemeTokenKind::Color => {
                    let rgb = tok.hex_rgb.unwrap_or(0);
                    let _ = writeln!(out, "    pub const {cname}: u32 = 0x{rgb:06x};");
                }
                ThemeTokenKind::Size | ThemeTokenKind::Font | ThemeTokenKind::Token => {
                    let _ = writeln!(out, "    pub const {cname}: &str = {:?};", tok.value);
                }
            }
        }
        let _ = writeln!(out, "}}\n");
    }
    for (item, _, _) in &ir.rust_items {
        let _ = writeln!(out, "{item}\n");
    }
    out
}

fn emit_main_rs(ir: &UiIr) -> String {
    let mut out = String::new();
    let width = ir.effective_width();
    let height = ir.effective_height();
    let title = ir.effective_title();

    let _ = writeln!(out, "// Generated by r2r-gpui for '{}'", ir.name);
    if has_bindings_module(ir) { let _ = writeln!(out, "mod bindings;"); }
    if !ir.components.is_empty() { let _ = writeln!(out, "mod components;"); }
    if uses_text_input(ir) { let _ = writeln!(out, "#[allow(dead_code)]\nmod text_input;"); }
    if uses_text_area(ir) { let _ = writeln!(out, "#[allow(dead_code)]\nmod text_area;"); }
    if !ir.servers.is_empty() { let _ = writeln!(out, "#[allow(dead_code)]\nmod lsp;"); }
    let _ = writeln!(out, "mod runtime;");
    let _ = writeln!(out, "mod state;");
    let _ = writeln!(out, "mod types;");
    let _ = writeln!(out, "mod views;");
    if laws::has_laws_or_examples(ir) {
        let _ = writeln!(out, "#[cfg(test)]\nmod laws;");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)] pub const APP_NAME: &str = {:?};", ir.name);
    let _ = writeln!(out, "#[allow(dead_code)] pub const WINDOW_TITLE: &str = {:?};", title);
    let _ = writeln!(out, "#[allow(dead_code)] pub const WINDOW_WIDTH: u32 = {width};");
    let _ = writeln!(out, "#[allow(dead_code)] pub const WINDOW_HEIGHT: u32 = {height};");
    if let Some(budget) = &ir.resource_budget {
        let _ = writeln!(out, "// resource_budget: {}", budget.format_summary());
    }
    let _ = writeln!(out, "\n#[allow(dead_code)] pub const KEY_BINDINGS: &[(&str, &str)] = &[");
    for kb in &ir.keys {
        let _ = writeln!(out, "    ({:?}, {:?}),", kb.keystroke, kb.action);
    }
    let _ = writeln!(out, "];\n");
    let _ = writeln!(out, "fn main() {{\n    runtime::run_app();\n}}");
    out
}

pub(crate) fn sanitize_ident(raw: &str) -> String {
    let mut s: String = raw.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    if s.is_empty() || s.as_bytes()[0].is_ascii_digit() {
        s.insert(0, '_');
    }
    s
}
