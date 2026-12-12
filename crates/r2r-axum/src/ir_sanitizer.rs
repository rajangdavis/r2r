//! Sanitizer and ActionText IR types and feature-detection predicates.

use crate::ir::AxumIr;
use r2r_html::TemplateNode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Sound payload for a `sanitizer :name, sounds: { ... }` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SoundAsset {
    Text(String),
    Image { path: String, width: u32, height: u32 },
}

/// Named HTML sanitizer profile (`sanitizer :message_body, tags: ..., attributes: ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerSpec {
    pub name: String,
    pub tags: Vec<String>,
    pub attributes: Vec<String>,
    pub link_rel: bool,
    pub autolink_target: Option<String>,
    #[serde(default)]
    pub attachments: BTreeMap<String, String>,
    #[serde(default)]
    pub sound_partials: BTreeMap<String, String>,
    #[serde(default)]
    pub sounds: BTreeMap<String, SoundAsset>,
    pub line: usize,
}

fn any_route_body_contains(ir: &AxumIr, needle: &str) -> bool {
    ir.routes.iter().any(|r| r.body_source.contains(needle))
        || ir.not_found.as_ref().is_some_and(|r| r.body_source.contains(needle))
}

/// Returns `true` when any route or fallback body invokes `action_text_html(...)`.
pub fn ir_uses_action_text_html(ir: &AxumIr) -> bool {
    any_route_body_contains(ir, "action_text_html(")
}

/// Returns `true` when any route or fallback body invokes `plain_text(...)`.
pub fn ir_uses_plain_text(ir: &AxumIr) -> bool {
    any_route_body_contains(ir, "plain_text(")
}

/// Returns `true` when any route or fallback body invokes `sanitize_html(...)`.
pub fn ir_uses_sanitize_builtin(ir: &AxumIr) -> bool {
    any_route_body_contains(ir, "sanitize_html(")
}

/// Returns `true` when the emitted crate requires `src/sanitizer.rs` and `ammonia`.
pub fn ir_needs_sanitizer(ir: &AxumIr) -> bool {
    !ir.sanitizers.is_empty()
        || r2r_html::ir_uses_sanitizer(&ir.html)
        || ir_uses_action_text_html(ir)
        || ir_uses_plain_text(ir)
        || ir_uses_sanitize_builtin(ir)
}

/// Returns `true` when any declared sanitizer attaches partials for ActionText embeds/mentions.
pub fn ir_has_attachments(ir: &AxumIr) -> bool {
    ir.sanitizers.iter().any(|s| !s.attachments.is_empty())
}

/// Returns `true` when the emitted crate requires `scraper` for HTML5 DOM parsing.
pub fn ir_needs_scraper(ir: &AxumIr) -> bool {
    ir_uses_action_text_html(ir) || ir_has_attachments(ir)
}

fn nodes_have_all_emoji(nodes: &[TemplateNode]) -> bool {
    nodes.iter().any(|n| match n {
        TemplateNode::IfAllEmoji { .. } => true,
        TemplateNode::If { then_branch, else_branch, .. }
        | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. } => {
            nodes_have_all_emoji(then_branch) || nodes_have_all_emoji(else_branch)
        }
        TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => {
            nodes_have_all_emoji(body)
        }
        _ => false,
    })
}

/// Returns `true` when any layout, partial, or view uses `{% if var | all_emoji %}`.
pub fn ir_needs_emoji_regex(ir: &AxumIr) -> bool {
    ir.html.layouts.iter().any(|l| nodes_have_all_emoji(&l.nodes))
        || ir.html.partials.iter().any(|p| nodes_have_all_emoji(&p.nodes))
        || ir.html.views.iter().any(|v| nodes_have_all_emoji(&v.nodes))
}

/// Returns `true` when any declared sanitizer decodes GlobalID `sgid` mentions via `base64`.
pub fn ir_needs_base64_sanitizer(ir: &AxumIr) -> bool {
    ir.sanitizers.iter().any(|s| {
        s.attachments.contains_key("application/vnd.campfire.mention")
            || s.attachments.keys().any(|k| k.contains("mention") || k.contains("attachable"))
    })
}
