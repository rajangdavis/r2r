use r2r_core::reflect::ResourceBudget;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::Type;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Attribute value on an HTML tag helper such as `{{ image_tag ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TagAttrValue {
    Static(String),
    Var(String),
    Bool(bool),
}

/// Named attribute on an HTML tag helper such as `{{ image_tag ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagAttr {
    pub name: String,
    pub value: TagAttrValue,
}

/// Kind of HTML block tag helper (`{% link_to %}`, `{% button_to %}`, `{% form_with %}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockTagKind {
    LinkTo,
    ButtonTo,
    FormWith,
}

/// Interpolated segment inside a double-quoted block-tag path or attribute value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrSegment {
    Lit(String),
    Expr(Box<TemplateNode>),
}

/// Named HTML attribute on a block tag helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockTagAttr {
    Static {
        name: String,
        segments: Vec<AttrSegment>,
    },
    Bool {
        name: String,
        value: bool,
    },
}

/// Inline signed-token helper invoked inside `{{ ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignedHelperKind {
    RailsSignedId {
        var: String,
        purpose: String,
        secret: String,
    },
    RailsSignedGlobalId {
        model: String,
        var: String,
        app: String,
        purpose: String,
        secret: String,
    },
    ActiveStorageBlobId {
        var: String,
        secret: String,
    },
    ActiveStorageVariation {
        var: String,
        width: u32,
        height: u32,
        secret: String,
    },
}

/// Compile-time AST node for an HTML template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemplateNode {
    Literal(String),
    EscapedVar { name: String, line: usize },
    RawVar { name: String, line: usize },
    SanitizedVar { name: String, line: usize },
    Yield { line: usize },
    YieldSlot { slot: String, line: usize },
    ContentFor {
        slot: String,
        body: Vec<TemplateNode>,
        line: usize,
    },
    AssetPath { logical: String, line: usize },
    ImageTag {
        logical: String,
        attrs: Vec<TagAttr>,
        line: usize,
    },
    ImportmapTags {
        line: usize,
    },
    SanitizedProfileVar {
        name: String,
        profile: String,
        host_var: Option<String>,
        mentions_var: Option<String>,
        line: usize,
    },
    EditableProfileVar {
        name: String,
        profile: String,
        host_var: Option<String>,
        mentions_var: Option<String>,
        line: usize,
    },
    IfSound {
        var: String,
        profile: String,
        then_branch: Vec<TemplateNode>,
        else_branch: Vec<TemplateNode>,
        line: usize,
    },
    IfAllEmoji {
        var: String,
        then_branch: Vec<TemplateNode>,
        else_branch: Vec<TemplateNode>,
        line: usize,
    },
    Args {
        names: Vec<String>,
        line: usize,
    },
    If {
        cond: String,
        then_branch: Vec<TemplateNode>,
        else_branch: Vec<TemplateNode>,
        line: usize,
    },
    IfEq {
        var: String,
        literal: String,
        negated: bool,
        then_branch: Vec<TemplateNode>,
        else_branch: Vec<TemplateNode>,
        line: usize,
    },
    For {
        item: String,
        list: String,
        body: Vec<TemplateNode>,
        line: usize,
    },
    PartialCall {
        name: String,
        args: Vec<(String, String)>,
        line: usize,
    },
    Translate {
        key: String,
        args: Vec<(String, String)>,
        line: usize,
    },
    CsrfToken {
        line: usize,
    },
    BlockTag {
        kind: BlockTagKind,
        path: Vec<AttrSegment>,
        attrs: Vec<BlockTagAttr>,
        method: Option<String>,
        multipart: bool,
        accept_charset: Option<String>,
        body: Vec<TemplateNode>,
        line: usize,
    },
    SignedHelper {
        kind: SignedHelperKind,
        line: usize,
    },
}

/// Compile-time locale catalog loaded from `config/locales/*.yml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LocaleCatalog {
    pub default_locale: String,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
}

impl LocaleCatalog {
    pub fn is_empty(&self) -> bool {
        self.locales.is_empty()
    }
}

/// A declared local parameter on a view or partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSpec {
    pub name: String,
    pub ty: Type,
    pub explicit_type: bool,
    pub line: usize,
}

/// Layout selection on a view declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayoutChoice {
    Inherit,
    None,
    Named(String),
}

/// Unit-level options set inside a `views` block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HtmlOptions {
    pub views_dir: Option<String>,
    pub default_layout: Option<String>,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    #[serde(default)]
    pub asset_digests: Vec<(String, String)>,
    #[serde(default)]
    pub locales_dir: Option<String>,
    #[serde(default)]
    pub default_locale: Option<String>,
    #[serde(default)]
    pub importmap_pins: Vec<(String, String)>,
    #[serde(default)]
    pub use_external_sanitizer: bool,
    #[serde(default)]
    pub turbo_frame_layout: Option<String>,
    #[serde(default)]
    pub secret_settings: BTreeMap<String, (String, Option<String>)>,
}

/// Converts a logical view/layout/partial name into a valid Rust identifier fragment.
///
/// Replaces `/`, `-`, and other non-alphanumeric characters with `_`; prefixes `v_` if
/// empty or starting with an ASCII digit.
pub fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("v_{out}")
    } else {
        out
    }
}

/// A compiled layout template wrapping views via `{{ yield }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutSpec {
    pub name: String,
    pub template: String,
    pub nodes: Vec<TemplateNode>,
    pub referenced_vars: BTreeSet<String>,
    pub line: usize,
}

/// A reusable partial template invoked via `{% render :name, ... %}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSpec {
    pub name: String,
    pub locals: Vec<LocalSpec>,
    pub template: String,
    pub nodes: Vec<TemplateNode>,
    pub line: usize,
}

/// A top-level renderable HTML view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSpec {
    pub name: String,
    pub layout: LayoutChoice,
    pub locals: Vec<LocalSpec>,
    pub template: String,
    pub nodes: Vec<TemplateNode>,
    pub line: usize,
}

/// Complete analyzed IR for an `r2r-html` `views` compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HtmlIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub options: HtmlOptions,
    pub layouts: Vec<LayoutSpec>,
    pub partials: Vec<PartialSpec>,
    pub views: Vec<ViewSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
    #[serde(default)]
    pub locales: LocaleCatalog,
}

impl HtmlIr {
    pub fn find_layout(&self, name: &str) -> Option<&LayoutSpec> {
        if let Some(l) = self.layouts.iter().find(|l| l.name == name) {
            return Some(l);
        }
        if let Some(stripped) = name.strip_prefix("layouts/") {
            self.layouts.iter().find(|l| l.name == stripped)
        } else {
            let prefixed = format!("layouts/{name}");
            self.layouts.iter().find(|l| l.name == prefixed)
        }
    }

    pub fn find_partial(&self, name: &str) -> Option<&PartialSpec> {
        self.partials.iter().find(|p| p.name == name)
    }

    pub fn find_view(&self, name: &str) -> Option<&ViewSpec> {
        self.views.iter().find(|v| v.name == name)
    }

    pub fn resolved_layout_name<'a>(&'a self, view: &'a ViewSpec) -> Option<&'a str> {
        match &view.layout {
            LayoutChoice::None => None,
            LayoutChoice::Named(name) => Some(name.as_str()),
            LayoutChoice::Inherit => self.options.default_layout.as_deref(),
        }
    }

    pub fn resolved_layout<'a>(&'a self, view: &'a ViewSpec) -> Option<&'a LayoutSpec> {
        self.resolved_layout_name(view)
            .and_then(|name| self.find_layout(name))
    }

    pub fn has_locales(&self) -> bool {
        !self.locales.is_empty()
            || self.layouts.iter().any(|l| nodes_have_translate(&l.nodes))
            || self.partials.iter().any(|p| nodes_have_translate(&p.nodes))
            || self.views.iter().any(|v| nodes_have_translate(&v.nodes))
    }

    pub fn uses_csrf_token(&self) -> bool {
        self.layouts.iter().any(|l| nodes_have_csrf(&l.nodes))
            || self.partials.iter().any(|p| nodes_have_csrf(&p.nodes))
            || self.views.iter().any(|v| nodes_have_csrf(&v.nodes))
    }
}

fn segments_any(segments: &[AttrSegment], pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    segments.iter().any(|seg| match seg {
        AttrSegment::Lit(_) => false,
        AttrSegment::Expr(node) => node_any(node, pred),
    })
}

fn attrs_any(attrs: &[BlockTagAttr], pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    attrs.iter().any(|attr| match attr {
        BlockTagAttr::Static { segments, .. } => segments_any(segments, pred),
        BlockTagAttr::Bool { .. } => false,
    })
}

fn node_any(node: &TemplateNode, pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    if pred(node) {
        return true;
    }
    match node {
        TemplateNode::If { then_branch, else_branch, .. }
        | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. }
        | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
            nodes_any(then_branch, pred) || nodes_any(else_branch, pred)
        }
        TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. } => {
            nodes_any(body, pred)
        }
        TemplateNode::BlockTag { path, attrs, body, .. } => {
            segments_any(path, pred) || attrs_any(attrs, pred) || nodes_any(body, pred)
        }
        _ => false,
    }
}

fn nodes_any(nodes: &[TemplateNode], pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    nodes.iter().any(|n| node_any(n, pred))
}

/// Returns `true` if any node in `nodes` (recursively) is a `TemplateNode::Translate`.
pub(crate) fn nodes_have_translate(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| matches!(n, TemplateNode::Translate { .. }))
}

/// Returns `true` if any node in `nodes` (recursively) is a `TemplateNode::CsrfToken`.
pub(crate) fn nodes_have_csrf(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| matches!(n, TemplateNode::CsrfToken { .. }))
}

/// Returns `true` if any node in `nodes` (recursively) invokes a sanitizer or ActionText helper.
pub(crate) fn nodes_use_sanitizer(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| {
        matches!(
            n,
            TemplateNode::SanitizedVar { .. }
                | TemplateNode::SanitizedProfileVar { .. }
                | TemplateNode::EditableProfileVar { .. }
                | TemplateNode::IfSound { .. }
                | TemplateNode::IfAllEmoji { .. }
        )
    })
}

/// Returns `true` if any layout, partial, or view in `ir` uses sanitizer/ActionText expressions.
pub fn ir_uses_sanitizer(ir: &HtmlIr) -> bool {
    ir.layouts.iter().any(|l| nodes_use_sanitizer(&l.nodes))
        || ir.partials.iter().any(|p| nodes_use_sanitizer(&p.nodes))
        || ir.views.iter().any(|v| nodes_use_sanitizer(&v.nodes))
}

/// Returns `true` if any layout, partial, or view in `ir` uses `rails_signed_id` or `rails_signed_global_id`.
pub fn ir_uses_rails_signed_helpers(ir: &HtmlIr) -> bool {
    let pred = |n: &TemplateNode| {
        matches!(
            n,
            TemplateNode::SignedHelper {
                kind: SignedHelperKind::RailsSignedId { .. }
                    | SignedHelperKind::RailsSignedGlobalId { .. },
                ..
            }
        )
    };
    ir.layouts.iter().any(|l| nodes_any(&l.nodes, &pred))
        || ir.partials.iter().any(|p| nodes_any(&p.nodes, &pred))
        || ir.views.iter().any(|v| nodes_any(&v.nodes, &pred))
}

/// Returns `true` if any layout, partial, or view in `ir` uses `active_storage_blob_id` or `active_storage_variation`.
pub fn ir_uses_active_storage_helpers(ir: &HtmlIr) -> bool {
    let pred = |n: &TemplateNode| {
        matches!(
            n,
            TemplateNode::SignedHelper {
                kind: SignedHelperKind::ActiveStorageBlobId { .. }
                    | SignedHelperKind::ActiveStorageVariation { .. },
                ..
            }
        )
    };
    ir.layouts.iter().any(|l| nodes_any(&l.nodes, &pred))
        || ir.partials.iter().any(|p| nodes_any(&p.nodes, &pred))
        || ir.views.iter().any(|v| nodes_any(&v.nodes, &pred))
}
