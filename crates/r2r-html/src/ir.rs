use r2r_core::reflect::ResourceBudget;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::Type;
pub use r2r_i18n::LocaleCatalog;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Attribute value on an HTML tag helper such as `{{ image_tag ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TagAttrValue { Static(String), Var(String), Bool(bool) }

/// Named attribute on an HTML tag helper such as `{{ image_tag ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagAttr { pub name: String, pub value: TagAttrValue }

/// Kind of HTML block tag helper (`{% link_to %}`, `{% button_to %}`, `{% form_with %}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockTagKind { LinkTo, ButtonTo, FormWith }

/// Interpolated segment inside a double-quoted block-tag path or attribute value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrSegment { Lit(String), Expr(Box<TemplateNode>) }

/// Named HTML attribute on a block tag helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockTagAttr {
    Static { name: String, segments: Vec<AttrSegment> },
    Bool { name: String, value: bool },
}

/// Model, scope, errors, and builder metadata attached to `{% form_with ... %}`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FormContext {
    pub model: Option<String>,
    pub scope: Option<String>,
    pub errors_var: Option<String>,
    pub builder_var: Option<String>,
}

/// Field builder method invoked via `{{ f.<method> ... }}` inside `{% form_with ... do |f| %}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormFieldKind {
    Label, TextField, EmailField, PasswordField, TextArea, HiddenField,
    NumberField, DateField, Select, CheckBox, RadioButton, Submit, Errors,
}

/// Standard Rails ActionView helper invoked inside `{{ ... }}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewHelperKind {
    NumberToCurrency, NumberToDelimited, NumberToHumanSize, NumberToPercentage,
    TimeAgoInWords, Pluralize, Truncate, SimpleFormat, DomId,
}

/// Inline signed-token helper invoked inside `{{ ... }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignedHelperKind {
    RailsSignedId { var: String, purpose: String, secret: String },
    RailsSignedGlobalId { model: String, var: String, app: String, purpose: String, secret: String },
    ActiveStorageBlobId { var: String, secret: String },
    ActiveStorageVariation { var: String, width: u32, height: u32, secret: String },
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
    ContentFor { slot: String, body: Vec<TemplateNode>, line: usize },
    AssetPath { logical: String, line: usize },
    ImageTag { logical: String, attrs: Vec<TagAttr>, line: usize },
    ImportmapTags { line: usize },
    SanitizedProfileVar { name: String, profile: String, host_var: Option<String>, mentions_var: Option<String>, line: usize },
    EditableProfileVar { name: String, profile: String, host_var: Option<String>, mentions_var: Option<String>, line: usize },
    IfSound { var: String, profile: String, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, line: usize },
    IfAllEmoji { var: String, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, line: usize },
    Args { names: Vec<String>, line: usize },
    If { cond: String, #[serde(default)] empty_check: bool, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, line: usize },
    IfEq { var: String, literal: String, negated: bool, #[serde(default)] rhs_is_var: bool, then_branch: Vec<TemplateNode>, else_branch: Vec<TemplateNode>, line: usize },
    For { item: String, list: String, body: Vec<TemplateNode>, line: usize },
    PartialCall { name: String, args: Vec<(String, String)>, line: usize },
    Translate { key: String, args: Vec<(String, String)>, line: usize },
    Localize { expr: String, format: String, line: usize },
    CsrfToken { line: usize },
    BlockTag {
        kind: BlockTagKind,
        path: Vec<AttrSegment>,
        attrs: Vec<BlockTagAttr>,
        method: Option<String>,
        multipart: bool,
        accept_charset: Option<String>,
        #[serde(default)]
        form_ctx: Option<FormContext>,
        body: Vec<TemplateNode>,
        line: usize,
    },
    SignedHelper { kind: SignedHelperKind, line: usize },
    FormField {
        kind: FormFieldKind,
        field: String,
        scope: Option<String>,
        model: Option<String>,
        errors_var: Option<String>,
        arg: Option<String>,
        options: Vec<(String, String)>,
        attrs: Vec<BlockTagAttr>,
        line: usize,
    },
    ViewHelper {
        kind: ViewHelperKind,
        args: Vec<String>,
        kwargs: Vec<(String, String)>,
        line: usize,
    },
    TurboFrameTag {
        id_expr: String,
        id_is_dom_id: bool,
        dom_id_prefix: Option<String>,
        attrs: Vec<BlockTagAttr>,
        body: Vec<TemplateNode>,
        line: usize,
    },
    TurboStreamFrom { channel: String, line: usize },
    CacheBlock {
        key: String,
        expires_in: Option<u64>,
        skip_digest: bool,
        body: Vec<TemplateNode>,
        line: usize,
    },
}

/// A declared local parameter on a view or partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSpec { pub name: String, pub ty: Type, pub explicit_type: bool, pub line: usize }

/// Layout selection on a view declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayoutChoice { Inherit, None, Named(String) }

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
pub fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' { out.push(ch); } else { out.push('_'); }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() { format!("v_{out}") } else { out }
}

/// A compiled layout template wrapping views via `{{ yield }}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutSpec {
    pub name: String, pub template: String, pub nodes: Vec<TemplateNode>,
    pub referenced_vars: BTreeSet<String>, pub line: usize,
}

/// A reusable partial template invoked via `{% render :name, ... %}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSpec {
    pub name: String, pub locals: Vec<LocalSpec>, pub template: String,
    pub nodes: Vec<TemplateNode>, pub line: usize,
}

/// A top-level renderable HTML view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSpec {
    pub name: String, pub layout: LayoutChoice, pub locals: Vec<LocalSpec>,
    pub template: String, pub nodes: Vec<TemplateNode>, pub line: usize,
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
        if let Some(l) = self.layouts.iter().find(|l| l.name == name) { return Some(l); }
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
        self.resolved_layout_name(view).and_then(|name| self.find_layout(name))
    }

    pub fn has_locales(&self) -> bool {
        !self.locales.is_empty() || self.has_translate() || self.has_localize()
    }

    pub fn has_translate(&self) -> bool {
        self.layouts.iter().any(|l| nodes_have_translate(&l.nodes))
            || self.partials.iter().any(|p| nodes_have_translate(&p.nodes))
            || self.views.iter().any(|v| nodes_have_translate(&v.nodes))
    }

    pub fn has_localize(&self) -> bool {
        self.layouts.iter().any(|l| nodes_have_localize(&l.nodes))
            || self.partials.iter().any(|p| nodes_have_localize(&p.nodes))
            || self.views.iter().any(|v| nodes_have_localize(&v.nodes))
    }

    /// Collect every root variable name referenced by `view_name`, its transitively
    /// invoked partials, and its active layout(s) (omitting layouts when `layout_override == Some("")`).
    pub fn view_referenced_vars(
        &self,
        view_name: &str,
        layout_override: Option<&str>,
        turbo_frame_layout: Option<&str>,
    ) -> Option<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        let mut seen_partials = BTreeSet::new();
        if let Some(v) = self.find_view(view_name) {
            self.collect_nodes_vars_recursive(&v.nodes, &mut seen_partials, &mut out);
            match layout_override {
                Some("") => {}
                Some(name) => if let Some(l) = self.find_layout(name) { self.collect_nodes_vars_recursive(&l.nodes, &mut seen_partials, &mut out); },
                None => {
                    if let Some(l) = self.resolved_layout(v) { self.collect_nodes_vars_recursive(&l.nodes, &mut seen_partials, &mut out); }
                    if let Some(tfl) = turbo_frame_layout.and_then(|n| self.find_layout(n)) { self.collect_nodes_vars_recursive(&tfl.nodes, &mut seen_partials, &mut out); }
                }
            }
            return Some(out);
        }
        if let Some(p) = self.find_partial(view_name) {
            self.collect_nodes_vars_recursive(&p.nodes, &mut seen_partials, &mut out);
            return Some(out);
        }
        None
    }

    fn collect_nodes_vars_recursive(
        &self,
        nodes: &[TemplateNode],
        seen_partials: &mut BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) {
        out.extend(crate::template::collect_referenced_vars(nodes));
        let mut partials = Vec::new();
        collect_partial_names(nodes, &mut partials);
        for pname in partials {
            if seen_partials.insert(pname.clone()) {
                if let Some(p) = self.find_partial(&pname) {
                    self.collect_nodes_vars_recursive(&p.nodes, seen_partials, out);
                }
            }
        }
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
    if pred(node) { return true; }
    match node {
        TemplateNode::If { then_branch, else_branch, .. }
        | TemplateNode::IfEq { then_branch, else_branch, .. }
        | TemplateNode::IfSound { then_branch, else_branch, .. }
        | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
            nodes_any(then_branch, pred) || nodes_any(else_branch, pred)
        }
        TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. }
        | TemplateNode::CacheBlock { body, .. } => nodes_any(body, pred),
        TemplateNode::TurboFrameTag { attrs, body, .. } => attrs_any(attrs, pred) || nodes_any(body, pred),
        TemplateNode::FormField { attrs, .. } => attrs_any(attrs, pred),
        TemplateNode::BlockTag { path, attrs, body, .. } => {
            segments_any(path, pred) || attrs_any(attrs, pred) || nodes_any(body, pred)
        }
        _ => false,
    }
}

fn collect_partial_names(nodes: &[TemplateNode], out: &mut Vec<String>) {
    for node in nodes {
        match node {
            TemplateNode::PartialCall { name, .. } => out.push(name.clone()),
            TemplateNode::If { then_branch, else_branch, .. }
            | TemplateNode::IfEq { then_branch, else_branch, .. }
            | TemplateNode::IfSound { then_branch, else_branch, .. }
            | TemplateNode::IfAllEmoji { then_branch, else_branch, .. } => {
                collect_partial_names(then_branch, out);
                collect_partial_names(else_branch, out);
            }
            TemplateNode::For { body, .. } | TemplateNode::ContentFor { body, .. }
            | TemplateNode::BlockTag { body, .. } | TemplateNode::TurboFrameTag { body, .. }
            | TemplateNode::CacheBlock { body, .. } => collect_partial_names(body, out),
            _ => {}
        }
    }
}

fn nodes_any(nodes: &[TemplateNode], pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    nodes.iter().any(|n| node_any(n, pred))
}

fn ir_any(ir: &HtmlIr, pred: &impl Fn(&TemplateNode) -> bool) -> bool {
    ir.layouts.iter().any(|l| nodes_any(&l.nodes, pred))
        || ir.partials.iter().any(|p| nodes_any(&p.nodes, pred))
        || ir.views.iter().any(|v| nodes_any(&v.nodes, pred))
}

/// Returns `true` if any node in `nodes` (recursively) is a `TemplateNode::Translate`.
pub(crate) fn nodes_have_translate(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| matches!(n, TemplateNode::Translate { .. }))
}

/// Returns `true` if any node in `nodes` (recursively) is a `TemplateNode::Localize`.
pub(crate) fn nodes_have_localize(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| matches!(n, TemplateNode::Localize { .. }))
}

/// Returns `true` if any node in `nodes` (recursively) requires a CSRF token.
pub(crate) fn nodes_have_csrf(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| match n {
        TemplateNode::CsrfToken { .. } => true,
        TemplateNode::BlockTag { kind: BlockTagKind::FormWith, form_ctx: Some(_), method, .. } => {
            !matches!(method.as_deref(), Some("get" | "dialog"))
        }
        _ => false,
    })
}

/// Returns `true` if any node in `nodes` (recursively) invokes a sanitizer or ActionText helper.
pub(crate) fn nodes_use_sanitizer(nodes: &[TemplateNode]) -> bool {
    nodes_any(nodes, &|n| matches!(n, TemplateNode::SanitizedVar { .. } | TemplateNode::SanitizedProfileVar { .. } | TemplateNode::EditableProfileVar { .. } | TemplateNode::IfSound { .. } | TemplateNode::IfAllEmoji { .. }))
}

/// Returns `true` if any layout, partial, or view in `ir` uses sanitizer/ActionText expressions.
pub fn ir_uses_sanitizer(ir: &HtmlIr) -> bool {
    ir.layouts.iter().any(|l| nodes_use_sanitizer(&l.nodes))
        || ir.partials.iter().any(|p| nodes_use_sanitizer(&p.nodes))
        || ir.views.iter().any(|v| nodes_use_sanitizer(&v.nodes))
}

/// Returns `true` if any layout, partial, or view in `ir` uses `rails_signed_id` or `rails_signed_global_id`.
pub fn ir_uses_rails_signed_helpers(ir: &HtmlIr) -> bool {
    ir_any(ir, &|n| matches!(n, TemplateNode::SignedHelper { kind: SignedHelperKind::RailsSignedId { .. } | SignedHelperKind::RailsSignedGlobalId { .. }, .. }))
}

/// Returns `true` if any layout, partial, or view in `ir` uses `active_storage_blob_id` or `active_storage_variation`.
pub fn ir_uses_active_storage_helpers(ir: &HtmlIr) -> bool {
    ir_any(ir, &|n| matches!(n, TemplateNode::SignedHelper { kind: SignedHelperKind::ActiveStorageBlobId { .. } | SignedHelperKind::ActiveStorageVariation { .. }, .. }))
}

/// Returns `true` if any layout, partial, or view in `ir` uses `{% cache %}` fragment caching.
pub fn ir_uses_fragment_cache(ir: &HtmlIr) -> bool {
    ir_any(ir, &|n| matches!(n, TemplateNode::CacheBlock { .. }))
}

/// Returns `true` if any layout, partial, or view in `ir` uses standard view helpers or `dom_id`.
pub fn ir_uses_view_helpers(ir: &HtmlIr) -> bool {
    ir_any(ir, &|n| matches!(n, TemplateNode::ViewHelper { .. } | TemplateNode::TurboFrameTag { id_is_dom_id: true, .. }))
}

/// Returns `true` if any layout, partial, or view in `ir` uses model-bound form builders.
pub fn ir_uses_form_builders(ir: &HtmlIr) -> bool {
    ir_any(ir, &|n| matches!(n, TemplateNode::FormField { .. } | TemplateNode::BlockTag { form_ctx: Some(_), .. }))
}
