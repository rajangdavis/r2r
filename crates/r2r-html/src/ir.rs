use r2r_core::reflect::ResourceBudget;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::Type;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
}
