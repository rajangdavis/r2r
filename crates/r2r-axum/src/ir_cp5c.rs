//! CP5c IR: controller ergonomics, HTTP laws, flash message maps, and route helpers.

use crate::ir_controllers::{BeforeActionSpec, ControllerDefSpec, FilterActionSpec, LayoutLocalSpec, RouteFilterChain, SkipBeforeActionSpec};
use r2r_core::types::{ScalarType, SecretKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `rescue_from(ActiveRecord::RecordNotFound) { ... }` declared on a controller or concern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescueSpec {
    pub exception: String,
    pub body_source: String,
    pub line: usize,
}

/// `current :user, required: :authenticate, reader: :current_user do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentSpec {
    pub name: String,
    #[serde(default)]
    pub returns: Option<String>,
    #[serde(default)]
    pub required: Option<String>,
    pub reader: String,
    #[serde(default)]
    pub body_source: String,
    pub line: usize,
}

/// `view_local :name do ... end` declared on a controller or concern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewLocalSpec {
    pub name: String,
    pub expr: String,
    pub line: usize,
}

/// App-wide and per-controller extras merged into controllers during lowering.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ControllerExtras {
    #[serde(default)] pub includes: Vec<String>,
    #[serde(default)] pub rescues: Vec<RescueSpec>,
    #[serde(default)] pub page_locals: Vec<LayoutLocalSpec>,
    #[serde(default)] pub view_locals: Vec<ViewLocalSpec>,
    #[serde(default)] pub defs: Vec<ControllerDefSpec>,
    #[serde(default)] pub before_actions: Vec<BeforeActionSpec>,
    #[serde(default)] pub after_actions: Vec<FilterActionSpec>,
    #[serde(default)] pub around_actions: Vec<FilterActionSpec>,
    #[serde(default)] pub skip_after_actions: Vec<SkipBeforeActionSpec>,
    #[serde(default)] pub skip_around_actions: Vec<SkipBeforeActionSpec>,
    #[serde(default)] pub layout_locals: Vec<LayoutLocalSpec>,
    #[serde(default)] pub currents: Vec<CurrentSpec>,
}

impl ControllerExtras {
    /// Merge `other` into `self`, keeping the first declaration of every named entry.
    pub fn merge(&mut self, other: &Self) {
        for name in &other.includes { if !self.includes.contains(name) { self.includes.push(name.clone()); } }
        self.rescues.extend(other.rescues.iter().cloned());
        self.page_locals.extend(other.page_locals.iter().cloned());
        self.view_locals.extend(other.view_locals.iter().cloned());
        for d in &other.defs { if !self.defs.iter().any(|x| x.name == d.name) { self.defs.push(d.clone()); } }
        for ba in &other.before_actions { if !self.before_actions.iter().any(|x| x.method == ba.method) { self.before_actions.push(ba.clone()); } }
        for aa in &other.after_actions { if !self.after_actions.iter().any(|x| x.method == aa.method) { self.after_actions.push(aa.clone()); } }
        for ar in &other.around_actions { if !self.around_actions.iter().any(|x| x.method == ar.method) { self.around_actions.push(ar.clone()); } }
        for sa in &other.skip_after_actions { if !self.skip_after_actions.iter().any(|x| x.method == sa.method && x.only == sa.only && x.except == sa.except) { self.skip_after_actions.push(sa.clone()); } }
        for sr in &other.skip_around_actions { if !self.skip_around_actions.iter().any(|x| x.method == sr.method && x.only == sr.only && x.except == sr.except) { self.skip_around_actions.push(sr.clone()); } }
        for l in &other.layout_locals { if !self.layout_locals.iter().any(|x| x.name == l.name) { self.layout_locals.push(l.clone()); } }
        for c in &other.currents { if !self.currents.iter().any(|x| x.name == c.name) { self.currents.push(c.clone()); } }
    }

    /// True when no controller extra was declared.
    pub fn is_empty(&self) -> bool {
        self.includes.is_empty() && self.rescues.is_empty() && self.page_locals.is_empty()
            && self.view_locals.is_empty() && self.defs.is_empty() && self.before_actions.is_empty()
            && self.after_actions.is_empty() && self.around_actions.is_empty()
            && self.skip_after_actions.is_empty() && self.skip_around_actions.is_empty()
            && self.layout_locals.is_empty() && self.currents.is_empty()
    }
}

/// Reusable controller concern (`concern :Auth do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcernSpec {
    pub name: String,
    pub extras: ControllerExtras,
    pub line: usize,
}

/// One step inside an HTTP `law` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LawStep {
    Respond { var: String, method: String, path: String, headers: Vec<(String, String)>, body: String, line: usize },
    AssertStatus { var: String, status: u16, line: usize },
    AssertBodyContains { var: String, needle: String, line: usize },
    AssertHeaderEq { var: String, header: String, value: String, line: usize },
    AssertHeaderPresent { var: String, header: String, line: usize },
    AssertHeaderAbsent { var: String, header: String, line: usize },
}

/// Live HTTP integration test declared with `law :name do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub steps: Vec<LawStep>,
    pub line: usize,
}

/// Private response-cache opt-in on a route (`cache: :private`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RouteCache {
    #[default]
    None,
    Private,
}

/// One typed positional parameter on a `helper` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperParamSpec {
    pub name: String,
    pub ty: ScalarType,
    #[serde(default)]
    pub secret: Option<SecretKind>,
    #[serde(default)]
    pub optional: bool,
}

/// Pure typed Ruby* helper (`helper :name, args: [...], returns: :type do |...| ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperSpec {
    pub name: String,
    #[serde(default)]
    pub params: Vec<HelperParamSpec>,
    pub return_ty: ScalarType,
    #[serde(default)]
    pub return_secret: Option<SecretKind>,
    #[serde(default)]
    pub return_optional: bool,
    pub body_source: String,
    pub line: usize,
}

/// Composed CP5c configuration embedded in [`crate::ir::AxumIr`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Cp5cConfig {
    #[serde(default)] pub app_controller: ControllerExtras,
    #[serde(default)] pub controller_extras: BTreeMap<String, ControllerExtras>,
    #[serde(default)] pub concerns: BTreeMap<String, ConcernSpec>,
    #[serde(default)] pub currents: Vec<CurrentSpec>,
    #[serde(default)] pub notice_map: BTreeMap<String, String>,
    #[serde(default)] pub alert_map: BTreeMap<String, String>,
    #[serde(default)] pub laws: Vec<LawSpec>,
    #[serde(default)] pub trust_forwarded_for: bool,
    #[serde(default)] pub merge_query_params: bool,
    #[serde(default)] pub etags: BTreeMap<String, String>,
    #[serde(default)] pub pending_skips: BTreeMap<String, Vec<String>>,
    #[serde(default)] pub pending_caches: BTreeMap<String, RouteCache>,
    #[serde(default)] pub helpers: Vec<HelperSpec>,
    #[serde(default)] pub route_filters: BTreeMap<String, RouteFilterChain>,
    #[serde(default)] pub routing: crate::ir_routing::RoutingConfig,
    #[serde(default)] pub bindings: Vec<r2r_core::bindings::BindingSpec>,
}

impl Cp5cConfig {
    /// Stable lookup key for a route (`"GET /cached"`).
    pub fn route_key(method: crate::ir::HttpMethod, path: &str) -> String {
        format!("{} {path}", method.as_upper())
    }

    /// True when any law, current reader, flash map, or etag needs `src/cp5c_rt.rs`.
    pub fn needs_runtime(&self) -> bool {
        !self.laws.is_empty() || !self.etags.is_empty() || !self.currents.is_empty()
            || !self.notice_map.is_empty() || !self.alert_map.is_empty()
    }

    /// Append the extra actions skipped by an opt-in `skip: [...]` route clause.
    pub fn record_skip(&mut self, method: crate::ir::HttpMethod, path: &str, actions: &[String]) {
        if actions.is_empty() { return; }
        let entry = self.pending_skips.entry(Self::route_key(method, path)).or_default();
        for action in actions { if !entry.contains(action) { entry.push(action.clone()); } }
    }
}

/// True when a body source calls a CP5c route helper that needs `src/cp5c_rt.rs`.
pub fn body_uses_cp5c_runtime(body: &str) -> bool {
    body.contains("rate_limited?")
        || body.contains("flash_now(")
        || body.contains("webhook_post(")
        || body.contains("web_push(")
        || body.contains("params.expect(")
        || body.contains("etag(")
}