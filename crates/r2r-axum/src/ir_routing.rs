//! Sokuryu Routing IR types: route constraints, routing concerns, redirects, and API-only mode.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Route constraints (`constraints(id: /\d+/, host: ..., subdomain: ..., header: ...)`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteConstraintSpec {
    #[serde(default)]
    pub segments: BTreeMap<String, String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub subdomain: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl RouteConstraintSpec {
    /// True when no segment, host, subdomain, or header constraints are configured.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
            && self.host.is_none()
            && self.subdomain.is_none()
            && self.headers.is_empty()
    }

    /// Merge inner `child` constraints over `self`.
    pub fn merge(&mut self, child: &Self) {
        for (k, v) in &child.segments {
            self.segments.insert(k.clone(), v.clone());
        }
        if child.host.is_some() {
            self.host = child.host.clone();
        }
        if child.subdomain.is_some() {
            self.subdomain = child.subdomain.clone();
        }
        for (k, v) in &child.headers {
            self.headers.insert(k.clone(), v.clone());
        }
    }

    /// True when a constraint string is encoded as a `/pattern/` regex.
    pub fn is_regex_spec(val: &str) -> bool {
        val.starts_with('/') && val.ends_with('/') && val.len() >= 2
    }

    /// True when this constraint requires the `regex` crate at runtime.
    pub fn needs_regex(&self) -> bool {
        !self.segments.is_empty()
            || self.host.as_deref().is_some_and(Self::is_regex_spec)
            || self.subdomain.as_deref().is_some_and(Self::is_regex_spec)
            || self.headers.values().any(|v| Self::is_regex_spec(v))
    }
}

/// Reusable routing concern (`concern :commentable do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingConcernSpec {
    pub name: String,
    pub body_source: String,
    pub line: usize,
}

/// Declarative HTTP redirect route (`get "/old/:id", to: redirect("/new/%{id}", status: 302)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectRouteSpec {
    pub target: String,
    pub status: u16,
    pub line: usize,
}

/// Routing configuration embedded in [`crate::ir_cp5c::Cp5cConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub api_only: bool,
    #[serde(default)]
    pub route_constraints: BTreeMap<String, RouteConstraintSpec>,
    #[serde(default)]
    pub concerns: BTreeMap<String, RoutingConcernSpec>,
    #[serde(default)]
    pub redirects: BTreeMap<String, RedirectRouteSpec>,
}

impl RoutingConfig {
    /// True when any route constraint uses a regex pattern.
    pub fn needs_regex(&self) -> bool {
        self.route_constraints.values().any(RouteConstraintSpec::needs_regex)
    }

    /// Record route constraints for `(method, path)`, merging if an entry already exists.
    pub fn record_constraint(
        &mut self,
        method: crate::ir::HttpMethod,
        path: &str,
        spec: RouteConstraintSpec,
    ) {
        if spec.is_empty() {
            return;
        }
        let key = crate::ir_cp5c::Cp5cConfig::route_key(method, path);
        self.route_constraints
            .entry(key)
            .and_modify(|existing| existing.merge(&spec))
            .or_insert(spec);
    }
}
