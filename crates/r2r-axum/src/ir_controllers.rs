//! Controller IR specs extracted from `ir.rs` to keep the core module compact.

use crate::ir::HttpMethod;
use crate::ir_auth::{ControllerAuthGuard, RouteAuthGuard};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Controller `before_action` filter declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeActionSpec {
    pub method: String,
    pub only: Option<Vec<String>>,
    pub except: Option<Vec<String>>,
    /// Optional `provides: :name` binding of the filter's final expression.
    #[serde(default)]
    pub provides: Option<String>,
    pub line: usize,
}

/// `skip_before_action :name` (with optional `only:`/`except:`) in a controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipBeforeActionSpec {
    pub method: String,
    #[serde(default)]
    pub only: Vec<String>,
    #[serde(default)]
    pub except: Vec<String>,
    pub line: usize,
}

/// Zero-argument `def name ... end` method inside a `controller` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerDefSpec {
    pub name: String,
    pub body_source: String,
    pub line: usize,
}

/// One `layout_locals` assignment (`name = expression`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutLocalSpec {
    pub name: String,
    pub expr: String,
    pub line: usize,
}

/// Declarative controller (`controller "Posts" do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerSpec {
    pub name: String,
    pub raw_name: String,
    pub before_actions: Vec<BeforeActionSpec>,
    #[serde(default)]
    pub skip_before_actions: Vec<SkipBeforeActionSpec>,
    #[serde(default)]
    pub auth_guards: Vec<ControllerAuthGuard>,
    #[serde(default)]
    pub action_params: BTreeMap<String, String>,
    #[serde(default)]
    pub layout_locals: Vec<LayoutLocalSpec>,
    pub defs: Vec<ControllerDefSpec>,
    pub line: usize,
}

/// Deferred route binding awaiting controller action & `before_action` resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingControllerRoute {
    pub method: HttpMethod,
    pub path: String,
    pub controller: String,
    pub action: String,
    pub inline_body: Option<String>,
    pub params: Option<String>,
    pub description: Option<String>,
    pub auth_guard: RouteAuthGuard,
    pub line: usize,
    pub diag_path: String,
}

/// Single-use flash cookie configuration (`flash cookie: :_trax_flash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashSpec {
    pub cookie_name: String,
    pub line: usize,
}

/// Generated typed path helper metadata (e.g. `post_path(id)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathHelperSpec {
    pub fn_name: String,
    pub pattern: String,
    pub params: Vec<String>,
}
