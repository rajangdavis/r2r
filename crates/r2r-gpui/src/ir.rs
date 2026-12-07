pub use crate::bindings::BindingSpec;
use crate::connected::{ConnectedModule, ConnectedServerSpec};
use r2r_core::reflect::{Effect, ResourceBudget};
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::{camel_to_snake, snake_to_camel, Type};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Unit-level policy flags set via `set :rust, :none`, `set :fips, :strict`, `set :pqc, :strict`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetOptions {
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
}

/// One field inside a `record :Name, key: :id do ... end` declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordFieldSpec {
    pub name: String,
    pub ty: Type,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Keyed domain record declaration (`record :Item, key: :id do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSpec {
    pub name: String,
    pub key: String,
    pub fields: Vec<RecordFieldSpec>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl RecordSpec {
    pub fn field(&self, name: &str) -> Option<&RecordFieldSpec> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// Reactive scalar/composite field inside `state do ... end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFieldSpec {
    pub name: String,
    pub ty: Type,
    pub default_expr: Option<String>,
    pub stored: bool,
    pub is_theme_token: bool,
    pub bit: u64,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Reactive keyed record list inside `state do list :items, of: :Item end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateListSpec {
    pub name: String,
    pub of: String,
    pub bit: u64,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub of_byte_start: usize,
    pub of_byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Reactive derived slot inside `state do derive :count, :i64 do ... end end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDeriveSpec {
    pub name: String,
    pub ty: Type,
    pub body_src: String,
    pub reads: Vec<String>,
    pub bit: u64,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Complete reactive state declaration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSpec {
    pub fields: Vec<StateFieldSpec>,
    pub lists: Vec<StateListSpec>,
    pub derives: Vec<StateDeriveSpec>,
}

impl StateSpec {
    pub fn slot_bit(&self, name: &str) -> Option<u64> {
        if let Some(f) = self.fields.iter().find(|f| f.name == name) {
            return Some(f.bit);
        }
        if let Some(l) = self.lists.iter().find(|l| l.name == name) {
            return Some(l.bit);
        }
        if let Some(d) = self.derives.iter().find(|d| d.name == name) {
            return Some(d.bit);
        }
        None
    }

    pub fn has_list(&self, name: &str) -> bool {
        self.lists.iter().any(|l| l.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.lists.is_empty() && self.derives.is_empty()
    }
}

/// Startup initializer block (`init do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitSpec {
    pub body_src: String,
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    pub line: usize,
}

/// Typed parameter on an `action :name, arg: :i64`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParamSpec {
    pub name: String,
    pub ty: Type,
    pub line: usize,
}

/// Reactive state action declaration with read/write dependency tracking and dirty mask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub name: String,
    pub params: Vec<ActionParamSpec>,
    #[serde(default)]
    pub command: Option<String>,
    pub body_src: String,
    pub declared_effects: Option<Vec<Effect>>,
    pub inferred_effects: Vec<Effect>,
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    pub dirty_mask: u64,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl ActionSpec {
    pub fn struct_name(&self) -> String {
        snake_to_camel(&self.name)
    }
}

/// Keyboard shortcut bound to an action (`key "cmd-s", :save` or `keybind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBindingSpec {
    pub keystroke: String,
    pub action: String,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl KeyBindingSpec {
    pub fn action_struct_name(&self) -> String {
        snake_to_camel(&self.action)
    }
}

/// Kind of token declared inside a `theme` / `tokens` / `palette` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeTokenKind {
    Color,
    Font,
    Size,
    Token,
}

/// One design token entry inside a theme.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeTokenSpec {
    pub name: String,
    pub kind: ThemeTokenKind,
    pub value: String,
    pub hex_rgb: Option<u32>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Theme / token palette declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSpec {
    pub name: String,
    pub stored: bool,
    pub tokens: Vec<ThemeTokenSpec>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Typed prop or internal state slot on a `component` or `view`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentPropSpec {
    pub name: String,
    pub ty: Type,
    pub default_expr: Option<String>,
    pub line: usize,
}

/// Computed value inside a `component` (`computed :name, :type do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentComputedSpec { pub name: String, pub ty: Type, pub body_src: String, pub line: usize }

/// Event or named handler inside a `component` (`on :pick` / `on_mouse_down` / `on_drag`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHandlerSpec { pub name: String, pub params: Vec<String>, pub body_src: String, pub line: usize }

/// Reusable custom GPUI component (`component :Name do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentSpec {
    pub name: String,
    pub props: Vec<ComponentPropSpec>,
    pub states: Vec<ComponentPropSpec>,
    pub emits: Option<Type>,
    pub role: Option<String>,
    #[serde(default)]
    pub computed: Vec<ComponentComputedSpec>,
    #[serde(default)]
    pub handlers: Vec<ComponentHandlerSpec>,
    pub nodes: Vec<ViewNode>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl ComponentSpec {
    pub fn snake_name(&self) -> String {
        camel_to_snake(&self.name)
    }
}

/// Reference to an action triggered from a view event (`on_click`, `on_submit`, `on_change`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRef {
    pub name: String,
    pub args: Vec<String>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Structured GPUI view node lowered from `view do ... end` or `component`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewNode {
    Container {
        tag: String,
        styles: Vec<String>,
        attrs: BTreeMap<String, String>,
        scroll: Option<String>,
        on_click: Option<ActionRef>,
        children: Vec<ViewNode>,
        line: usize,
    },
    Text {
        expr: String,
        attrs: BTreeMap<String, String>,
        #[serde(default)]
        on_click_char: Option<ActionRef>,
        #[serde(default)]
        on_secondary_click_char: Option<ActionRef>,
        line: usize,
    },
    Button {
        label: String,
        on_click: Option<ActionRef>,
        attrs: BTreeMap<String, String>,
        line: usize,
    },
    Input {
        kind: String,
        bind: Option<String>,
        placeholder: Option<String>,
        on_submit: Option<ActionRef>,
        on_change: Option<ActionRef>,
        attrs: BTreeMap<String, String>,
        line: usize,
    },
    List {
        source_expr: String,
        item_var: String,
        virtualized: bool,
        item_height: Option<u32>,
        attrs: BTreeMap<String, String>,
        children: Vec<ViewNode>,
        line: usize,
    },
    If {
        cond_expr: String,
        then_nodes: Vec<ViewNode>,
        else_nodes: Vec<ViewNode>,
        line: usize,
    },
    ComponentCall {
        name: String,
        args: Vec<String>,
        attrs: BTreeMap<String, String>,
        on_click: Option<ActionRef>,
        on_change: Option<ActionRef>,
        children: Vec<ViewNode>,
        line: usize,
    },
    Paint {
        attrs: BTreeMap<String, String>,
        body_src: String,
        line: usize,
    },
}

/// Shape of a `view` declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewKind {
    Plain,
    Props,
    Row,
}

/// Lowered GPUI view (`view do ... end` or `view :Name, ... do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSpec {
    pub name: String,
    pub kind: ViewKind,
    pub props: Vec<ComponentPropSpec>,
    pub row_list: Option<String>,
    pub item_var: Option<String>,
    pub nodes: Vec<ViewNode>,
    pub reads: Vec<String>,
    pub dirty_mask: u64,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

impl ViewSpec {
    pub fn snake_name(&self) -> String {
        camel_to_snake(&self.name)
    }

    pub fn props_struct(&self) -> String {
        format!("{}Props", self.name)
    }
}

/// Window metadata declaration (`window :Main, title: "...", width: 1200, height: 800`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSpec {
    pub view: String,
    pub title: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub maximized: bool,
    pub line: usize,
}

/// Helper function declaration (`helper :name, args: %i[...], returns: :..., effects: %i[...] do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperSpec {
    pub name: String,
    pub params: Vec<(String, Type)>,
    pub return_type: Type,
    pub declared_effects: Option<Vec<Effect>>,
    pub inferred_effects: Vec<Effect>,
    pub body_src: String,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// External Rust function declaration (`rust_fn`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternFnSpec {
    pub name: String,
    pub params: Vec<(String, Type)>,
    pub return_type: Type,
    pub fallible: bool,
    pub effects: Vec<Effect>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// External crate dependency (`rust_crate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrateSpec {
    pub name: String,
    pub version: String,
    pub features: Vec<String>,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// One parameter of a compile-time `partial` view template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialParamSpec { pub name: String, pub default_expr: Option<String> }

/// Compile-time reusable view fragment (`partial :name do |...| ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSpec {
    pub name: String, pub params: Vec<PartialParamSpec>, pub body_src: String,
    pub nodes: Vec<ViewNode>, pub reads: Vec<String>,
    pub line: usize, pub byte_start: usize, pub byte_end: usize, #[serde(default)] pub file_idx: usize,
}

/// Keyboard text-input handler (`typed :action` or `typed do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedHandlerSpec {
    pub action: Option<String>, pub body_src: Option<String>,
    pub line: usize, pub byte_start: usize, pub byte_end: usize, #[serde(default)] pub file_idx: usize,
}

/// Modifier-held binding (`held "secondary", into: :cmd_down`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldKeySpec {
    pub modifier: String, pub field: String,
    pub line: usize, pub byte_start: usize, pub byte_end: usize, #[serde(default)] pub file_idx: usize,
}

/// Verification law (`law :name, ... do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub forall: Option<String>,
    pub cases: u32,
    pub window: bool,
    #[serde(default)]
    pub params: Vec<String>,
    pub body_src: String,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    #[serde(default)]
    pub file_idx: usize,
}

/// Microbenchmark declaration (`bench :name, times: 10 do ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchSpec {
    pub name: String,
    pub times: u32,
    pub body_src: String,
    pub line: usize,
}

/// Complete lowered IR for a GPUI `ui "..." do ... end` compilation unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiIr {
    pub name: String,
    pub version: String,
    pub title: String,
    pub source: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub default_theme: Option<String>,
    pub window: Option<WindowSpec>,
    pub records: Vec<RecordSpec>,
    pub state: StateSpec,
    pub init: Option<InitSpec>,
    pub actions: Vec<ActionSpec>,
    pub keys: Vec<KeyBindingSpec>,
    pub themes: Vec<ThemeSpec>,
    pub components: Vec<ComponentSpec>,
    pub views: Vec<ViewSpec>,
    pub helpers: Vec<HelperSpec>,
    pub externs: Vec<ExternFnSpec>,
    pub rust_items: Vec<(String, usize, usize)>,
    #[serde(default)]
    pub clipboard: bool,
    #[serde(default)]
    pub partials: Vec<PartialSpec>,
    #[serde(default)]
    pub typed: Option<TypedHandlerSpec>,
    #[serde(default)]
    pub held: Vec<HeldKeySpec>,
    #[serde(default)]
    pub connected: Vec<ConnectedModule>,
    #[serde(default)]
    pub servers: Vec<ConnectedServerSpec>,
    #[serde(default)]
    pub source_files: Vec<String>,
    pub crates: Vec<CrateSpec>,
    pub bindings: Vec<BindingSpec>,
    pub laws: Vec<LawSpec>,
    pub benches: Vec<BenchSpec>,
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub resource_budget: Option<ResourceBudget>,
    pub options: SetOptions,
    pub requires: Vec<String>,
    pub warnings: Vec<String>,
}

impl UiIr {
    pub fn root_view_name(&self) -> String {
        if let Some(w) = &self.window {
            return w.view.clone();
        }
        self.views
            .first()
            .map(|v| v.name.clone())
            .unwrap_or_else(|| "Root".to_string())
    }

    pub fn effective_width(&self) -> u32 {
        self.window
            .as_ref()
            .and_then(|w| w.width)
            .or(self.width)
            .unwrap_or(1024)
    }

    pub fn effective_height(&self) -> u32 {
        self.window
            .as_ref()
            .and_then(|w| w.height)
            .or(self.height)
            .unwrap_or(720)
    }

    pub fn effective_title(&self) -> &str {
        self.window.as_ref().and_then(|w| w.title.as_deref()).filter(|s| !s.is_empty()).unwrap_or(&self.title)
    }

    pub fn find_binding(&self, module_name: &str) -> Option<&BindingSpec> {
        self.bindings.iter().find(|b| b.module_name == module_name)
    }

    pub fn find_connected(&self, module_name: &str) -> Option<&ConnectedModule> {
        self.connected.iter().find(|c| c.module_name == module_name)
    }

    pub fn find_partial(&self, name: &str) -> Option<&PartialSpec> {
        self.partials.iter().find(|p| p.name == name)
    }
}
