use serde::{Deserialize, Serialize};
use std::fmt;

/// Value types in r2r-ratatui models, state slots, expressions, and view props.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Ty {
    I64,
    F64,
    Bool,
    String,
    Record(String),
    List(String),
    Screen,
}

impl Ty {
    pub const SCALARS: &'static [&'static str] = &["i64", "f64", "bool", "string"];

    pub fn scalar_from_str(name: &str) -> Option<Self> {
        match name {
            "i64" => Some(Self::I64),
            "f64" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            "string" => Some(Self::String),
            _ => None,
        }
    }

    pub fn is_scalar(&self) -> bool {
        matches!(self, Self::I64 | Self::F64 | Self::Bool | Self::String)
    }

    pub fn is_num(&self) -> bool {
        matches!(self, Self::I64 | Self::F64)
    }

    pub fn is_orderable(&self) -> bool {
        matches!(self, Self::I64 | Self::F64 | Self::String)
    }

    pub fn dsl_name(&self) -> String {
        match self {
            Self::I64 => "i64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::String => "string".to_string(),
            Self::Record(name) => format!("record({name})"),
            Self::List(name) => format!("list({name})"),
            Self::Screen => "screen".to_string(),
        }
    }

    pub fn rust_type(&self) -> String {
        match self {
            Self::I64 => "i64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::String => "String".to_string(),
            Self::Record(name) => name.clone(),
            Self::List(name) => format!("KeyedList<{name}>"),
            Self::Screen => "Screen".to_string(),
        }
    }

    pub fn default_rust(&self) -> &'static str {
        match self {
            Self::I64 => "0i64",
            Self::F64 => "0.0f64",
            Self::Bool => "false",
            Self::String => "String::new()",
            Self::List(_) => "KeyedList::new()",
            Self::Record(_) | Self::Screen => "Default::default()",
        }
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.dsl_name())
    }
}

/// Target rendering backend for a tui application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    Buffer,
    Crossterm,
}

impl Backend {
    pub const ALL: &'static [&'static str] = &["buffer", "crossterm"];

    pub fn from_dsl(s: &str) -> Option<Self> {
        match s {
            "buffer" => Some(Self::Buffer),
            "crossterm" => Some(Self::Crossterm),
            _ => None,
        }
    }
}

/// One scalar field declared inside a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelField {
    pub name: String,
    pub ty: Ty,
    pub line: usize,
}

/// One model record declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSpec {
    pub name: String,
    pub key: String,
    pub fields: Vec<ModelField>,
    pub line: usize,
}

impl ModelSpec {
    pub fn field(&self, name: &str) -> Option<&ModelField> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn key_ty(&self) -> Option<&Ty> {
        self.field(&self.key).map(|f| &f.ty)
    }
}

/// Kind of state slot in State.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    Field,
    List,
    Derive,
}

/// One state slot: scalar field, keyed list, computed derive, or theme color token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSpec {
    pub name: String,
    pub kind: SlotKind,
    pub ty: Ty,
    pub line: usize,
    pub is_color_token: bool,
    pub default_code: Option<String>,
    pub derive_code: Option<String>,
}

/// One typed parameter of an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionParam {
    pub name: String,
    pub ty: Ty,
}

/// One compiled action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub name: String,
    pub params: Vec<ActionParam>,
    pub line: usize,
    pub code: String,
}

/// One key binding (top-level, global always: true, or scoped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBinding {
    pub keystroke: String,
    pub action: String,
    pub scope: Option<String>,
    pub modal: bool,
    pub always: bool,
    pub line: usize,
}

/// One typed binding capturing printable single characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedBinding {
    pub action: String,
    pub scope: Option<String>,
    pub line: usize,
}

/// One keys scope block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyScope {
    pub name: String,
    pub modal: bool,
    pub keys: Vec<KeyBinding>,
    pub typed: Option<TypedBinding>,
    pub line: usize,
}

/// Whether a view takes props or is plain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewKind {
    Plain,
    Props,
}

/// One prop declared on a view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewProp {
    pub name: String,
    pub ty: Ty,
}

/// One compiled view rendering function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSpec {
    pub name: String,
    pub snake: String,
    pub kind: ViewKind,
    pub props: Vec<ViewProp>,
    pub line: usize,
    pub code: String,
    pub children: Vec<String>,
}

impl ViewSpec {
    pub fn props_struct(&self) -> String {
        format!("{}Props", self.name)
    }
}

/// One generated parameter for a forall law.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawParam {
    pub name: String,
    pub ty: Ty,
}

/// One compiled law test (example or proptest property).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawSpec {
    pub name: String,
    pub line: usize,
    pub forall: Option<String>,
    pub cases: u32,
    pub params: Vec<LawParam>,
    pub locals: Vec<String>,
    pub expr: String,
}

/// One `on_event` subscription: a connected provider event stream feeding a State action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSubSpec {
    /// `None` = subscribe to every connected provider with `has_events == true`
    /// (its action receives `source`, `kind`, `data`); `Some(provider)` = that one
    /// connected provider (its action receives `kind`, `data`).
    pub provider: Option<String>,
    /// Target action name on `State`.
    pub action: String,
}

/// Complete lowered IR for a single tui compilation unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuiIr {
    pub name: String,
    pub version: String,
    pub source: String,
    pub backend: Backend,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub tick_ms: u64,
    pub root_view: String,
    pub models: Vec<ModelSpec>,
    pub slots: Vec<SlotSpec>,
    pub on_start: String,
    pub on_tick: String,
    pub actions: Vec<ActionSpec>,
    pub views: Vec<ViewSpec>,
    pub keys: Vec<KeyBinding>,
    pub scopes: Vec<KeyScope>,
    pub typed: Option<TypedBinding>,
    pub laws: Vec<LawSpec>,
    #[serde(default)]
    pub bindings: Vec<crate::bindings::BindingSpec>,
    #[serde(default)]
    pub connected: Vec<crate::connected::ConnectedModule>,
    #[serde(default)]
    pub used_effects: Vec<crate::connected::UsedEffect>,
    #[serde(default)]
    pub event_subs: Vec<EventSubSpec>,
}

impl TuiIr {
    pub fn root_view_spec(&self) -> Option<&ViewSpec> {
        self.views.iter().find(|v| v.name == self.root_view)
    }

    pub fn derives(&self) -> impl Iterator<Item = &SlotSpec> {
        self.slots.iter().filter(|s| s.kind == SlotKind::Derive)
    }
}

/// Indent every non-empty line in text by spaces spaces.
pub fn indent(text: &str, spaces: usize) -> String {
    let pad = " ".repeat(spaces);
    text.split('\n')
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("{pad}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
