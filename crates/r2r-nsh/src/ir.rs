use r2r_core::Span;
use std::collections::BTreeMap;

/// Pinned upstream `longbridge/nsh` crate version targeted by the emitter.
pub const NSH_CRATE_VERSION: &str = "0.8.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Appearance { #[default] System, Light, Dark }

impl Appearance {
    pub fn as_str(self) -> &'static str {
        match self { Self::System => "system", Self::Light => "light", Self::Dark => "dark" }
    }
    pub fn rust_color_scheme(self) -> &'static str {
        match self {
            Self::System => "ColorScheme::System",
            Self::Light => "ColorScheme::Light",
            Self::Dark => "ColorScheme::Dark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NshTarget { #[default] All, Desktop, Mobile, Web, Tui }

impl NshTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all", Self::Desktop => "desktop", Self::Mobile => "mobile",
            Self::Web => "web", Self::Tui => "tui",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxGtkMode { #[default] OptIn, Off }

impl LinuxGtkMode {
    pub fn as_str(self) -> &'static str {
        match self { Self::OptIn => "opt_in", Self::Off => "off" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NshFipsMode { #[default] Off, Strict }
impl NshFipsMode { pub fn is_strict(self) -> bool { matches!(self, Self::Strict) } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NshPqcMode { #[default] Off, Strict }
impl NshPqcMode { pub fn is_strict(self) -> bool { matches!(self, Self::Strict) } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NshSettings {
    pub fips: NshFipsMode,
    pub pqc: NshPqcMode,
    pub rust_none: bool,
    pub net: bool,
    pub websocket: bool,
    pub target: NshTarget,
    pub linux_gtk: LinuxGtkMode,
}

impl Default for NshSettings {
    fn default() -> Self {
        Self {
            fips: NshFipsMode::Off,
            pqc: NshPqcMode::Off,
            rust_none: true,
            net: false,
            websocket: false,
            target: NshTarget::All,
            linux_gtk: LinuxGtkMode::OptIn,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NshType {
    I64, U64, F64, Bool, String,
    Record(String),
    Array(Box<NshType>),
    Action(Vec<NshType>),
}

impl NshType {
    pub fn dsl_type(&self) -> String {
        match self {
            Self::I64 => "i64".to_string(),
            Self::U64 => "u64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::String => "string".to_string(),
            Self::Record(name) => name.clone(),
            Self::Array(inner) => format!("list<{}>", inner.dsl_type()),
            Self::Action(ps) => {
                let s = ps.iter().map(Self::dsl_type).collect::<Vec<_>>().join(", ");
                format!("action<{s}>")
            }
        }
    }

    pub fn rust_type(&self) -> String {
        match self {
            Self::I64 => "i64".to_string(),
            Self::U64 => "u64".to_string(),
            Self::F64 => "f64".to_string(),
            Self::Bool => "bool".to_string(),
            Self::String => "String".to_string(),
            Self::Record(name) => to_pascal_ident(name),
            Self::Array(inner) => format!("Vec<{}>", inner.rust_type()),
            Self::Action(_) => "String".to_string(),
        }
    }

    pub fn default_rust_expr(&self) -> String {
        match self {
            Self::I64 => "0_i64".to_string(),
            Self::U64 => "0_u64".to_string(),
            Self::F64 => "0.0_f64".to_string(),
            Self::Bool => "false".to_string(),
            Self::String => "String::new()".to_string(),
            Self::Record(name) => format!("{}::default()", to_pascal_ident(name)),
            Self::Array(_) => "Vec::new()".to_string(),
            Self::Action(_) => "String::new()".to_string(),
        }
    }

    pub fn element_record_name(&self) -> Option<&str> {
        match self {
            Self::Array(inner) => match inner.as_ref() {
                Self::Record(name) => Some(name.as_str()),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum LiteralVal { Int(i64), Float(f64), Bool(bool), Str(String), EmptyArray }

impl LiteralVal {
    pub fn rust_expr(&self, ty: &NshType) -> String {
        match (self, ty) {
            (Self::Int(n), NshType::U64) => format!("{}_u64", (*n).max(0)),
            (Self::Int(n), NshType::F64) => format!("{n}.0_f64"),
            (Self::Int(n), _) => format!("{n}_i64"),
            (Self::Float(v), _) => format!("{v:?}_f64"),
            (Self::Bool(b), _) => b.to_string(),
            (Self::Str(s), _) => format!("String::from({s:?})"),
            (Self::EmptyArray, _) => "Vec::new()".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordSpec { pub name: String, pub key: Option<String>, pub fields: Vec<FieldSpec>, pub span: Span }
#[derive(Debug, Clone, PartialEq)]
pub struct FieldSpec { pub name: String, pub ty: NshType, pub span: Span }
#[derive(Debug, Clone, PartialEq)]
pub struct StateField { pub name: String, pub ty: NshType, pub default: Option<LiteralVal>, pub span: Span }
#[derive(Debug, Clone, PartialEq)]
pub struct DeriveSpec { pub name: String, pub ty: NshType, pub expr: ReactiveExpr, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub enum ActionOp {
    Set { field: String, expr: String, span: Span },
    Inc { field: String, by: i64, span: Span },
    Dec { field: String, by: i64, span: Span },
    Toggle { field: String, span: Span },
    Push { field: String, fields: BTreeMap<String, String>, span: Span },
    ToggleField { list_field: String, key_param: String, target_field: String, span: Span },
    Clear { field: String, span: Span },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionSpec {
    pub name: String,
    pub params: Vec<FieldSpec>,
    pub ops: Vec<ActionOp>,
    pub body: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ThemeToken {
    Color { name: String, value: String, span: Span },
    Size { name: String, value: f64, span: Span },
    Control { name: String, style: Option<String>, track: Option<String>, thumb: Option<String>, span: Span },
}

impl ThemeToken {
    pub fn kind_name(&self) -> &'static str {
        match self { Self::Color { .. } => "color", Self::Size { .. } => "size", Self::Control { .. } => "control" }
    }
    pub fn name(&self) -> &str {
        match self { Self::Color { name, .. } | Self::Size { name, .. } | Self::Control { name, .. } => name }
    }
    pub fn span(&self) -> Span {
        match self { Self::Color { span, .. } | Self::Size { span, .. } | Self::Control { span, .. } => *span }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PropSpec { pub name: String, pub ty: NshType, pub span: Span }
#[derive(Debug, Clone, PartialEq)]
pub struct ViewSpec { pub name: String, pub props: Vec<PropSpec>, pub nodes: Vec<ViewNode>, pub span: Span }
#[derive(Debug, Clone, PartialEq)]
pub struct ActionCall { pub name: String, pub args: Vec<String>, pub span: Span }

#[derive(Debug, Clone, PartialEq)]
pub struct ReactiveExpr {
    pub raw: String,
    pub refs_state: Vec<String>,
    pub refs_props: Vec<String>,
    pub refs_theme: Vec<String>,
    pub uses_get_snapshot: bool,
    pub is_static_literal: bool,
    pub span: Span,
}

impl ReactiveExpr {
    pub fn is_reactive(&self) -> bool {
        !self.refs_state.is_empty() || !self.refs_props.is_empty() || !self.refs_theme.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ViewNode {
    VStack { gap: Option<String>, padding: Option<String>, style: Option<String>, bg: Option<String>, children: Vec<ViewNode>, span: Span },
    HStack { gap: Option<String>, padding: Option<String>, style: Option<String>, bg: Option<String>, children: Vec<ViewNode>, span: Span },
    Box { padding: Option<String>, style: Option<String>, bg: Option<String>, border: Option<String>, children: Vec<ViewNode>, span: Span },
    Text { value: ReactiveExpr, color: Option<String>, style: Option<String>, span: Span },
    Button { label: ReactiveExpr, on_press: Option<ActionCall>, style: Option<String>, color: Option<String>, bg: Option<String>, span: Span },
    Switch { checked: ReactiveExpr, on_change: Option<ActionCall>, style: Option<String>, track_style: Option<String>, thumb_style: Option<String>, color: Option<String>, span: Span },
    Input { value: ReactiveExpr, placeholder: Option<String>, on_change: Option<ActionCall>, on_submit: Option<ActionCall>, style: Option<String>, color: Option<String>, span: Span },
    When { cond: ReactiveExpr, snapshot: bool, children: Vec<ViewNode>, span: Span },
    List { source: ReactiveExpr, item_var: String, id: Option<String>, children: Vec<ViewNode>, span: Span },
    Render { view: String, props: BTreeMap<String, String>, span: Span },
    LocalSignal { name: String, init_expr: Option<String>, from_prop: bool, span: Span },
}

#[derive(Debug, Clone, PartialEq)]
pub enum LawStep {
    Press { label: String, span: Span },
    TypeText { target: String, text: String, span: Span },
    Submit { target: String, span: Span },
    Scroll { target: String, offset: f64, span: Span },
    WaitFor { text: String, span: Span },
    AssertText { text: String, span: Span },
    Back { span: Span },
}

#[derive(Debug, Clone, PartialEq)]
pub struct LawSpec {
    pub name: String,
    pub steps: Vec<LawStep>,
    pub max_recomputes: Option<usize>,
    pub viewport: Option<(u32, u32)>,
    pub color_scheme: Option<Appearance>,
    pub fixtures: Vec<(String, String)>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NshIr {
    pub name: String,
    pub version: String,
    pub title: String,
    pub app_id: String,
    pub appearance: Appearance,
    pub root_view: Option<String>,
    pub source: String,
    pub span: Span,
    pub settings: NshSettings,
    pub records: Vec<RecordSpec>,
    pub states: Vec<StateField>,
    pub derives: Vec<DeriveSpec>,
    pub actions: Vec<ActionSpec>,
    pub theme: Vec<ThemeToken>,
    pub views: Vec<ViewSpec>,
    pub laws: Vec<LawSpec>,
}

impl NshIr {
    pub fn crate_name(&self) -> String { to_snake_ident(&self.name) }

    pub fn effective_root_view(&self) -> Option<&ViewSpec> {
        if let Some(root) = &self.root_view {
            if let Some(v) = self.views.iter().find(|v| v.name == *root) { return Some(v); }
        }
        self.views.iter().find(|v| v.name == "App").or_else(|| self.views.first())
    }
}

const RUST_KEYWORDS: &[&str] = &[
    "_", "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
];

pub fn is_rust_keyword(s: &str) -> bool { RUST_KEYWORDS.contains(&s) }

pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else { return false };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !is_rust_keyword(s)
}

pub fn is_valid_semver_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

pub fn to_snake_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    let mut prev_sep = true;
    for (idx, c) in raw.chars().enumerate() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && idx > 0 && !prev_sep { out.push('_'); }
            out.push(c.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    let candidate = if trimmed.is_empty() { "nsh_app".to_string() }
        else if trimmed.as_bytes()[0].is_ascii_digit() { format!("nsh_{trimmed}") }
        else { trimmed };
    if is_rust_keyword(&candidate) { format!("{candidate}_item") } else { candidate }
}

pub fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for part in raw.split(|c: char| !c.is_ascii_alphanumeric() || c == '_') {
        if part.is_empty() { continue; }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars { out.push(c); }
        }
    }
    if out.is_empty() { "NshItem".to_string() }
    else if out.as_bytes()[0].is_ascii_digit() { format!("Nsh{out}") }
    else { out }
}

pub fn contains_raw_color(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    for prefix in ["rgb(", "rgba(", "hsl(", "hsla(", "oklch(", "oklab(", "hwb(", "lab(", "lch("] {
        if lower.contains(prefix) { return true; }
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() { j += 1; }
            let hex_len = j - (i + 1);
            let boundary_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
            if matches!(hex_len, 3 | 4 | 6 | 8) && boundary_ok { return true; }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

pub fn analyze_reactive_expr(raw: &str, span: Span, explicit_static: bool) -> ReactiveExpr {
    let (mut refs_state, mut refs_props, mut refs_theme) = (Vec::new(), Vec::new(), Vec::new());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') { j += 1; }
            if j > start {
                let ident = &raw[start..j];
                if !refs_state.iter().any(|s| s == ident) { refs_state.push(ident.to_string()); }
            }
            i = j;
        } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            let mut j = start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.') { j += 1; }
            let tok = &raw[start..j];
            if let Some(rest) = tok.strip_prefix("props.") {
                let head = rest.split('.').next().unwrap_or("");
                if !head.is_empty() && !refs_props.iter().any(|p| p == head) { refs_props.push(head.to_string()); }
            } else if let Some(rest) = tok.strip_prefix("theme.") {
                if !rest.is_empty() && !refs_theme.iter().any(|t| t == rest) { refs_theme.push(rest.to_string()); }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let trimmed = raw.trim();
    let is_static_literal = explicit_static
        || matches!(trimmed, "true" | "false")
        || trimmed.parse::<i64>().is_ok()
        || trimmed.parse::<f64>().is_ok();
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let uses_get_snapshot = compact.contains(".get()") || compact.contains(".get_untracked()");
    ReactiveExpr {
        raw: raw.to_string(),
        refs_state,
        refs_props,
        refs_theme,
        uses_get_snapshot,
        is_static_literal,
        span,
    }
}
