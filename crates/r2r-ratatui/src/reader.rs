use crate::bindings::BindingSpec;
use crate::connected::ConnectedModule;
use crate::fragments::{fragment_block_calls, ParsedSources};
use crate::ir::{
    ActionParam, Backend, KeyBinding, ModelField, ModelSpec, SlotKind, Ty, TypedBinding, ViewKind,
    ViewProp,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::prism_util::{
    as_bool, as_i64, as_string, as_symbol, block_children, loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::types::{camel_to_snake, is_camel, is_rust_kw, is_snake};
use std::collections::{BTreeMap, BTreeSet};

pub const TOP_DECLS: &[&str] = &[
    "set",
    "model",
    "state",
    "theme",
    "on_start",
    "on_tick",
    "action",
    "view",
    "root",
    "key",
    "keys",
    "typed",
    "law",
    "use_bindings",
    "require_relative",
    "on_event",
];

const VALID_MODIFIERS: &[&str] = &["alt", "cmd", "ctrl", "shift"];

const SPECIAL_KEYS: &[&str] = &[
    "enter", "esc", "tab", "backtab", "backspace", "delete", "up", "down", "left", "right",
    "home", "end", "pageup", "pagedown", "space", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8",
    "f9", "f10", "f11", "f12",
];

const RESERVED_ACTIONS: &[&str] = &[
    "new",
    "default",
    "settle",
    "tick",
    "draw",
    "dispatch_key",
    "on_start",
    "drain_effects",
    "apply_effect_result",
];

/// Byte span in the original source text for diagnostic reporting.
#[derive(Debug, Clone, Copy)]
pub struct ByteRange {
    pub file_idx: usize,
    pub start: usize,
    pub end: usize,
}

impl ByteRange {
    pub fn from_loc(source: &str, loc: &ruby_prism::Location<'_>) -> Self {
        Self::from_loc_in(0, source, loc)
    }

    pub fn from_loc_in(file_idx: usize, source: &str, loc: &ruby_prism::Location<'_>) -> Self {
        let (start, end) = loc_byte_range(source, loc);
        Self { file_idx, start, end }
    }
}

pub struct ParsedSlot<'a> {
    pub name: String,
    pub kind: SlotKind,
    pub ty: Ty,
    pub line: usize,
    pub is_color_token: bool,
    pub default_node: Option<ruby_prism::Node<'a>>,
    pub derive_body: Option<ruby_prism::Node<'a>>,
    pub list_of_range: Option<ByteRange>,
    pub range: ByteRange,
}

pub struct ParsedAction<'a> {
    pub name: String,
    pub params: Vec<ActionParam>,
    pub line: usize,
    pub body: Option<ruby_prism::Node<'a>>,
    pub range: ByteRange,
}

/// One parsed `on_event` subscription before provider/action validation.
pub struct ParsedEventSub {
    /// Raw `from:` name (provider or connected module name); `None` subscribes to all.
    pub provider: Option<String>,
    pub action: String,
    pub range: ByteRange,
}

pub struct ParsedView<'a> {
    pub name: String,
    pub snake: String,
    pub kind: ViewKind,
    pub props: Vec<ViewProp>,
    pub line: usize,
    pub body: Option<ruby_prism::Node<'a>>,
    pub range: ByteRange,
}

pub struct ParsedKey {
    pub binding: KeyBinding,
    pub range: ByteRange,
}

pub struct ParsedTyped {
    pub binding: TypedBinding,
    pub range: ByteRange,
}

pub struct ParsedScope {
    pub name: String,
    pub modal: bool,
    pub keys: Vec<ParsedKey>,
    pub typed: Option<ParsedTyped>,
    pub line: usize,
    pub range: ByteRange,
}

pub struct ParsedLaw<'a> {
    pub name: String,
    pub line: usize,
    pub forall: Option<String>,
    pub forall_range: Option<ByteRange>,
    pub cases: Option<i64>,
    pub cases_range: Option<ByteRange>,
    pub params: Vec<(String, ByteRange)>,
    pub block: ruby_prism::BlockNode<'a>,
    pub range: ByteRange,
}

/// AST-backed parsed representation of a tui file before expression/view lowering.
pub struct ParsedApp<'a> {
    pub name: String,
    pub version: String,
    pub backend: Backend,
    pub pure_dsl: bool,
    pub fips_strict: bool,
    pub pqc_strict: bool,
    pub tick_ms: u64,
    pub root_view: Option<(String, ByteRange)>,
    pub models: Vec<ModelSpec>,
    pub slots: Vec<ParsedSlot<'a>>,
    pub on_start: Option<(usize, ruby_prism::Node<'a>)>,
    pub on_tick: Option<(usize, ruby_prism::Node<'a>)>,
    pub actions: Vec<ParsedAction<'a>>,
    pub views: Vec<ParsedView<'a>>,
    pub keys: Vec<ParsedKey>,
    pub scopes: Vec<ParsedScope>,
    pub typed: Option<ParsedTyped>,
    pub laws: Vec<ParsedLaw<'a>>,
    pub bindings: Vec<BindingSpec>,
    pub connected: Vec<ConnectedModule>,
    pub event_subs: Vec<ParsedEventSub>,
    pub app_range: ByteRange,
}

impl<'a> ParsedApp<'a> {
    pub fn binding(&self, module_name: &str) -> Option<&BindingSpec> {
        self.bindings.iter().find(|b| b.module_name == module_name)
    }

    pub fn connected_mod(&self, module_name: &str) -> Option<&ConnectedModule> {
        self.connected.iter().find(|m| m.module_name == module_name)
    }
    pub fn slot(&self, name: &str) -> Option<&ParsedSlot<'a>> {
        self.slots.iter().find(|s| s.name == name)
    }

    pub fn model(&self, name: &str) -> Option<&ModelSpec> {
        self.models.iter().find(|m| m.name == name)
    }

    pub fn action(&self, name: &str) -> Option<&ParsedAction<'a>> {
        self.actions.iter().find(|a| a.name == name)
    }

    pub fn view(&self, name: &str) -> Option<&ParsedView<'a>> {
        self.views.iter().find(|v| v.name == name)
    }

    pub fn view_by_snake(&self, snake: &str) -> Option<&ParsedView<'a>> {
        self.views.iter().find(|v| v.snake == snake)
    }

    pub fn derives(&self) -> Vec<&ParsedSlot<'a>> {
        self.slots
            .iter()
            .filter(|s| s.kind == SlotKind::Derive)
            .collect()
    }

    pub fn theme_token_names(&self) -> Vec<&str> {
        self.slots
            .iter()
            .filter(|s| s.is_color_token)
            .map(|s| s.name.as_str())
            .collect()
    }
}

/// Read a single parsed Prism file into a validated ParsedApp declaration tree.
pub fn read_parsed<'a>(parsed: &'a ParsedFile<'a>) -> Result<ParsedApp<'a>, CompileError> {
    let empty = BTreeMap::new();
    let reader = Reader { files: std::slice::from_ref(parsed), frag_map: &empty, file_idx: 0 };
    reader.read(&[])
}

/// Read a multi-file ParsedSources tree (root + fragments) with optional connected MCP modules.
pub fn read_sources<'a>(
    sources: &'a ParsedSources<'a>,
    connected: &[ConnectedModule],
) -> Result<ParsedApp<'a>, CompileError> {
    let reader = Reader { files: &sources.files, frag_map: &sources.frag_map, file_idx: 0 };
    reader.read(connected)
}

struct Reader<'a, 'm> {
    files: &'a [ParsedFile<'a>],
    frag_map: &'m BTreeMap<(usize, usize), Vec<usize>>,
    file_idx: usize,
}

impl<'a, 'm> Reader<'a, 'm> {
    fn parsed(&self) -> &'a ParsedFile<'a> {
        &self.files[self.file_idx]
    }

    fn bad(&self, loc: &ruby_prism::Location<'_>, code: &str, message: impl Into<String>) -> CompileError {
        let pf = self.parsed();
        let (start, end) = loc_byte_range(pf.source, loc);
        Diagnostic::bad(&pf.path, pf.source, start, end, code, message, None, std::iter::empty::<&str>())
    }

    fn bad_suggest<I, S>(&self, loc: &ruby_prism::Location<'_>, code: &str, message: impl Into<String>, word: &str, candidates: I) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let pf = self.parsed();
        let (start, end) = loc_byte_range(pf.source, loc);
        Diagnostic::bad(&pf.path, pf.source, start, end, code, message, Some(word), candidates)
    }

    fn loc_line(&self, loc: &ruby_prism::Location<'_>) -> usize {
        let pf = self.parsed();
        let (start, _) = loc_byte_range(pf.source, loc);
        pf.index.line_col(pf.source, start).0
    }

    fn range(&self, loc: &ruby_prism::Location<'_>) -> ByteRange {
        ByteRange::from_loc_in(self.file_idx, self.parsed().source, loc)
    }

    fn only_keys(&self, call: &DslCall<'a>, allowed: &[&str], code: &str) -> Result<(), CompileError> {
        for (k, _, v) in &call.kw {
            if !allowed.contains(&k.as_str()) {
                return Err(self.bad_suggest(
                    &v.location(),
                    code,
                    format!("`{}` takes no `{k}:`", call.name),
                    k,
                    allowed.iter().copied(),
                ));
            }
        }
        Ok(())
    }

    fn expect_sym(
        &self,
        node: &ruby_prism::Node<'a>,
        what: &str,
        code: &str,
    ) -> Result<String, CompileError> {
        as_symbol(node).ok_or_else(|| {
            self.bad(
                &node.location(),
                code,
                format!("{what} must be a symbol like `:name`"),
            )
        })
    }

    fn expect_name(&self, node: &ruby_prism::Node<'a>, what: &str, code: &str) -> Result<String, CompileError> {
        as_symbol(node).or_else(|| as_string(node)).ok_or_else(|| {
            self.bad(&node.location(), code, format!("{what} must be a symbol like `:name` or a string"))
        })
    }

    fn expect_str(
        &self,
        node: &ruby_prism::Node<'a>,
        what: &str,
        code: &str,
    ) -> Result<String, CompileError> {
        as_string(node)
            .ok_or_else(|| self.bad(&node.location(), code, format!("{what} must be a string literal")))
    }

    fn expect_bool(
        &self,
        node: &ruby_prism::Node<'a>,
        what: &str,
        code: &str,
    ) -> Result<bool, CompileError> {
        as_bool(node).ok_or_else(|| {
            self.bad(
                &node.location(),
                code,
                format!("{what} must be `true` or `false`"),
            )
        })
    }

    fn expect_i64(
        &self,
        node: &ruby_prism::Node<'a>,
        what: &str,
        code: &str,
    ) -> Result<i64, CompileError> {
        if node.as_integer_node().is_some() {
            if let Some(v) = as_i64(node) {
                return Ok(v);
            }
        }
        Err(self.bad(
            &node.location(),
            code,
            format!("{what} must be an integer literal"),
        ))
    }

    fn check_snake(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        what: &str,
        code: &str,
    ) -> Result<(), CompileError> {
        if !is_snake(name) {
            return Err(self.bad(loc, code, format!("{what} must be snake_case (got `{name}`)")));
        }
        if is_rust_kw(name) {
            return Err(self.bad(loc, code, format!("{what} `{name}` is a Rust keyword")));
        }
        Ok(())
    }

    fn check_camel(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
        what: &str,
        code: &str,
    ) -> Result<(), CompileError> {
        if !is_camel(name) {
            return Err(self.bad(loc, code, format!("{what} must be CamelCase (got `{name}`)")));
        }
        Ok(())
    }

    fn scalar_ty(&self, node: &ruby_prism::Node<'a>, what: &str) -> Result<Ty, CompileError> {
        let name = self.expect_sym(node, what, "E-TUI-TYPE")?;
        Ty::scalar_from_str(&name).ok_or_else(|| {
            self.bad_suggest(
                &node.location(),
                "E-TUI-TYPE",
                format!("unknown type `:{name}`"),
                &name,
                Ty::SCALARS.iter().copied(),
            )
        })
    }

    fn block_calls(&self, block: &ruby_prism::BlockNode<'a>) -> Result<Vec<DslCall<'a>>, CompileError> {
        let pf = self.parsed();
        block_children(block, &pf.index, &pf.path, pf.source)
    }

    fn take_kw(kw: &mut Vec<(String, ruby_prism::Location<'a>, ruby_prism::Node<'a>)>, key: &str) -> Option<ruby_prism::Node<'a>> {
        let idx = kw.iter().position(|(k, _, _)| k == key)?;
        Some(kw.remove(idx).2)
    }

    fn read(&self, connected: &[ConnectedModule]) -> Result<ParsedApp<'a>, CompileError> {
        let pf = self.parsed();
        let root_msg = "a ratatui_dsl .rbst file is one `tui \"name\" do ... end` block";
        let root_span = Span { line: 1, col: 1, end_line: 1, end_col: 1 };
        let Some(program) = pf.result().node().as_program_node() else {
            return Err(CompileError::from_diagnostic(Diagnostic::at(&pf.path, root_span, "E-TUI-ROOT", root_msg)));
        };
        let stmts: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
        if stmts.is_empty() {
            return Err(CompileError::from_diagnostic(Diagnostic::at(&pf.path, root_span, "E-TUI-ROOT", root_msg)));
        }
        let Some(first_call_node) = stmts[0].as_call_node() else {
            return Err(self.bad(&stmts[0].location(), "E-TUI-ROOT", root_msg));
        };
        let is_valid_root = stmts.len() == 1
            && first_call_node.receiver().is_none()
            && first_call_node.name().as_slice() == b"tui"
            && first_call_node.block().and_then(|b| b.as_block_node()).is_some();
        if !is_valid_root {
            return Err(self.bad(&stmts[0].location(), "E-TUI-ROOT", root_msg));
        }
        let call = DslCall::from_call(&first_call_node, &pf.index, &pf.path, pf.source)?;
        self.read_app(call, connected)
    }

    fn read_app(&self, call: DslCall<'a>, connected: &[ConnectedModule]) -> Result<ParsedApp<'a>, CompileError> {
        self.only_keys(&call, &["backend", "version"], "E-TUI-ROOT")?;
        if call.pos.len() != 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-ROOT",
                "`tui` takes one app name: `tui \"cockpit\" do`",
            ));
        }
        let name = self.expect_str(&call.pos[0], "the app name", "E-TUI-ROOT")?;
        self.check_snake(&call.pos[0].location(), &name, "the app name", "E-TUI-ROOT")?;

        let version = match call.kw_get("version") {
            Some(v) => self.expect_str(v, "version", "E-TUI-ROOT")?,
            None => "0.1.0".to_string(),
        };

        let backend = match call.kw_get("backend") {
            Some(bnode) => {
                let bname = self.expect_sym(bnode, "backend", "E-TUI-ROOT")?;
                Backend::from_dsl(&bname).ok_or_else(|| {
                    self.bad_suggest(
                        &bnode.location(),
                        "E-TUI-ROOT",
                        format!("unknown backend `:{bname}`"),
                        &bname,
                        Backend::ALL.iter().copied(),
                    )
                })?
            }
            None => Backend::Buffer,
        };

        let mut app = ParsedApp {
            name,
            version,
            backend,
            pure_dsl: false,
            fips_strict: false,
            pqc_strict: false,
            tick_ms: 250,
            root_view: None,
            models: Vec::new(),
            slots: Vec::new(),
            on_start: None,
            on_tick: None,
            actions: Vec::new(),
            views: Vec::new(),
            keys: Vec::new(),
            scopes: Vec::new(),
            typed: None,
            laws: Vec::new(),
            bindings: Vec::new(),
            connected: connected.to_vec(),
            event_subs: Vec::new(),
            app_range: self.range(&call.loc),
        };
        let mut seen_set: BTreeSet<String> = BTreeSet::new();
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(&call.loc, "E-TUI-ROOT", "a ratatui_dsl .rbst file is one `tui \"name\" do ... end` block"));
        };
        let calls = self.block_calls(block)?;
        self.read_decl_list(&mut app, calls, &mut seen_set)?;
        if app.views.is_empty() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", "an app must declare at least one `view`"));
        }
        Ok(app)
    }

    fn read_decl_list(&self, app: &mut ParsedApp<'a>, calls: Vec<DslCall<'a>>, seen_set: &mut BTreeSet<String>) -> Result<(), CompileError> {
        for child in calls {
            match child.name.as_str() {
                "set" => self.read_set(app, &child, seen_set)?,
                "model" => self.read_model(app, child)?,
                "state" => self.read_state(app, child)?,
                "theme" => self.read_theme(app, child)?,
                "on_start" => self.read_on_start(app, child)?,
                "on_tick" => self.read_on_tick(app, child)?,
                "on_event" => self.read_on_event(app, child)?,
                "action" => self.read_action(app, child)?,
                "view" => self.read_view(app, child)?,
                "root" => self.read_root(app, &child)?,
                "key" => self.read_key(app, &child, None, false)?,
                "keys" => self.read_keys_scope(app, child)?,
                "typed" => self.read_typed(app, &child, None)?,
                "law" => self.read_law(app, child)?,
                "use_bindings" => crate::bindings::read_use_bindings(self.parsed(), app, &child)?,
                "require_relative" => {
                    let (start, _) = loc_byte_range(self.parsed().source, &child.loc);
                    let Some(frag_indices) = self.frag_map.get(&(self.file_idx, start)) else {
                        return Err(self.bad(&child.loc, "E-TUI-FRAGMENT", "fragment was not preloaded"));
                    };
                    for &fidx in frag_indices {
                        let sub = Reader { files: self.files, frag_map: self.frag_map, file_idx: fidx };
                        let fcalls = fragment_block_calls(sub.parsed())?;
                        sub.read_decl_list(app, fcalls, seen_set)?;
                    }
                }
                other => return Err(self.bad_suggest(&child.loc, "E-TUI-DECL", format!("unknown declaration `{other}` inside `tui`"), other, TOP_DECLS.iter().copied())),
            }
        }
        Ok(())
    }

    fn read_set(
        &self,
        app: &mut ParsedApp<'a>,
        call: &DslCall<'a>,
        seen_set: &mut BTreeSet<String>,
    ) -> Result<(), CompileError> {
        if call.block.is_some() || !call.kw.is_empty() || call.pos.len() != 2 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-SET",
                "`set` takes two symbol arguments: `set :rust, :none`, `set :fips, :strict`, or `set :pqc, :strict`",
            ));
        }
        let Some(key) = as_symbol(&call.pos[0]) else {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-SET",
                "`set` key must be a symbol (supported: :rust, :fips, :pqc)",
            ));
        };
        let Some(val) = as_symbol(&call.pos[1]) else {
            return Err(self.bad(
                &call.pos[1].location(),
                "E-TUI-SET",
                format!("`set :{key}` value must be a symbol"),
            ));
        };
        match key.as_str() {
            "rust" => {
                if !seen_set.insert("rust".to_string()) {
                    return Err(self.bad(
                        &call.loc,
                        "E-TUI-SET",
                        "duplicate `set :rust` declaration",
                    ));
                }
                match val.as_str() {
                    "none" => app.pure_dsl = true,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-TUI-SET",
                            format!("unsupported value `:{other}` for `set :rust` (supported: :none)"),
                            other,
                            ["none"],
                        ));
                    }
                }
            }
            "fips" => {
                if !seen_set.insert("fips".to_string()) {
                    return Err(self.bad(
                        &call.loc,
                        "E-TUI-SET",
                        "duplicate `set :fips` declaration",
                    ));
                }
                match val.as_str() {
                    "strict" => app.fips_strict = true,
                    "off" => app.fips_strict = false,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-TUI-SET",
                            format!("unsupported value `:{other}` for `set :fips` (supported: :strict, :off)"),
                            other,
                            ["strict", "off"],
                        ));
                    }
                }
            }
            "pqc" => {
                if !seen_set.insert("pqc".to_string()) {
                    return Err(self.bad(
                        &call.loc,
                        "E-TUI-SET",
                        "duplicate `set :pqc` declaration",
                    ));
                }
                match val.as_str() {
                    "strict" => app.pqc_strict = true,
                    "off" => app.pqc_strict = false,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-TUI-SET",
                            format!("unsupported value `:{other}` for `set :pqc` (supported: :strict, :off)"),
                            other,
                            ["strict", "off"],
                        ));
                    }
                }
            }
            other => {
                return Err(self.bad_suggest(
                    &call.pos[0].location(),
                    "E-TUI-SET",
                    format!("unknown `set` key `:{other}` (supported: :rust, :fips, :pqc)"),
                    other,
                    ["rust", "fips", "pqc"],
                ));
            }
        }
        Ok(())
    }

    fn read_model(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(&call, &["key"], "E-TUI-MODEL")?;
        let (Some(key_node), Some(block)) = (call.kw_get("key"), call.block.as_ref()) else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-MODEL",
                "`model :Name, key: :id do ... end`",
            ));
        };
        if call.pos.len() != 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-MODEL",
                "`model :Name, key: :id do ... end`",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "model name", "E-TUI-MODEL")?;
        self.check_camel(&call.pos[0].location(), &name, "model name", "E-TUI-MODEL")?;
        if app.model(&name).is_some() {
            return Err(self.bad(&call.pos[0].location(), "E-TUI-MODEL", format!("duplicate model `{name}`")));
        }
        if app.binding(&name).is_some() {
            return Err(self.bad(&call.pos[0].location(), "E-TUI-BINDING", format!("model `{name}` collides with binding module `{name}`")));
        }
        if app.connected_mod(&name).is_some() {
            return Err(self.bad(&call.pos[0].location(), "E-TUI-MODEL", format!("model `{name}` collides with connected module `{name}`")));
        }
        let key_name = self.expect_sym(key_node, "key field", "E-TUI-MODEL")?;

        let mut fields: Vec<ModelField> = Vec::new();
        for c in self.block_calls(block)? {
            if c.name != "field" {
                return Err(self.bad_suggest(
                    &c.loc,
                    "E-TUI-MODEL",
                    "inside `model`, only `field :name, :type` is allowed",
                    &c.name,
                    ["field"],
                ));
            }
            self.only_keys(&c, &[], "E-TUI-MODEL")?;
            if c.pos.len() != 2 || c.block.is_some() {
                return Err(self.bad(&c.loc, "E-TUI-MODEL", "`field :name, :type`"));
            }
            let fname = self.expect_sym(&c.pos[0], "field name", "E-TUI-MODEL")?;
            self.check_snake(&c.pos[0].location(), &fname, "field name", "E-TUI-MODEL")?;
            if fields.iter().any(|f| f.name == fname) {
                return Err(self.bad(
                    &c.pos[0].location(),
                    "E-TUI-MODEL",
                    format!("duplicate field `{fname}` on {name}"),
                ));
            }
            let ty = self.scalar_ty(&c.pos[1], "field type")?;
            fields.push(ModelField {
                name: fname,
                ty,
                line: self.loc_line(&c.loc),
            });
        }

        if fields.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-MODEL",
                format!("model `{name}` must declare at least one field"),
            ));
        }
        if !fields.iter().any(|f| f.name == key_name) {
            let fnames: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
            return Err(self.bad_suggest(
                &key_node.location(),
                "E-TUI-MODEL",
                format!("key field `{key_name}` is not a field of {name}"),
                &key_name,
                fnames,
            ));
        }

        app.models.push(ModelSpec {
            name,
            key: key_name,
            fields,
            line: self.loc_line(&call.loc),
        });
        Ok(())
    }

    fn read_state(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-STATE",
                "`state do ... end` takes no arguments",
            ));
        };
        if !call.pos.is_empty() || !call.kw.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-STATE",
                "`state do ... end` takes no arguments",
            ));
        }
        for c in self.block_calls(block)? {
            match c.name.as_str() {
                "field" => self.read_state_field(app, c)?,
                "list" => self.read_state_list(app, c)?,
                "derive" => self.read_state_derive(app, c)?,
                other => {
                    return Err(self.bad_suggest(
                        &c.loc,
                        "E-TUI-STATE",
                        "inside `state`, use `field`, `list`, or `derive`",
                        other,
                        ["field", "list", "derive"],
                    ));
                }
            }
        }
        Ok(())
    }

    fn read_state_field(
        &self,
        app: &mut ParsedApp<'a>,
        mut call: DslCall<'a>,
    ) -> Result<(), CompileError> {
        self.only_keys(&call, &["default"], "E-TUI-STATE")?;
        if call.pos.len() != 2 || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-STATE",
                "`field :name, :type` (optional `default:`)",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "field name", "E-TUI-STATE")?;
        self.check_snake(&call.pos[0].location(), &name, "state field", "E-TUI-STATE")?;
        if app.slot(&name).is_some() {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-STATE",
                format!("duplicate state slot `{name}`"),
            ));
        }
        let ty = self.scalar_ty(&call.pos[1], "field type")?;
        let default_node = Self::take_kw(&mut call.kw, "default");
        app.slots.push(ParsedSlot {
            name,
            kind: SlotKind::Field,
            ty,
            line: self.loc_line(&call.loc),
            is_color_token: false,
            default_node,
            derive_body: None,
            list_of_range: None,
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn read_state_list(
        &self,
        app: &mut ParsedApp<'a>,
        call: DslCall<'a>,
    ) -> Result<(), CompileError> {
        self.only_keys(&call, &["of"], "E-TUI-STATE")?;
        let Some(of_node) = call.kw_get("of") else {
            return Err(self.bad(&call.loc, "E-TUI-STATE", "`list :name, of: :Model`"));
        };
        if call.pos.len() != 1 || call.block.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-STATE", "`list :name, of: :Model`"));
        }
        let name = self.expect_sym(&call.pos[0], "list name", "E-TUI-STATE")?;
        self.check_snake(&call.pos[0].location(), &name, "state list", "E-TUI-STATE")?;
        if app.slot(&name).is_some() {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-STATE",
                format!("duplicate state slot `{name}`"),
            ));
        }
        let model_name = self.expect_sym(of_node, "model name", "E-TUI-STATE")?;
        let of_range = self.range(&of_node.location());
        app.slots.push(ParsedSlot {
            name,
            kind: SlotKind::List,
            ty: Ty::List(model_name),
            line: self.loc_line(&call.loc),
            is_color_token: false,
            default_node: None,
            derive_body: None,
            list_of_range: Some(of_range),
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn read_state_derive(
        &self,
        app: &mut ParsedApp<'a>,
        call: DslCall<'a>,
    ) -> Result<(), CompileError> {
        self.only_keys(&call, &[], "E-TUI-STATE")?;
        let Some(block) = call.block else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-STATE",
                "`derive :name, :type do ... end`",
            ));
        };
        if call.pos.len() != 2 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-STATE",
                "`derive :name, :type do ... end`",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "derive name", "E-TUI-STATE")?;
        self.check_snake(&call.pos[0].location(), &name, "derive", "E-TUI-STATE")?;
        if app.slot(&name).is_some() {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-STATE",
                format!("duplicate state slot `{name}`"),
            ));
        }
        let ty = self.scalar_ty(&call.pos[1], "derive type")?;
        app.slots.push(ParsedSlot {
            name,
            kind: SlotKind::Derive,
            ty,
            line: self.loc_line(&call.loc),
            is_color_token: false,
            default_node: None,
            derive_body: block.body(),
            list_of_range: None,
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn read_theme(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        let Some(block) = call.block.as_ref() else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-THEME",
                "`theme do ... end` takes no arguments",
            ));
        };
        if !call.pos.is_empty() || !call.kw.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-THEME",
                "`theme do ... end` takes no arguments",
            ));
        }
        for mut c in self.block_calls(block)? {
            if c.name != "color" {
                return Err(self.bad_suggest(
                    &c.loc,
                    "E-TUI-THEME",
                    "inside `theme`, declare `color :name, 0xRRGGBB`",
                    &c.name,
                    ["color"],
                ));
            }
            self.only_keys(&c, &[], "E-TUI-THEME")?;
            if c.pos.len() != 2 || c.block.is_some() {
                return Err(self.bad(&c.loc, "E-TUI-THEME", "`color :name, 0xRRGGBB`"));
            }
            let name = self.expect_sym(&c.pos[0], "theme token", "E-TUI-THEME")?;
            self.check_snake(&c.pos[0].location(), &name, "theme token", "E-TUI-THEME")?;
            if app.slot(&name).is_some() {
                return Err(self.bad(
                    &c.pos[0].location(),
                    "E-TUI-THEME",
                    format!("duplicate state/theme slot `{name}`"),
                ));
            }
            let val_node = c.pos.remove(1);
            app.slots.push(ParsedSlot {
                name,
                kind: SlotKind::Field,
                ty: Ty::I64,
                line: self.loc_line(&c.loc),
                is_color_token: true,
                default_node: Some(val_node),
                derive_body: None,
                list_of_range: None,
                range: self.range(&c.loc),
            });
        }
        Ok(())
    }

    fn read_on_start(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        let Some(block) = call.block else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-DECL",
                "`on_start do ... end` takes no arguments",
            ));
        };
        if !call.pos.is_empty() || !call.kw.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-DECL",
                "`on_start do ... end` takes no arguments",
            ));
        }
        if app.on_start.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-DECL", "`on_start` is already declared"));
        }
        app.on_start = block.body().map(|b| (self.file_idx, b));
        Ok(())
    }

    fn read_on_tick(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(&call, &["every"], "E-TUI-DECL")?;
        let Some(ref block) = call.block else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-DECL",
                "`on_tick do ... end` or `on_tick every: 250 do ... end`",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-DECL",
                "`on_tick do ... end` or `on_tick every: 250 do ... end`",
            ));
        }
        if app.on_tick.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-DECL", "`on_tick` is already declared"));
        }
        if let Some(every_node) = call.kw_get("every") {
            let ms = self.expect_i64(every_node, "every:", "E-TUI-DECL")?;
            if ms <= 0 {
                return Err(self.bad(
                    &every_node.location(),
                    "E-TUI-DECL",
                    "`every:` must be > 0 ms",
                ));
            }
            app.tick_ms = ms as u64;
        }
        app.on_tick = block.body().map(|b| (self.file_idx, b));
        Ok(())
    }


    fn read_on_event(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(&call, &["from", "call"], "E-TUI-EVENT")?;
        let help = "`on_event call: :action` or `on_event from: :Provider, call: :action` takes keywords only, no arguments or block";
        if !call.pos.is_empty() || call.block.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-EVENT", help));
        }
        let Some(call_node) = call.kw_get("call") else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-EVENT",
                "`on_event` requires `call: :action` naming the State action that receives events",
            ));
        };
        let action = self.expect_name(call_node, "call:", "E-TUI-EVENT")?;
        let provider = match call.kw_get("from") {
            Some(node) => Some(self.expect_name(node, "from:", "E-TUI-EVENT")?),
            None => None,
        };
        app.event_subs.push(ParsedEventSub { provider, action, range: self.range(&call.loc) });
        Ok(())
    }

    fn read_action(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        let Some(block) = call.block else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-ACTION",
                "`action :name do ... end` or `action :name, arg: :type do ... end`",
            ));
        };
        if call.pos.len() != 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-ACTION",
                "`action :name do ... end` or `action :name, arg: :type do ... end`",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "action name", "E-TUI-ACTION")?;
        self.check_snake(&call.pos[0].location(), &name, "action name", "E-TUI-NAME")?;
        if RESERVED_ACTIONS.contains(&name.as_str()) {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-NAME",
                format!("`{name}` is a reserved State method name"),
            ));
        }
        if app.action(&name).is_some() {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-NAME",
                format!("duplicate action `{name}`"),
            ));
        }
        let mut params = Vec::new();
        for (pname, _, tnode) in &call.kw {
            self.check_snake(&tnode.location(), pname, "action parameter", "E-TUI-ACTION")?;
            let ty = self.scalar_ty(tnode, "parameter type")?;
            params.push(ActionParam {
                name: pname.clone(),
                ty,
            });
        }
        app.actions.push(ParsedAction {
            name,
            params,
            line: self.loc_line(&call.loc),
            body: block.body(),
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn read_view(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(&call, &["props"], "E-TUI-VIEW")?;
        let Some(ref block) = call.block else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`view :Name do ... end` or `view :Name, props: { ... } do ... end`",
            ));
        };
        if call.pos.len() != 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`view :Name do ... end` or `view :Name, props: { ... } do ... end`",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "view name", "E-TUI-VIEW")?;
        self.check_camel(&call.pos[0].location(), &name, "view name", "E-TUI-VIEW")?;
        if app.view(&name).is_some() {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-VIEW",
                format!("duplicate view `{name}`"),
            ));
        }

        let (kind, props) = if let Some(pnode) = call.kw_get("props") {
            let Some(hash) = pnode.as_hash_node() else {
                return Err(self.bad(
                    &pnode.location(),
                    "E-TUI-VIEW",
                    "`props:` must be a hash like `{ title: :string }`",
                ));
            };
            let mut props = Vec::new();
            let mut seen = BTreeSet::new();
            for el in hash.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(self.bad(&el.location(), "E-TUI-VIEW", "each prop is `name: :type`"));
                };
                let Some(pname) = as_symbol(&assoc.key()) else {
                    return Err(self.bad(&el.location(), "E-TUI-VIEW", "each prop is `name: :type`"));
                };
                self.check_snake(&assoc.key().location(), &pname, "prop name", "E-TUI-VIEW")?;
                if !seen.insert(pname.clone()) {
                    return Err(self.bad(
                        &assoc.key().location(),
                        "E-TUI-VIEW",
                        format!("duplicate prop `{pname}` on view `{name}`"),
                    ));
                }
                let ty = self.scalar_ty(&assoc.value(), "prop type")?;
                props.push(ViewProp { name: pname, ty });
            }
            (ViewKind::Props, props)
        } else {
            (ViewKind::Plain, Vec::new())
        };

        let snake = camel_to_snake(&name);
        app.views.push(ParsedView {
            name,
            snake,
            kind,
            props,
            line: self.loc_line(&call.loc),
            body: block.body(),
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn read_root(&self, app: &mut ParsedApp<'a>, call: &DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(call, &[], "E-TUI-VIEW")?;
        if call.pos.len() != 1 || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-VIEW",
                "`root :ViewName` takes one view symbol",
            ));
        }
        if app.root_view.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-VIEW", "`root` is already declared"));
        }
        let name = self.expect_sym(&call.pos[0], "root view", "E-TUI-VIEW")?;
        app.root_view = Some((name, self.range(&call.pos[0].location())));
        Ok(())
    }

    fn read_key(
        &self,
        app: &mut ParsedApp<'a>,
        call: &DslCall<'a>,
        scope: Option<&str>,
        modal: bool,
    ) -> Result<(), CompileError> {
        let allowed: &[&str] = if scope.is_some() { &[] } else { &["always"] };
        self.only_keys(call, allowed, "E-TUI-KEY")?;
        if call.pos.len() != 2 || call.block.is_some() {
            return Err(self.bad(&call.loc, "E-TUI-KEY", "`key \"k\", :action`"));
        }
        let raw_stroke = self.expect_str(&call.pos[0], "keystroke", "E-TUI-KEY")?;
        let stroke = self.validate_keystroke(&call.pos[0].location(), &raw_stroke)?;
        let action = self.expect_sym(&call.pos[1], "action name", "E-TUI-KEY")?;
        let always = match call.kw_get("always") {
            Some(node) => self.expect_bool(node, "always:", "E-TUI-KEY")?,
            None => false,
        };
        let parsed_key = ParsedKey {
            binding: KeyBinding {
                keystroke: stroke.clone(),
                action,
                scope: scope.map(ToString::to_string),
                modal,
                always,
                line: self.loc_line(&call.loc),
            },
            range: self.range(&call.loc),
        };
        if let Some(sc_name) = scope {
            let sc = app
                .scopes
                .iter_mut()
                .find(|s| s.name == sc_name)
                .expect("scope exists");
            if sc.keys.iter().any(|k| k.binding.keystroke == stroke) {
                return Err(self.bad(
                    &call.pos[0].location(),
                    "E-TUI-KEY",
                    format!("duplicate key `{stroke}` in scope `:{sc_name}`"),
                ));
            }
            sc.keys.push(parsed_key);
        } else {
            if app.keys.iter().any(|k| k.binding.keystroke == stroke) {
                return Err(self.bad(
                    &call.pos[0].location(),
                    "E-TUI-KEY",
                    format!("duplicate key `{stroke}`"),
                ));
            }
            app.keys.push(parsed_key);
        }
        Ok(())
    }

    fn read_keys_scope(
        &self,
        app: &mut ParsedApp<'a>,
        call: DslCall<'a>,
    ) -> Result<(), CompileError> {
        self.only_keys(&call, &["in", "modal"], "E-TUI-KEY")?;
        let (Some(in_node), Some(block)) = (call.kw_get("in"), call.block.as_ref()) else {
            return Err(self.bad(
                &call.loc,
                "E-TUI-KEY",
                "`keys in: :scope do ... end` (optional `modal: true`)",
            ));
        };
        if !call.pos.is_empty() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-KEY",
                "`keys in: :scope do ... end` (optional `modal: true`)",
            ));
        }
        let scope = self.expect_sym(in_node, "scope name", "E-TUI-KEY")?;
        self.check_snake(&in_node.location(), &scope, "scope name", "E-TUI-KEY")?;
        if app.scopes.iter().any(|s| s.name == scope) {
            return Err(self.bad(
                &in_node.location(),
                "E-TUI-KEY",
                format!("duplicate `keys in: :{scope}` block"),
            ));
        }
        let modal = match call.kw_get("modal") {
            Some(node) => self.expect_bool(node, "modal:", "E-TUI-KEY")?,
            None => false,
        };
        app.scopes.push(ParsedScope {
            name: scope.clone(),
            modal,
            keys: Vec::new(),
            typed: None,
            line: self.loc_line(&call.loc),
            range: self.range(&call.loc),
        });
        for c in self.block_calls(block)? {
            match c.name.as_str() {
                "key" => self.read_key(app, &c, Some(&scope), modal)?,
                "typed" => self.read_typed(app, &c, Some(&scope))?,
                other => {
                    return Err(self.bad_suggest(
                        &c.loc,
                        "E-TUI-KEY",
                        format!("inside `keys in: :{scope}`, only `key` and `typed` are allowed"),
                        other,
                        ["key", "typed"],
                    ));
                }
            }
        }
        Ok(())
    }

    fn read_typed(
        &self,
        app: &mut ParsedApp<'a>,
        call: &DslCall<'a>,
        scope: Option<&str>,
    ) -> Result<(), CompileError> {
        self.only_keys(call, &[], "E-TUI-KEY")?;
        if call.pos.len() != 1 || call.block.is_some() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-KEY",
                "`typed :action` takes one action symbol",
            ));
        }
        let action = self.expect_sym(&call.pos[0], "typed action", "E-TUI-KEY")?;
        let parsed_typed = ParsedTyped {
            binding: TypedBinding {
                action,
                scope: scope.map(ToString::to_string),
                line: self.loc_line(&call.loc),
            },
            range: self.range(&call.loc),
        };
        if let Some(sc_name) = scope {
            let sc = app
                .scopes
                .iter_mut()
                .find(|s| s.name == sc_name)
                .expect("scope exists");
            if sc.typed.is_some() {
                return Err(self.bad(
                    &call.loc,
                    "E-TUI-KEY",
                    format!("`typed` is already declared in scope `:{sc_name}`"),
                ));
            }
            sc.typed = Some(parsed_typed);
        } else {
            if app.typed.is_some() {
                return Err(self.bad(
                    &call.loc,
                    "E-TUI-KEY",
                    "top-level `typed` is already declared",
                ));
            }
            app.typed = Some(parsed_typed);
        }
        Ok(())
    }

    fn read_law(&self, app: &mut ParsedApp<'a>, call: DslCall<'a>) -> Result<(), CompileError> {
        self.only_keys(&call, &["forall", "cases"], "E-TUI-LAW")?;
        if call.block.is_none() {
            return Err(self.bad(
                &call.loc,
                "E-TUI-LAW",
                "`law :name do ... end` or `law :name, forall: :Model, cases: 32 do |field, ...| ... end`",
            ));
        };
        if call.pos.len() != 1 {
            return Err(self.bad(
                &call.loc,
                "E-TUI-LAW",
                "`law :name do ... end` or `law :name, forall: :Model, cases: 32 do |field, ...| ... end`",
            ));
        }
        let name = self.expect_sym(&call.pos[0], "law name", "E-TUI-LAW")?;
        self.check_snake(&call.pos[0].location(), &name, "law name", "E-TUI-LAW")?;
        if app.laws.iter().any(|l| l.name == name) {
            return Err(self.bad(
                &call.pos[0].location(),
                "E-TUI-LAW",
                format!("duplicate law `{name}`"),
            ));
        }

        let (forall, forall_range) = match call.kw_get("forall") {
            Some(fnode) => {
                let m = as_symbol(fnode).ok_or_else(|| {
                    self.bad(
                        &fnode.location(),
                        "E-TUI-LAW",
                        "`forall:` takes a model symbol, such as `forall: :Run`",
                    )
                })?;
                (Some(m), Some(self.range(&fnode.location())))
            }
            None => (None, None),
        };

        let (cases, cases_range) = match call.kw_get("cases") {
            Some(cnode) => {
                let c = self.expect_i64(cnode, "cases:", "E-TUI-LAW")?;
                (Some(c), Some(self.range(&cnode.location())))
            }
            None => (None, None),
        };

        let block = call.block.expect("checked");
        let mut params = Vec::new();
        if let Some(pnode) = block.parameters() {
            if let Some(bp) = pnode.as_block_parameters_node() {
                if let Some(plist) = bp.parameters() {
                    if !plist.optionals().is_empty()
                        || plist.rest().is_some()
                        || !plist.posts().is_empty()
                        || !plist.keywords().is_empty()
                        || plist.keyword_rest().is_some()
                        || plist.block().is_some()
                    {
                        return Err(self.bad(
                            &plist.location(),
                            "E-TUI-LAW",
                            "law block parameters must be plain required names",
                        ));
                    }
                    for req_node in plist.requireds().iter() {
                        let Some(req) = req_node.as_required_parameter_node() else {
                            return Err(self.bad(
                                &req_node.location(),
                                "E-TUI-LAW",
                                "law block parameters must be plain required names",
                            ));
                        };
                        let pname = String::from_utf8_lossy(req.name().as_slice()).into_owned();
                        params.push((pname, self.range(&req.location())));
                    }
                }
            }
        }

        app.laws.push(ParsedLaw {
            name,
            line: self.loc_line(&call.loc),
            forall,
            forall_range,
            cases,
            cases_range,
            params,
            block,
            range: self.range(&call.loc),
        });
        Ok(())
    }

    fn validate_keystroke(
        &self,
        loc: &ruby_prism::Location<'_>,
        raw: &str,
    ) -> Result<String, CompileError> {
        if raw.is_empty() {
            return Err(self.bad(loc, "E-TUI-KEY", "keystroke cannot be empty"));
        }
        if raw.chars().count() == 1 {
            return Ok(raw.to_string());
        }

        let down = raw.to_ascii_lowercase();
        let (mut mods, key): (Vec<&str>, &str) = if down.len() >= 3 && down.ends_with("--") {
            let prefix = &down[..down.len() - 2];
            (prefix.split('-').collect(), "-")
        } else {
            let mut parts: Vec<&str> = down.split('-').collect();
            let k = parts.pop().unwrap_or("");
            (parts, k)
        };

        let mut seen_mods: BTreeSet<&str> = BTreeSet::new();
        for &m in &mods {
            if !VALID_MODIFIERS.contains(&m) {
                return Err(self.bad_suggest(
                    loc,
                    "E-TUI-KEY",
                    format!("unknown key modifier `{m}` in `{raw}`"),
                    m,
                    VALID_MODIFIERS.iter().copied(),
                ));
            }
            if !seen_mods.insert(m) {
                return Err(self.bad(
                    loc,
                    "E-TUI-KEY",
                    format!("duplicate modifier in `{raw}`"),
                ));
            }
        }

        if key.is_empty() || (key.chars().count() != 1 && !SPECIAL_KEYS.contains(&key)) {
            return Err(self.bad_suggest(
                loc,
                "E-TUI-KEY",
                format!("unknown key `{key}` in `{raw}`"),
                key,
                SPECIAL_KEYS.iter().copied(),
            ));
        }

        mods.sort_unstable();
        mods.push(key);
        let canon = mods.join("-");
        if canon == "shift-tab" {
            Ok("backtab".to_string())
        } else {
            Ok(canon)
        }
    }
}
