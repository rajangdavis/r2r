use crate::ir::{indent, SlotKind, Ty};
use crate::reader::ParsedApp;
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::emit_util::escape_format_literal;
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol, loc_byte_range, ParsedFile,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// A local variable, parameter, or view prop in scope.
#[derive(Debug, Clone)]
pub struct Local {
    pub ty: Ty,
    pub rust: String,
    pub mutable: bool,
}

/// Result of lowering a single expression: Rust code, static type, and whether it is atomic
/// (safe as a method-call receiver without extra parentheses).
#[derive(Debug, Clone)]
pub struct ExprVal {
    pub code: String,
    pub ty: Ty,
    pub atomic: bool,
}

impl ExprVal {
    pub(crate) fn new(code: impl Into<String>, ty: Ty, atomic: bool) -> Self {
        Self {
            code: code.into(),
            ty,
            atomic,
        }
    }

    fn wrap(&self) -> String {
        if self.atomic {
            self.code.clone()
        } else {
            format!("({})", self.code)
        }
    }
}

/// Configuration for an expression/statement compiler instance.
#[derive(Debug, Clone)]
pub struct ExprConfig {
    pub acc: String,
    pub upto_derive: Option<String>,
    pub effects: bool,
    pub law: bool,
    pub action_name: Option<String>,
}

impl ExprConfig {
    pub fn for_view() -> Self {
        Self {
            acc: "self".to_string(),
            upto_derive: None,
            effects: false,
            law: false,
            action_name: None,
        }
    }

    pub fn for_default() -> Self {
        Self {
            acc: "self".to_string(),
            upto_derive: None,
            effects: false,
            law: false,
            action_name: None,
        }
    }

    pub fn for_derive(name: &str) -> Self {
        Self {
            acc: "self".to_string(),
            upto_derive: Some(name.to_string()),
            effects: false,
            law: false,
            action_name: None,
        }
    }

    pub fn for_lifecycle() -> Self {
        Self {
            acc: "self".to_string(),
            upto_derive: None,
            effects: true,
            law: false,
            action_name: None,
        }
    }

    pub fn for_action(name: &str) -> Self {
        Self {
            acc: "self".to_string(),
            upto_derive: None,
            effects: true,
            law: false,
            action_name: Some(name.to_string()),
        }
    }

    pub fn for_law() -> Self {
        Self {
            acc: "st".to_string(),
            upto_derive: None,
            effects: false,
            law: true,
            action_name: None,
        }
    }
}

/// Compiles ratatui_dsl expressions and statements to Rust.
pub struct ExprCompiler<'a, 'b> {
    pub parsed: &'a ParsedFile<'a>,
    pub app: &'b ParsedApp<'a>,
    pub(crate) cfg: ExprConfig,
    scopes: Vec<BTreeMap<String, Local>>,
    pub used_screen: bool,
    pub state_reads: BTreeSet<String>,
    pub mutated_state: bool,
    pub used_effects: BTreeMap<(String, String), crate::connected::UsedEffect>,
    scanned_reassigned: bool,
    reassigned_offsets: HashSet<usize>,
}

impl<'a, 'b> ExprCompiler<'a, 'b> {
    pub fn new(
        parsed: &'a ParsedFile<'a>,
        app: &'b ParsedApp<'a>,
        cfg: ExprConfig,
        initial_locals: BTreeMap<String, Local>,
    ) -> Self {
        Self {
            parsed,
            app,
            cfg,
            scopes: vec![initial_locals],
            used_screen: false,
            state_reads: BTreeSet::new(),
            mutated_state: false,
            used_effects: BTreeMap::new(),
            scanned_reassigned: false,
            reassigned_offsets: HashSet::new(),
        }
    }

    pub fn bad(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
    ) -> CompileError {
        let (start, end) = loc_byte_range(self.parsed.source, loc);
        Diagnostic::bad(
            &self.parsed.path,
            self.parsed.source,
            start,
            end,
            code,
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }

    pub fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (start, end) = loc_byte_range(self.parsed.source, loc);
        Diagnostic::bad(
            &self.parsed.path,
            self.parsed.source,
            start,
            end,
            code,
            message,
            Some(word),
            candidates,
        )
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    pub fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    pub fn bind(&mut self, name: impl Into<String>, local: Local) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.into(), local);
        }
    }

    pub fn lookup(&self, name: &str) -> Option<&Local> {
        self.scopes.iter().rev().find_map(|s| s.get(name))
    }

    fn all_local_names(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        for sc in &self.scopes {
            for k in sc.keys() {
                out.insert(k.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Scope-aware scan tracking which LocalVariableWriteNode declarations are later reassigned,
    /// so disjoint if/else locals stay `let` rather than `let mut`.
    pub fn scan_reassigned(&mut self, node: &ruby_prism::Node<'a>) {
        if self.scanned_reassigned {
            return;
        }
        self.scanned_reassigned = true;
        let mut env = BTreeMap::new();
        self.walk_reassigned(node, &mut env);
    }

    fn walk_reassigned(&mut self, node: &ruby_prism::Node<'a>, env: &mut BTreeMap<String, usize>) {
        if let Some(stmts) = node.as_statements_node() {
            for s in stmts.body().iter() {
                self.walk_reassigned(&s, env);
            }
            return;
        }
        if let Some(assign) = node.as_local_variable_write_node() {
            self.walk_reassigned(&assign.value(), env);
            let name = String::from_utf8_lossy(assign.name().as_slice()).into_owned();
            let offset = loc_byte_range(self.parsed.source, &assign.location()).0;
            if let Some(&decl_off) = env.get(&name) {
                self.reassigned_offsets.insert(decl_off);
            } else {
                env.insert(name, offset);
            }
            return;
        }
        if let Some(ivar) = node.as_instance_variable_write_node() {
            self.walk_reassigned(&ivar.value(), env);
            return;
        }
        if let Some(if_node) = node.as_if_node() {
            self.walk_reassigned(&if_node.predicate(), env);
            if let Some(st) = if_node.statements() {
                let mut branch_env = env.clone();
                for s in st.body().iter() {
                    self.walk_reassigned(&s, &mut branch_env);
                }
            }
            if let Some(sub) = if_node.subsequent() {
                let mut branch_env = env.clone();
                self.walk_reassigned(&sub, &mut branch_env);
            }
            return;
        }
        if let Some(unless_node) = node.as_unless_node() {
            self.walk_reassigned(&unless_node.predicate(), env);
            if let Some(st) = unless_node.statements() {
                let mut branch_env = env.clone();
                for s in st.body().iter() {
                    self.walk_reassigned(&s, &mut branch_env);
                }
            }
            if let Some(els) = unless_node.else_clause() {
                if let Some(st) = els.statements() {
                    let mut branch_env = env.clone();
                    for s in st.body().iter() {
                        self.walk_reassigned(&s, &mut branch_env);
                    }
                }
            }
            return;
        }
        if let Some(els) = node.as_else_node() {
            if let Some(st) = els.statements() {
                for s in st.body().iter() {
                    self.walk_reassigned(&s, env);
                }
            }
            return;
        }
        if let Some(call) = node.as_call_node() {
            if let Some(recv) = call.receiver() {
                self.walk_reassigned(&recv, env);
            }
            if let Some(args) = call.arguments() {
                for a in args.arguments().iter() {
                    self.walk_reassigned(&a, env);
                }
            }
            if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
                if let Some(body) = blk.body() {
                    let mut branch_env = env.clone();
                    self.walk_reassigned(&body, &mut branch_env);
                }
            }
            return;
        }
        if let Some(parens) = node.as_parentheses_node() {
            if let Some(body) = parens.body() {
                self.walk_reassigned(&body, env);
            }
            return;
        }
        if let Some(and_node) = node.as_and_node() {
            self.walk_reassigned(&and_node.left(), env);
            self.walk_reassigned(&and_node.right(), env);
            return;
        }
        if let Some(or_node) = node.as_or_node() {
            self.walk_reassigned(&or_node.left(), env);
            self.walk_reassigned(&or_node.right(), env);
            return;
        }
        if let Some(arr) = node.as_array_node() {
            for el in arr.elements().iter() {
                self.walk_reassigned(&el, env);
            }
            return;
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            for part in interp.parts().iter() {
                if let Some(emb) = part.as_embedded_statements_node() {
                    if let Some(st) = emb.statements() {
                        for s in st.body().iter() {
                            self.walk_reassigned(&s, env);
                        }
                    }
                }
            }
        }
    }

    pub fn stmts_single_expr(
        &self,
        stmts: Option<ruby_prism::StatementsNode<'a>>,
        fallback_loc: &ruby_prism::Location<'_>,
        what: &str,
    ) -> Result<ruby_prism::Node<'a>, CompileError> {
        let Some(stmts) = stmts else {
            return Err(self.bad(
                fallback_loc,
                "E-TUI-EXPR",
                format!("{what} must be a single expression"),
            ));
        };
        let mut nodes: Vec<ruby_prism::Node<'a>> = stmts.body().iter().collect();
        if nodes.len() != 1 {
            return Err(self.bad(
                &stmts.location(),
                "E-TUI-EXPR",
                format!("{what} must be a single expression"),
            ));
        }
        Ok(nodes.remove(0))
    }

    pub fn body_single_expr(
        &self,
        body: Option<ruby_prism::Node<'a>>,
        fallback_loc: &ruby_prism::Location<'_>,
        what: &str,
    ) -> Result<ruby_prism::Node<'a>, CompileError> {
        let Some(body_node) = body else {
            return Err(self.bad(
                fallback_loc,
                "E-TUI-EXPR",
                format!("{what} must be a single expression"),
            ));
        };
        let Some(stmts) = body_node.as_statements_node() else {
            return Ok(body_node);
        };
        self.stmts_single_expr(Some(stmts), fallback_loc, what)
    }

    pub fn body_ref_single_expr(
        &self,
        body: Option<&ruby_prism::Node<'a>>,
        fallback_loc: &ruby_prism::Location<'_>,
        what: &str,
    ) -> Result<ruby_prism::Node<'a>, CompileError> {
        let Some(body_node) = body else {
            return Err(self.bad(
                fallback_loc,
                "E-TUI-EXPR",
                format!("{what} must be a single expression"),
            ));
        };
        self.stmts_single_expr(body_node.as_statements_node(), fallback_loc, what)
    }

    pub fn tui_block_param(&self, block: &ruby_prism::BlockNode<'a>) -> Result<String, CompileError> {
        let Some(pnode) = block.parameters() else {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        };
        let Some(bp) = pnode.as_block_parameters_node() else {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        };
        let Some(plist) = bp.parameters() else {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        };
        if !plist.optionals().is_empty()
            || plist.rest().is_some()
            || !plist.posts().is_empty()
            || !plist.keywords().is_empty()
            || plist.keyword_rest().is_some()
            || plist.block().is_some()
        {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        }
        let reqs: Vec<_> = plist.requireds().iter().collect();
        if reqs.len() != 1 {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        }
        let Some(req) = reqs[0].as_required_parameter_node() else {
            return Err(self.bad(
                &block.location(),
                "E-TUI-EXPR",
                "the block takes one parameter: `{ |item| ... }`",
            ));
        };
        Ok(String::from_utf8_lossy(req.name().as_slice()).into_owned())
    }

    pub fn compile(&mut self, node: &ruby_prism::Node<'a>) -> Result<(String, Ty), CompileError> {
        let r = self.expr(node)?;
        Ok((strip_outer_parens(&r.code).to_string(), r.ty))
    }

    pub fn recv_typed(
        &mut self,
        node: &ruby_prism::Node<'a>,
        want: &Ty,
    ) -> Result<String, CompileError> {
        let r = self.expr(node)?;
        if &r.ty != want {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                format!("expected {want}, got {}", r.ty),
            ));
        }
        Ok(r.wrap())
    }

    pub fn bool_expr(&mut self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        let (code, ty) = self.compile(node)?;
        if ty != Ty::Bool {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                format!("expected a bool, got {ty}"),
            ));
        }
        Ok(code)
    }

    pub fn scalar_expr(&mut self, node: &ruby_prism::Node<'a>) -> Result<(String, Ty), CompileError> {
        let (code, ty) = self.compile(node)?;
        if !ty.is_scalar() {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                format!("expected a scalar value, got {ty}"),
            ));
        }
        Ok((code, ty))
    }

    pub fn typed(
        &mut self,
        node: &ruby_prism::Node<'a>,
        want: &Ty,
    ) -> Result<String, CompileError> {
        let (code, ty) = if want.is_scalar() {
            self.scalar_expr(node)?
        } else {
            self.compile(node)?
        };
        if &ty != want {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                format!("expected {want}, got {ty}"),
            ));
        }
        Ok(code)
    }

    // ---- Statements ----

    pub fn stmts_opt(&mut self, body: Option<&ruby_prism::Node<'a>>) -> Result<String, CompileError> {
        let Some(node) = body else {
            return Ok(String::new());
        };
        self.scan_reassigned(node);
        let Some(stmts) = node.as_statements_node() else {
            return self.stmt(node);
        };
        let mut lines = Vec::new();
        for s in stmts.body().iter() {
            lines.push(self.stmt(&s)?);
        }
        Ok(lines.join("\n"))
    }

    pub fn stmts_node(&mut self, stmts: &ruby_prism::StatementsNode<'a>) -> Result<String, CompileError> {
        let mut lines = Vec::new();
        for s in stmts.body().iter() {
            lines.push(self.stmt(&s)?);
        }
        Ok(lines.join("\n"))
    }

    pub fn stmt(&mut self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        if let Some(ivar) = node.as_instance_variable_write_node() {
            return self.write_slot(&ivar);
        }
        if let Some(lvar) = node.as_local_variable_write_node() {
            return self.write_local(&lvar);
        }
        if let Some(if_node) = node.as_if_node() {
            return self.if_stmt(&if_node);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.unless_stmt(&unless_node);
        }
        if let Some(call) = node.as_call_node() {
            return self.call_stmt(&call);
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-STMT",
            "expression is not supported as a statement",
        ))
    }

    fn write_slot(
        &mut self,
        node: &ruby_prism::InstanceVariableWriteNode<'a>,
    ) -> Result<String, CompileError> {
        if self.cfg.law {
            return Err(self.bad(
                &node.location(),
                "E-TUI-LAW",
                "laws mutate state through actions and `press`, not direct `@slot =` writes",
            ));
        }
        let raw = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let name = raw.strip_prefix('@').unwrap_or(&raw);
        let Some(slot) = self.app.slot(name) else {
            let names: Vec<&str> = self.app.slots.iter().map(|s| s.name.as_str()).collect();
            return Err(self.bad_suggest(
                &node.location(),
                "E-TUI-STATE",
                format!("unknown state `@{name}`"),
                name,
                names,
            ));
        };
        if slot.kind == SlotKind::Derive {
            return Err(self.bad(
                &node.location(),
                "E-TUI-DERIVE",
                format!("`@{name}` is a derive: it is computed, not written"),
            ));
        }
        if slot.kind == SlotKind::List {
            return Err(self.bad(
                &node.location(),
                "E-TUI-STATE",
                "a list is changed with `<<`, `delete`, and `clear`, not replaced",
            ));
        }
        let target_ty = slot.ty.clone();
        let val = self.typed(&node.value(), &target_ty)?;
        Ok(format!("{}.{name} = {val};", self.cfg.acc))
    }

    fn write_local(
        &mut self,
        node: &ruby_prism::LocalVariableWriteNode<'a>,
    ) -> Result<String, CompileError> {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        let (code, ty) = self.scalar_expr(&node.value())?;
        if let Some(existing) = self.lookup(&name).cloned() {
            if existing.ty != ty {
                return Err(self.bad(
                    &node.location(),
                    "E-TUI-TYPE",
                    format!("`{name}` is {}, not {ty}", existing.ty),
                ));
            }
            if !existing.mutable {
                return Err(self.bad(
                    &node.location(),
                    "E-TUI-STMT",
                    format!("`{name}` is not a local declared in this body, so it cannot be reassigned"),
                ));
            }
            return Ok(format!("{name} = {code};"));
        }
        let offset = loc_byte_range(self.parsed.source, &node.location()).0;
        let kw = if self.reassigned_offsets.contains(&offset) {
            "let mut"
        } else {
            "let"
        };
        self.bind(
            name.clone(),
            Local {
                ty,
                rust: name.clone(),
                mutable: true,
            },
        );
        Ok(format!("{kw} {name} = {code};"))
    }

    fn if_stmt(&mut self, node: &ruby_prism::IfNode<'a>) -> Result<String, CompileError> {
        let cond = self.bool_expr(&node.predicate())?;
        self.push_scope();
        let then_code = match node.statements() {
            Some(st) => self.stmts_node(&st)?,
            None => String::new(),
        };
        self.pop_scope();
        let mut out = format!("if {cond} {{\n{}\n}}", indent(&then_code, 4));
        if let Some(sub) = node.subsequent() {
            if let Some(els) = sub.as_else_node() {
                self.push_scope();
                let else_code = match els.statements() {
                    Some(st) => self.stmts_node(&st)?,
                    None => String::new(),
                };
                self.pop_scope();
                out.push_str(&format!(" else {{\n{}\n}}", indent(&else_code, 4)));
            } else if let Some(elsif) = sub.as_if_node() {
                let elsif_code = self.if_stmt(&elsif)?;
                out.push_str(&format!(" else {elsif_code}"));
            }
        }
        Ok(out)
    }

    fn unless_stmt(&mut self, node: &ruby_prism::UnlessNode<'a>) -> Result<String, CompileError> {
        let cond = self.bool_expr(&node.predicate())?;
        self.push_scope();
        let then_code = match node.statements() {
            Some(st) => self.stmts_node(&st)?,
            None => String::new(),
        };
        self.pop_scope();
        let mut out = format!("if !({cond}) {{\n{}\n}}", indent(&then_code, 4));
        if let Some(els) = node.else_clause() {
            self.push_scope();
            let else_code = match els.statements() {
                Some(st) => self.stmts_node(&st)?,
                None => String::new(),
            };
            self.pop_scope();
            out.push_str(&format!(" else {{\n{}\n}}", indent(&else_code, 4)));
        }
        Ok(out)
    }

    fn call_stmt(&mut self, call: &ruby_prism::CallNode<'a>) -> Result<String, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let args: Vec<ruby_prism::Node<'a>> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();

        if call.receiver().is_none() && call.block().is_none() {
            match name.as_str() {
                "quit!" => {
                    if !args.is_empty() {
                        return Err(self.bad(&call.location(), "E-TUI-EFFECT", "`quit!` takes no arguments"));
                    }
                    if !self.cfg.effects {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-EFFECT",
                            "`quit!` can only be called inside an action, `on_start`, or `on_tick`",
                        ));
                    }
                    return Ok(format!("{}.__quit = true;", self.cfg.acc));
                }
                "press" => {
                    if !self.cfg.law {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`press` is only available inside a `law`",
                        ));
                    }
                    if args.len() != 1 {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`press(key)` takes one key string, such as `press(\"j\")`",
                        ));
                    }
                    let k = self.typed(&args[0], &Ty::String)?;
                    self.mutated_state = true;
                    return Ok(format!("{}.dispatch_key(&{k});", self.cfg.acc));
                }
                "tick" => {
                    if !self.cfg.law {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`tick` is only available inside a `law`",
                        ));
                    }
                    if !args.is_empty() {
                        return Err(self.bad(&call.location(), "E-TUI-LAW", "`tick` takes no arguments"));
                    }
                    self.mutated_state = true;
                    return Ok(format!("{}.tick();", self.cfg.acc));
                }
                "render" => {
                    if !self.cfg.law {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`render` is only available inside a `law`",
                        ));
                    }
                    let (w, h) = if args.is_empty() {
                        ("80u16".to_string(), "24u16".to_string())
                    } else if args.len() == 2 {
                        let w_expr = self.recv_typed(&args[0], &Ty::I64)?;
                        let h_expr = self.recv_typed(&args[1], &Ty::I64)?;
                        (
                            format!("{w_expr}.clamp(1, u16::MAX as i64) as u16"),
                            format!("{h_expr}.clamp(1, u16::MAX as i64) as u16"),
                        )
                    } else {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`render` takes no arguments (default 80x24) or `render(width, height)`",
                        ));
                    };
                    self.used_screen = true;
                    return Ok(format!("screen = Screen::render(&{}, {w}, {h});", self.cfg.acc));
                }
                _ => {}
            }

            // Action call statement inside action/lifecycle or law
            if (self.cfg.effects || self.cfg.law) && self.app.action(&name).is_some() {
                let act = self.app.action(&name).expect("checked");
                if args.len() != act.params.len() {
                    return Err(self.bad(
                        &call.location(),
                        "E-TUI-ACTION",
                        format!(
                            "`{name}` takes {} argument(s), got {}",
                            act.params.len(),
                            args.len()
                        ),
                    ));
                }
                if self.cfg.action_name.as_deref() == Some(name.as_str()) {
                    return Err(self.bad(
                        &call.location(),
                        "E-TUI-CYCLE",
                        "an action cannot call itself directly",
                    ));
                }
                let param_tys: Vec<Ty> = act.params.iter().map(|p| p.ty.clone()).collect();
                let mut compiled_args = Vec::with_capacity(args.len());
                for (arg_node, ty) in args.iter().zip(param_tys.iter()) {
                    compiled_args.push(self.typed(arg_node, ty)?);
                }
                if self.cfg.law {
                    self.mutated_state = true;
                    return Ok(format!("{}.{name}({});", self.cfg.acc, compiled_args.join(", ")));
                }
                return Ok(format!(
                    "self.settle();\nself.{name}({});",
                    compiled_args.join(", ")
                ));
            }
        }
        if let Some(code) = crate::connected::try_const_call_stmt(self, call, &name, &args)? {
            return Ok(code);
        }

        // Keyed list item field write: @list[key].field = value
        if !self.cfg.law && name.ends_with('=') {
            if let Some(recv) = call.receiver() {
                if let Some(idx_call) = recv.as_call_node() {
                    if idx_call.name().as_slice() == b"[]" {
                        return self.write_item(call, &idx_call, &name, &args);
                    }
                }
            }
        }

        // List mutations: @list << item, @list.push(item), @list.delete(key), @list.clear, @list.each { |x| ... }
        if !self.cfg.law {
            if let Some(recv) = call.receiver() {
                if let Some((slot_name, model_name)) = self.list_slot(&recv) {
                    return self.list_mutation(call, &name, &slot_name, &model_name, &args);
                }
            }
        }

        // Range loop: (a..b).each { |i| ... } or (a...b).each { |i| ... }
        if name == "each" {
            if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
                if let Some(recv) = call.receiver() {
                    let unwrapped = unwrap_single_parens(recv);
                    if let Some(range) = unwrapped.as_range_node() {
                        if let (Some(left), Some(right)) = (range.left(), range.right()) {
                            let a = self.typed(&left, &Ty::I64)?;
                            let b = self.typed(&right, &Ty::I64)?;
                            let op = if range.operator_loc().as_slice() == b"..." {
                                ".."
                            } else {
                                "..="
                            };
                            return self.loop_over(&format!("({a}){op}({b})"), &blk);
                        }
                    }
                }
            }
        }

        // String line iteration: s.each_line { |l| ... } / s.each_line_rev { |l| ... }
        if matches!(name.as_str(), "each_line" | "each_line_rev") {
            if let (Some(blk), Some(recv)) = (
                call.block().and_then(|b| b.as_block_node()),
                call.receiver(),
            ) {
                if !args.is_empty() {
                    return Err(self.bad(
                        &call.location(),
                        "E-TUI-STMT",
                        format!("`{name}` takes no arguments"),
                    ));
                }
                let src = self.recv_typed(&recv, &Ty::String)?;
                let param = self.tui_block_param(&blk)?;
                self.push_scope();
                self.bind(
                    param.clone(),
                    Local {
                        ty: Ty::String,
                        rust: param.clone(),
                        mutable: false,
                    },
                );
                let inner = self.stmts_opt(blk.body().as_ref())?;
                self.pop_scope();
                let iter = if name == "each_line_rev" {
                    format!("{src}.lines().rev()")
                } else {
                    format!("{src}.lines()")
                };
                return Ok(format!(
                    "for {param} in {iter}.map(|__s| __s.to_string()) {{\n{}\n}}",
                    indent(&inner, 4)
                ));
            }
        }

        // n.times { |i| ... }
        if name == "times" {
            if let (Some(blk), Some(recv)) = (
                call.block().and_then(|b| b.as_block_node()),
                call.receiver(),
            ) {
                let n = self.typed(&recv, &Ty::I64)?;
                return self.loop_over(&format!("0..({n})"), &blk);
            }
        }

        if self.cfg.law {
            let mut candidates: Vec<&str> = vec!["press", "tick", "render"];
            candidates.extend(self.app.actions.iter().map(|a| a.name.as_str()));
            return Err(self.bad_suggest(
                &call.location(),
                "E-TUI-LAW",
                "a law runs actions, `press`, `tick`, `render`, and sets locals, then ends in a bool",
                &name,
                candidates,
            ));
        }

        Err(self.bad(
            &call.location(),
            "E-TUI-STMT",
            "this call is not a statement: write state with `@x = ...`, `@list[key].field = ...`, `@list << Model.new(...)`, `@list.delete(key)`, `@list.clear`, or `quit!`",
        ))
    }

    fn loop_over(
        &mut self,
        range_expr: &str,
        block: &ruby_prism::BlockNode<'a>,
    ) -> Result<String, CompileError> {
        let param = self.tui_block_param(block)?;
        self.push_scope();
        self.bind(
            param.clone(),
            Local {
                ty: Ty::I64,
                rust: param.clone(),
                mutable: false,
            },
        );
        let inner = self.stmts_opt(block.body().as_ref())?;
        self.pop_scope();
        Ok(format!(
            "for {param} in {range_expr} {{\n{}\n}}",
            indent(&inner, 4)
        ))
    }

    fn list_mutation(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        slot_name: &str,
        model_name: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<String, CompileError> {
        let Some(model) = self.app.model(model_name) else {
            return Err(self.bad(
                &call.location(),
                "E-TUI-STATE",
                format!("unknown model `{model_name}`"),
            ));
        };
        let key_ty = model
            .key_ty()
            .cloned()
            .unwrap_or(Ty::I64);
        match name {
            "<<" | "push" => {
                if args.len() != 1 {
                    return Err(self.bad(
                        &call.location(),
                        "E-TUI-STMT",
                        format!("`{name}` takes one {model_name}"),
                    ));
                }
                let v = self.typed(&args[0], &Ty::Record(model_name.to_string()))?;
                Ok(format!("self.{slot_name}.insert({v});"))
            }
            "delete" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-STMT", "`delete` takes the key"));
                }
                let k = self.typed(&args[0], &key_ty)?;
                Ok(format!("self.{slot_name}.remove(&{k});"))
            }
            "clear" => {
                if !args.is_empty() {
                    return Err(self.bad(
                        &call.location(),
                        "E-TUI-STMT",
                        "`clear` takes no arguments",
                    ));
                }
                Ok(format!("self.{slot_name}.clear();"))
            }
            "each" => {
                let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
                    return Err(self.bad(&call.location(), "E-TUI-STMT", "`each` needs a block"));
                };
                let param = self.tui_block_param(&blk)?;
                self.push_scope();
                self.bind(
                    param.clone(),
                    Local {
                        ty: Ty::Record(model_name.to_string()),
                        rust: param.clone(),
                        mutable: false,
                    },
                );
                let inner = self.stmts_opt(blk.body().as_ref())?;
                self.pop_scope();
                Ok(format!(
                    "for {param} in self.{slot_name}.iter().cloned().collect::<Vec<_>>() {{\n{}\n}}",
                    indent(&inner, 4)
                ))
            }
            other => Err(self.bad_suggest(
                &call.location(),
                "E-TUI-STMT",
                "lists support `<<`, `delete`, `clear`, and `each` as statements",
                other,
                ["<<", "push", "delete", "clear", "each"],
            )),
        }
    }

    fn write_item(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        idx_call: &ruby_prism::CallNode<'a>,
        setter_name: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<String, CompileError> {
        let Some(idx_recv) = idx_call.receiver() else {
            return Err(self.bad(
                &idx_call.location(),
                "E-TUI-STMT",
                "only a state list is written by key: `@list[key].field = value`",
            ));
        };
        let Some((slot_name, model_name)) = self.list_slot(&idx_recv) else {
            return Err(self.bad(
                &idx_call.location(),
                "E-TUI-STMT",
                "only a state list is written by key: `@list[key].field = value`",
            ));
        };
        let Some(model) = self.app.model(&model_name) else {
            return Err(self.bad(
                &call.location(),
                "E-TUI-STATE",
                format!("unknown model `{model_name}`"),
            ));
        };
        let fname = setter_name.strip_suffix('=').unwrap_or(setter_name);
        let Some(field) = model.field(fname) else {
            let fnames: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
            return Err(self.bad_suggest(
                &call.location(),
                "E-TUI-FIELD",
                format!("{model_name} has no field `{fname}`"),
                fname,
                fnames,
            ));
        };
        if fname == model.key {
            return Err(self.bad(
                &call.location(),
                "E-TUI-FIELD",
                format!("`{fname}` is the key of {model_name}: delete the item and insert a new one"),
            ));
        }
        let kargs: Vec<ruby_prism::Node<'a>> = idx_call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if kargs.len() != 1 || args.len() != 1 {
            return Err(self.bad(&idx_call.location(), "E-TUI-STMT", "`[]` takes the key"));
        }
        let key_ty = model.key_ty().cloned().unwrap_or(Ty::I64);
        let field_ty = field.ty.clone();
        let k = self.typed(&kargs[0], &key_ty)?;
        let v = self.typed(&args[0], &field_ty)?;
        Ok(format!(
            "if let Some(__r) = self.{slot_name}.get_mut(&{k}) {{\n    __r.{fname} = {v};\n}}"
        ))
    }

    // ---- Expressions ----

    pub fn expr(&mut self, node: &ruby_prism::Node<'a>) -> Result<ExprVal, CompileError> {
        if node.as_integer_node().is_some() {
            if let Some(v) = as_i64(node) {
                return Ok(ExprVal::new(format!("{v}i64"), Ty::I64, true));
            }
        }
        if node.as_float_node().is_some() {
            if let Some(v) = as_f64(node) {
                return Ok(ExprVal::new(format_f64_lit(v), Ty::F64, true));
            }
        }
        if let Some(b) = as_bool(node) {
            return Ok(ExprVal::new(if b { "true" } else { "false" }, Ty::Bool, true));
        }
        if node.as_nil_node().is_some() {
            return Err(self.bad(
                &node.location(),
                "E-TUI-TYPE",
                "there is no nil: every field has a default value",
            ));
        }
        if let Some(s) = as_string(node) {
            return Ok(ExprVal::new(
                format!("String::from({})", rust_string_literal(&s)),
                Ty::String,
                true,
            ));
        }
        if let Some(interp) = node.as_interpolated_string_node() {
            return self.lower_interp(&interp);
        }
        if let Some(sym) = as_symbol(node) {
            return self.read_symbol(node, &sym);
        }
        if let Some(ivar) = node.as_instance_variable_read_node() {
            let raw = String::from_utf8_lossy(ivar.name().as_slice()).into_owned();
            let name = raw.strip_prefix('@').unwrap_or(&raw);
            return self.read_ivar(&ivar.location(), name);
        }
        if let Some(lvar) = node.as_local_variable_read_node() {
            let name = String::from_utf8_lossy(lvar.name().as_slice()).into_owned();
            return self.read_local(&lvar.location(), &name);
        }
        if let Some(parens) = node.as_parentheses_node() {
            let inner = self.body_single_expr(parens.body(), &parens.location(), "parentheses")?;
            let r = self.expr(&inner)?;
            return Ok(ExprVal::new(format!("({})", strip_outer_parens(&r.code)), r.ty, true));
        }
        if let Some(and_node) = node.as_and_node() {
            let l = self.expr(&and_node.left())?;
            if l.ty != Ty::Bool {
                return Err(self.bad(
                    &and_node.left().location(),
                    "E-TUI-TYPE",
                    format!("expected a bool, got {}", l.ty),
                ));
            }
            let r = self.expr(&and_node.right())?;
            if r.ty != Ty::Bool {
                return Err(self.bad(
                    &and_node.right().location(),
                    "E-TUI-TYPE",
                    format!("expected a bool, got {}", r.ty),
                ));
            }
            return Ok(ExprVal::new(
                format!("({} && {})", l.wrap(), r.wrap()),
                Ty::Bool,
                true,
            ));
        }
        if let Some(or_node) = node.as_or_node() {
            let l = self.expr(&or_node.left())?;
            if l.ty != Ty::Bool {
                return Err(self.bad(
                    &or_node.left().location(),
                    "E-TUI-TYPE",
                    format!("expected a bool, got {}", l.ty),
                ));
            }
            let r = self.expr(&or_node.right())?;
            if r.ty != Ty::Bool {
                return Err(self.bad(
                    &or_node.right().location(),
                    "E-TUI-TYPE",
                    format!("expected a bool, got {}", r.ty),
                ));
            }
            return Ok(ExprVal::new(
                format!("({} || {})", l.wrap(), r.wrap()),
                Ty::Bool,
                true,
            ));
        }
        if let Some(if_node) = node.as_if_node() {
            return self.if_expr(&if_node);
        }
        if let Some(unless_node) = node.as_unless_node() {
            return self.unless_expr(&unless_node);
        }
        if let Some(call) = node.as_call_node() {
            return self.call_expr(&call);
        }
        Err(self.bad(
            &node.location(),
            "E-TUI-EXPR",
            "unsupported expression in ratatui_dsl",
        ))
    }

    fn lower_interp(
        &mut self,
        interp: &ruby_prism::InterpolatedStringNode<'a>,
    ) -> Result<ExprVal, CompileError> {
        let mut fmt = String::new();
        let mut args = Vec::new();
        for part in interp.parts().iter() {
            if let Some(s) = as_string(&part) {
                fmt.push_str(&escape_format_literal(&s));
            } else if let Some(emb) = part.as_embedded_statements_node() {
                let expr_node = self.stmts_single_expr(
                    emb.statements(),
                    &part.location(),
                    "string interpolation",
                )?;
                let val = self.expr(&expr_node)?;
                if !val.ty.is_scalar() {
                    return Err(self.bad(
                        &part.location(),
                        "E-TUI-TYPE",
                        format!("expected a scalar value, got {}", val.ty),
                    ));
                }
                fmt.push_str("{}");
                args.push(strip_outer_parens(&val.code).to_string());
            } else if let Some(emb_var) = part.as_embedded_variable_node() {
                let val = self.expr(&emb_var.variable())?;
                if !val.ty.is_scalar() {
                    return Err(self.bad(
                        &part.location(),
                        "E-TUI-TYPE",
                        format!("expected a scalar value, got {}", val.ty),
                    ));
                }
                fmt.push_str("{}");
                args.push(strip_outer_parens(&val.code).to_string());
            } else {
                return Err(self.bad(
                    &part.location(),
                    "E-TUI-EXPR",
                    "unsupported part in interpolated string",
                ));
            }
        }
        let code = if args.is_empty() {
            format!("format!(\"{fmt}\")")
        } else {
            format!("format!(\"{fmt}\", {})", args.join(", "))
        };
        Ok(ExprVal::new(code, Ty::String, true))
    }

    fn read_symbol(
        &mut self,
        node: &ruby_prism::Node<'a>,
        name: &str,
    ) -> Result<ExprVal, CompileError> {
        let Some(slot) = self.app.slot(name) else {
            return Err(self.bad_suggest(
                &node.location(),
                "E-TUI-THEME",
                format!("`:{name}` is not a theme token"),
                name,
                self.app.theme_token_names(),
            ));
        };
        if !slot.is_color_token {
            return Err(self.bad_suggest(
                &node.location(),
                "E-TUI-THEME",
                format!("`:{name}` is not a theme token"),
                name,
                self.app.theme_token_names(),
            ));
        }
        self.state_reads.insert(name.to_string());
        Ok(ExprVal::new(
            format!("{}.{name}", self.cfg.acc),
            slot.ty.clone(),
            true,
        ))
    }

    fn read_ivar(
        &mut self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
    ) -> Result<ExprVal, CompileError> {
        let Some(slot) = self.app.slot(name) else {
            let names: Vec<&str> = self.app.slots.iter().map(|s| s.name.as_str()).collect();
            return Err(self.bad_suggest(
                loc,
                "E-TUI-STATE",
                format!("unknown state `@{name}`"),
                name,
                names,
            ));
        };
        if let Some(upto) = self.cfg.upto_derive.as_deref() {
            if slot.kind == SlotKind::Derive {
                let derives = self.app.derives();
                let target_idx = derives.iter().position(|d| d.name == name);
                let upto_idx = derives.iter().position(|d| d.name == upto);
                if let (Some(ti), Some(ui)) = (target_idx, upto_idx) {
                    if ti >= ui {
                        return Err(self.bad(
                            loc,
                            "E-TUI-DERIVE",
                            format!("derive `{upto}` reads `@{name}`, which is not declared before it"),
                        ));
                    }
                }
            }
        }
        self.state_reads.insert(name.to_string());
        let mut code = format!("{}.{name}", self.cfg.acc);
        if slot.ty == Ty::String {
            code.push_str(".clone()");
        }
        Ok(ExprVal::new(code, slot.ty.clone(), true))
    }

    fn read_local(
        &self,
        loc: &ruby_prism::Location<'_>,
        name: &str,
    ) -> Result<ExprVal, CompileError> {
        let Some(l) = self.lookup(name) else {
            return Err(self.bad_suggest(
                loc,
                "E-TUI-NAME",
                format!("unknown name `{name}`"),
                name,
                self.all_local_names(),
            ));
        };
        let mut code = l.rust.clone();
        if matches!(l.ty, Ty::String | Ty::Record(_)) {
            code.push_str(".clone()");
        }
        Ok(ExprVal::new(code, l.ty.clone(), true))
    }

    fn if_expr(&mut self, node: &ruby_prism::IfNode<'a>) -> Result<ExprVal, CompileError> {
        let cond = self.bool_expr(&node.predicate())?;
        let then_expr = self.stmts_single_expr(
            node.statements(),
            &node.location(),
            "`if` branch",
        )?;
        let (t_code, t_ty) = self.compile(&then_expr)?;
        let Some(sub) = node.subsequent() else {
            return Err(self.bad(
                &node.location(),
                "E-TUI-EXPR",
                "`if` expression requires an `else` branch",
            ));
        };
        let (e_code, e_ty, is_elsif) = if let Some(elsif) = sub.as_if_node() {
            let r = self.if_expr(&elsif)?;
            (r.code, r.ty, true)
        } else if let Some(els) = sub.as_else_node() {
            let else_expr = self.stmts_single_expr(
                els.statements(),
                &els.location(),
                "`else` branch",
            )?;
            let (ec, et) = self.compile(&else_expr)?;
            (ec, et, false)
        } else {
            return Err(self.bad(
                &sub.location(),
                "E-TUI-EXPR",
                "`if` expression requires an `else` branch",
            ));
        };
        let ty = self.unify(&node.location(), &t_ty, &e_ty)?;
        let code = if is_elsif {
            format!("if {cond} {{ {t_code} }} else {e_code}")
        } else {
            format!("if {cond} {{ {t_code} }} else {{ {e_code} }}")
        };
        Ok(ExprVal::new(code, ty, false))
    }

    fn unless_expr(&mut self, node: &ruby_prism::UnlessNode<'a>) -> Result<ExprVal, CompileError> {
        let cond = self.bool_expr(&node.predicate())?;
        let then_expr = self.stmts_single_expr(
            node.statements(),
            &node.location(),
            "`unless` branch",
        )?;
        let (t_code, t_ty) = self.compile(&then_expr)?;
        let Some(els) = node.else_clause() else {
            return Err(self.bad(
                &node.location(),
                "E-TUI-EXPR",
                "`unless` expression requires an `else` branch",
            ));
        };
        let else_expr = self.stmts_single_expr(
            els.statements(),
            &els.location(),
            "`else` branch",
        )?;
        let (e_code, e_ty) = self.compile(&else_expr)?;
        let ty = self.unify(&node.location(), &t_ty, &e_ty)?;
        Ok(ExprVal::new(
            format!("if !({cond}) {{ {t_code} }} else {{ {e_code} }}"),
            ty,
            false,
        ))
    }

    fn unify(
        &self,
        loc: &ruby_prism::Location<'_>,
        a: &Ty,
        b: &Ty,
    ) -> Result<Ty, CompileError> {
        if a == b {
            return Ok(a.clone());
        }
        Err(self.bad(
            loc,
            "E-TUI-TYPE",
            format!("needs both sides the same type, got {a} and {b} (convert with .to_f or .to_i)"),
        ))
    }

    fn call_expr(&mut self, call: &ruby_prism::CallNode<'a>) -> Result<ExprVal, CompileError> {
        let name = String::from_utf8_lossy(call.name().as_slice()).into_owned();
        let args: Vec<ruby_prism::Node<'a>> = call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();

        // Bare (receiverless) calls
        if call.receiver().is_none() {
            if call.block().is_none() {
                if name == "quit?" {
                    if !args.is_empty() {
                        return Err(self.bad(&call.location(), "E-TUI-EXPR", "`quit?` takes no arguments"));
                    }
                    return Ok(ExprVal::new(
                        format!("{}.__quit", self.cfg.acc),
                        Ty::Bool,
                        true,
                    ));
                }
                if name == "screen" && self.lookup("screen").is_none() {
                    if !self.cfg.law {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-LAW",
                            "`screen` is only available inside a `law` (call `render(w, h)` first)",
                        ));
                    }
                    if !args.is_empty() {
                        return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen` takes no arguments"));
                    }
                    self.used_screen = true;
                    return Ok(ExprVal::new("screen", Ty::Screen, true));
                }
                if name == "sent?" {
                    return crate::connected::compile_sent_expr(self, call, &args);
                }
            }
            if !args.is_empty() || call.block().is_some() {
                return Err(self.bad(
                    &call.location(),
                    "E-TUI-EXPR",
                    format!("unknown call `{name}`"),
                ));
            }
            return self.read_local(&call.location(), &name);
        }

        let recv_node = call.receiver().expect("checked");

        // Keyed / indexed list field reads: @list[k].field / @list.at(i).field
        if let Some(recv_call) = recv_node.as_call_node() {
            let rname = recv_call.name().as_slice();
            if rname == b"[]" {
                if let Some(base) = recv_call.receiver() {
                    if let Some((slot_name, model_name)) = self.list_slot(&base) {
                        return self.keyed_read(call, &recv_call, &slot_name, &model_name, &name);
                    }
                }
            } else if rname == b"at" {
                if let Some(base) = recv_call.receiver() {
                    if let Some((slot_name, model_name)) = self.list_slot(&base) {
                        return self.indexed_read(call, &recv_call, &slot_name, &model_name, &name);
                    }
                }
            }
        }

        // Constant calls: Binding.fn(...), Model.new(...), or Connected error
        if let Some(const_node) = recv_node.as_constant_read_node() {
            return crate::connected::compile_const_call_expr(self, call, &const_node, &name, &args);
        }

        // Unary operators
        if args.is_empty() && call.block().is_none() {
            match name.as_str() {
                "!" => {
                    let r = self.expr(&recv_node)?;
                    if r.ty != Ty::Bool {
                        return Err(self.bad(
                            &recv_node.location(),
                            "E-TUI-TYPE",
                            format!("expected a bool, got {}", r.ty),
                        ));
                    }
                    return Ok(ExprVal::new(format!("!{}", r.wrap()), Ty::Bool, true));
                }
                "-@" => {
                    let r = self.expr(&recv_node)?;
                    return match r.ty {
                        Ty::I64 => Ok(ExprVal::new(
                            format!("rb_neg({})", strip_outer_parens(&r.code)),
                            Ty::I64,
                            true,
                        )),
                        Ty::F64 => Ok(ExprVal::new(format!("(-{})", r.wrap()), Ty::F64, true)),
                        other => Err(self.bad(
                            &call.location(),
                            "E-TUI-TYPE",
                            format!("unary `-` expects i64 or f64, got {other}"),
                        )),
                    };
                }
                "+@" => {
                    let r = self.expr(&recv_node)?;
                    if !r.ty.is_num() {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-TYPE",
                            format!("unary `+` expects i64 or f64, got {}", r.ty),
                        ));
                    }
                    return Ok(r);
                }
                _ => {}
            }
        }

        // Binary operators
        if args.len() == 1 && call.block().is_none() {
            match name.as_str() {
                "+" | "-" | "*" | "/" | "%" => {
                    return self.binary_arith(call, &name, &recv_node, &args[0]);
                }
                "==" | "!=" => {
                    let l = self.expr(&recv_node)?;
                    let r = self.expr(&args[0])?;
                    self.unify(&call.location(), &l.ty, &r.ty)?;
                    return Ok(ExprVal::new(
                        format!("({} {name} {})", l.wrap(), r.wrap()),
                        Ty::Bool,
                        true,
                    ));
                }
                "<" | "<=" | ">" | ">=" => {
                    let l = self.expr(&recv_node)?;
                    let r = self.expr(&args[0])?;
                    let ty = self.unify(&call.location(), &l.ty, &r.ty)?;
                    if !ty.is_orderable() {
                        return Err(self.bad(
                            &call.location(),
                            "E-TUI-TYPE",
                            format!("cannot compare {ty} with `{name}`"),
                        ));
                    }
                    return Ok(ExprVal::new(
                        format!("({} {name} {})", l.wrap(), r.wrap()),
                        Ty::Bool,
                        true,
                    ));
                }
                _ => {}
            }
        }

        // Method call on receiver (avoid cloning local record variables before field access)
        let recv = self.call_receiver_expr(&recv_node)?;
        match &recv.ty {
            Ty::Screen => self.screen_method(call, &name, &recv.wrap(), &args),
            Ty::Record(model_name) => {
                let mname = model_name.clone();
                self.field_read(call, &name, &recv.wrap(), &mname, &args)
            }
            Ty::List(model_name) => {
                let mname = model_name.clone();
                self.list_method(call, &name, &recv.wrap(), &mname, &args)
            }
            Ty::String => self.string_method(call, &name, &recv, &args),
            Ty::I64 | Ty::F64 => self.num_method(call, &name, &recv, &args),
            Ty::Bool => {
                if name == "to_s" && args.is_empty() && call.block().is_none() {
                    Ok(ExprVal::new(
                        format!("{}.to_string()", recv.wrap()),
                        Ty::String,
                        true,
                    ))
                } else {
                    Err(self.bad(
                        &call.location(),
                        "E-TUI-EXPR",
                        format!("bool has no method `{name}`"),
                    ))
                }
            }
        }
    }

    fn call_receiver_expr(&mut self, node: &ruby_prism::Node<'a>) -> Result<ExprVal, CompileError> {
        let local_name = if let Some(lvar) = node.as_local_variable_read_node() {
            Some(String::from_utf8_lossy(lvar.name().as_slice()).into_owned())
        } else if let Some(c) = node.as_call_node() {
            if c.receiver().is_none() && c.arguments().is_none() && c.block().is_none() {
                Some(String::from_utf8_lossy(c.name().as_slice()).into_owned())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(name) = local_name {
            if let Some(l) = self.lookup(&name) {
                if matches!(l.ty, Ty::Record(_)) {
                    return Ok(ExprVal::new(l.rust.clone(), l.ty.clone(), true));
                }
            }
        }
        self.expr(node)
    }

    fn binary_arith(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        op: &str,
        left_node: &ruby_prism::Node<'a>,
        right_node: &ruby_prism::Node<'a>,
    ) -> Result<ExprVal, CompileError> {
        let l = self.expr(left_node)?;
        let r = self.expr(right_node)?;
        let ty = self.unify(&call.location(), &l.ty, &r.ty)?;
        match (&ty, op) {
            (Ty::I64, "+") => Ok(ExprVal::new(
                format!(
                    "rb_add({}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::I64,
                true,
            )),
            (Ty::I64, "-") => Ok(ExprVal::new(
                format!(
                    "rb_sub({}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::I64,
                true,
            )),
            (Ty::I64, "*") => Ok(ExprVal::new(
                format!(
                    "rb_mul({}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::I64,
                true,
            )),
            (Ty::I64, "/") => Ok(ExprVal::new(
                format!(
                    "rb_div({}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::I64,
                true,
            )),
            (Ty::I64, "%") => Ok(ExprVal::new(
                format!(
                    "rb_mod({}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::I64,
                true,
            )),
            (Ty::F64, "+" | "-" | "*" | "/" | "%") => Ok(ExprVal::new(
                format!("({} {op} {})", l.wrap(), r.wrap()),
                Ty::F64,
                true,
            )),
            (Ty::String, "+") => Ok(ExprVal::new(
                format!(
                    "format!(\"{{}}{{}}\", {}, {})",
                    strip_outer_parens(&l.code),
                    strip_outer_parens(&r.code)
                ),
                Ty::String,
                true,
            )),
            _ => Err(self.bad(
                &call.location(),
                "E-TUI-TYPE",
                format!("operator `{op}` is not supported on {ty}"),
            )),
        }
    }

    fn list_slot(&self, node: &ruby_prism::Node<'a>) -> Option<(String, String)> {
        let ivar = node.as_instance_variable_read_node()?;
        let raw = String::from_utf8_lossy(ivar.name().as_slice()).into_owned();
        let name = raw.strip_prefix('@').unwrap_or(&raw);
        let slot = self.app.slot(name)?;
        if slot.kind == SlotKind::List {
            if let Ty::List(model_name) = &slot.ty {
                return Some((slot.name.clone(), model_name.clone()));
            }
        }
        None
    }

    fn keyed_read(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        idx_call: &ruby_prism::CallNode<'a>,
        slot_name: &str,
        model_name: &str,
        field_name: &str,
    ) -> Result<ExprVal, CompileError> {
        let Some(model) = self.app.model(model_name) else {
            return Err(self.bad(
                &call.location(),
                "E-TUI-STATE",
                format!("unknown model `{model_name}`"),
            ));
        };
        let kargs: Vec<ruby_prism::Node<'a>> = idx_call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if kargs.len() != 1 || idx_call.block().is_some() {
            return Err(self.bad(&idx_call.location(), "E-TUI-EXPR", "`[]` takes the key"));
        }
        if call.arguments().is_some() {
            return Err(self.bad(
                &call.location(),
                "E-TUI-EXPR",
                format!("`{field_name}` takes no arguments"),
            ));
        }
        let Some(field) = model.field(field_name) else {
            let fnames: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
            return Err(self.bad_suggest(
                &call.location(),
                "E-TUI-FIELD",
                format!("{model_name} has no field `{field_name}`"),
                field_name,
                fnames,
            ));
        };
        let key_ty = model.key_ty().cloned().unwrap_or(Ty::I64);
        let field_ty = field.ty.clone();
        let k = self.typed(&kargs[0], &key_ty)?;
        self.state_reads.insert(slot_name.to_string());
        Ok(ExprVal::new(
            format!(
                "{}.{slot_name}.get(&{k}).map(|__r| __r.{field_name}.clone()).unwrap_or_default()",
                self.cfg.acc
            ),
            field_ty,
            true,
        ))
    }

    fn indexed_read(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        at_call: &ruby_prism::CallNode<'a>,
        slot_name: &str,
        model_name: &str,
        field_name: &str,
    ) -> Result<ExprVal, CompileError> {
        let Some(model) = self.app.model(model_name) else {
            return Err(self.bad(
                &call.location(),
                "E-TUI-STATE",
                format!("unknown model `{model_name}`"),
            ));
        };
        let iargs: Vec<ruby_prism::Node<'a>> = at_call
            .arguments()
            .map(|a| a.arguments().iter().collect())
            .unwrap_or_default();
        if iargs.len() != 1 || at_call.block().is_some() {
            return Err(self.bad(
                &at_call.location(),
                "E-TUI-EXPR",
                "`at` takes one index (:i64)",
            ));
        }
        if call.arguments().is_some() {
            return Err(self.bad(
                &call.location(),
                "E-TUI-EXPR",
                format!("`{field_name}` takes no arguments"),
            ));
        }
        let Some(field) = model.field(field_name) else {
            let fnames: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
            return Err(self.bad_suggest(
                &call.location(),
                "E-TUI-FIELD",
                format!("{model_name} has no field `{field_name}`"),
                field_name,
                fnames,
            ));
        };
        let field_ty = field.ty.clone();
        let idx = self.typed(&iargs[0], &Ty::I64)?;
        self.state_reads.insert(slot_name.to_string());
        Ok(ExprVal::new(
            format!(
                "{}.{slot_name}.at({idx}).map(|__r| __r.{field_name}.clone()).unwrap_or_default()",
                self.cfg.acc
            ),
            field_ty,
            true,
        ))
    }

    pub(crate) fn model_new(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_loc: &ruby_prism::Location<'_>,
        model_name: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        let Some(model) = self.app.model(model_name) else {
            let mnames: Vec<&str> = self.app.models.iter().map(|m| m.name.as_str()).collect();
            return Err(self.bad_suggest(
                const_loc,
                "E-TUI-MODEL",
                format!("unknown model `{model_name}`"),
                model_name,
                mnames,
            ));
        };
        let mut kw: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
        for a in args {
            let Some(kwh) = a.as_keyword_hash_node() else {
                return Err(self.bad(
                    &a.location(),
                    "E-TUI-MODEL",
                    format!("`{model_name}.new` takes `field: value` pairs"),
                ));
            };
            for el in kwh.elements().iter() {
                let Some(assoc) = el.as_assoc_node() else {
                    return Err(self.bad(
                        &el.location(),
                        "E-TUI-MODEL",
                        format!("`{model_name}.new` takes `field: value` pairs"),
                    ));
                };
                let Some(k) = as_symbol(&assoc.key()) else {
                    return Err(self.bad(
                        &assoc.key().location(),
                        "E-TUI-MODEL",
                        format!("`{model_name}.new` takes `field: value` pairs"),
                    ));
                };
                kw.insert(k, assoc.value());
            }
        }
        let field_names: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
        for k in kw.keys() {
            if model.field(k).is_none() {
                return Err(self.bad_suggest(
                    &call.location(),
                    "E-TUI-MODEL",
                    format!("{model_name} has no field `{k}`"),
                    k,
                    field_names,
                ));
            }
        }
        let missing: Vec<String> = model
            .fields
            .iter()
            .filter(|f| !kw.contains_key(&f.name))
            .map(|f| format!("`{}:`", f.name))
            .collect();
        if !missing.is_empty() {
            return Err(self.bad(
                &call.location(),
                "E-TUI-MODEL",
                format!("{model_name}.new is missing {}", missing.join(", ")),
            ));
        }
        let fields_spec: Vec<(String, Ty)> = model
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.clone()))
            .collect();
        let mut parts = Vec::with_capacity(fields_spec.len());
        for (fname, fty) in &fields_spec {
            let vnode = kw.get(fname).expect("checked");
            let vcode = self.typed(vnode, fty)?;
            parts.push(format!("{fname}: {vcode}"));
        }
        Ok(ExprVal::new(
            format!("{model_name} {{ {} }}", parts.join(", ")),
            Ty::Record(model_name.to_string()),
            true,
        ))
    }

    fn screen_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                "E-TUI-LAW",
                format!("`{name}` does not take a block"),
            ));
        }
        match name {
            "row" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.row(y)` takes one row index (:i64)"));
                }
                let y = self.typed(&args[0], &Ty::I64)?;
                Ok(ExprVal::new(format!("{recv}.row({y})"), Ty::String, true))
            }
            "raw_row" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.raw_row(y)` takes one row index (:i64)"));
                }
                let y = self.typed(&args[0], &Ty::I64)?;
                Ok(ExprVal::new(format!("{recv}.raw_row({y})"), Ty::String, true))
            }
            "at" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.at(x, y)` takes x and y coordinates (:i64, :i64)"));
                }
                let x = self.typed(&args[0], &Ty::I64)?;
                let y = self.typed(&args[1], &Ty::I64)?;
                Ok(ExprVal::new(format!("{recv}.at({x}, {y})"), Ty::String, true))
            }
            "contains?" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.contains?(text)` takes one string"));
                }
                let s = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(format!("{recv}.contains(&{s})"), Ty::Bool, true))
            }
            "dump" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.dump` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{recv}.dump()"), Ty::String, true))
            }
            "width" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.width` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{recv}.width()"), Ty::I64, true))
            }
            "height" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-LAW", "`screen.height` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{recv}.height()"), Ty::I64, true))
            }
            other => Err(self.bad_suggest(
                &call.location(),
                "E-TUI-LAW",
                format!("screen has no method `{other}`"),
                other,
                ["row", "raw_row", "at", "contains?", "dump", "width", "height"],
            )),
        }
    }

    fn field_read(
        &self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &str,
        model_name: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                "E-TUI-FIELD",
                format!("`{name}` does not take a block here"),
            ));
        }
        if !args.is_empty() {
            return Err(self.bad(
                &call.location(),
                "E-TUI-FIELD",
                format!("`{name}` takes no arguments"),
            ));
        }
        let Some(model) = self.app.model(model_name) else {
            return Err(self.bad(
                &call.location(),
                "E-TUI-MODEL",
                format!("unknown model `{model_name}`"),
            ));
        };
        let Some(field) = model.field(name) else {
            let fnames: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
            return Err(self.bad_suggest(
                &call.location(),
                "E-TUI-FIELD",
                format!("{model_name} has no field `{name}`"),
                name,
                fnames,
            ));
        };
        let mut code = format!("{recv}.{name}");
        if field.ty == Ty::String {
            code.push_str(".clone()");
        }
        Ok(ExprVal::new(code, field.ty.clone(), true))
    }

    fn list_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &str,
        model_name: &str,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        if matches!(name, "count" | "any?" | "all?") {
            if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
                let param = self.tui_block_param(&blk)?;
                self.push_scope();
                self.bind(
                    param.clone(),
                    Local {
                        ty: Ty::Record(model_name.to_string()),
                        rust: param.clone(),
                        mutable: false,
                    },
                );
                let pred_node = self.body_single_expr(blk.body(), &blk.location(), "the block")?;
                let pred = self.bool_expr(&pred_node)?;
                self.pop_scope();
                return match name {
                    "count" => Ok(ExprVal::new(
                        format!("{recv}.iter().filter(|{param}| {pred}).count() as i64"),
                        Ty::I64,
                        false,
                    )),
                    "any?" => Ok(ExprVal::new(
                        format!("{recv}.iter().any(|{param}| {pred})"),
                        Ty::Bool,
                        true,
                    )),
                    _ => Ok(ExprVal::new(
                        format!("{recv}.iter().all(|{param}| {pred})"),
                        Ty::Bool,
                        true,
                    )),
                };
            }
        }
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                "E-TUI-EXPR",
                format!("`{name}` does not take a block here"),
            ));
        }
        if name == "key?" {
            let Some(model) = self.app.model(model_name) else {
                return Err(self.bad(
                    &call.location(),
                    "E-TUI-MODEL",
                    format!("unknown model `{model_name}`"),
                ));
            };
            if args.len() != 1 {
                return Err(self.bad(&call.location(), "E-TUI-EXPR", "`key?` takes the key"));
            }
            let key_ty = model.key_ty().cloned().unwrap_or(Ty::I64);
            let k = self.typed(&args[0], &key_ty)?;
            return Ok(ExprVal::new(
                format!("{recv}.get(&{k}).is_some()"),
                Ty::Bool,
                true,
            ));
        }
        if !args.is_empty() && name != "[]" && name != "at" {
            return Err(self.bad(
                &call.location(),
                "E-TUI-EXPR",
                format!("`{name}` takes no arguments"),
            ));
        }
        match name {
            "size" | "length" | "count" => Ok(ExprVal::new(format!("{recv}.len() as i64"), Ty::I64, false)),
            "empty?" => Ok(ExprVal::new(format!("{recv}.is_empty()"), Ty::Bool, true)),
            "[]" => Err(self.bad(
                &call.location(),
                "E-TUI-EXPR",
                "read one field by key: `@list[key].field`",
            )),
            "at" => Err(self.bad(
                &call.location(),
                "E-TUI-EXPR",
                "read one field by index: `@list.at(index).field`",
            )),
            other => Err(self.bad_suggest(
                &call.location(),
                "E-TUI-EXPR",
                format!("lists have no `{other}` here"),
                other,
                ["size", "length", "count", "empty?", "any?", "all?", "key?", "at"],
            )),
        }
    }

    fn string_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &ExprVal,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                "E-TUI-EXPR",
                format!("`{name}` does not take a block"),
            ));
        }
        let r = recv.wrap();
        match name {
            "to_s" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`to_s` takes no arguments"));
                }
                Ok(recv.clone())
            }
            "to_i" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`to_i` takes no arguments"));
                }
                Ok(ExprVal::new(format!("rb_to_i(&{r})"), Ty::I64, true))
            }
            "empty?" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`empty?` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.is_empty()"), Ty::Bool, true))
            }
            "length" | "size" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", format!("`{name}` takes no arguments")));
                }
                Ok(ExprVal::new(
                    format!("{r}.chars().count() as i64"),
                    Ty::I64,
                    false,
                ))
            }
            "upcase" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`upcase` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.to_uppercase()"), Ty::String, true))
            }
            "downcase" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`downcase` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.to_lowercase()"), Ty::String, true))
            }
            "strip" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`strip` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.trim().to_string()"), Ty::String, true))
            }
            "lstrip" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`lstrip` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.trim_start().to_string()"), Ty::String, true))
            }
            "rstrip" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`rstrip` takes no arguments"));
                }
                Ok(ExprVal::new(format!("{r}.trim_end().to_string()"), Ty::String, true))
            }
            "chomp" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`chomp` takes no arguments"));
                }
                Ok(ExprVal::new(
                    format!("{r}.trim_end_matches(['\\r', '\\n']).to_string()"),
                    Ty::String,
                    true,
                ))
            }
            "reverse" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`reverse` takes no arguments"));
                }
                Ok(ExprVal::new(
                    format!("{r}.chars().rev().collect::<String>()"),
                    Ty::String,
                    true,
                ))
            }
            "include?" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`include?` takes one string"));
                }
                let s = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(format!("{r}.contains(&{s})"), Ty::Bool, true))
            }
            "start_with?" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`start_with?` takes one string"));
                }
                let s = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(format!("{r}.starts_with(&{s})"), Ty::Bool, true))
            }
            "end_with?" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`end_with?` takes one string"));
                }
                let s = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(format!("{r}.ends_with(&{s})"), Ty::Bool, true))
            }
            "gsub" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`gsub` takes two strings"));
                }
                let a = self.typed(&args[0], &Ty::String)?;
                let b = self.typed(&args[1], &Ty::String)?;
                Ok(ExprVal::new(format!("{r}.replace(&{a}, &{b})"), Ty::String, true))
            }
            "sub" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`sub` takes two strings"));
                }
                let a = self.typed(&args[0], &Ty::String)?;
                let b = self.typed(&args[1], &Ty::String)?;
                Ok(ExprVal::new(format!("{r}.replacen(&{a}, &{b}, 1)"), Ty::String, true))
            }
            "delete_prefix" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`delete_prefix` takes one string"));
                }
                let p = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(
                    format!("rb_delete_prefix(&{r}, &{p})"),
                    Ty::String,
                    true,
                ))
            }
            "delete_suffix" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`delete_suffix` takes one string"));
                }
                let s = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(
                    format!("rb_delete_suffix(&{r}, &{s})"),
                    Ty::String,
                    true,
                ))
            }
            "rjust" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`rjust(width, pad)` takes width and pad string"));
                }
                let w = self.typed(&args[0], &Ty::I64)?;
                let p = self.typed(&args[1], &Ty::String)?;
                Ok(ExprVal::new(format!("rb_rjust(&{r}, {w}, &{p})"), Ty::String, true))
            }
            "ljust" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`ljust(width, pad)` takes width and pad string"));
                }
                let w = self.typed(&args[0], &Ty::I64)?;
                let p = self.typed(&args[1], &Ty::String)?;
                Ok(ExprVal::new(format!("rb_ljust(&{r}, {w}, &{p})"), Ty::String, true))
            }
            "slice" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`slice(start, len)` takes start and length (:i64, :i64)"));
                }
                let st = self.typed(&args[0], &Ty::I64)?;
                let ln = self.typed(&args[1], &Ty::I64)?;
                Ok(ExprVal::new(format!("rb_slice(&{r}, {st}, {ln})"), Ty::String, true))
            }
            "chop" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`chop` takes no arguments"));
                }
                Ok(ExprVal::new(format!("rb_chop(&{r})"), Ty::String, true))
            }
            "split_field" => {
                if args.len() != 2 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`split_field(index, sep)` takes index (:i64) and separator (:string)"));
                }
                let idx = self.typed(&args[0], &Ty::I64)?;
                let sep = self.typed(&args[1], &Ty::String)?;
                Ok(ExprVal::new(
                    format!("rb_split_field(&{r}, {idx}, &{sep})"),
                    Ty::String,
                    true,
                ))
            }
            "field_count" => {
                if args.len() != 1 {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`field_count(sep)` takes one separator (:string)"));
                }
                let sep = self.typed(&args[0], &Ty::String)?;
                Ok(ExprVal::new(format!("rb_field_count(&{r}, &{sep})"), Ty::I64, true))
            }
            "line_count" => {
                if !args.is_empty() {
                    return Err(self.bad(&call.location(), "E-TUI-EXPR", "`line_count` takes no arguments"));
                }
                Ok(ExprVal::new(format!("rb_line_count(&{r})"), Ty::I64, true))
            }
            other => Err(self.bad_suggest(
                &call.location(),
                "E-TUI-EXPR",
                format!("string has no method `{other}`"),
                other,
                [
                    "to_s",
                    "to_i",
                    "empty?",
                    "length",
                    "size",
                    "upcase",
                    "downcase",
                    "strip",
                    "chomp",
                    "include?",
                    "start_with?",
                    "end_with?",
                    "delete_prefix",
                    "delete_suffix",
                    "rjust",
                    "ljust",
                    "slice",
                    "chop",
                    "split_field",
                    "field_count",
                    "line_count",
                ],
            )),
        }
    }

    fn num_method(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        recv: &ExprVal,
        args: &[ruby_prism::Node<'a>],
    ) -> Result<ExprVal, CompileError> {
        if let Some(blk) = call.block() {
            return Err(self.bad(
                &blk.location(),
                "E-TUI-EXPR",
                format!("`{name}` does not take a block"),
            ));
        }
        let r = recv.wrap();
        if matches!(name, "max" | "min") && args.len() == 1 {
            let rhs = self.typed(&args[0], &recv.ty)?;
            return Ok(ExprVal::new(
                format!("{r}.{name}({rhs})"),
                recv.ty.clone(),
                true,
            ));
        }
        if name == "clamp" && args.len() == 2 {
            let lo = self.typed(&args[0], &recv.ty)?;
            let hi = self.typed(&args[1], &recv.ty)?;
            return Ok(ExprVal::new(
                format!("{r}.clamp({lo}, {hi})"),
                recv.ty.clone(),
                true,
            ));
        }
        if args.is_empty() {
            match (name, &recv.ty) {
                ("to_s", Ty::I64 | Ty::F64) => {
                    return Ok(ExprVal::new(format!("{r}.to_string()"), Ty::String, true));
                }
                ("to_f", Ty::I64) => {
                    return Ok(ExprVal::new(format!("({r} as f64)"), Ty::F64, true));
                }
                ("to_i", Ty::F64) => {
                    return Ok(ExprVal::new(format!("({r} as i64)"), Ty::I64, true));
                }
                ("abs", Ty::I64) => {
                    return Ok(ExprVal::new(format!("rb_abs({r})"), Ty::I64, true));
                }
                ("abs", Ty::F64) => {
                    return Ok(ExprVal::new(format!("{r}.abs()"), Ty::F64, true));
                }
                ("round", Ty::F64) => {
                    return Ok(ExprVal::new(format!("({r}.round() as i64)"), Ty::I64, true));
                }
                _ => {}
            }
        }
        Err(self.bad_suggest(
            &call.location(),
            "E-TUI-EXPR",
            format!("{} has no method `{name}`", recv.ty),
            name,
            ["max", "min", "clamp", "to_s", "to_f", "to_i", "abs", "round"],
        ))
    }
}

fn unwrap_single_parens<'a>(node: ruby_prism::Node<'a>) -> ruby_prism::Node<'a> {
    if let Some(parens) = node.as_parentheses_node() {
        if let Some(stmts) = parens.body().and_then(|b| b.as_statements_node()) {
            let mut items: Vec<_> = stmts.body().iter().collect();
            if items.len() == 1 {
                return items.remove(0);
            }
        }
    }
    node
}

fn format_f64_lit(v: f64) -> String {
    let s = v.to_string();
    if s.contains('.') || s.contains('e') || s.contains('E') {
        format!("{s}f64")
    } else {
        format!("{s}.0f64")
    }
}

/// Strip one balanced outer `(...)` pair around an expression when present.
pub fn strip_outer_parens(s: &str) -> &str {
    let t = s.trim();
    if !t.starts_with('(') || !t.ends_with(')') {
        return t;
    }
    let bytes = t.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return if i + 1 == bytes.len() {
                        &t[1..bytes.len() - 1]
                    } else {
                        t
                    };
                }
            }
            _ => {}
        }
    }
    t
}
