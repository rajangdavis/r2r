use crate::ir::{BindingSpec, CommandSpec, EnvSpec, ExternFnSpec, LoweredSnippet};
use crate::reader::body_lower::compile_mcp_body;
use crate::reader::commands::{lower_command_call_ext, lower_command_output_method, COMMAND_OUTPUT_TY};
use crate::reader::secret_check::{check_block_secret_sinks, reject_ext_secret_args};
use r2r_core::body::{BodyCompiler, BodyConfig, ExternSig, HelperSig};
use r2r_core::diagnostic::CompileError;
use r2r_core::domain::{BodyExtCtx, BodyExtension, ExtCall};
use r2r_core::effects::normalize_effects;
use r2r_core::reflect::Effect;
use r2r_core::type_defs::{NewtypeSpec, TaggedEnumSpec};
use r2r_core::types::Type;
use std::collections::{BTreeMap, BTreeSet};

/// MCP-specific `BodyExtension` plugged into `r2r_core::BodyCompiler`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RmcpBodyExt<'a> {
    pub commands: &'a [CommandSpec],
    pub has_event_stream: bool,
}

impl BodyExtension for RmcpBodyExt<'_> {
    fn handles_stmt(&self, name: &str) -> bool {
        matches!(name, "notify" | "progress" | "log" | "write_file" | "emit_event")
    }

    fn handles_bare_call(&self, name: &str) -> bool {
        matches!(
            name,
            "elicit"
                | "notify"
                | "progress"
                | "log"
                | "env"
                | "secret"
                | "setting"
                | "json"
                | "text_content"
                | "text"
                | "image"
                | "blob"
                | "embedded_text"
                | "http_get"
                | "http_post"
                | "fetch"
                | "read_file"
                | "write_file"
                | "result"
                | "cancelled?"
                | "command"
                | "emit_event"
                | "latest_event_seq"
        )
    }

    fn handles_receiver_call(&self, name: &str) -> bool {
        matches!(name, "status" | "stdout" | "stderr" | "ok?" | "truncated?")
    }

    fn lower_stmt(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<String>, CompileError> {
        reject_ext_secret_args(ctx, call)?;
        match call.name {
            "notify" | "progress" | "log" => {
                ctx.mark_async(format!("calls MCP `{}`", call.name));
                ctx.mark_context();
                let args: Vec<&str> = call.args.iter().map(|(c, _)| c.as_str()).collect();
                Ok(Some(format!("mcp_{}({}).await;", call.name, args.join(", "))))
            }
            "write_file" => {
                ctx.mark_fallible();
                if call.args.len() != 2 {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`write_file` expects 2 arguments (path, content)",
                    ));
                }
                Ok(Some(format!(
                    "std::fs::write(&{}, &{}).map_err(|e| e.to_string())?;",
                    call.args[0].0, call.args[1].0
                )))
            }
            "emit_event" => {
                if !self.has_event_stream {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` requires an `event_stream` declaration on this MCP server",
                    ));
                }
                if call.args.len() != 2 || !call.kw.is_empty() {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` expects 2 positional string arguments (kind, payload)",
                    ));
                }
                if call.args[0].1 != Type::string() || call.args[1].1 != Type::string() {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` expects string arguments (kind, payload)",
                    ));
                }
                Ok(Some(format!(
                    "let _ = events::emit_raw((&*({})).to_string(), (&*({})).to_string());",
                    call.args[0].0, call.args[1].0
                )))
            }
            _ => Ok(None),
        }
    }

    fn lower_bare_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        reject_ext_secret_args(ctx, call)?;
        match call.name {
            "cancelled?" => {
                ctx.mark_context();
                Ok(Some(("__ctx.ct.is_cancelled()".to_string(), Type::bool())))
            }
            "notify" | "progress" | "log" => {
                ctx.mark_async(format!("calls MCP `{}`", call.name));
                ctx.mark_context();
                let args: Vec<&str> = call.args.iter().map(|(c, _)| c.as_str()).collect();
                Ok(Some((
                    format!("mcp_{}({}).await", call.name, args.join(", ")),
                    Type::Unit,
                )))
            }
            "http_get" | "http_post" | "fetch" => {
                ctx.mark_async(format!("calls network `{}`", call.name));
                ctx.mark_fallible();
                let arg = call.args.first().map(|(c, _)| c.as_str()).unwrap_or(r#""""#);
                Ok(Some((
                    format!("mcp_http_fetch(&{arg}).await?"),
                    Type::string(),
                )))
            }
            "read_file" => {
                ctx.mark_fallible();
                let arg = call.args.first().map(|(c, _)| c.as_str()).unwrap_or(r#""""#);
                Ok(Some((
                    format!("std::fs::read_to_string(&{arg}).map_err(|e| e.to_string())?"),
                    Type::string(),
                )))
            }
            "write_file" => {
                ctx.mark_fallible();
                if call.args.len() != 2 {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`write_file` expects 2 arguments (path, content)",
                    ));
                }
                Ok(Some((
                    format!(
                        "std::fs::write(&{}, &{}).map_err(|e| e.to_string())?",
                        call.args[0].0, call.args[1].0
                    ),
                    Type::Unit,
                )))
            }
            "json" => {
                let arg = call.args.first().map(|(c, _)| c.as_str()).unwrap_or(r#""""#);
                Ok(Some((
                    format!("serde_json::to_string(&{arg}).unwrap_or_default()"),
                    Type::string(),
                )))
            }
            "command" => Ok(Some(lower_command_call_ext(self.commands, ctx, call)?)),
            "emit_event" => {
                if !self.has_event_stream {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` requires an `event_stream` declaration on this MCP server",
                    ));
                }
                if call.args.len() != 2 || !call.kw.is_empty() {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` expects 2 positional string arguments (kind, payload)",
                    ));
                }
                if call.args[0].1 != Type::string() || call.args[1].1 != Type::string() {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`emit_event` expects string arguments (kind, payload)",
                    ));
                }
                Ok(Some((
                    format!(
                        "(events::emit_raw((&*({})).to_string(), (&*({})).to_string()) as i64)",
                        call.args[0].0, call.args[1].0
                    ),
                    Type::i64(),
                )))
            }
            "latest_event_seq" => {
                if !self.has_event_stream {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`latest_event_seq` requires an `event_stream` declaration on this MCP server",
                    ));
                }
                if !call.args.is_empty() || !call.kw.is_empty() {
                    return Err(ctx.bad(
                        call.byte_start,
                        call.byte_end,
                        "`latest_event_seq` takes no arguments",
                    ));
                }
                Ok(Some(("(events::latest_seq() as i64)".to_string(), Type::i64())))
            }
            _ => Ok(None),
        }
    }

    fn lower_receiver_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        recv_code: &str,
        recv_ty: &Type,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        if !matches!(recv_ty, Type::Opaque(n) if n == COMMAND_OUTPUT_TY) {
            return Ok(None);
        }
        if !call.args.is_empty() || !call.kw.is_empty() {
            return Err(ctx.bad(
                call.byte_start,
                call.byte_end,
                format!("`{}.{}` takes no arguments", COMMAND_OUTPUT_TY, call.name),
            ));
        }
        Ok(lower_command_output_method(recv_code, call.name))
    }
}

/// Shared symbol table passed into `lower_mcp_block`.
pub struct LowerCtx<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub helpers: &'a BTreeMap<String, HelperSig>,
    pub externs: &'a BTreeMap<String, ExternSig>,
    pub extern_specs: &'a BTreeMap<String, ExternFnSpec>,
    pub settings: &'a BTreeMap<String, EnvSpec>,
    pub structs: &'a BTreeMap<String, Vec<(String, Type)>>,
    pub tagged_enums: &'a BTreeMap<String, TaggedEnumSpec>,
    pub newtypes: &'a BTreeMap<String, NewtypeSpec>,
    pub bindings: &'a BTreeSet<String>,
    pub binding_specs: &'a BTreeMap<String, BindingSpec>,
    pub sql_queries: &'a BTreeMap<String, r2r_sql::QuerySpec>,
    pub sql_executes: &'a BTreeMap<String, r2r_sql::ExecuteSpec>,
    /// True inside tool/resource/prompt bodies where `&self.db` is available.
    pub db_access: bool,
    /// Shared collector for body regex literals interned while lowering.
    pub body_regexes: &'a std::cell::RefCell<Vec<(String, String)>>,
    /// Compile-time embedded file symbols (`as_name -> EMBEDDED_<SYM>`).
    pub embedded_files: &'a BTreeMap<String, String>,
    /// Shared collector for pure-`.rbst` stdlib runtime helper tags.
    pub stdlib_runtime: &'a std::cell::RefCell<BTreeSet<String>>,
    pub checked_ops: &'a std::cell::RefCell<BTreeSet<String>>,
    /// Set to `true` when any lowered body invokes `Sqlite.*` runtime helpers.
    pub uses_sqlite_runtime: &'a std::cell::Cell<bool>,
    /// Declared zero-trust commands available in this MCP server.
    pub commands: &'a [CommandSpec],
    /// True when `event_stream` is declared on this MCP server.
    pub has_event_stream: bool,
    /// Module/struct-method dispatch context threaded into core body lowering.
    pub method_ctx: &'a r2r_core::body::struct_methods::MethodCompileCtx,
}

/// Lower one MCP `do |...| ... end` block into a `LoweredSnippet`.
pub fn lower_mcp_block(
    ctx: &LowerCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
    params: Vec<(String, Type)>,
    expected_return: Option<Type>,
) -> Result<LoweredSnippet, CompileError> {
    let snippet_src = String::from_utf8_lossy(block.location().as_slice());
    if crate::reader::packs::block_has_pack_annotations(block) || needs_mcp_lowerer(&snippet_src, ctx) {
        return compile_mcp_body(ctx, block, params, expected_return);
    }

    check_block_secret_sinks(ctx, block, &params, ctx.db_access)?;
    let ext = RmcpBodyExt { commands: ctx.commands, has_event_stream: ctx.has_event_stream };
    let mut config = BodyConfig::new(ctx.path, ctx.source, &ext)
        .with_params(params)
        .with_helpers(ctx.helpers.clone())
        .with_externs(ctx.externs.clone())
        .with_structs(ctx.structs.clone())
        .with_tagged_enums(ctx.tagged_enums.clone())
        .with_newtypes(ctx.newtypes.clone())
        .with_embedded_files(ctx.embedded_files.clone())
        .with_method_ctx(ctx.method_ctx.clone());
    if let Some(ret) = expected_return {
        config = config.with_expected_return(ret);
    }
    let mut compiler = BodyCompiler::new(config);
    let lowered = compiler.compile_block(block)?;
    if !lowered.stdlib_runtime.is_empty() {
        ctx.stdlib_runtime.borrow_mut().extend(lowered.stdlib_runtime);
    }
    if !lowered.checked_ops.is_empty() {
        ctx.checked_ops.borrow_mut().extend(lowered.checked_ops);
    }
    if lowered.uses_sqlite_runtime {
        ctx.uses_sqlite_runtime.set(true);
    }

    let mut effects = r2r_core::mask_to_effects(lowered.inferred_effects);
    if snippet_src.contains("http_get(")
        || snippet_src.contains("http_post(")
        || snippet_src.contains("fetch(")
    {
        effects.push(Effect::Net);
    }
    if snippet_src.contains("read_file(")
        || snippet_src.contains("write_file(")
        || snippet_src.contains("emit_event")
        || snippet_src.contains("latest_event_seq")
    {
        effects.push(Effect::Io);
    }
    if contains_bare_command_call(&snippet_src) {
        effects.push(Effect::Proc);
    }
    if lowered.fallible {
        effects.push(Effect::Fallible);
    }
    if lowered.uses_async {
        effects.push(Effect::Async);
    }
    if !lowered.used_externs.is_empty() {
        effects.push(Effect::Extern);
    }

    let mut rust_code = lowered.code;
    if !lowered.regexes.is_empty() {
        let mut map = Vec::with_capacity(lowered.regexes.len());
        for (old, pat) in &lowered.regexes {
            let new = intern_body_regex(ctx.body_regexes, pat.clone());
            map.push((old.clone(), new));
        }
        rust_code = rewrite_regex_refs(&rust_code, &map);
    }

    Ok(LoweredSnippet {
        rust_code,
        return_ty: lowered.ty,
        fallible: lowered.fallible,
        uses_async: lowered.uses_async,
        uses_context: lowered.uses_context,
        uses_elicit: false,
        inferred_effects: normalize_effects(effects),
        used_helpers: lowered.used_helpers,
        used_externs: lowered.used_externs,
        used_settings: BTreeSet::new(),
        used_bindings: BTreeSet::new(),
    })
}

fn needs_mcp_lowerer(snippet: &str, ctx: &LowerCtx<'_>) -> bool {
    let sql_enabled = !ctx.sql_queries.is_empty() || !ctx.sql_executes.is_empty();
    if sql_enabled && (snippet.contains("db.") || snippet.contains("json(")) {
        return true;
    }
    if snippet.contains("rust(:")
        || snippet.contains("setting(:")
        || snippet.contains("env(:")
        || snippet.contains("secret(:")
        || snippet.contains("elicit(")
        || snippet.contains("elicit ")
        || snippet.contains("progress(")
        || snippet.contains("cancelled?")
        || snippet.contains("result(:")
        || snippet.contains("Rust::")
        || snippet.contains("text(")
        || snippet.contains("image(")
        || snippet.contains("blob(")
        || snippet.contains("embedded_text(")
        || snippet.contains("client_name")
        || snippet.contains("client_version")
        || snippet.contains("protocol_version")
        || snippet.contains("request_id")
        || snippet.contains("progress_token")
        || snippet.contains("delete_prefix")
        || snippet.contains("delete_suffix")
        || snippet.contains("gsub(/")
        || snippet.contains("sub(/")
        || snippet.contains("replace(/")
        || contains_bare_command_call(snippet)
    {
        return true;
    }
    for mod_name in ctx.binding_specs.keys() {
        if snippet.contains(&format!("{mod_name}.")) {
            return true;
        }
    }
    for b in ctx.bindings {
        let camel = to_pascal_case(b);
        if snippet.contains(&format!("{camel}.")) {
            return true;
        }
    }
    for (name, spec) in ctx.extern_specs {
        if spec.from_module.is_some() && snippet.contains(name.as_str()) {
            return true;
        }
    }
    false
}

pub fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut chars = p.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
            }
        })
        .collect()
}

pub fn to_snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Extract block parameter names from `do |a, b|` (returns empty vec if no parameters).
pub fn block_param_names(block: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let Some(params) = block.parameters() else {
        return Vec::new();
    };
    let Some(bp) = params.as_block_parameters_node() else {
        return Vec::new();
    };
    let Some(plist) = bp.parameters() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for req in plist.requireds().iter() {
        if let Some(p) = req.as_required_parameter_node() {
            out.push(String::from_utf8_lossy(p.name().as_slice()).into_owned());
        }
    }
    out
}

/// Unwrap an explicit nested `body do ... end` inside a tool/resource block if present.
pub fn unwrap_body_block<'a>(
    block: &'a ruby_prism::BlockNode<'a>,
) -> Option<ruby_prism::BlockNode<'a>> {
    let body = block.body()?;
    let stmts = body.as_statements_node()?;
    let mut non_meta = stmts
        .body()
        .iter()
        .filter(|n| !crate::reader::packs::is_pack_annotation_node(n));
    let first = non_meta.next()?;
    if non_meta.next().is_some() {
        return None;
    }
    let call = first.as_call_node()?;
    if call.receiver().is_none() && call.name().as_slice() == b"body" {
        return call.block()?.as_block_node();
    }
    None
}

pub fn lower_json_literal(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
) -> Result<String, CompileError> {
    if let Some(s) = r2r_core::prism_util::as_string(node) {
        return Ok(r2r_core::body::rust_string_literal(&s));
    }
    if let Some(i) = r2r_core::prism_util::as_i64(node) { return Ok(i.to_string()); }
    if let Some(f) = r2r_core::prism_util::as_f64(node) { return Ok(f.to_string()); }
    if let Some(b) = r2r_core::prism_util::as_bool(node) { return Ok(b.to_string()); }
    if node.as_nil_node().is_some() { return Ok("null".to_string()); }
    if let Some(arr) = node.as_array_node() {
        let mut items = Vec::new();
        for el in arr.elements().iter() { items.push(lower_json_literal(path, source, &el)?); }
        return Ok(format!("[{}]", items.join(", ")));
    }
    if let Some(hash) = node.as_hash_node() {
        let mut pairs = Vec::new();
        for el in hash.elements().iter() {
            let Some(assoc) = el.as_assoc_node() else {
                return Err(crate::reader::decl::bad_loc(path, source, &el.location(), "E-BODY", "expected key => value in JSON literal"));
            };
            let Some(k) = r2r_core::prism_util::as_symbol_or_string(&assoc.key()) else {
                return Err(crate::reader::decl::bad_loc(path, source, &assoc.key().location(), "E-BODY", "JSON object key must be string or symbol"));
            };
            let v = lower_json_literal(path, source, &assoc.value())?;
            pairs.push(format!("{}: {v}", r2r_core::body::rust_string_literal(&k)));
        }
        return Ok(format!("{{ {} }}", pairs.join(", ")));
    }
    Err(crate::reader::decl::bad_loc(path, source, &node.location(), "E-BODY", "unsupported JSON literal value in `schema:`"))
}

pub fn escape_fmt(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '{' => out.push_str("{{"),
            '}' => out.push_str("}}"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

pub fn unwrap_parens<'a>(mut node: ruby_prism::Node<'a>) -> ruby_prism::Node<'a> {
    while let Some(p) = node.as_parentheses_node() {
        let Some(first) = p.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().next()) else {
            break;
        };
        node = first;
    }
    node
}

/// Intern one Rust-translated regex pattern, returning its deterministic static name.
pub fn intern_body_regex(
    regs: &std::cell::RefCell<Vec<(String, String)>>,
    translated: String,
) -> String {
    let mut regs = regs.borrow_mut();
    if let Some((name, _)) = regs.iter().find(|(_, p)| p == &translated) {
        return name.clone();
    }
    let name = format!("__RE_BODY_{}", regs.len());
    regs.push((name.clone(), translated));
    name
}

/// Rewrite `RE_N` static references emitted by the core body compiler to their
/// interned `__RE_BODY_N` names. Only whole `RE_<digits>` tokens are touched.
fn contains_bare_command_call(snippet: &str) -> bool {
    for needle in ["command(", "command :"] {
        let mut offset = 0;
        while let Some(pos) = snippet[offset..].find(needle) {
            let idx = offset + pos;
            let boundary = idx == 0 || {
                let prev = snippet.as_bytes()[idx - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b':')
            };
            if boundary {
                return true;
            }
            offset = idx + needle.len();
        }
    }
    false
}

pub(crate) fn rewrite_regex_refs(code: &str, map: &[(String, String)]) -> String {
    if map.is_empty() {
        return code.to_string();
    }
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if at_boundary && code[i..].starts_with("RE_") {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let token = &code[i..j];
            if let Some((_, new)) = map.iter().find(|(old, _)| old.as_str() == token) {
                out.push_str(new);
                i = j;
                continue;
            }
        }
        let ch = code[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
