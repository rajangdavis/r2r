use crate::ir::{BindingSpec, EnvSpec, ExternFnSpec, LoweredSnippet};
use crate::reader::body_lower::compile_mcp_body;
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
pub struct RmcpBodyExt;

impl BodyExtension for RmcpBodyExt {
    fn handles_stmt(&self, name: &str) -> bool {
        matches!(name, "notify" | "progress" | "log" | "write_file")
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
        )
    }

    fn lower_stmt(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<String>, CompileError> {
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
            _ => Ok(None),
        }
    }

    fn lower_bare_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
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
            _ => Ok(None),
        }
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
}

/// Lower one MCP `do |...| ... end` block into a `LoweredSnippet`.
pub fn lower_mcp_block(
    ctx: &LowerCtx<'_>,
    block: &ruby_prism::BlockNode<'_>,
    params: Vec<(String, Type)>,
    expected_return: Option<Type>,
) -> Result<LoweredSnippet, CompileError> {
    let snippet_src = String::from_utf8_lossy(block.location().as_slice());
    if needs_mcp_lowerer(&snippet_src, ctx) {
        return compile_mcp_body(ctx, block, params, expected_return);
    }

    let ext = RmcpBodyExt;
    let mut config = BodyConfig::new(ctx.path, ctx.source, &ext)
        .with_params(params)
        .with_helpers(ctx.helpers.clone())
        .with_externs(ctx.externs.clone())
        .with_structs(ctx.structs.clone())
        .with_tagged_enums(ctx.tagged_enums.clone())
        .with_newtypes(ctx.newtypes.clone());
    if let Some(ret) = expected_return {
        config = config.with_expected_return(ret);
    }
    let mut compiler = BodyCompiler::new(config);
    let lowered = compiler.compile_block(block)?;

    let mut effects = Vec::new();
    if snippet_src.contains("http_get(")
        || snippet_src.contains("http_post(")
        || snippet_src.contains("fetch(")
    {
        effects.push(Effect::Net);
    }
    if snippet_src.contains("read_file(") || snippet_src.contains("write_file(") {
        effects.push(Effect::Io);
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

    Ok(LoweredSnippet {
        rust_code: lowered.code,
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
    let mut iter = stmts.body().iter();
    let first = iter.next()?;
    if iter.next().is_some() {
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
