pub mod access;
pub mod app_decls;
pub mod decl;
pub mod ext;
pub mod views;

use crate::fragments::{fragment_stmt_calls, ParsedSources};
use crate::ir::{SetOptions, StateSpec, UiIr};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{
    as_i64, as_string, as_symbol_or_string, loc_byte_range, DslCall, ParsedFile,
};
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::types::{is_camel, Type};

pub const TOP_DECLS: &[&str] = &[
    "set",
    "record",
    "state",
    "init",
    "action",
    "key",
    "keybind",
    "theme",
    "tokens",
    "palette",
    "component",
    "view",
    "window",
    "helper",
    "enum",
    "newtype",
    "budget",
    "resource_budget",
    "rust_fn",
    "rust_item",
    "rust_crate",
    "binding",
    "use_bindings",
    "law",
    "bench",
    "require_relative",
    "typed",
    "held",
    "partial",
    "connected",
    "clipboard",
];

/// Read a single parsed `.rbst` file containing a top-level `ui "..." do ... end` block into `UiIr`.
pub fn read_parsed(parsed: &ParsedFile<'_>) -> Result<UiIr, CompileError> {
    read_root_with_sources(parsed, None)
}

/// Read a root `.rbst` file and all recursively included `fragment dsl: :ui` files into `UiIr`.
pub fn read_sources(sources: &ParsedSources<'_>) -> Result<UiIr, CompileError> {
    let mut ir = read_root_with_sources(&sources.files[0], Some(sources))?;
    ir.source_files = sources.files.iter().map(|f| f.path.clone()).collect();
    Ok(ir)
}

fn read_root_with_sources(
    parsed: &ParsedFile<'_>,
    sources: Option<&ParsedSources<'_>>,
) -> Result<UiIr, CompileError> {
    let top = parsed.top_level_calls()?;
    if top.is_empty() {
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            &parsed.path,
            parsed.index.whole_line_span(parsed.source, 1),
            "E-ROOT",
            "expected a top-level `ui \"name\" do ... end` block",
        )));
    }
    if top.len() > 1 {
        let extra = &top[1];
        return Err(err_at(
            parsed,
            &extra.loc,
            "E-ROOT",
            "expected exactly one top-level `ui` block per file",
        ));
    }

    let root = &top[0];
    if root.name != "ui" {
        return Err(bad_with_word(
            parsed,
            &root.loc,
            "E-ROOT",
            format!("expected root keyword `ui`, found `{}`", root.name),
            Some(&root.name),
            ["ui"],
        ));
    }

    let Some(name_node) = root.pos.first() else {
        return Err(err_at(
            parsed,
            &root.loc,
            "E-ROOT",
            "`ui` requires a string name (e.g. `ui \"app\" do ... end`)",
        ));
    };
    let Some(name) = as_symbol_or_string(name_node) else {
        return Err(err_at(
            parsed,
            &name_node.location(),
            "E-ROOT",
            "`ui` name must be a string or symbol",
        ));
    };

    let mut version = "0.1.0".to_string();
    let mut title = name.clone();
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut default_theme: Option<String> = None;

    for (k, kloc, v) in &root.kw {
        match k.as_str() {
            "version" => {
                version = as_string(v).ok_or_else(|| {
                    err_at(parsed, &v.location(), "E-ROOT", "`version:` must be a string")
                })?;
            }
            "title" => {
                title = as_string(v).ok_or_else(|| {
                    err_at(parsed, &v.location(), "E-ROOT", "`title:` must be a string")
                })?;
            }
            "width" => width = Some(parse_positive_u32(parsed, v, "width")?),
            "height" => height = Some(parse_positive_u32(parsed, v, "height")?),
            "theme" => {
                default_theme = Some(as_symbol_or_string(v).ok_or_else(|| {
                    err_at(parsed, &v.location(), "E-ROOT", "`theme:` must be a symbol or string")
                })?);
            }
            other => {
                return Err(bad_with_word(
                    parsed,
                    kloc,
                    "E-ROOT",
                    format!("unknown `ui` option `{other}`"),
                    Some(other),
                    ["version", "title", "width", "height", "theme"],
                ));
            }
        }
    }

    let Some(block) = root.block.as_ref() else {
        return Err(err_at(parsed, &root.loc, "E-ROOT", "`ui` requires a `do ... end` block"));
    };

    let mut ir = UiIr {
        name,
        version,
        title,
        source: parsed.path.clone(),
        width,
        height,
        default_theme,
        window: None,
        records: Vec::new(),
        state: StateSpec::default(),
        init: None,
        actions: Vec::new(),
        keys: Vec::new(),
        themes: Vec::new(),
        components: Vec::new(),
        views: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        rust_items: Vec::new(),
        clipboard: false,
        partials: Vec::new(),
        typed: None,
        held: Vec::new(),
        connected: Vec::new(),
        servers: Vec::new(),
        source_files: vec![parsed.path.clone()],
        crates: Vec::new(),
        bindings: Vec::new(),
        laws: Vec::new(),
        benches: Vec::new(),
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
        options: SetOptions::default(),
        requires: Vec::new(),
        warnings: Vec::new(),
    };

    if let Some(body) = block.body() {
        let Some(stmts) = body.as_statements_node() else {
            return Err(err_at(
                parsed,
                &body.location(),
                "E-SYNTAX",
                "expected a list of DSL calls inside `ui` block",
            ));
        };
        for stmt in stmts.body().iter() {
            let Some(raw_call) = stmt.as_call_node() else {
                return Err(err_at(
                    parsed,
                    &stmt.location(),
                    "E-SYNTAX",
                    "expected a DSL call statement inside `ui`",
                ));
            };
            let child = DslCall::from_call(&raw_call, &parsed.index, &parsed.path, parsed.source)?;
            dispatch_top_decl(parsed, 0, &parsed.path, sources, &raw_call, &child, &mut ir)?;
        }
    }

    Ok(ir)
}

fn splice_fragment(
    sources: &ParsedSources<'_>,
    frag_idx: usize,
    root_path: &str,
    ir: &mut UiIr,
) -> Result<(), CompileError> {
    let pf = &sources.files[frag_idx];
    let raw_calls = fragment_stmt_calls(pf)?;
    for raw_call in raw_calls {
        let child = DslCall::from_call(&raw_call, &pf.index, &pf.path, pf.source)?;
        dispatch_top_decl(pf, frag_idx, root_path, Some(sources), &raw_call, &child, ir)?;
    }
    Ok(())
}

fn dispatch_top_decl(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    root_path: &str,
    sources: Option<&ParsedSources<'_>>,
    raw_call: &ruby_prism::CallNode<'_>,
    child: &DslCall<'_>,
    ir: &mut UiIr,
) -> Result<(), CompileError> {
    match child.name.as_str() {
        "set" => decl::parse_set(parsed, child, &mut ir.options)?,
        "record" => ir.records.push(decl::parse_record(parsed, file_idx, child)?),
        "state" => decl::parse_state(parsed, file_idx, child, &mut ir.state)?,
        "init" => {
            let parsed_init = decl::parse_init(parsed, child)?;
            if let Some(existing) = &mut ir.init {
                if !existing.body_src.is_empty() && !parsed_init.body_src.is_empty() {
                    existing.body_src.push('\n');
                }
                existing.body_src.push_str(&parsed_init.body_src);
                for r in parsed_init.reads {
                    if !existing.reads.contains(&r) { existing.reads.push(r); }
                }
                for w in parsed_init.writes {
                    if !existing.writes.contains(&w) { existing.writes.push(w); }
                }
            } else {
                ir.init = Some(parsed_init);
            }
        }
        "action" => ir.actions.push(decl::parse_action(parsed, file_idx, child)?),
        "key" | "keybind" => ir.keys.push(decl::parse_key(parsed, file_idx, child)?),
        "theme" | "tokens" | "palette" => {
            let th = ext::parse_theme(parsed, file_idx, child)?;
            app_decls::sync_theme_to_state(&th, &mut ir.state);
            ir.themes.push(th);
        }
        "component" => ir.components.push(views::parse_component(parsed, file_idx, child)?),
        "view" => ir.views.push(views::parse_view(parsed, file_idx, child)?),
        "window" => ir.window = Some(ext::parse_window(parsed, child)?),
        "helper" => ir.helpers.push(ext::parse_helper(parsed, file_idx, child)?),
        "enum" => ir.tagged_enums.push(parse_tagged_enum_call(&parsed.path, parsed.source, raw_call)?),
        "newtype" => ir.newtypes.push(parse_newtype_call(&parsed.path, parsed.source, raw_call)?),
        "budget" | "resource_budget" => {
            ir.resource_budget = Some(parse_resource_budget_call(&parsed.path, parsed.source, raw_call)?);
        }
        "rust_fn" => ir.externs.push(ext::parse_rust_fn(parsed, file_idx, child)?),
        "rust_item" => ir.rust_items.push(ext::parse_rust_item(parsed, child)?),
        "rust_crate" => ir.crates.push(ext::parse_rust_crate(parsed, file_idx, child)?),
        "binding" | "use_bindings" => {
            let spec = ext::parse_binding(parsed, root_path, &ir.bindings, child)?;
            ir.bindings.push(spec);
        }
        "law" => ir.laws.push(ext::parse_law(parsed, file_idx, child)?),
        "bench" => ir.benches.push(ext::parse_bench(parsed, child)?),
        "clipboard" => app_decls::parse_clipboard(parsed, child, ir)?,
        "partial" => ir.partials.push(app_decls::parse_partial(parsed, file_idx, child)?),
        "typed" => {
            if ir.typed.is_some() {
                return Err(err_at(parsed, &child.loc, "E-TYPED", "only one `typed` handler is allowed"));
            }
            ir.typed = Some(app_decls::parse_typed(parsed, file_idx, child)?);
        }
        "held" => ir.held.push(app_decls::parse_held(parsed, file_idx, child)?),
        "connected" => app_decls::parse_connected(parsed, file_idx, child, ir)?,
        "require_relative" => {
            if let Some(p) = child.pos.first().and_then(as_string) {
                ir.requires.push(p);
            }
            if let Some(srcs) = sources {
                let (start, _) = loc_byte_range(parsed.source, &child.loc);
                if let Some(frag_indices) = srcs.frag_map.get(&(file_idx, start)) {
                    for &fi in frag_indices {
                        splice_fragment(srcs, fi, root_path, ir)?;
                    }
                }
            }
        }
        other => {
            return Err(bad_with_word(
                parsed,
                &child.loc,
                "E-UNKNOWN-DECL",
                format!("unknown declaration `{other}` inside `ui`"),
                Some(other),
                TOP_DECLS.iter().copied(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn err_at(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    message: impl Into<String>,
) -> CompileError {
    let span = parsed.token_span(loc);
    CompileError::from_diagnostic(Diagnostic::at(&parsed.path, span, code, message))
}

pub(crate) fn bad_with_word<I, S>(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    code: &str,
    message: impl Into<String>,
    word: Option<&str>,
    candidates: I,
) -> CompileError
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let (start, end) = loc_byte_range(parsed.source, loc);
    Diagnostic::bad(
        &parsed.path,
        parsed.source,
        start,
        end,
        code,
        message,
        word,
        candidates,
    )
}

pub(crate) fn loc_line(parsed: &ParsedFile<'_>, loc: &ruby_prism::Location<'_>) -> usize {
    let (start, _) = loc_byte_range(parsed.source, loc);
    parsed.index.line_col(parsed.source, start).0
}

pub(crate) fn loc_slice<'a>(source: &'a str, loc: &ruby_prism::Location<'_>) -> &'a str {
    let (start, end) = loc_byte_range(source, loc);
    source.get(start..end).unwrap_or("").trim()
}

pub(crate) fn parse_positive_u32(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    field: &str,
) -> Result<u32, CompileError> {
    let Some(val) = as_i64(node) else {
        return Err(err_at(
            parsed,
            &node.location(),
            "E-VALUE",
            format!("`{field}` must be a positive integer"),
        ));
    };
    u32::try_from(val).ok().filter(|&v| v > 0).ok_or_else(|| {
        err_at(
            parsed,
            &node.location(),
            "E-VALUE",
            format!("`{field}` must be a positive integer"),
        )
    })
}

pub(crate) fn parse_dsl_type(
    parsed: &ParsedFile<'_>,
    node: &ruby_prism::Node<'_>,
    code: &str,
) -> Result<Type, CompileError> {
    let Some(raw) = as_symbol_or_string(node) else {
        return Err(err_at(
            parsed,
            &node.location(),
            code,
            "expected a type symbol or string (e.g. `:i64`, `:string`, `:bool`)",
        ));
    };
    if let Some(ty) = Type::from_dsl(&raw) {
        return Ok(ty);
    }
    if is_camel(&raw) {
        return Ok(Type::Struct(raw));
    }
    Err(bad_with_word(
        parsed,
        &node.location(),
        code,
        format!("unknown DSL type `:{raw}`"),
        Some(&raw),
        ["i32", "i64", "f64", "bool", "string", "string_list", "i64_list", "f64_list"],
    ))
}

pub(crate) fn parse_block_param_names(block: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(pnode) = block.parameters() else {
        return out;
    };
    let Some(bp) = pnode.as_block_parameters_node() else {
        return out;
    };
    let Some(plist) = bp.parameters() else {
        return out;
    };
    for req in plist.requireds().iter() {
        if let Some(r) = req.as_required_parameter_node() {
            out.push(String::from_utf8_lossy(r.name().as_slice()).into_owned());
        }
    }
    out
}
