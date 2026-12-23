use crate::ir::{
    HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec, LocalSpec, LocaleCatalog, PartialSpec,
    TemplateNode, ViewSpec,
};
use crate::locales::{is_valid_locale_code, load_locales_from_dir, validate_locales};
use crate::template::{
    collect_for_list_vars, collect_partial_calls, collect_referenced_var_lines,
    collect_referenced_vars, contains_yield, parse_template,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{
    as_bool, as_string, as_symbol_or_string, loc_byte_range, node_span, DslCall, ParsedFile,
};
use r2r_core::type_def_reader::{
    parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::types::{is_rust_kw, is_semver, is_snake, HelperType, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const TOP_LEVEL_CMDS: &[&str] = &["set", "default_locale", "layout", "partial", "view", "enum", "newtype", "budget"];
const SET_KEYS: &[&str] = &["views", "layout", "locales", "default_locale", "rust", "fips", "pqc"];

fn err_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

fn err_suggest(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>, word: &str, candidates: &[&str]) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, Some(word), candidates.iter().copied())
}

fn line_diag(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg)
}

fn is_crate_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else { return false; };
    first.is_ascii_lowercase() && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn parse_local_type_node(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        if elems.len() != 1 {
            return Err(err_loc(path, source, &node.location(), "E-HTML-LOCALS", "array local type must have exactly one element type, e.g. `[:string]`"));
        }
        return Ok(Type::list(parse_local_type_node(path, source, &elems[0])?));
    }
    let Some(raw) = as_symbol_or_string(node) else {
        return Err(err_loc(path, source, &node.location(), "E-HTML-LOCALS", "expected a local type symbol or single-element array such as `:string`, `:bool`, or `[:string]`"));
    };
    HelperType::from_dsl(&raw)
        .or_else(|| Type::from_dsl(&raw))
        .ok_or_else(|| err_loc(path, source, &node.location(), "E-HTML-LOCALS", format!("unsupported local type `{raw}`")))
}

fn parse_locals_node(path: &str, source: &str, index: &LineIndex, node: &ruby_prism::Node<'_>) -> Result<Vec<LocalSpec>, CompileError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(arr) = node.as_array_node() {
        for elem in arr.elements().iter() {
            let Some(name) = as_symbol_or_string(&elem) else {
                return Err(err_loc(path, source, &elem.location(), "E-HTML-LOCALS", "local name must be a symbol or string"));
            };
            if !is_snake(&name) || is_rust_kw(&name) {
                return Err(err_loc(path, source, &elem.location(), "E-HTML-LOCALS", format!("invalid local name `{name}` (must be snake_case and not a Rust keyword)")));
            }
            if !seen.insert(name.clone()) {
                return Err(err_loc(path, source, &elem.location(), "E-HTML-LOCALS", format!("duplicate local `{name}`")));
            }
            let line = node_span(index, source, &elem.location()).line;
            out.push(LocalSpec { name, ty: Type::string(), explicit_type: false, line });
        }
        return Ok(out);
    }
    if let Some(hash) = node.as_hash_node() {
        for elem in hash.elements().iter() {
            let Some(assoc) = elem.as_assoc_node() else {
                return Err(err_loc(path, source, &elem.location(), "E-HTML-LOCALS", "splats are not supported in `locals:` hash"));
            };
            let key_node = assoc.key();
            let Some(name) = as_symbol_or_string(&key_node) else {
                return Err(err_loc(path, source, &key_node.location(), "E-HTML-LOCALS", "local name must be a symbol or string"));
            };
            if !is_snake(&name) || is_rust_kw(&name) {
                return Err(err_loc(path, source, &key_node.location(), "E-HTML-LOCALS", format!("invalid local name `{name}` (must be snake_case and not a Rust keyword)")));
            }
            if !seen.insert(name.clone()) {
                return Err(err_loc(path, source, &key_node.location(), "E-HTML-LOCALS", format!("duplicate local `{name}`")));
            }
            let ty = parse_local_type_node(path, source, &assoc.value())?;
            let line = node_span(index, source, &key_node.location()).line;
            out.push(LocalSpec { name, ty, explicit_type: true, line });
        }
        return Ok(out);
    }
    Err(err_loc(path, source, &node.location(), "E-HTML-LOCALS", "`locals:` must be an array `[:a, :b]` or hash `{ a: :string, show: :bool }`"))
}

fn parse_set_call(path: &str, source: &str, dsl: &DslCall<'_>, options: &mut HtmlOptions) -> Result<(), CompileError> {
    if dsl.block.is_some() || !dsl.kw.is_empty() || dsl.pos.len() != 2 {
        return Err(err_loc(path, source, &dsl.loc, "E-HTML-SET", "`set` expects `set :key, value`"));
    }
    let Some(key) = as_symbol_or_string(&dsl.pos[0]) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-SET", "`set` key must be a symbol or string"));
    };
    let val = &dsl.pos[1];
    match key.as_str() {
        "views" => {
            let Some(dir) = as_string(val).filter(|s| !s.is_empty()) else {
                return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :views` expects a non-empty directory path string"));
            };
            options.views_dir = Some(dir);
        }
        "locales" => {
            let Some(dir) = as_string(val).filter(|s| !s.is_empty()) else {
                return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :locales` expects a non-empty directory path string"));
            };
            options.locales_dir = Some(dir);
        }
        "default_locale" => {
            let Some(loc) = as_symbol_or_string(val).filter(|s| is_valid_locale_code(s)) else {
                return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :default_locale` expects a locale code symbol or string (e.g. `:en`)"));
            };
            options.default_locale = Some(loc);
        }
        "layout" => {
            if as_bool(val) == Some(false) {
                options.default_layout = None;
            } else if let Some(name) = as_symbol_or_string(val).filter(|n| is_snake(n) && !is_rust_kw(n)) {
                options.default_layout = Some(name);
            } else {
                return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :layout` expects a snake_case layout symbol or `false`"));
            }
        }
        "rust" => match as_symbol_or_string(val).as_deref() {
            Some("none") => options.pure_dsl = true,
            Some("allow") => options.pure_dsl = false,
            _ => return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :rust` expects `:none` or `:allow`")),
        },
        "fips" => match as_symbol_or_string(val).as_deref() {
            Some("strict") => options.fips_strict = true,
            Some("off") => options.fips_strict = false,
            _ => return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :fips` expects `:strict` or `:off`")),
        },
        "pqc" => match as_symbol_or_string(val).as_deref() {
            Some("strict") => options.pqc_strict = true,
            Some("off") => options.pqc_strict = false,
            _ => return Err(err_loc(path, source, &val.location(), "E-HTML-SET", "`set :pqc` expects `:strict` or `:off`")),
        },
        _ => return Err(err_suggest(path, source, &dsl.pos[0].location(), "E-HTML-SET", format!("unknown `set` key `{key}`"), &key, SET_KEYS)),
    }
    Ok(())
}

fn check_locals(path: &str, kind: &str, name: &str, decl_line: usize, required: &BTreeMap<String, usize>, declared: &[LocalSpec]) -> Result<(), CompileError> {
    let declared_set: BTreeSet<&str> = declared.iter().map(|l| l.name.as_str()).collect();
    let mut diags = Vec::new();
    for (var, &tpl_line) in required {
        if !declared_set.contains(var.as_str()) {
            diags.push(line_diag(path, decl_line, "E-HTML-MISSING-LOCAL", format!("{kind} `{name}` references undeclared local `{var}` (template line {tpl_line})")));
        }
    }
    for loc in declared {
        if !required.contains_key(&loc.name) {
            diags.push(line_diag(path, loc.line, "E-HTML-UNUSED-LOCAL", format!("{kind} `{name}` declares unused local `{}`", loc.name)));
        }
    }
    if diags.is_empty() { Ok(()) } else { Err(CompileError::from_diagnostics(diags)) }
}

fn check_partial_calls(path: &str, owner_kind: &str, owner_name: &str, owner_line: usize, nodes: &[TemplateNode], partial_locals: &BTreeMap<String, BTreeSet<String>>) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    for (pname, args, tpl_line) in collect_partial_calls(nodes) {
        let Some(expected) = partial_locals.get(&pname) else {
            diags.push(line_diag(path, owner_line, "E-HTML-UNKNOWN-PARTIAL", format!("{owner_kind} `{owner_name}` renders unknown partial `{pname}` (template line {tpl_line})")));
            continue;
        };
        let provided: BTreeSet<&str> = args.iter().map(|(k, _)| k.as_str()).collect();
        for req in expected {
            if !provided.contains(req.as_str()) {
                diags.push(line_diag(path, owner_line, "E-HTML-PARTIAL-ARG", format!("{owner_kind} `{owner_name}` call to partial `{pname}` is missing argument `{req}` (template line {tpl_line})")));
            }
        }
        for (k, _) in &args {
            if !expected.contains(k.as_str()) {
                diags.push(line_diag(path, owner_line, "E-HTML-PARTIAL-ARG", format!("{owner_kind} `{owner_name}` passes unknown argument `{k}` to partial `{pname}` (template line {tpl_line})")));
            }
        }
    }
    if diags.is_empty() { Ok(()) } else { Err(CompileError::from_diagnostics(diags)) }
}

fn check_partial_cycles(path: &str, partials: &[PartialSpec]) -> Result<(), CompileError> {
    let graph: BTreeMap<&str, (usize, Vec<String>)> = partials
        .iter()
        .map(|p| (p.name.as_str(), (p.line, collect_partial_calls(&p.nodes).into_iter().map(|(n, _, _)| n).collect())))
        .collect();
    fn dfs<'a>(node: &'a str, graph: &'a BTreeMap<&'a str, (usize, Vec<String>)>, visiting: &mut BTreeSet<&'a str>, visited: &mut BTreeSet<&'a str>, path: &str) -> Result<(), CompileError> {
        if visited.contains(node) { return Ok(()); }
        let Some((line, callees)) = graph.get(node) else { return Ok(()); };
        if !visiting.insert(node) {
            return Err(CompileError::from_diagnostic(line_diag(path, *line, "E-HTML-PARTIAL-CYCLE", format!("cyclic partial render involving `{node}`"))));
        }
        for callee in callees { dfs(callee.as_str(), graph, visiting, visited, path)?; }
        visiting.remove(node);
        visited.insert(node);
        Ok(())
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for p in partials { dfs(&p.name, &graph, &mut visiting, &mut visited, path)?; }
    Ok(())
}

fn validate_ir(ir: &mut HtmlIr, path: &str) -> Result<(), CompileError> {
    let partial_locals: BTreeMap<String, BTreeSet<String>> = ir
        .partials
        .iter()
        .map(|p| (p.name.clone(), p.locals.iter().map(|l| l.name.clone()).collect()))
        .collect();

    if let Some(def) = &ir.options.default_layout {
        if ir.find_layout(def).is_none() {
            return Err(CompileError::from_diagnostic(line_diag(path, 1, "E-HTML-UNKNOWN-LAYOUT", format!("default layout `{def}` is not declared"))));
        }
    }

    for layout in &ir.layouts {
        check_partial_calls(path, "layout", &layout.name, layout.line, &layout.nodes, &partial_locals)?;
    }
    for partial in &mut ir.partials {
        check_partial_calls(path, "partial", &partial.name, partial.line, &partial.nodes, &partial_locals)?;
        let for_vars = collect_for_list_vars(&partial.nodes);
        for loc in &mut partial.locals {
            if !loc.explicit_type && for_vars.contains(&loc.name) { loc.ty = Type::list(Type::string()); }
        }
        let req = collect_referenced_var_lines(&partial.nodes);
        check_locals(path, "partial", &partial.name, partial.line, &req, &partial.locals)?;
    }
    check_partial_cycles(path, &ir.partials)?;

    let layout_info: BTreeMap<String, (BTreeMap<String, usize>, BTreeSet<String>)> = ir
        .layouts
        .iter()
        .map(|l| (l.name.clone(), (collect_referenced_var_lines(&l.nodes), collect_for_list_vars(&l.nodes))))
        .collect();
    let default_layout = ir.options.default_layout.clone();

    for view in &mut ir.views {
        check_partial_calls(path, "view", &view.name, view.line, &view.nodes, &partial_locals)?;
        let active_layout = match &view.layout {
            LayoutChoice::None => None,
            LayoutChoice::Named(n) => Some(n.as_str()),
            LayoutChoice::Inherit => default_layout.as_deref(),
        };
        let mut req = collect_referenced_var_lines(&view.nodes);
        let mut for_vars = collect_for_list_vars(&view.nodes);
        if let Some(lname) = active_layout {
            let Some((l_req, l_for)) = layout_info.get(lname) else {
                return Err(CompileError::from_diagnostic(line_diag(path, view.line, "E-HTML-UNKNOWN-LAYOUT", format!("view `{}` references unknown layout `{lname}`", view.name))));
            };
            for (k, &v) in l_req { req.entry(k.clone()).or_insert(v); }
            for_vars.extend(l_for.iter().cloned());
        }
        for loc in &mut view.locals {
            if !loc.explicit_type && for_vars.contains(&loc.name) { loc.ty = Type::list(Type::string()); }
        }
        check_locals(path, "view", &view.name, view.line, &req, &view.locals)?;
    }
    crate::secret_check::check_secrets(path, ir)?;
    validate_locales(path, ir)?;
    Ok(())
}

/// Parses and semantically validates an `r2r-html` `views` DSL file into [`HtmlIr`].
pub fn read_html(path: &str, source: &str) -> Result<HtmlIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let Some(program) = parsed.result().node().as_program_node() else {
        return Err(CompileError::from_diagnostic(line_diag(path, 1, "E-HTML-ROOT", "empty `views` source")));
    };
    let top_nodes: Vec<ruby_prism::Node<'_>> = program.statements().body().iter().collect();
    if top_nodes.len() != 1 {
        return Err(CompileError::from_diagnostic(line_diag(path, 1, "E-HTML-ROOT", "expected a single top-level `views` declaration")));
    }
    let Some(root_call_node) = top_nodes[0].as_call_node() else {
        return Err(err_loc(path, source, &top_nodes[0].location(), "E-HTML-ROOT", "expected a top-level `views` declaration"));
    };
    let root = DslCall::from_call(&root_call_node, &parsed.index, path, source)?;
    if root.name != "views" || root.pos.len() != 1 {
        return Err(err_loc(path, source, &root.loc, "E-HTML-ROOT", "expected `views \"name\", version: \"0.1.0\" do ... end`"));
    }
    let Some(unit_name) = as_symbol_or_string(&root.pos[0]).filter(|n| is_crate_name(n)) else {
        return Err(err_loc(path, source, &root.pos[0].location(), "E-HTML-ROOT", "views unit name must be lowercase alphanumeric with `_` or `-`"));
    };
    let mut version = "0.1.0".to_string();
    for (k, kloc, v) in &root.kw {
        if k != "version" {
            return Err(err_suggest(path, source, kloc, "E-HTML-ROOT", format!("unknown `views` keyword `{k}:`"), k, &["version"]));
        }
        let Some(ver) = as_string(v).filter(|s| is_semver(s)) else {
            return Err(err_loc(path, source, &v.location(), "E-HTML-ROOT", "`version:` must be a valid semver string such as \"0.1.0\""));
        };
        version = ver;
    }
    let Some(block) = root.block.as_ref() else {
        return Err(err_loc(path, source, &root.loc, "E-HTML-ROOT", "`views` requires a `do ... end` block"));
    };

    let mut ir = HtmlIr {
        name: unit_name,
        version,
        source: path.to_string(),
        options: HtmlOptions::default(),
        layouts: Vec::new(),
        partials: Vec::new(),
        views: Vec::new(),
        tagged_enums: Vec::new(),
        newtypes: Vec::new(),
        resource_budget: None,
        locales: LocaleCatalog::default(),
    };
    let mut seen_layouts = BTreeSet::new();
    let mut seen_partials = BTreeSet::new();
    let mut seen_views = BTreeSet::new();
    let mut seen_types = BTreeSet::new();

    if let Some(body) = block.body() {
        let Some(stmts) = body.as_statements_node() else {
            return Err(err_loc(path, source, &body.location(), "E-SYNTAX", "expected DSL statements inside `views` block"));
        };
        for stmt in stmts.body().iter() {
            let Some(call) = stmt.as_call_node() else {
                return Err(err_loc(path, source, &stmt.location(), "E-SYNTAX", "expected a DSL call statement"));
            };
            let cname = String::from_utf8_lossy(call.name().as_slice()).into_owned();
            match cname.as_str() {
                "enum" => {
                    let te = parse_tagged_enum_call(path, source, &call)?;
                    if !seen_types.insert(te.name.clone()) {
                        return Err(err_loc(path, source, &call.location(), "E-HTML-DUP", format!("duplicate type `{}`", te.name)));
                    }
                    ir.tagged_enums.push(te);
                }
                "newtype" => {
                    let nt = parse_newtype_call(path, source, &call)?;
                    if !seen_types.insert(nt.name.clone()) {
                        return Err(err_loc(path, source, &call.location(), "E-HTML-DUP", format!("duplicate type `{}`", nt.name)));
                    }
                    ir.newtypes.push(nt);
                }
                "budget" | "resource_budget" => {
                    if ir.resource_budget.is_some() {
                        return Err(err_loc(path, source, &call.location(), "E-BUDGET", "duplicate `budget` declaration"));
                    }
                    ir.resource_budget = Some(parse_resource_budget_call(path, source, &call)?);
                }
                _ => {
                    let dsl = DslCall::from_call(&call, &parsed.index, path, source)?;
                    let line = parsed.span(&dsl.loc).line;
                    match dsl.name.as_str() {
                        "set" => parse_set_call(path, source, &dsl, &mut ir.options)?,
                        "default_locale" => {
                            if dsl.block.is_some() || !dsl.kw.is_empty() || dsl.pos.len() != 1 {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-SET", "`default_locale` expects a single locale code symbol or string"));
                            }
                            let Some(loc) = as_symbol_or_string(&dsl.pos[0]).filter(|s| is_valid_locale_code(s)) else {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-SET", "`default_locale` expects a valid locale code such as `:en` or `\"pt-BR\"`"));
                            };
                            ir.options.default_locale = Some(loc);
                        }
                        "layout" => {
                            if dsl.block.is_some() || dsl.pos.len() != 1 {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-LAYOUT", "`layout` expects `layout :name, template: ...`"));
                            }
                            let Some(name) = as_symbol_or_string(&dsl.pos[0]).filter(|n| is_snake(n) && !is_rust_kw(n)) else {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-LAYOUT", "layout name must be a snake_case symbol"));
                            };
                            if !seen_layouts.insert(name.clone()) {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-DUP", format!("duplicate layout `{name}`")));
                            }
                            let mut tpl = None;
                            for (k, kloc, v) in &dsl.kw {
                                if k != "template" {
                                    return Err(err_suggest(path, source, kloc, "E-HTML-LAYOUT", format!("unknown `layout` option `{k}:`"), k, &["template"]));
                                }
                                tpl = Some(as_string(v).ok_or_else(|| err_loc(path, source, &v.location(), "E-HTML-LAYOUT", "`template:` must be a string or heredoc"))?);
                            }
                            let template = tpl.ok_or_else(|| err_loc(path, source, &dsl.loc, "E-HTML-LAYOUT", format!("layout `{name}` requires `template:`")))?;
                            let nodes = parse_template(path, &name, &template)?;
                            if contains_yield(&nodes).is_none() {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-MISSING-YIELD", format!("layout `{name}` must contain `{{{{ yield }}}}`")));
                            }
                            let referenced_vars = collect_referenced_vars(&nodes);
                            ir.layouts.push(LayoutSpec { name, template, nodes, referenced_vars, line });
                        }
                        "partial" => {
                            if dsl.block.is_some() || dsl.pos.len() != 1 {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-PARTIAL", "`partial` expects `partial :name, locals: [...], template: ...`"));
                            }
                            let Some(name) = as_symbol_or_string(&dsl.pos[0]).filter(|n| is_snake(n) && !is_rust_kw(n)) else {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-PARTIAL", "partial name must be a snake_case symbol"));
                            };
                            if !seen_partials.insert(name.clone()) {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-DUP", format!("duplicate partial `{name}`")));
                            }
                            let mut tpl = None;
                            let mut locals = Vec::new();
                            for (k, kloc, v) in &dsl.kw {
                                match k.as_str() {
                                    "template" => tpl = Some(as_string(v).ok_or_else(|| err_loc(path, source, &v.location(), "E-HTML-PARTIAL", "`template:` must be a string or heredoc"))?),
                                    "locals" => locals = parse_locals_node(path, source, &parsed.index, v)?,
                                    _ => return Err(err_suggest(path, source, kloc, "E-HTML-PARTIAL", format!("unknown `partial` option `{k}:`"), k, &["locals", "template"])),
                                }
                            }
                            let template = tpl.ok_or_else(|| err_loc(path, source, &dsl.loc, "E-HTML-PARTIAL", format!("partial `{name}` requires `template:`")))?;
                            let nodes = parse_template(path, &name, &template)?;
                            if contains_yield(&nodes).is_some() {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-YIELD-FORBIDDEN", format!("partial `{name}` cannot use `{{{{ yield }}}}` (layouts only)")));
                            }
                            ir.partials.push(PartialSpec { name, locals, template, nodes, line });
                        }
                        "view" => {
                            if dsl.block.is_some() || dsl.pos.len() != 1 {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-VIEW", "`view` expects `view :name, locals: [...], template: ...`"));
                            }
                            let Some(name) = as_symbol_or_string(&dsl.pos[0]).filter(|n| is_snake(n) && !is_rust_kw(n)) else {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-VIEW", "view name must be a snake_case symbol"));
                            };
                            if !seen_views.insert(name.clone()) {
                                return Err(err_loc(path, source, &dsl.pos[0].location(), "E-HTML-DUP", format!("duplicate view `{name}`")));
                            }
                            let mut tpl = None;
                            let mut locals = Vec::new();
                            let mut layout = LayoutChoice::Inherit;
                            for (k, kloc, v) in &dsl.kw {
                                match k.as_str() {
                                    "template" => tpl = Some(as_string(v).ok_or_else(|| err_loc(path, source, &v.location(), "E-HTML-VIEW", "`template:` must be a string or heredoc"))?),
                                    "locals" => locals = parse_locals_node(path, source, &parsed.index, v)?,
                                    "layout" => {
                                        if as_bool(v) == Some(false) {
                                            layout = LayoutChoice::None;
                                        } else if let Some(lname) = as_symbol_or_string(v).filter(|n| is_snake(n) && !is_rust_kw(n)) {
                                            layout = LayoutChoice::Named(lname);
                                        } else {
                                            return Err(err_loc(path, source, &v.location(), "E-HTML-VIEW", "`layout:` expects a layout symbol or `false`"));
                                        }
                                    }
                                    _ => return Err(err_suggest(path, source, kloc, "E-HTML-VIEW", format!("unknown `view` option `{k}:`"), k, &["layout", "locals", "template"])),
                                }
                            }
                            let template = tpl.ok_or_else(|| err_loc(path, source, &dsl.loc, "E-HTML-VIEW", format!("view `{name}` requires `template:`")))?;
                            let nodes = parse_template(path, &name, &template)?;
                            if contains_yield(&nodes).is_some() {
                                return Err(err_loc(path, source, &dsl.loc, "E-HTML-YIELD-FORBIDDEN", format!("view `{name}` cannot use `{{{{ yield }}}}` (layouts only)")));
                            }
                            ir.views.push(ViewSpec { name, layout, locals, template, nodes, line });
                        }
                        other => {
                            return Err(err_suggest(path, source, &dsl.loc, "E-HTML-SYNTAX", format!("unknown directive `{other}` inside `views`"), other, TOP_LEVEL_CMDS));
                        }
                    }
                }
            }
        }
    }

    if let Some(locales_dir) = ir.options.locales_dir.clone() {
        let base_dir = Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ir.locales = load_locales_from_dir(base_dir, &locales_dir, ir.options.default_locale.as_deref())?;
    }
    validate_ir(&mut ir, path)?;
    Ok(ir)
}
