use crate::bindings::BindingSpec;
use crate::connected::{
    ConnectedModule, ConnectedOp, ConnectedParam, ConnectedProtocol, ConnectedServerSpec,
    ConnectedTy,
};
use crate::ir::{
    HeldKeySpec, PartialParamSpec, PartialSpec, StateFieldSpec, StateSpec, ThemeSpec,
    ThemeTokenKind, TypedHandlerSpec, UiIr,
};
use crate::reader::access::scan_state_access;
use crate::reader::views::lower_body_nodes;
use crate::reader::{bad_with_word, err_at, loc_line, loc_slice};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::{
    as_bool, as_string, as_symbol, as_symbol_or_string, block_children, loc_byte_range, DslCall,
    ParsedFile,
};
use r2r_core::types::{is_snake, snake_to_camel, ScalarType, Type};
use std::collections::BTreeMap;

pub const KEY_MODIFIERS: &[&str] = &[
    "ctrl",
    "alt",
    "shift",
    "fn",
    "secondary",
    "cmd",
    "super",
    "win",
];

/// Validate a GPUI keystroke string such as `"secondary-shift-r"` or `"ctrl-cmd-/"`.
pub fn validate_keystroke(
    parsed: &ParsedFile<'_>,
    loc: &ruby_prism::Location<'_>,
    stroke: &str,
) -> Result<(), CompileError> {
    if stroke.is_empty() || stroke.contains(' ') {
        return Err(err_at(
            parsed,
            loc,
            "E-KEY",
            "a keystroke is modifiers and a key, such as \"secondary-shift-r\"",
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    let mut rest = stroke;
    while let Some(idx) = rest.find('-') {
        if idx + 1 >= rest.len() {
            if rest.len() > 1 {
                return Err(err_at(
                    parsed,
                    loc,
                    "E-KEY",
                    "a keystroke cannot end with a dangling '-'",
                ));
            }
            break;
        }
        parts.push(&rest[..idx]);
        rest = &rest[idx + 1..];
    }
    if rest.is_empty() {
        return Err(err_at(
            parsed,
            loc,
            "E-KEY",
            "a keystroke must end with a key name",
        ));
    }
    for m in parts {
        if !KEY_MODIFIERS.contains(&m) {
            return Err(bad_with_word(
                parsed,
                loc,
                "E-KEY",
                format!("unknown key modifier `{m}` in `{stroke}`"),
                Some(m),
                KEY_MODIFIERS.iter().copied(),
            ));
        }
    }
    Ok(())
}

/// Parse `partial :name do |param, opt: default| element end`.
pub fn parse_partial(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<PartialSpec, CompileError> {
    let usage = "`partial :name do |param, ..., option: default| element end`";
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_none() {
        return Err(err_at(parsed, &call.loc, "E-PARTIAL", usage));
    }
    let Some(name) = as_symbol(&call.pos[0]) else {
        return Err(err_at(parsed, &call.pos[0].location(), "E-PARTIAL", usage));
    };
    if !is_snake(&name) {
        return Err(err_at(
            parsed,
            &call.pos[0].location(),
            "E-PARTIAL",
            format!("partial name `{name}` must be snake_case"),
        ));
    }
    let block = call.block.as_ref().expect("checked");
    let mut params = Vec::new();
    if let Some(bp) = block.parameters().and_then(|p| p.as_block_parameters_node()) {
        if let Some(plist) = bp.parameters() {
            let extra = !plist.optionals().is_empty()
                || !plist.posts().is_empty()
                || plist.rest().is_some()
                || plist.keyword_rest().is_some()
                || plist.block().is_some();
            if extra {
                return Err(err_at(
                    parsed,
                    &plist.location(),
                    "E-PARTIAL",
                    "a partial takes plain parameters and keyword options with defaults",
                ));
            }
            for req in plist.requireds().iter() {
                if let Some(r) = req.as_required_parameter_node() {
                    params.push(PartialParamSpec {
                        name: String::from_utf8_lossy(r.name().as_slice()).into_owned(),
                        default_expr: None,
                    });
                }
            }
            for kw in plist.keywords().iter() {
                if let Some(okw) = kw.as_optional_keyword_parameter_node() {
                    let raw = String::from_utf8_lossy(okw.name().as_slice()).into_owned();
                    let kname = raw.trim_end_matches(':').to_string();
                    let def = loc_slice(parsed.source, &okw.value().location()).to_string();
                    params.push(PartialParamSpec {
                        name: kname,
                        default_expr: Some(def),
                    });
                } else if let Some(rkw) = kw.as_required_keyword_parameter_node() {
                    let raw = String::from_utf8_lossy(rkw.name().as_slice()).into_owned();
                    params.push(PartialParamSpec {
                        name: raw.trim_end_matches(':').to_string(),
                        default_expr: None,
                    });
                }
            }
        }
    }
    let (body_src, nodes, reads) = if let Some(body) = block.body() {
        let stmt_count = body
            .as_statements_node()
            .map(|s| s.body().len())
            .unwrap_or(1);
        if stmt_count != 1 {
            return Err(err_at(
                parsed,
                &block.location(),
                "E-PARTIAL",
                "a partial holds exactly one root element (wrap several in a `column` or `row`)",
            ));
        }
        let access = scan_state_access(&body);
        let lowered = lower_body_nodes(parsed, file_idx, &body)?;
        (
            loc_slice(parsed.source, &body.location()).to_string(),
            lowered,
            access.reads.into_iter().collect(),
        )
    } else {
        return Err(err_at(
            parsed,
            &block.location(),
            "E-PARTIAL",
            "a partial holds exactly one root element",
        ));
    };
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    Ok(PartialSpec {
        name,
        params,
        body_src,
        nodes,
        reads,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

/// Parse `typed :action` or `typed do |ch| ... end`.
pub fn parse_typed(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<TypedHandlerSpec, CompileError> {
    if !call.kw.is_empty() {
        return Err(err_at(parsed, &call.loc, "E-TYPED", "`typed :action` takes no keyword options"));
    }
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);
    if let Some(block) = call.block.as_ref() {
        if !call.pos.is_empty() {
            return Err(err_at(parsed, &call.loc, "E-TYPED", "`typed` takes either `:action` or a `do ... end` block"));
        }
        let body_src = block
            .body()
            .map(|b| loc_slice(parsed.source, &b.location()).to_string())
            .unwrap_or_default();
        return Ok(TypedHandlerSpec {
            action: None,
            body_src: Some(body_src),
            line: loc_line(parsed, &call.loc),
            byte_start,
            byte_end,
            file_idx,
        });
    }
    if call.pos.len() != 1 {
        return Err(err_at(parsed, &call.loc, "E-TYPED", "`typed :action` requires one action symbol"));
    }
    let Some(act) = as_symbol_or_string(&call.pos[0]) else {
        return Err(err_at(parsed, &call.pos[0].location(), "E-TYPED", "`typed` target must be a symbol"));
    };
    let (as_start, as_end) = loc_byte_range(parsed.source, &call.pos[0].location());
    Ok(TypedHandlerSpec {
        action: Some(act),
        body_src: None,
        line: loc_line(parsed, &call.loc),
        byte_start: as_start,
        byte_end: as_end,
        file_idx,
    })
}

/// Parse `held "secondary", into: :cmd_down`.
pub fn parse_held(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
) -> Result<HeldKeySpec, CompileError> {
    let usage = "`held \"secondary\", into: :field`";
    if call.pos.len() != 1 {
        return Err(err_at(parsed, &call.loc, "E-HELD", usage));
    }
    let Some(modifier) = as_string(&call.pos[0]) else {
        return Err(err_at(parsed, &call.pos[0].location(), "E-HELD", "modifier must be a string"));
    };
    if !KEY_MODIFIERS.contains(&modifier.as_str()) {
        return Err(bad_with_word(
            parsed,
            &call.pos[0].location(),
            "E-HELD",
            format!("unknown modifier `{modifier}`"),
            Some(&modifier),
            KEY_MODIFIERS.iter().copied(),
        ));
    }
    let Some(into_node) = call.kw_get("into") else {
        return Err(err_at(parsed, &call.loc, "E-HELD", usage));
    };
    let Some(field) = as_symbol_or_string(into_node) else {
        return Err(err_at(parsed, &into_node.location(), "E-HELD", "`into:` must be a state field symbol"));
    };
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &into_node.location());
    Ok(HeldKeySpec {
        modifier,
        field,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    })
}

/// Parse top-level `clipboard` declaration.
pub fn parse_clipboard(
    parsed: &ParsedFile<'_>,
    call: &DslCall<'_>,
    ir: &mut UiIr,
) -> Result<(), CompileError> {
    if !call.pos.is_empty() || !call.kw.is_empty() || call.block.is_some() {
        return Err(err_at(parsed, &call.loc, "E-CLIPBOARD", "`clipboard` takes no arguments or block"));
    }
    if ir.clipboard {
        return Err(err_at(parsed, &call.loc, "E-CLIPBOARD", "`clipboard` may only be declared once"));
    }
    ir.clipboard = true;
    ir.bindings.push(BindingSpec::clipboard_spec(loc_line(parsed, &call.loc)));
    Ok(())
}

/// Parse `connected :language` (LSP server) or `connected :name do op :foo, ... end` (explicit ops).
pub fn parse_connected(
    parsed: &ParsedFile<'_>,
    file_idx: usize,
    call: &DslCall<'_>,
    ir: &mut UiIr,
) -> Result<(), CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() {
        return Err(err_at(
            parsed,
            &call.loc,
            "E-GPUI-CONNECTED",
            "`connected :name` takes one snake_case symbol",
        ));
    }
    let Some(name) = as_symbol(&call.pos[0]) else {
        return Err(err_at(
            parsed,
            &call.pos[0].location(),
            "E-GPUI-CONNECTED",
            "`connected` name must be a symbol",
        ));
    };
    if !is_snake(&name) {
        return Err(err_at(
            parsed,
            &call.pos[0].location(),
            "E-GPUI-CONNECTED",
            format!("connected name `{name}` must be snake_case"),
        ));
    }
    let module_name = snake_to_camel(&name);
    let (byte_start, byte_end) = loc_byte_range(parsed.source, &call.loc);

    if let Some(block) = call.block.as_ref() {
        let children = block_children(block, &parsed.index, &parsed.path, parsed.source)?;
        let client_mod = format!("{name}_client");
        let mut ops = BTreeMap::new();
        for ch in &children {
            if ch.name != "op" {
                return Err(err_at(
                    parsed,
                    &ch.loc,
                    "E-GPUI-CONNECTED",
                    format!("expected `op` inside `connected :{name}`, found `{}`", ch.name),
                ));
            }
            let Some(op_name) = ch.pos.first().and_then(as_symbol_or_string) else {
                return Err(err_at(parsed, &ch.loc, "E-GPUI-CONNECTED", "`op` requires a name symbol"));
            };
            let mut params = Vec::new();
            for (k, _, v) in &ch.kw {
                if k == "returns" || k == "optional" {
                    continue;
                }
                let ty_str = as_symbol_or_string(v).unwrap_or_default();
                let Some(cty) = ConnectedTy::from_dsl(&ty_str) else {
                    return Err(err_at(
                        parsed,
                        &v.location(),
                        "E-GPUI-CONNECTED",
                        format!("unsupported connected parameter type `{ty_str}`"),
                    ));
                };
                params.push(ConnectedParam {
                    name: k.clone(),
                    ty: cty,
                    optional: false,
                });
            }
            ops.insert(
                op_name.clone(),
                ConnectedOp {
                    name: op_name.clone(),
                    operation: op_name,
                    params,
                    client_mod: client_mod.clone(),
                },
            );
        }
        ir.connected.push(ConnectedModule {
            provider: name,
            module_name,
            client_mod,
            protocol: ConnectedProtocol::Mcp,
            command: Vec::new(),
            ops,
        });
        return Ok(());
    }

    ir.servers.push(ConnectedServerSpec {
        name,
        module_name,
        command: Vec::new(),
        problems_list: None,
        hint_list: None,
        paint_list: None,
        choices_list: None,
        line: loc_line(parsed, &call.loc),
        byte_start,
        byte_end,
        file_idx,
    });
    Ok(())
}

/// Register a `theme` block's design tokens as reactive state fields (`is_theme_token: true`).
pub fn sync_theme_to_state(theme: &ThemeSpec, state: &mut StateSpec) {
    for tok in &theme.tokens {
        // Avoid duplicating a token slot if multiple named themes declare the same token name.
        if state.fields.iter().any(|f| f.is_theme_token && f.name == tok.name) {
            continue;
        }
        let (ty, default_expr) = match tok.kind {
            ThemeTokenKind::Color => {
                let def = tok
                    .hex_rgb
                    .map(|rgb| rgb.to_string())
                    .or_else(|| crate::analyzer::parse_hex_color(&tok.value).map(|rgb| rgb.to_string()));
                (Type::Scalar(ScalarType::I64), def)
            }
            ThemeTokenKind::Size => (Type::Scalar(ScalarType::I64), Some(tok.value.clone())),
            ThemeTokenKind::Font | ThemeTokenKind::Token => (
                Type::Scalar(ScalarType::String),
                Some(r2r_core::body::rust_string_literal(&tok.value)),
            ),
        };
        state.fields.push(StateFieldSpec {
            name: tok.name.clone(),
            ty,
            default_expr,
            stored: theme.stored,
            is_theme_token: true,
            bit: 0,
            line: tok.line,
            byte_start: tok.byte_start,
            byte_end: tok.byte_end,
            file_idx: tok.file_idx,
        });
    }
}

/// Validate a boolean keyword option when present.
pub fn parse_opt_bool(
    parsed: &ParsedFile<'_>,
    node: Option<&ruby_prism::Node<'_>>,
    code: &str,
    label: &str,
) -> Result<bool, CompileError> {
    let Some(n) = node else {
        return Ok(false);
    };
    as_bool(n).ok_or_else(|| {
        err_at(parsed, &n.location(), code, format!("`{label}:` must be true or false"))
    })
}
