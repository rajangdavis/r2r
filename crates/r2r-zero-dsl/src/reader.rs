use crate::body::{extract_block_param_names, lower_block_ex, parse_i128_node, ZeroBodyCtx};
use crate::ir::{ZeroBitflag, ZeroBitflags, ZeroCoreIr};
use crate::reader_decls::{
    check_effect_call, check_no_impure_effects, err, parse_const, parse_enum, parse_fn, parse_law,
    parse_state, parse_step, validate_effect_node, RUST_ESCAPE_CALLS,
};
use r2r_core::prism_util::{
    as_string, as_string_array, as_symbol_or_string, block_children, DslCall, ParsedFile,
};
use r2r_core::{CompileError, Diagnostic};

/// Parse a Zero-Core (`.rbst`) source string into a [`ZeroCoreIr`].
pub fn read(path: &str, source: &str) -> Result<ZeroCoreIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.len() != 1 || top[0].name != "core" {
        let span = top
            .first()
            .map(|c| parsed.token_span(&c.loc))
            .unwrap_or(r2r_core::Span { line: 1, col: 1, end_line: 1, end_col: 1 });
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            span,
            "E-SYNTAX",
            "expected a single top-level `core \"name\" do ... end` declaration",
        )));
    }

    let root = &top[0];
    check_no_impure_effects(&parsed, root)?;

    let name = root
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(&parsed, &root.loc, "E-SYNTAX", "`core` requires a unit name string"))?;
    let version = match root.kw_get("version") {
        Some(v) => {
            let ver = as_string(v).ok_or_else(|| {
                err(&parsed, &v.location(), "E-SYNTAX", "`version:` must be a string")
            })?;
            if !crate::ir::is_valid_semver_str(&ver) {
                return Err(err(
                    &parsed,
                    &v.location(),
                    "E-SYNTAX",
                    format!("invalid `version:` string `{ver}`; expected semver characters [0-9A-Za-z.+-]"),
                ));
            }
            ver
        }
        None => "0.1.0".to_string(),
    };
    let root_block = root
        .block
        .as_ref()
        .ok_or_else(|| err(&parsed, &root.loc, "E-SYNTAX", "`core` requires a `do ... end` block"))?;

    let mut ir = ZeroCoreIr {
        name,
        version,
        source: path.to_string(),
        profile: "no_std_core".to_string(),
        fips_strict: false,
        pqc_strict: false,
        allow_float: false,
        uses_math: false,
        uses_crypto: false,
        uses_secret: false,
        consts: Vec::new(),
        enums: Vec::new(),
        bitflags: Vec::new(),
        states: Vec::new(),
        steps: Vec::new(),
        fns: Vec::new(),
        laws: Vec::new(),
        frames: Vec::new(),
        span: parsed.span(&root.loc),
    };

    let mut inv_blocks: Vec<(usize, usize, ruby_prism::BlockNode<'_>)> = Vec::new();
    let mut step_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)> = Vec::new();
    let mut fn_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)> = Vec::new();
    let mut law_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)> = Vec::new();

    let children = block_children(root_block, &parsed.index, &parsed.path, parsed.source)?;
    for call in &children {
        if RUST_ESCAPE_CALLS.contains(&call.name.as_str()) {
            return Err(err(
                &parsed,
                &call.loc,
                "E-ZERO-NO-RUST",
                format!("`{}` is forbidden in Zero-Core; core units are always pure-DSL, zero-dep, and `#![forbid(unsafe_code)]`", call.name),
            ));
        }
    }
    for call in &children {
        if call.name == "set" {
            check_no_impure_effects(&parsed, call)?;
            parse_set(&parsed, call, &mut ir)?;
        }
    }

    let allow_float = ir.allow_float;
    for call in children {
        if call.name == "set" {
            continue;
        }
        if matches!(call.name.as_str(), "effect" | "effects") {
            check_effect_call(&parsed, &call)?;
            continue;
        }
        check_no_impure_effects(&parsed, &call)?;

        match call.name.as_str() {
            "const" => ir.consts.push(parse_const(&parsed, &call, allow_float)?),
            "enum" => ir.enums.push(parse_enum(&parsed, &call)?),
            "bitflags" => ir.bitflags.push(parse_bitflags(&parsed, &call)?),
            "frame" => ir.frames.push(crate::reader_frame::parse_frame(&parsed, &call, allow_float)?),
            "state" => {
                let st_idx = ir.states.len();
                let (st, blocks) = parse_state(&parsed, &call, allow_float)?;
                ir.states.push(st);
                for (inv_idx, blk) in blocks {
                    inv_blocks.push((st_idx, inv_idx, blk));
                }
            }
            "step" => {
                let idx = ir.steps.len();
                let (step, blk) = parse_step(&parsed, &call, allow_float)?;
                ir.steps.push(step);
                if let Some(b) = blk {
                    step_blocks.push((idx, b));
                }
            }
            "fn" => {
                let idx = ir.fns.len();
                let (func, blk) = parse_fn(&parsed, &call, allow_float)?;
                ir.fns.push(func);
                if let Some(b) = blk {
                    fn_blocks.push((idx, b));
                }
            }
            "law" => {
                let idx = ir.laws.len();
                let (law, blk) = parse_law(&parsed, &call, allow_float)?;
                ir.laws.push(law);
                if let Some(b) = blk {
                    law_blocks.push((idx, b));
                }
            }
            other => {
                return Err(err(&parsed, &call.loc, "E-SYNTAX", format!("unknown directive `{other}` inside `core`")));
            }
        }
    }

    if crate::secret_check::ir_contains_secret(&ir) {
        ir.uses_secret = true;
        ir.uses_crypto = true;
    }
    lower_all_bodies(&parsed, &mut ir, inv_blocks, step_blocks, fn_blocks, law_blocks)?;
    Ok(ir)
}

fn parse_set(parsed: &ParsedFile<'_>, call: &DslCall<'_>, ir: &mut ZeroCoreIr) -> Result<(), CompileError> {
    let key = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`set` requires a key symbol"))?;
    let val_node = call
        .pos
        .get(1)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`set` requires a value"))?;
    match key.as_str() {
        "profile" => {
            let v = as_symbol_or_string(val_node)
                .ok_or_else(|| err(parsed, &val_node.location(), "E-SYNTAX", "`set :profile` expects a symbol"))?;
            if v != "no_std_core" {
                return Err(err(parsed, &val_node.location(), "E-SYNTAX", format!("unsupported profile `:{v}`; Zero-Core only supports `:no_std_core`")));
            }
            ir.profile = v;
        }
        "rust" => {
            let v = as_symbol_or_string(val_node).unwrap_or_default();
            if v != "none" {
                return Err(err(
                    parsed,
                    &val_node.location(),
                    "E-ZERO-NO-RUST",
                    format!("`set :rust, :{v}` is forbidden in Zero-Core; only `set :rust, :none` is permitted"),
                ));
            }
        }
        "fips" => match as_symbol_or_string(val_node).unwrap_or_default().as_str() {
            "strict" => ir.fips_strict = true,
            "off" => ir.fips_strict = false,
            _ => return Err(err(parsed, &val_node.location(), "E-SYNTAX", "`set :fips` expects `:strict` or `:off`")),
        },
        "pqc" => match as_symbol_or_string(val_node).unwrap_or_default().as_str() {
            "strict" => ir.pqc_strict = true,
            "off" => ir.pqc_strict = false,
            _ => return Err(err(parsed, &val_node.location(), "E-SYNTAX", "`set :pqc` expects `:strict` or `:off`")),
        },
        "float" => match as_symbol_or_string(val_node).unwrap_or_default().as_str() {
            "allow" => ir.allow_float = true,
            "deny" | "off" => ir.allow_float = false,
            _ => return Err(err(parsed, &val_node.location(), "E-SYNTAX", "`set :float` expects `:allow`, `:deny`, or `:off`")),
        },
        "version" => {
            let ver = as_string(val_node)
                .ok_or_else(|| err(parsed, &val_node.location(), "E-SYNTAX", "`set :version` expects a string"))?;
            if !crate::ir::is_valid_semver_str(&ver) {
                return Err(err(parsed, &val_node.location(), "E-SYNTAX", format!("invalid `version` string `{ver}`")));
            }
            ir.version = ver;
        }
        "effects" | "effect" => validate_effect_node(parsed, val_node)?,
        other => return Err(err(parsed, &call.loc, "E-SYNTAX", format!("unknown `set` option `:{other}`"))),
    }
    Ok(())
}

fn lower_all_bodies(
    parsed: &ParsedFile<'_>,
    ir: &mut ZeroCoreIr,
    inv_blocks: Vec<(usize, usize, ruby_prism::BlockNode<'_>)>,
    step_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)>,
    fn_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)>,
    law_blocks: Vec<(usize, ruby_prism::BlockNode<'_>)>,
) -> Result<(), CompileError> {
    let snapshot = ir.clone();

    for (st_idx, inv_idx, blk) in inv_blocks {
        let state_name = snapshot.states[st_idx].name.clone();
        let bparams = extract_block_param_names(&parsed.path, parsed.source, &parsed.index, &blk)?;
        let self_param = match bparams.as_slice() {
            [single] => single.clone(),
            [] => "self".to_string(),
            _ => return Err(err(parsed, &blk.location(), "E-ZERO-BODY", "`invariant` block accepts at most 1 state parameter")),
        };
        let ctx = ZeroBodyCtx {
            path: &parsed.path,
            source: parsed.source,
            index: &parsed.index,
            ir: &snapshot,
            state_self: Some((self_param.clone(), state_name, false)),
            params: Vec::new(),
            is_invariant: true,
            return_label: None,
        };
        let lb = lower_block_ex(&ctx, &blk)?;
        ir.uses_math |= lb.uses_math;
        ir.uses_crypto |= lb.uses_crypto || lb.uses_secret;
        ir.uses_secret |= lb.uses_secret;
        ir.states[st_idx].invariants[inv_idx].param_name = self_param;
        ir.states[st_idx].invariants[inv_idx].body_rust = lb.code;
    }

    for (step_idx, blk) in step_blocks {
        let st_name = snapshot.steps[step_idx].state.clone();
        if !snapshot.states.iter().any(|s| s.name == st_name) {
            continue;
        }
        let bparams = extract_block_param_names(&parsed.path, parsed.source, &parsed.index, &blk)?;
        let declared = &snapshot.steps[step_idx].params;
        let expected_count = 1 + declared.len();
        if !bparams.is_empty() && bparams.len() != expected_count {
            return Err(err(
                parsed,
                &blk.location(),
                "E-ZERO-BODY",
                format!("step `{}` body expects {expected_count} block parameter(s), got {}", snapshot.steps[step_idx].name, bparams.len()),
            ));
        }
        let self_name = bparams.first().cloned().unwrap_or_else(|| "state".to_string());
        let mut params = Vec::with_capacity(declared.len());
        for (i, p) in declared.iter().enumerate() {
            if let Some(bp) = bparams.get(i + 1) {
                if bp != &p.name {
                    return Err(err(parsed, &blk.location(), "E-ZERO-BODY", format!("step body parameter `{bp}` does not match declared param `{}`", p.name)));
                }
            }
            params.push((p.name.clone(), p.ty.clone()));
        }
        let ctx = ZeroBodyCtx {
            path: &parsed.path,
            source: parsed.source,
            index: &parsed.index,
            ir: &snapshot,
            state_self: Some((self_name.clone(), st_name, true)),
            params,
            is_invariant: false,
            return_label: Some("'__zero_body"),
        };
        let lb = lower_block_ex(&ctx, &blk)?;
        ir.uses_math |= lb.uses_math;
        ir.uses_crypto |= lb.uses_crypto || lb.uses_secret;
        ir.uses_secret |= lb.uses_secret;
        ir.steps[step_idx].state_param_name = self_name;
        ir.steps[step_idx].body_rust = lb.code;
        ir.steps[step_idx].effect_mask = lb.effect_mask | crate::secret_check::sig_effect_mask(&snapshot.steps[step_idx].params, snapshot.steps[step_idx].returns.as_ref());
        ir.steps[step_idx].callees = lb.callees;
    }

    for (fn_idx, blk) in fn_blocks {
        let bparams = extract_block_param_names(&parsed.path, parsed.source, &parsed.index, &blk)?;
        let declared = &snapshot.fns[fn_idx].params;
        if !bparams.is_empty() && bparams.len() != declared.len() {
            return Err(err(
                parsed,
                &blk.location(),
                "E-ZERO-BODY",
                format!("fn `{}` body expects {} block parameter(s), got {}", snapshot.fns[fn_idx].name, declared.len(), bparams.len()),
            ));
        }
        let mut params = Vec::with_capacity(declared.len());
        for (i, p) in declared.iter().enumerate() {
            if let Some(bp) = bparams.get(i) {
                if bp != &p.name {
                    return Err(err(parsed, &blk.location(), "E-ZERO-BODY", format!("fn body parameter `{bp}` does not match declared param `{}`", p.name)));
                }
            }
            params.push((p.name.clone(), p.ty.clone()));
        }
        let ctx = ZeroBodyCtx {
            path: &parsed.path,
            source: parsed.source,
            index: &parsed.index,
            ir: &snapshot,
            state_self: None,
            params,
            is_invariant: false,
            return_label: None,
        };
        let lb = lower_block_ex(&ctx, &blk)?;
        ir.uses_math |= lb.uses_math;
        ir.uses_crypto |= lb.uses_crypto || lb.uses_secret;
        ir.uses_secret |= lb.uses_secret;
        ir.fns[fn_idx].body_rust = lb.code;
        ir.fns[fn_idx].effect_mask = lb.effect_mask | crate::secret_check::sig_effect_mask(&snapshot.fns[fn_idx].params, snapshot.fns[fn_idx].returns.as_ref());
        ir.fns[fn_idx].callees = lb.callees;
    }

    for (law_idx, blk) in law_blocks {
        let bparams = extract_block_param_names(&parsed.path, parsed.source, &parsed.index, &blk)?;
        let foralls = &snapshot.laws[law_idx].forall;
        if !bparams.is_empty() && bparams.len() != foralls.len() {
            return Err(err(
                parsed,
                &blk.location(),
                "E-ZERO-BODY",
                format!("law `{}` body expects {} block parameter(s), got {}", snapshot.laws[law_idx].name, foralls.len(), bparams.len()),
            ));
        }
        let mut params = Vec::with_capacity(foralls.len());
        for (i, f) in foralls.iter().enumerate() {
            if let Some(bp) = bparams.get(i) {
                if bp != &f.name {
                    return Err(err(parsed, &blk.location(), "E-ZERO-BODY", format!("law body parameter `{bp}` does not match `forall :{}`", f.name)));
                }
            }
            params.push((f.name.clone(), f.ty.clone()));
        }
        let ctx = ZeroBodyCtx {
            path: &parsed.path,
            source: parsed.source,
            index: &parsed.index,
            ir: &snapshot,
            state_self: None,
            params,
            is_invariant: false,
            return_label: Some("'__zero_body"),
        };
        let lb = lower_block_ex(&ctx, &blk)?;
        ir.uses_math |= lb.uses_math;
        ir.uses_crypto |= lb.uses_crypto || lb.uses_secret;
        ir.uses_secret |= lb.uses_secret;
        ir.laws[law_idx].body_rust = lb.code;
        ir.laws[law_idx].effect_mask = lb.effect_mask;
        ir.laws[law_idx].callees = lb.callees;
    }

    Ok(())
}

fn parse_bitflags(parsed: &ParsedFile<'_>, call: &DslCall<'_>) -> Result<ZeroBitflags, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(as_symbol_or_string)
        .ok_or_else(|| err(parsed, &call.loc, "E-SYNTAX", "`bitflags` requires a name symbol"))?;
    let mut flags = Vec::new();
    let mut next_bit: u8 = 0;
    if let Some(fnode) = call.kw_get("flags") {
        let list = as_string_array(fnode).ok_or_else(|| {
            err(parsed, &fnode.location(), "E-SYNTAX", "`flags:` must be an array of symbols")
        })?;
        for fname in list {
            if next_bit >= 64 {
                return Err(err(
                    parsed,
                    &fnode.location(),
                    "E-ZERO-BITFLAG-RANGE",
                    format!("bitflag `{fname}` exceeds maximum 64 bits (0..64)"),
                ));
            }
            flags.push(ZeroBitflag { name: fname, bit: next_bit, span: parsed.span(&fnode.location()) });
            next_bit += 1;
        }
    }
    if let Some(blk) = call.block.as_ref() {
        for child in block_children(blk, &parsed.index, &parsed.path, parsed.source)? {
            if child.name != "flag" {
                return Err(err(parsed, &child.loc, "E-SYNTAX", "expected `flag :name, bit` inside `bitflags`"));
            }
            let fname = child
                .pos
                .first()
                .and_then(as_symbol_or_string)
                .ok_or_else(|| err(parsed, &child.loc, "E-SYNTAX", "`flag` requires a symbol name"))?;
            let bit = if let Some(bnode) = child.pos.get(1).or_else(|| child.kw_get("bit")) {
                let v = parse_i128_node(bnode).ok_or_else(|| {
                    err(parsed, &bnode.location(), "E-SYNTAX", "`flag` bit index must be an integer 0..64")
                })?;
                if !(0..64).contains(&v) {
                    return Err(err(
                        parsed,
                        &bnode.location(),
                        "E-ZERO-BITFLAG-RANGE",
                        format!("bitflag `{fname}` bit index {v} is out of range (must be 0..64)"),
                    ));
                }
                let b = v as u8;
                next_bit = b.saturating_add(1);
                b
            } else {
                if next_bit >= 64 {
                    return Err(err(
                        parsed,
                        &child.loc,
                        "E-ZERO-BITFLAG-RANGE",
                        format!("bitflag `{fname}` exceeds maximum 64 bits (0..64)"),
                    ));
                }
                let b = next_bit;
                next_bit += 1;
                b
            };
            flags.push(ZeroBitflag { name: fname, bit, span: parsed.span(&child.loc) });
        }
    }
    if flags.is_empty() {
        return Err(err(parsed, &call.loc, "E-SYNTAX", "`bitflags` requires at least one flag"));
    }
    Ok(ZeroBitflags { name, flags, span: parsed.span(&call.loc) })
}
