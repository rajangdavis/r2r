use crate::expr::{ExprCompiler, ExprVal};
use crate::ir::Ty;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util::as_symbol;
use r2r_core::types::camel_to_snake;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Supported parameter types for connected MCP operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectedTy {
    String,
    I32,
    I64,
    F64,
    Bool,
    StringList,
    I64List,
    F64List,
}

impl ConnectedTy {
    pub fn from_dsl(name: &str) -> Option<Self> {
        match name {
            "string" => Some(Self::String),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "f64" => Some(Self::F64),
            "bool" => Some(Self::Bool),
            "string_list" => Some(Self::StringList),
            "i64_list" => Some(Self::I64List),
            "f64_list" => Some(Self::F64List),
            _ => None,
        }
    }

    pub fn rust_type(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "Vec<String>",
            Self::I64List => "Vec<i64>",
            Self::F64List => "Vec<f64>",
        }
    }

    pub fn dsl_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::StringList => "string_list",
            Self::I64List => "i64_list",
            Self::F64List => "f64_list",
        }
    }
}

/// One typed parameter of a connected MCP operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectedParam {
    pub name: String,
    pub ty: ConnectedTy,
    pub optional: bool,
}

/// One callable operation exposed by a connected MCP module.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectedOp {
    /// Effective exposed operation name after compose resolve.
    pub name: String,
    /// Underlying provider Rust client function name.
    pub operation: String,
    pub params: Vec<ConnectedParam>,
    /// Composed Rust client module name (e.g. "backend_client").
    pub client_mod: String,
}

/// One connected MCP provider module exposed inside a TUI app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedModule {
    /// Compose part name in snake_case (e.g. "backend").
    pub provider: String,
    /// PascalCase DSL module name (e.g. "Backend").
    pub module_name: String,
    /// Composed Rust client module name (e.g. "backend_client").
    pub client_mod: String,
    /// Exposed operations keyed by effective DSL operation name.
    pub ops: BTreeMap<String, ConnectedOp>,
}

impl ConnectedModule {
    pub fn prefix(&self) -> String {
        camel_to_snake(&self.module_name)
    }

    pub fn variant_name(&self, op: &ConnectedOp) -> String {
        snake_to_camel(&format!("{}_{}", self.prefix(), op.name))
    }

    pub fn then_enum_name(&self, op: &ConnectedOp) -> String {
        format!("{}Then", self.variant_name(op))
    }
}

/// Lowered record of a connected MCP operation actually invoked by the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedEffect {
    pub provider: String,
    pub module_name: String,
    pub op: ConnectedOp,
    pub variant_name: String,
    pub then_enum_name: String,
    pub takers: BTreeSet<String>,
}

/// Convert snake_case to PascalCase.
pub fn snake_to_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for part in s.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

/// Merge newly discovered effect usages and callback takers into the aggregate map.
pub fn merge_used_effects(
    dst: &mut BTreeMap<(String, String), UsedEffect>,
    src: BTreeMap<(String, String), UsedEffect>,
) {
    for (k, mut ue) in src {
        dst.entry(k)
            .and_modify(|existing| existing.takers.append(&mut ue.takers))
            .or_insert(ue);
    }
}

/// Handle statement-position constant-receiver calls (connected MCP effects or errors).
pub(crate) fn try_const_call_stmt<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    call: &ruby_prism::CallNode<'a>,
    name: &str,
    args: &[ruby_prism::Node<'a>],
) -> Result<Option<String>, CompileError> {
    let Some(recv) = call.receiver() else {
        return Ok(None);
    };
    let Some(const_node) = recv.as_constant_read_node() else {
        return Ok(None);
    };
    if call.block().is_some() {
        return Ok(None);
    }
    let mod_name = String::from_utf8_lossy(const_node.name().as_slice()).into_owned();
    if let Some(cmod) = compiler.app.connected_mod(&mod_name).cloned() {
        if !compiler.cfg.effects {
            return Err(compiler.bad(
                &call.location(),
                "E-TUI-EFFECT",
                format!(
                    "{}.{name} is an async effect: call it inside an action, on_start, or on_tick",
                    cmod.module_name
                ),
            ));
        }
        let (cargs, then_node, fail_node) = split_then(compiler, args)?;
        let op = resolve_connected_op(compiler, &call.location(), &cmod, name, cargs)?;
        let eff = compile_effect_value(
            compiler,
            &call.location(),
            &cmod,
            &op,
            cargs,
            then_node.as_ref(),
            fail_node.as_ref(),
        )?;
        return Ok(Some(format!("{}.__effects.push({eff});", compiler.cfg.acc)));
    }
    if let Some(binding) = compiler.app.binding(&mod_name) {
        return Err(compiler.bad(
            &call.location(),
            "E-TUI-BINDING",
            format!(
                "{}.{name} is a pure binding returning a value: use it in an expression",
                binding.module_name
            ),
        ));
    }
    if name != "new" && compiler.app.model(&mod_name).is_none() {
        let candidates: Vec<&str> = compiler
            .app
            .connected
            .iter()
            .map(|m| m.module_name.as_str())
            .collect();
        return Err(compiler.bad_suggest(
            &const_node.location(),
            "E-TUI-EFFECT",
            format!(
                "unknown module '{mod_name}': connect it in the sibling compose.rbst (connect :{}, to: :{}, over: :mcp)",
                compiler.app.name,
                camel_to_snake(&mod_name)
            ),
            &mod_name,
            candidates,
        ));
    }
    Ok(None)
}

/// Handle expression-position constant-receiver calls (bindings, models, or connected error).
pub(crate) fn compile_const_call_expr<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    call: &ruby_prism::CallNode<'a>,
    const_node: &ruby_prism::ConstantReadNode<'a>,
    name: &str,
    args: &[ruby_prism::Node<'a>],
) -> Result<ExprVal, CompileError> {
    let mod_name = String::from_utf8_lossy(const_node.name().as_slice()).into_owned();
    if let Some(cmod) = compiler.app.connected_mod(&mod_name) {
        return Err(compiler.bad(
            &call.location(),
            "E-TUI-EFFECT",
            format!(
                "{}.{name} is an async MCP effect: call it as a statement in an action, on_start, or on_tick",
                cmod.module_name
            ),
        ));
    }
    if let Some(binding) = compiler.app.binding(&mod_name).cloned() {
        return crate::bindings::compile_binding_call(compiler, call, &binding, name, args);
    }
    if name == "new" {
        return compiler.model_new(call, &const_node.location(), &mod_name, args);
    }
    let mut candidates: Vec<&str> = compiler
        .app
        .models
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    candidates.extend(compiler.app.connected.iter().map(|m| m.module_name.as_str()));
    candidates.extend(compiler.app.bindings.iter().map(|b| b.module_name.as_str()));
    Err(compiler.bad_suggest(
        &const_node.location(),
        "E-TUI-EXPR",
        format!("unknown constant '{mod_name}'"),
        &mod_name,
        candidates,
    ))
}

/// Compile sent?(Module.op(args..., then: :cb, fail: :err)) inside a law.
pub(crate) fn compile_sent_expr<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    call: &ruby_prism::CallNode<'a>,
    args: &[ruby_prism::Node<'a>],
) -> Result<ExprVal, CompileError> {
    if !compiler.cfg.law {
        return Err(compiler.bad(
            &call.location(),
            "E-TUI-LAW",
            "sent? is only available inside a law",
        ));
    }
    let bad_sent = "sent?(Module.op(args, then: :action)) takes one connected MCP effect call";
    if args.len() != 1 {
        return Err(compiler.bad(&call.location(), "E-TUI-LAW", bad_sent));
    }
    let Some(inner) = args[0].as_call_node() else {
        return Err(compiler.bad(&call.location(), "E-TUI-LAW", bad_sent));
    };
    let mod_opt = inner
        .receiver()
        .and_then(|r| r.as_constant_read_node())
        .and_then(|c| {
            let name = String::from_utf8_lossy(c.name().as_slice()).into_owned();
            compiler.app.connected_mod(&name).cloned()
        });
    let Some(cmod) = mod_opt else {
        return Err(compiler.bad(&call.location(), "E-TUI-LAW", bad_sent));
    };
    if inner.block().is_some() {
        return Err(compiler.bad(&call.location(), "E-TUI-LAW", bad_sent));
    }
    let op_name = String::from_utf8_lossy(inner.name().as_slice()).into_owned();
    let inner_args: Vec<ruby_prism::Node<'a>> = inner
        .arguments()
        .map(|a| a.arguments().iter().collect())
        .unwrap_or_default();
    let (cargs, then_node, fail_node) = split_then(compiler, &inner_args)?;
    let op = resolve_connected_op(compiler, &inner.location(), &cmod, &op_name, cargs)?;
    let eff = compile_effect_value(
        compiler,
        &inner.location(),
        &cmod,
        &op,
        cargs,
        then_node.as_ref(),
        fail_node.as_ref(),
    )?;
    Ok(ExprVal::new(
        format!("{}.__effects.contains(&{eff})", compiler.cfg.acc),
        Ty::Bool,
        true,
    ))
}

fn split_then<'a, 'b, 'c>(
    compiler: &ExprCompiler<'a, 'b>,
    args: &'c [ruby_prism::Node<'a>],
) -> Result<
    (
        &'c [ruby_prism::Node<'a>],
        Option<ruby_prism::Node<'a>>,
        Option<ruby_prism::Node<'a>>,
    ),
    CompileError,
> {
    let Some(last) = args.last() else {
        return Ok((args, None, None));
    };
    let Some(kw) = last.as_keyword_hash_node() else {
        return Ok((args, None, None));
    };
    let mut then_node: Option<ruby_prism::Node<'a>> = None;
    let mut fail_node: Option<ruby_prism::Node<'a>> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for el in kw.elements().iter() {
        let Some(assoc) = el.as_assoc_node() else {
            return Err(bad_then_kw(compiler, &kw.location()));
        };
        let Some(k) = as_symbol(&assoc.key()) else {
            return Err(bad_then_kw(compiler, &kw.location()));
        };
        if (k != "then" && k != "fail")
            || !seen.insert(k.clone())
            || assoc.value().as_symbol_node().is_none()
        {
            return Err(bad_then_kw(compiler, &kw.location()));
        }
        if k == "then" {
            then_node = Some(assoc.value());
        } else {
            fail_node = Some(assoc.value());
        }
    }
    Ok((&args[..args.len() - 1], then_node, fail_node))
}

fn bad_then_kw(compiler: &ExprCompiler<'_, '_>, loc: &ruby_prism::Location<'_>) -> CompileError {
    compiler.bad(
        loc,
        "E-TUI-EFFECT",
        "an MCP effect call takes then: :action (and optional fail: :action)",
    )
}

fn resolve_connected_op(
    compiler: &ExprCompiler<'_, '_>,
    loc: &ruby_prism::Location<'_>,
    cmod: &ConnectedModule,
    name: &str,
    cargs: &[ruby_prism::Node<'_>],
) -> Result<ConnectedOp, CompileError> {
    let Some(op) = cmod.ops.get(name) else {
        return Err(compiler.bad_suggest(
            loc,
            "E-TUI-EFFECT",
            format!("{} has no operation '{name}'", cmod.module_name),
            name,
            cmod.ops.keys().map(String::as_str),
        ));
    };
    let min_arity = op
        .params
        .iter()
        .rposition(|p| !p.optional)
        .map(|i| i + 1)
        .unwrap_or(0);
    let max_arity = op.params.len();
    if cargs.len() < min_arity || cargs.len() > max_arity {
        let plist = op
            .params
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let usage = format!("{}.{}({plist})", cmod.module_name, op.name);
        let expected = if min_arity == max_arity {
            format!("{max_arity}")
        } else {
            format!("{min_arity}..{max_arity}")
        };
        return Err(compiler.bad(
            loc,
            "E-TUI-EFFECT",
            format!("'{usage}' takes {expected} argument(s), got {}", cargs.len()),
        ));
    }
    Ok(op.clone())
}

fn compile_effect_value<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    loc: &ruby_prism::Location<'_>,
    cmod: &ConnectedModule,
    op: &ConnectedOp,
    args: &[ruby_prism::Node<'a>],
    then_node: Option<&ruby_prism::Node<'a>>,
    fail_node: Option<&ruby_prism::Node<'a>>,
) -> Result<String, CompileError> {
    let mut vals = Vec::with_capacity(op.params.len() + 2);
    for (idx, param) in op.params.iter().enumerate() {
        if idx >= args.len() {
            if !param.optional {
                return Err(compiler.bad(
                    loc,
                    "E-TUI-EFFECT",
                    format!(
                        "missing required argument '{}' for {}.{}",
                        param.name, cmod.module_name, op.name
                    ),
                ));
            }
            vals.push("None".to_string());
        } else if param.optional && args[idx].as_nil_node().is_some() {
            vals.push("None".to_string());
        } else {
            let compiled = compile_connected_arg(compiler, &args[idx], param.ty)?;
            if param.optional {
                vals.push(format!("Some({compiled})"));
            } else {
                vals.push(compiled);
            }
        }
    }

    let Some(tnode) = then_node else {
        return Err(compiler.bad(
            loc,
            "E-TUI-EFFECT",
            format!("{}.{} returns a string: pass then: :action", cmod.module_name, op.name),
        ));
    };
    let then_act = resolve_effect_taker(compiler, tnode, "then")?;
    let fail_act = match fail_node {
        Some(fnode) => Some(resolve_effect_taker(compiler, fnode, "fail")?),
        None => None,
    };

    let variant = cmod.variant_name(op);
    let tenum = cmod.then_enum_name(op);
    let key = (cmod.module_name.clone(), op.name.clone());
    let entry = compiler
        .used_effects
        .entry(key)
        .or_insert_with(|| UsedEffect {
            provider: cmod.provider.clone(),
            module_name: cmod.module_name.clone(),
            op: op.clone(),
            variant_name: variant.clone(),
            then_enum_name: tenum.clone(),
            takers: BTreeSet::new(),
        });
    entry.takers.insert(then_act.clone());
    if let Some(ref fa) = fail_act {
        entry.takers.insert(fa.clone());
    }

    vals.push(format!("{tenum}::{}", snake_to_camel(&then_act)));
    vals.push(match fail_act {
        Some(fa) => format!("Some({tenum}::{})", snake_to_camel(&fa)),
        None => "None".to_string(),
    });
    Ok(format!("Effect::{variant}({})", vals.join(", ")))
}

fn compile_connected_arg<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    node: &ruby_prism::Node<'a>,
    ty: ConnectedTy,
) -> Result<String, CompileError> {
    match ty {
        ConnectedTy::String => compiler.typed(node, &Ty::String),
        ConnectedTy::I32 => Ok(format!("({}) as i32", compiler.typed(node, &Ty::I64)?)),
        ConnectedTy::I64 => compiler.typed(node, &Ty::I64),
        ConnectedTy::F64 => compiler.typed(node, &Ty::F64),
        ConnectedTy::Bool => compiler.typed(node, &Ty::Bool),
        ConnectedTy::StringList => compile_list_arg(compiler, node, &Ty::String, "String"),
        ConnectedTy::I64List => compile_list_arg(compiler, node, &Ty::I64, "i64"),
        ConnectedTy::F64List => compile_list_arg(compiler, node, &Ty::F64, "f64"),
    }
}

fn compile_list_arg<'a, 'b>(
    compiler: &mut ExprCompiler<'a, 'b>,
    node: &ruby_prism::Node<'a>,
    elem_ty: &Ty,
    rust_elem: &str,
) -> Result<String, CompileError> {
    let Some(arr) = node.as_array_node() else {
        return Err(compiler.bad(
            &node.location(),
            "E-TUI-TYPE",
            format!("expected an array literal of {elem_ty}"),
        ));
    };
    let mut items = Vec::new();
    for elem in arr.elements().iter() {
        items.push(compiler.typed(&elem, elem_ty)?);
    }
    if items.is_empty() {
        Ok(format!("Vec::<{rust_elem}>::new()"))
    } else {
        Ok(format!("vec![{}]", items.join(", ")))
    }
}

fn resolve_effect_taker(
    compiler: &ExprCompiler<'_, '_>,
    node: &ruby_prism::Node<'_>,
    label: &str,
) -> Result<String, CompileError> {
    let name = as_symbol(node).unwrap_or_default();
    let Some(act) = compiler.app.action(&name) else {
        let names: Vec<&str> = compiler
            .app
            .actions
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        return Err(compiler.bad_suggest(
            &node.location(),
            "E-TUI-EFFECT",
            format!("unknown action '{name}'"),
            &name,
            names,
        ));
    };
    if act.params.len() != 1 || act.params[0].ty != Ty::String {
        return Err(compiler.bad(
            &node.location(),
            "E-TUI-EFFECT",
            format!(
                "{label}: :{name} hands it one :string, so '{name}' must take one :string parameter"
            ),
        ));
    }
    Ok(name)
}
