//! Lowering of `r2r-compose` `over: :direct` capability links and shapes into a
//! validated narrow-waist `r2r_ir::IrModule` ready for `r2r_ir::SimHost`.

use std::collections::{BTreeMap, BTreeSet};

use r2r_core::{CompileError, Diagnostic, Span};
use r2r_ir::{
    validate_module, CapabilityDecl, CapabilityId, EffectMask, IrExpr, IrField, IrFn, IrModule,
    IrParam, IrStmt, IrStruct, IrType,
};

use crate::analyzer::{AnalyzedCompose, AnalyzedOp};
use crate::ir::{to_pascal_case, ComposeIr, ContractType, ShapeField, Transport};

/// Lower a `compose` contract field type deterministically into a narrow-waist [`IrType`].
pub fn lower_contract_type(ty: ContractType) -> IrType {
    match ty {
        ContractType::String => IrType::Str,
        ContractType::I32 => IrType::I32,
        ContractType::I64 => IrType::I64,
        ContractType::F64 => IrType::F64,
        ContractType::Bool => IrType::Bool,
        ContractType::StringList => IrType::Vec(Box::new(IrType::Str)),
        ContractType::I64List => IrType::Vec(Box::new(IrType::I64)),
        ContractType::F64List => IrType::Vec(Box::new(IrType::F64)),
    }
}

fn lower_shape_field_type(field: &ShapeField) -> IrType {
    let base = lower_contract_type(field.ty);
    if field.optional {
        IrType::Option(Box::new(base))
    } else {
        base
    }
}

fn lower_op_params(ir: &ComposeIr, op: &AnalyzedOp) -> Vec<(String, IrType)> {
    if !op.input.is_empty() {
        return op
            .input
            .iter()
            .map(|f| (f.name.clone(), lower_shape_field_type(f)))
            .collect();
    }
    if let Some(takes_name) = op.takes.as_deref() {
        if let Some(shape) = ir.shapes.get(takes_name) {
            return shape
                .fields
                .iter()
                .map(|f| (f.name.clone(), lower_shape_field_type(f)))
                .collect();
        }
        if let Some(ct) = ContractType::from_dsl(takes_name) {
            return vec![("req".to_string(), lower_contract_type(ct))];
        }
    }
    Vec::new()
}

fn lower_op_gives(ir: &ComposeIr, gives: Option<&str>) -> IrType {
    match gives {
        None => IrType::Unit,
        Some(g) => {
            if let Some(ct) = ContractType::from_dsl(g) {
                lower_contract_type(ct)
            } else if ir.shapes.contains_key(g) {
                IrType::Named(to_pascal_case(g))
            } else {
                IrType::Str
            }
        }
    }
}

struct PendingProxy {
    name: String,
    cap_id: CapabilityId,
    params: Vec<(String, IrType)>,
    gives: IrType,
    doc: String,
}

/// Lower all `over: :direct` links and declared shapes of a compiled `compose` unit
/// into a validated [`IrModule`] containing [`CapabilityDecl`]s and public proxy
/// `CapCall` functions ready for [`r2r_ir::SimHost`].
pub fn lower_direct_capabilities(
    ir: &ComposeIr,
    analyzed: &AnalyzedCompose,
) -> Result<IrModule, CompileError> {
    let mut module = IrModule::new(&ir.name, "compose");

    for shape in ir.shapes.values() {
        let fields = shape
            .fields
            .iter()
            .map(|f| IrField {
                name: f.name.clone(),
                ty: lower_shape_field_type(f),
            })
            .collect();
        module.structs.push(IrStruct {
            name: to_pascal_case(&shape.name),
            repr_c: false,
            fields,
        });
    }

    let mut cap_indices: BTreeMap<CapabilityId, usize> = BTreeMap::new();
    let mut emitted_fns: BTreeSet<String> = BTreeSet::new();
    let mut pending_proxies: Vec<PendingProxy> = Vec::new();

    for link in analyzed
        .links
        .iter()
        .filter(|link| link.over == Transport::Direct)
    {
        for op in &link.operations {
            let cap_id = CapabilityId::new(format!("{}::{}", link.provider, op.provider_op));
            let params = lower_op_params(ir, op);
            let param_types: Vec<IrType> = params.iter().map(|(_, ty)| ty.clone()).collect();
            let gives = lower_op_gives(ir, op.gives.as_deref());

            if let Some(&idx) = cap_indices.get(&cap_id) {
                let existing = &mut module.capabilities[idx];
                existing.effects = existing.effects.union(op.effect_mask);
            } else {
                let idx = module.capabilities.len();
                module.capabilities.push(CapabilityDecl {
                    id: cap_id.clone(),
                    provider: link.provider.clone(),
                    op: op.provider_op.clone(),
                    takes: param_types,
                    gives: gives.clone(),
                    effects: op.effect_mask,
                    doc: None,
                });
                cap_indices.insert(cap_id.clone(), idx);
            }

            let base_fn_name = format!("{}__{}", link.consumer, op.effective_name);
            let fn_name = if emitted_fns.insert(base_fn_name.clone()) {
                base_fn_name
            } else {
                let qualified =
                    format!("{}__{}__{}", link.consumer, link.provider, op.effective_name);
                if !emitted_fns.insert(qualified.clone()) {
                    continue;
                }
                qualified
            };

            pending_proxies.push(PendingProxy {
                name: fn_name,
                cap_id,
                params,
                gives,
                doc: format!(
                    "K14 direct boundary proxy: {} -> {}::{}",
                    link.consumer, link.provider, op.provider_op
                ),
            });
        }
    }

    for proxy in pending_proxies {
        let cap_effects = cap_indices
            .get(&proxy.cap_id)
            .map(|&idx| module.capabilities[idx].effects)
            .unwrap_or(EffectMask::EMPTY);
        let ir_params = proxy
            .params
            .iter()
            .map(|(name, ty)| IrParam::new(name.clone(), ty.clone()))
            .collect();
        let args = proxy
            .params
            .into_iter()
            .map(|(name, _)| IrExpr::Var(name))
            .collect();

        module.functions.push(IrFn {
            name: proxy.name,
            public: true,
            params: ir_params,
            ret: proxy.gives,
            effects: cap_effects,
            body: vec![IrStmt::Expr(IrExpr::CapCall {
                cap: proxy.cap_id,
                args,
            })],
            doc: Some(proxy.doc),
            mut_self_state: None,
        });
    }

    if let Err(errors) = validate_module(&module) {
        let line = ir.line.max(1);
        let span = Span {
            line,
            col: 1,
            end_line: line,
            end_col: 1,
        };
        let diagnostics = errors
            .into_iter()
            .map(|err| {
                Diagnostic::at(
                    &ir.path,
                    span,
                    err.code,
                    format!("{}: {}", err.location, err.message),
                )
            })
            .collect();
        return Err(CompileError::from_diagnostics(diagnostics));
    }

    Ok(module)
}
