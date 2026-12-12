use crate::body::control::strip_single_outer_parens;
use crate::body::iter_pipeline::{
    format_cond_for_if, format_negated_block, IterRoot, IterTerminal, LazyStageKind,
    LoweredLazyStage,
};
use crate::body::methods::format_block_parts;
use crate::body::LoweredExpr;
use crate::types::Type;

pub(super) fn emit_fused_pure_pipeline(
    root: IterRoot,
    stages: Vec<LoweredLazyStage>,
    terminal: IterTerminal,
) -> LoweredExpr {
    // For `each` with 0 lazy stages, use `for_expr()` (avoids unused parens on ranges).
    if stages.is_empty() {
        if let IterTerminal::Each { param, stmts_code } = terminal {
            return LoweredExpr::new(
                format!("for {param} in {} {{ {stmts_code} }}", root.for_expr()),
                Type::Unit,
                false,
            );
        }
    }

    let mut chain = root.iter_expr();
    for stage in stages {
        let clean_tail = strip_single_outer_parens(&stage.tail_code);
        match stage.kind {
            LazyStageKind::Map => {
                let body = format_block_parts(&stage.lets, clean_tail);
                chain.push_str(&format!(".map(|{}| {body})", stage.param));
            }
            LazyStageKind::Filter => {
                let body = if stage.lets.is_empty() {
                    format!("let {} = __x.clone(); {clean_tail}", stage.param)
                } else {
                    format!(
                        "let {} = __x.clone(); {} {clean_tail}",
                        stage.param,
                        stage.lets.join(" ")
                    )
                };
                chain.push_str(&format!(".filter(|__x| {{ {body} }})"));
            }
            LazyStageKind::Reject => {
                let neg = format_negated_block(&stage.lets, &stage.tail_code);
                chain.push_str(&format!(
                    ".filter(|__x| {{ let {} = __x.clone(); {neg} }})",
                    stage.param
                ));
            }
        }
    }

    match terminal {
        IterTerminal::Collect(elem_ty) => LoweredExpr::new(
            format!("{chain}.collect::<Vec<{}>>()", elem_ty.rust_type()),
            Type::list(elem_ty),
            true,
        ),
        IterTerminal::Any {
            param,
            lets,
            tail_code,
        } => {
            let body = format_block_parts(&lets, strip_single_outer_parens(&tail_code));
            LoweredExpr::new(format!("{chain}.any(|{param}| {body})"), Type::bool(), true)
        }
        IterTerminal::All { param, lets, tail_code } => {
            let body = format_block_parts(&lets, strip_single_outer_parens(&tail_code));
            LoweredExpr::new(format!("{chain}.all(|{param}| {body})"), Type::bool(), true)
        }
        IterTerminal::NoneNoBlock => {
            LoweredExpr::new(format!("{chain}.next().is_none()"), Type::bool(), true)
        }
        IterTerminal::NonePred { param, lets, tail_code } => {
            let body = format_block_parts(&lets, strip_single_outer_parens(&tail_code));
            LoweredExpr::new(format!("!{chain}.any(|{param}| {body})"), Type::bool(), true)
        }
        IterTerminal::OnePred { param, lets, tail_code } => {
            let clean = strip_single_outer_parens(&tail_code);
            let body = if lets.is_empty() {
                format!("let {param} = __x.clone(); {clean}")
            } else {
                format!("let {param} = __x.clone(); {} {clean}", lets.join(" "))
            };
            LoweredExpr::new(format!("({chain}.filter(|__x| {{ {body} }}).count() == 1)"), Type::bool(), true)
        }
        IterTerminal::Find {
            param,
            lets,
            tail_code,
            elem_ty,
        } => {
            let clean = strip_single_outer_parens(&tail_code);
            let body = if lets.is_empty() {
                format!("let {param} = __x.clone(); {clean}")
            } else {
                format!("let {param} = __x.clone(); {} {clean}", lets.join(" "))
            };
            LoweredExpr::new(
                format!("{chain}.find(|__x| {{ {body} }})"),
                Type::opt(elem_ty),
                true,
            )
        }
        IterTerminal::Reduce {
            init_code,
            acc_ty,
            acc_param,
            item_param,
            lets,
            tail_code,
        } => {
            let body = format_block_parts(&lets, strip_single_outer_parens(&tail_code));
            LoweredExpr::new(
                format!("{chain}.fold({init_code}, |{acc_param}, {item_param}| {body})"),
                acc_ty,
                true,
            )
        }
        IterTerminal::CountAll => {
            LoweredExpr::new(format!("({chain}.count() as i64)"), Type::i64(), true)
        }
        IterTerminal::CountPred {
            param,
            lets,
            tail_code,
        } => {
            let clean = strip_single_outer_parens(&tail_code);
            let body = if lets.is_empty() {
                format!("let {param} = __x.clone(); {clean}")
            } else {
                format!("let {param} = __x.clone(); {} {clean}", lets.join(" "))
            };
            LoweredExpr::new(
                format!("({chain}.filter(|__x| {{ {body} }}).count() as i64)"),
                Type::i64(),
                true,
            )
        }
        IterTerminal::Each { param, stmts_code } => LoweredExpr::new(
            format!("for {param} in {chain} {{ {stmts_code} }}"),
            Type::Unit,
            false,
        ),
    }
}

pub(super) fn emit_fused_loop_pipeline(
    root: IterRoot,
    stages: Vec<LoweredLazyStage>,
    terminal: IterTerminal,
) -> LoweredExpr {
    let mut loop_stmts: Vec<String> = Vec::new();
    let mut cur_var = "__item".to_string();

    for (idx, stage) in stages.into_iter().enumerate() {
        let clean_tail = strip_single_outer_parens(&stage.tail_code);
        match stage.kind {
            LazyStageKind::Map => {
                let next_var = format!("__s{idx}");
                let body = if stage.lets.is_empty() {
                    format!("let {} = {cur_var}; {clean_tail}", stage.param)
                } else {
                    format!(
                        "let {} = {cur_var}; {} {clean_tail}",
                        stage.param,
                        stage.lets.join(" ")
                    )
                };
                loop_stmts.push(format!("let {next_var} = {{ {body} }};"));
                cur_var = next_var;
            }
            LazyStageKind::Filter => {
                let body = if stage.lets.is_empty() {
                    format!("let {} = {cur_var}.clone(); {clean_tail}", stage.param)
                } else {
                    format!(
                        "let {} = {cur_var}.clone(); {} {clean_tail}",
                        stage.param,
                        stage.lets.join(" ")
                    )
                };
                loop_stmts.push(format!("if !{{ {body} }} {{ continue; }}"));
            }
            LazyStageKind::Reject => {
                let body = if stage.lets.is_empty() {
                    format!("let {} = {cur_var}.clone(); {clean_tail}", stage.param)
                } else {
                    format!(
                        "let {} = {cur_var}.clone(); {} {clean_tail}",
                        stage.param,
                        stage.lets.join(" ")
                    )
                };
                loop_stmts.push(format!("if {{ {body} }} {{ continue; }}"));
            }
        }
    }

    let iter_src = root.for_expr();
    match terminal {
        IterTerminal::Collect(elem_ty) => {
            loop_stmts.push(format!("__out.push({cur_var});"));
            let code = format!(
                "{{ let mut __out: Vec<{}> = Vec::new(); for __item in {iter_src} {{ {} }} __out }}",
                elem_ty.rust_type(),
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, Type::list(elem_ty), true)
        }
        IterTerminal::Any {
            param,
            lets,
            tail_code,
        } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            let cond = format_cond_for_if(&lets, &tail_code);
            loop_stmts.push(format!("if {cond} {{ __found = true; break; }}"));
            let code = format!(
                "{{ let mut __found = false; for __item in {iter_src} {{ {} }} __found }}",
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, Type::bool(), true)
        }
        IterTerminal::All { param, lets, tail_code } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            let neg = format_negated_block(&lets, &tail_code);
            loop_stmts.push(format!("if {neg} {{ __all = false; break; }}"));
            let code = format!("{{ let mut __all = true; for __item in {iter_src} {{ {} }} __all }}", loop_stmts.join(" "));
            LoweredExpr::new(code, Type::bool(), true)
        }
        IterTerminal::NoneNoBlock => {
            if cur_var != "__item" { loop_stmts.push(format!("let _ = {cur_var};")); }
            loop_stmts.push("__none = false; break;".to_string());
            let code = format!("{{ let mut __none = true; for __item in {iter_src} {{ {} }} __none }}", loop_stmts.join(" "));
            LoweredExpr::new(code, Type::bool(), true)
        }
        IterTerminal::NonePred { param, lets, tail_code } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            let cond = format_cond_for_if(&lets, &tail_code);
            loop_stmts.push(format!("if {cond} {{ __none = false; break; }}"));
            let code = format!("{{ let mut __none = true; for __item in {iter_src} {{ {} }} __none }}", loop_stmts.join(" "));
            LoweredExpr::new(code, Type::bool(), true)
        }
        IterTerminal::OnePred { param, lets, tail_code } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            let cond = format_cond_for_if(&lets, &tail_code);
            loop_stmts.push(format!("if {cond} {{ __cnt += 1; if __cnt > 1 {{ break; }} }}"));
            let code = format!("{{ let mut __cnt: usize = 0; for __item in {iter_src} {{ {} }} __cnt == 1 }}", loop_stmts.join(" "));
            LoweredExpr::new(code, Type::bool(), true)
        }
        IterTerminal::Find {
            param,
            lets,
            tail_code,
            elem_ty,
        } => {
            loop_stmts.push(format!("let {param} = {cur_var}.clone();"));
            let cond = format_cond_for_if(&lets, &tail_code);
            loop_stmts.push(format!("if {cond} {{ __found = Some({cur_var}); break; }}"));
            let code = format!(
                "{{ let mut __found = None; for __item in {iter_src} {{ {} }} __found }}",
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, Type::opt(elem_ty), true)
        }
        IterTerminal::Reduce {
            init_code,
            acc_ty,
            acc_param,
            item_param,
            lets,
            tail_code,
        } => {
            loop_stmts.push(format!("let {acc_param} = __acc;"));
            loop_stmts.push(format!("let {item_param} = {cur_var};"));
            let body = format_block_parts(&lets, strip_single_outer_parens(&tail_code));
            loop_stmts.push(format!("__acc = {body};"));
            let code = format!(
                "{{ let mut __acc: {} = {init_code}; for __item in {iter_src} {{ {} }} __acc }}",
                acc_ty.rust_type(),
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, acc_ty, true)
        }
        IterTerminal::CountAll => {
            if cur_var != "__item" {
                loop_stmts.push(format!("let _ = {cur_var};"));
            }
            loop_stmts.push("__count += 1;".to_string());
            let code = format!(
                "{{ let mut __count: i64 = 0; for __item in {iter_src} {{ {} }} __count }}",
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, Type::i64(), true)
        }
        IterTerminal::CountPred {
            param,
            lets,
            tail_code,
        } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            let cond = format_cond_for_if(&lets, &tail_code);
            loop_stmts.push(format!("if {cond} {{ __count += 1; }}"));
            let code = format!(
                "{{ let mut __count: i64 = 0; for __item in {iter_src} {{ {} }} __count }}",
                loop_stmts.join(" ")
            );
            LoweredExpr::new(code, Type::i64(), true)
        }
        IterTerminal::Each { param, stmts_code } => {
            loop_stmts.push(format!("let {param} = {cur_var};"));
            loop_stmts.push(stmts_code);
            LoweredExpr::new(
                format!("for __item in {iter_src} {{ {} }}", loop_stmts.join(" ")),
                Type::Unit,
                false,
            )
        }
    }
}
