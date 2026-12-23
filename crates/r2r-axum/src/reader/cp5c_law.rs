//! CP5c HTTP `law` parser: `respond` bindings, header helpers, and assertions.

use crate::ir::{AxumIr, HttpMethod};
use crate::ir_cp5c::{LawSpec, LawStep};
use crate::reader::controllers::is_snake_ident;
use crate::reader::decl::bad_loc;
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use std::collections::BTreeSet;

/// Parse a top-level or fragment `law :name do ... end` HTTP integration test.
pub fn parse_law_call(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, ir: &mut AxumIr) -> Result<(), CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).filter(|s| is_snake_ident(s)).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`law` expects a snake_case name symbol")
    })?;
    if ir.cp5c.laws.iter().any(|l| l.name == name) {
        return Err(bad_loc(path, source, &call.loc, "E-CP5C-LAW", format!("duplicate `law :{name}` declaration")));
    }
    let Some(ref block) = call.block else {
        return Err(bad_loc(path, source, &call.loc, "E-CP5C-LAW", format!("`law :{name}` requires a `do ... end` block")));
    };
    let line = prism_util::node_span(index, source, &call.loc).line;
    let mut steps = Vec::new();
    let mut vars: BTreeSet<String> = BTreeSet::new();
    if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) {
        for stmt in stmts.body().iter() {
            if let Some(lv) = stmt.as_local_variable_write_node() {
                let var = std::str::from_utf8(lv.name().as_slice()).unwrap_or("").to_string();
                let value = lv.value().as_call_node().ok_or_else(|| bad_loc(path, source, &stmt.location(), "E-CP5C-LAW", "law locals must bind `respond(...)`"))?;
                if value.receiver().is_some() {
                    return Err(bad_loc(path, source, &stmt.location(), "E-CP5C-LAW", "law locals must bind `respond(...)`"));
                }
                let vcall = DslCall::from_call(&value, index, path, source)?;
                if vcall.name != "respond" {
                    return Err(bad_loc(path, source, &vcall.loc, "E-CP5C-LAW", format!("law local `{var}` must bind `respond(...)`, found `{}`", vcall.name)));
                }
                steps.push(parse_respond(path, source, &var, &vcall, index)?);
                vars.insert(var);
                continue;
            }
            let call_node = stmt.as_call_node().ok_or_else(|| bad_loc(path, source, &stmt.location(), "E-CP5C-LAW", "law bodies may only contain `respond` bindings and assertions"))?;
            steps.push(parse_assertion(path, source, &call_node, &vars, index)?);
        }
    }
    if !steps.iter().any(|s| matches!(s, LawStep::Respond { .. })) {
        return Err(bad_loc(path, source, &call.loc, "E-CP5C-LAW", format!("`law :{name}` must contain at least one `respond` binding")));
    }
    ir.cp5c.laws.push(LawSpec { name, steps, line });
    Ok(())
}

fn law_header_value(path: &str, source: &str, node: &ruby_prism::Node<'_>, index: &LineIndex) -> Result<String, CompileError> {
    if let Some(s) = prism_util::as_string(node) {
        return Ok(s);
    }
    if let Some(cn) = node.as_call_node() {
        if let Some(call) = DslCall::from_call(&cn, index, path, source).ok() {
            if call.name == "cookie_header" && call.pos.len() == 2 {
                let name = prism_util::as_symbol_or_string(&call.pos[0]).ok_or_else(|| bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`cookie_header` expects a cookie name"))?;
                let value = prism_util::as_string(&call.pos[1]).ok_or_else(|| bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`cookie_header` expects a cookie value string"))?;
                return Ok(format!("{name}={value}"));
            }
        }
    }
    Err(bad_loc(path, source, &node.location(), "E-CP5C-LAW", "law header values must be strings or `cookie_header(:name, \"value\")`"))
}

fn parse_respond(path: &str, source: &str, var: &str, call: &DslCall<'_>, index: &LineIndex) -> Result<LawStep, CompileError> {
    let method = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`respond` expects an HTTP method symbol"))?;
    HttpMethod::from_dsl(&method).ok_or_else(|| bad_loc(path, source, &call.loc, "E-CP5C-LAW", format!("unsupported law method `:{method}`")))?;
    let rpath = call.pos.get(1).and_then(prism_util::as_string).filter(|s| s.starts_with('/')).ok_or_else(|| bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`respond` expects an absolute path string"))?;
    let mut headers = Vec::new();
    if let Some(hnode) = call.kw_get("headers") {
        let elems: Vec<_> = if let Some(h) = hnode.as_hash_node() { h.elements().iter().collect() } else if let Some(kh) = hnode.as_keyword_hash_node() { kh.elements().iter().collect() } else { return Err(bad_loc(path, source, &call.loc, "E-CP5C-LAW", "`headers:` expects a hash literal")); };
        for elem in elems {
            let assoc = elem.as_assoc_node().ok_or_else(|| bad_loc(path, source, &elem.location(), "E-CP5C-LAW", "`headers:` expects key/value pairs"))?;
            let key = prism_util::as_string(&assoc.key()).or_else(|| prism_util::as_symbol(&assoc.key())).ok_or_else(|| bad_loc(path, source, &assoc.location(), "E-CP5C-LAW", "law header names must be strings"))?;
            headers.push((key, law_header_value(path, source, &assoc.value(), index)?));
        }
    }
    let body = call.kw_get("body").and_then(prism_util::as_string).unwrap_or_default();
    Ok(LawStep::Respond { var: var.to_string(), method: method.to_ascii_uppercase(), path: rpath, headers, body, line: prism_util::node_span(index, source, &call.loc).line })
}

fn parse_status_node(node: &ruby_prism::Node<'_>) -> Option<u16> {
    if let Some(n) = prism_util::as_i64(node) {
        return (100..=599).contains(&n).then(|| n as u16);
    }
    match prism_util::as_symbol_or_string(node)?.as_str() {
        "ok" => Some(200), "created" => Some(201), "accepted" => Some(202), "no_content" => Some(204),
        "moved_permanently" => Some(301), "found" => Some(302), "see_other" => Some(303), "not_modified" => Some(304),
        "bad_request" => Some(400), "unauthorized" => Some(401), "forbidden" => Some(403), "not_found" => Some(404),
        "unprocessable_entity" => Some(422), "too_many_requests" => Some(429), "internal_server_error" => Some(500),
        _ => None,
    }
}

fn call_receiver_lvar(node: &ruby_prism::CallNode<'_>) -> Option<String> {
    node.receiver()?.as_local_variable_read_node().and_then(|lv| std::str::from_utf8(lv.name().as_slice()).ok()).map(str::to_string)
}

fn first_arg<'a>(node: &'a ruby_prism::CallNode<'a>) -> Option<ruby_prism::Node<'a>> {
    node.arguments()?.arguments().iter().next()
}

fn parse_assertion(path: &str, source: &str, call: &ruby_prism::CallNode<'_>, vars: &BTreeSet<String>, index: &LineIndex) -> Result<LawStep, CompileError> {
    let line = prism_util::node_span(index, source, &call.location()).line;
    let name = std::str::from_utf8(call.name().as_slice()).unwrap_or("");
    let err = |msg: &str| bad_loc(path, source, &call.location(), "E-CP5C-LAW", msg);
    let arg = first_arg(call).ok_or_else(|| err("law assertion requires an argument"))?;
    let subject = arg.as_call_node().ok_or_else(|| err("unsupported law assertion"))?;
    let subj_name = std::str::from_utf8(subject.name().as_slice()).unwrap_or("");
    let var_of = |n: &ruby_prism::CallNode<'_>| -> Result<String, CompileError> {
        call_receiver_lvar(n).filter(|v| vars.contains(v)).ok_or_else(|| err("law assertion subject must be a `respond` local"))
    };
    match name {
        "assert_eq" => {
            let expected = call.arguments().and_then(|a| a.arguments().iter().nth(1)).ok_or_else(|| err("`assert_eq` requires an expected value"))?;
            match subj_name {
                "status" => Ok(LawStep::AssertStatus { var: var_of(&subject)?, status: parse_status_node(&expected).ok_or_else(|| err("invalid status value"))?, line }),
                "header" => {
                    let header = first_arg(&subject).and_then(|n| prism_util::as_string(&n)).ok_or_else(|| err("`res.header(\"name\")` expects a string"))?;
                    let value = prism_util::as_string(&expected).ok_or_else(|| err("expected header value must be a string"))?;
                    Ok(LawStep::AssertHeaderEq { var: var_of(&subject)?, header, value, line })
                }
                "body" => Ok(LawStep::AssertBodyContains { var: var_of(&subject)?, needle: prism_util::as_string(&expected).unwrap_or_default(), line }),
                _ => Err(err("unsupported `assert_eq` subject")),
            }
        }
        "assert" => match subj_name {
            "include?" => {
                let recv = subject.receiver().and_then(|r| r.as_call_node()).ok_or_else(|| err("`assert res.body.include?(\"...\")` expected"))?;
                if std::str::from_utf8(recv.name().as_slice()).unwrap_or("") != "body" {
                    return Err(err("`assert res.body.include?(\"...\")` expected"));
                }
                let needle = first_arg(&subject).and_then(|n| prism_util::as_string(&n)).ok_or_else(|| err("include? expects a string"))?;
                Ok(LawStep::AssertBodyContains { var: var_of(&recv)?, needle, line })
            }
            "header_present?" => {
                let header = first_arg(&subject).and_then(|n| prism_util::as_string(&n)).ok_or_else(|| err("header_present? expects a string"))?;
                Ok(LawStep::AssertHeaderPresent { var: var_of(&subject)?, header, line })
            }
            "!" => {
                let inner = subject.receiver().and_then(|r| r.as_call_node()).ok_or_else(|| err("unsupported negated law assertion"))?;
                if std::str::from_utf8(inner.name().as_slice()).unwrap_or("") != "header_present?" {
                    return Err(err("`assert !res.header_present?(\"...\")` expected"));
                }
                let header = first_arg(&inner).and_then(|n| prism_util::as_string(&n)).ok_or_else(|| err("header_present? expects a string"))?;
                Ok(LawStep::AssertHeaderAbsent { var: var_of(&inner)?, header, line })
            }
            "==" => {
                let recv = subject.receiver().and_then(|r| r.as_call_node()).ok_or_else(|| err("`assert res.status == 200` expected"))?;
                if std::str::from_utf8(recv.name().as_slice()).unwrap_or("") != "status" {
                    return Err(err("`assert res.status == 200` expected"));
                }
                let want = first_arg(&subject).ok_or_else(|| err("missing status value"))?;
                Ok(LawStep::AssertStatus { var: var_of(&recv)?, status: parse_status_node(&want).ok_or_else(|| err("invalid status value"))?, line })
            }
            _ => Err(err("unsupported law assertion")),
        },
        _ => Err(err("law bodies may only contain `respond` bindings and assertions")),
    }
}
