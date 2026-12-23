//! Job and mailer body clause parsers (`priority`, `queue_as`, `retry_on`,
//! `discard_on`, `limits_concurrency`, `step`, `attachment`, `preview`).

use crate::ir::{
    ConcurrencyLimit, DiscardRule, JobArgSpec, MailAttachmentSpec, MailerPreviewSpec, RetryRule,
    MAX_RETRIES,
};
use crate::reader::{diag_loc, has_control_char, is_queue_ident, is_snake_ident, parse_arg_list, parse_arg_type_diag};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_core::types::RUST_KW;
use std::collections::{BTreeMap, BTreeSet};

const JOB_CLAUSE_NAMES: &[&str] = &[
    "priority",
    "queue_as",
    "retry_on",
    "discard_on",
    "limits_concurrency",
    "step",
];

/// Parsed job body clauses plus argument/perform extraction.
pub(crate) struct ParsedJobClauses {
    pub priority: Option<i32>,
    pub queue_as: Option<String>,
    pub retry_on: Vec<RetryRule>,
    pub discard_on: Vec<DiscardRule>,
    pub concurrency: Option<ConcurrencyLimit>,
    pub steps: Vec<String>,
    pub args: Vec<JobArgSpec>,
    pub body_source: Option<String>,
    pub body_params: Vec<String>,
}

/// Return true if `block` contains any Sokuryu job policy/step clauses.
pub(crate) fn block_has_job_clauses(block: &ruby_prism::BlockNode<'_>) -> bool {
    let Some(body) = block.body() else { return false };
    let Some(stmts) = body.as_statements_node() else { return false };
    for node in stmts.body().iter() {
        if let Some(call) = node.as_call_node() {
            if call.receiver().is_none() {
                let name = String::from_utf8_lossy(call.name().as_slice());
                if JOB_CLAUSE_NAMES.contains(&name.as_ref()) {
                    return true;
                }
            }
        }
    }
    false
}

fn scalar_to_string(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return Some(s);
    }
    if let Some(i) = prism_util::as_i64(node) {
        return Some(i.to_string());
    }
    if let Some(b) = prism_util::as_bool(node) {
        return Some(b.to_string());
    }
    None
}

fn parse_priority_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<i32, CompileError> {
    let raw = dsl.pos.first().and_then(prism_util::as_i64).ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-PRIORITY", format!("`priority` on {owner} requires an integer"))
    })?;
    i32::try_from(raw).map_err(|_| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-PRIORITY", format!("`priority {raw}` on {owner} is out of i32 range"))
    })
}

fn parse_queue_as_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<String, CompileError> {
    let q = dsl.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-QUEUE", format!("`queue_as` on {owner} requires a symbol or string"))
    })?;
    if !is_queue_ident(&q) {
        return Err(diag_loc(
            path, source, index, &dsl.loc, "E-JOBS-QUEUE",
            format!("invalid `queue_as :{q}` on {owner}: expected lowercase identifier (max 128 chars)"),
        ));
    }
    Ok(q)
}

fn parse_retry_on_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<RetryRule, CompileError> {
    let error = dsl.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-RETRY", format!("`retry_on` on {owner} requires an error class symbol or string"))
    })?;
    if error.trim().is_empty() || has_control_char(&error) {
        return Err(diag_loc(path, source, index, &dsl.loc, "E-JOBS-RETRY", format!("invalid error class in `retry_on` on {owner}")));
    }
    for (k, kloc, _) in &dsl.kw {
        if !matches!(k.as_str(), "wait" | "attempts") {
            return Err(diag_loc(path, source, index, kloc, "E-JOBS-RETRY", format!("unknown keyword `{k}` on `retry_on`")));
        }
    }
    let (wait_secs, polynomial) = match dsl.kw_get("wait") {
        None => (3u64, false),
        Some(n) => {
            if let Some(sym) = prism_util::as_symbol_or_string(n) {
                if sym == "polynomially_longer" {
                    (0u64, true)
                } else {
                    return Err(diag_loc(path, source, index, &n.location(), "E-JOBS-RETRY", format!("invalid `wait: :{sym}` on `retry_on`")));
                }
            } else {
                let secs = r2r_core::parse_duration_secs(
                    path,
                    source,
                    n,
                    index,
                    "E-JOBS-RETRY",
                    "wait:",
                    true,
                    false,
                )?
                .unwrap_or(0);
                (secs as u64, false)
            }
        }
    };
    let attempts = match dsl.kw_get("attempts") {
        None => 5u32,
        Some(n) => {
            let raw = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-JOBS-RETRY", "`attempts:` must be an integer")
            })?;
            if raw < 1 || raw > MAX_RETRIES as i64 {
                return Err(diag_loc(
                    path, source, index, &n.location(), "E-JOBS-RETRY",
                    format!("`attempts: {raw}` must be in 1..={MAX_RETRIES}"),
                ));
            }
            raw as u32
        }
    };
    Ok(RetryRule { error, wait_secs, attempts, polynomial })
}

fn parse_discard_on_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<DiscardRule, CompileError> {
    let error = dsl.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-DISCARD", format!("`discard_on` on {owner} requires an error class"))
    })?;
    if error.trim().is_empty() || has_control_char(&error) {
        return Err(diag_loc(path, source, index, &dsl.loc, "E-JOBS-DISCARD", format!("invalid error class in `discard_on` on {owner}")));
    }
    for (k, kloc, _) in &dsl.kw {
        if k != "dlq" {
            return Err(diag_loc(path, source, index, kloc, "E-JOBS-DISCARD", format!("unknown keyword `{k}` on `discard_on`")));
        }
    }
    let dlq = match dsl.kw_get("dlq") {
        None => false,
        Some(n) => prism_util::as_bool(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-JOBS-DISCARD", "`dlq:` must be a boolean")
        })?,
    };
    Ok(DiscardRule { error, dlq })
}

fn parse_concurrency_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<ConcurrencyLimit, CompileError> {
    for (k, kloc, _) in &dsl.kw {
        if !matches!(k.as_str(), "to" | "key" | "duration") {
            return Err(diag_loc(path, source, index, kloc, "E-JOBS-CONCURRENCY", format!("unknown keyword `{k}` on `limits_concurrency`")));
        }
    }
    let to_node = dsl.kw_get("to").ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-CONCURRENCY", format!("`limits_concurrency` on {owner} requires `to:`"))
    })?;
    let to_raw = prism_util::as_i64(to_node).ok_or_else(|| {
        diag_loc(path, source, index, &to_node.location(), "E-JOBS-CONCURRENCY", "`to:` must be an integer >= 1")
    })?;
    if to_raw < 1 || to_raw > u32::MAX as i64 {
        return Err(diag_loc(path, source, index, &to_node.location(), "E-JOBS-CONCURRENCY", "`to:` must be >= 1"));
    }
    let key_node = dsl.kw_get("key").ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-CONCURRENCY", format!("`limits_concurrency` on {owner} requires `key:`"))
    })?;
    let key = prism_util::as_symbol_or_string(key_node).ok_or_else(|| {
        diag_loc(path, source, index, &key_node.location(), "E-JOBS-CONCURRENCY", "`key:` must be a symbol or string")
    })?;
    if key.trim().is_empty() || has_control_char(&key) {
        return Err(diag_loc(path, source, index, &key_node.location(), "E-JOBS-CONCURRENCY", "`key:` must be non-empty"));
    }
    let dur_raw = match dsl.kw_get("duration") {
        None => 300i64,
        Some(n) => prism_util::as_i64(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-JOBS-CONCURRENCY", "`duration:` must be an integer >= 1")
        })?,
    };
    if dur_raw < 1 {
        return Err(diag_loc(path, source, index, &dsl.loc, "E-JOBS-CONCURRENCY", "`duration:` must be >= 1"));
    }
    Ok(ConcurrencyLimit { limit: to_raw as u32, key, duration_secs: dur_raw as u64 })
}

fn parse_step_clause(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
    owner: &str,
    seen: &mut BTreeSet<String>,
    index: &LineIndex,
) -> Result<String, CompileError> {
    let step = dsl.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &dsl.loc, "E-JOBS-STEP", format!("`step` on {owner} requires a step name"))
    })?;
    if !is_snake_ident(&step) || RUST_KW.contains(&step.as_str()) {
        return Err(diag_loc(
            path, source, index, &dsl.loc, "E-JOBS-STEP",
            format!("invalid step `{step}` on {owner}: expected snake_case identifier"),
        ));
    }
    if !seen.insert(step.clone()) {
        return Err(diag_loc(
            path, source, index, &dsl.loc, "E-JOBS-STEP",
            format!("duplicate step `{step}` on {owner}"),
        ));
    }
    Ok(step)
}

fn parse_args_hash_clauses(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    owner: &str,
    index: &LineIndex,
) -> Result<Vec<JobArgSpec>, CompileError> {
    let Some(hash) = node.as_hash_node() else {
        return Err(diag_loc(path, source, index, &node.location(), "E-JOBS-ARGS", format!("`args:` on {owner} must be a hash")));
    };
    let mut args = Vec::new();
    let mut seen = BTreeSet::new();
    for elem in hash.elements().iter() {
        let Some(assoc) = elem.as_assoc_node() else {
            return Err(diag_loc(path, source, index, &elem.location(), "E-JOBS-ARGS", format!("unexpected entry in `args:` on {owner}")));
        };
        let name = prism_util::as_symbol_or_string(&assoc.key()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.key().location(), "E-JOBS-ARGS", format!("`args:` key on {owner} must be snake_case"))
        })?;
        if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) || !seen.insert(name.clone()) {
            return Err(diag_loc(path, source, index, &assoc.key().location(), "E-JOBS-ARGS", format!("invalid or duplicate `args:` key `{name}` on {owner}")));
        }
        let ty_name = prism_util::as_symbol_or_string(&assoc.value()).ok_or_else(|| {
            diag_loc(path, source, index, &assoc.value().location(), "E-JOBS-ARG-TYPE", format!("`args:` value for `{name}` must be a type symbol"))
        })?;
        let ty = parse_arg_type_diag(path, source, index, &assoc.value().location(), &ty_name, &format!("`{name}` on {owner}"))?;
        let line = prism_util::node_token_span(index, source, &assoc.location()).line;
        args.push(JobArgSpec { name, ty, line });
    }
    Ok(args)
}

/// Parse job policy/step clauses together with `arg`/`perform`/`args:` inside a `job` block.
pub(crate) fn parse_job_clauses_and_body(
    path: &str,
    source: &str,
    owner: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<ParsedJobClauses, CompileError> {
    let mut out = ParsedJobClauses {
        priority: None,
        queue_as: None,
        retry_on: Vec::new(),
        discard_on: Vec::new(),
        concurrency: None,
        steps: Vec::new(),
        args: Vec::new(),
        body_source: None,
        body_params: Vec::new(),
    };
    let Some(blk) = call.block.as_ref() else {
        return Ok(out);
    };
    let mut arg_dsls = Vec::new();
    let mut perform: Option<ruby_prism::CallNode<'_>> = None;
    let mut other_sources = Vec::new();
    let mut seen_steps = BTreeSet::new();
    if let Some(body) = blk.body() {
        if let Some(stmts) = body.as_statements_node() {
            for node in stmts.body().iter() {
                if let Some(c) = node.as_call_node() {
                    if c.receiver().is_none() {
                        let cname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
                        if JOB_CLAUSE_NAMES.contains(&cname.as_str()) {
                            let dsl = DslCall::from_call(&c, index, path, source)?;
                            match cname.as_str() {
                                "priority" => out.priority = Some(parse_priority_clause(path, source, &dsl, owner, index)?),
                                "queue_as" => out.queue_as = Some(parse_queue_as_clause(path, source, &dsl, owner, index)?),
                                "retry_on" => out.retry_on.push(parse_retry_on_clause(path, source, &dsl, owner, index)?),
                                "discard_on" => out.discard_on.push(parse_discard_on_clause(path, source, &dsl, owner, index)?),
                                "limits_concurrency" => {
                                    if out.concurrency.is_some() {
                                        return Err(diag_loc(path, source, index, &dsl.loc, "E-JOBS-CONCURRENCY", format!("duplicate `limits_concurrency` on {owner}")));
                                    }
                                    out.concurrency = Some(parse_concurrency_clause(path, source, &dsl, owner, index)?);
                                }
                                "step" => out.steps.push(parse_step_clause(path, source, &dsl, owner, &mut seen_steps, index)?),
                                _ => {}
                            }
                            continue;
                        } else if cname == "arg" {
                            arg_dsls.push(DslCall::from_call(&c, index, path, source)?);
                            continue;
                        } else if cname == "perform" {
                            if perform.is_some() || c.block().is_none() {
                                return Err(diag_loc(path, source, index, &c.location(), "E-JOBS-BODY", format!("invalid or duplicate `perform` on {owner}")));
                            }
                            perform = Some(c);
                            continue;
                        }
                    }
                }
                let (s, e) = prism_util::loc_byte_range(source, &node.location());
                if let Some(txt) = source.get(s..e) {
                    let trimmed = txt.trim();
                    if !trimmed.is_empty() {
                        other_sources.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    if let Some(kw_args) = call.kw_get("args") {
        if !arg_dsls.is_empty() || perform.is_some() {
            return Err(diag_loc(path, source, index, &call.loc, "E-JOBS-ARGS", format!("cannot combine `args:` with `arg`/`perform` on {owner}")));
        }
        out.args = parse_args_hash_clauses(path, source, kw_args, owner, index)?;
        out.body_params = out.args.iter().map(|a| a.name.clone()).collect();
        if !other_sources.is_empty() {
            out.body_source = Some(other_sources.join("\n"));
        }
        return Ok(out);
    }
    if let Some(perf) = perform {
        if !other_sources.is_empty() {
            return Err(diag_loc(path, source, index, &call.loc, "E-JOBS-BODY", format!("unexpected statement alongside `perform` on {owner}")));
        }
        out.args = parse_arg_list(path, source, owner, &arg_dsls, index)?;
        out.body_params = out.args.iter().map(|a| a.name.clone()).collect();
        out.body_source = perf.block().and_then(|b| b.as_block_node()).and_then(|b| b.body()).map(|b| {
            let (s, e) = prism_util::loc_byte_range(source, &b.location());
            source.get(s..e).unwrap_or("").trim().to_string()
        }).filter(|s| !s.is_empty());
        return Ok(out);
    }
    if !other_sources.is_empty() {
        if !arg_dsls.is_empty() {
            return Err(diag_loc(path, source, index, &call.loc, "E-JOBS-ARGS", format!("cannot mix `arg` declarations with an executable body on {owner}")));
        }
        out.body_source = Some(other_sources.join("\n"));
        return Ok(out);
    }
    out.args = parse_arg_list(path, source, owner, &arg_dsls, index)?;
    Ok(out)
}

/// Parse `arg` and `attachment` declarations inside a `mail :name do ... end` block.
pub(crate) fn parse_mail_block(
    path: &str,
    source: &str,
    owner: &str,
    block: &ruby_prism::BlockNode<'_>,
    index: &LineIndex,
) -> Result<(Vec<JobArgSpec>, Vec<MailAttachmentSpec>), CompileError> {
    let children = prism_util::block_children(block, index, path, source)?;
    let mut arg_dsls = Vec::new();
    let mut attachments = Vec::new();
    for child in children {
        if child.name == "attachment" {
            let filename = child
                .pos
                .first()
                .and_then(prism_util::as_string)
                .or_else(|| child.kw_get("filename").and_then(prism_util::as_string))
                .ok_or_else(|| {
                    diag_loc(path, source, index, &child.loc, "E-MAILER-ATTACHMENT", format!("`attachment` on {owner} requires a filename string"))
                })?;
            if filename.trim().is_empty() || has_control_char(&filename) {
                return Err(diag_loc(path, source, index, &child.loc, "E-MAILER-ATTACHMENT", format!("invalid attachment filename on {owner}")));
            }
            let content_type = match child.kw_get("content_type") {
                None => "application/octet-stream".to_string(),
                Some(n) => prism_util::as_string(n).ok_or_else(|| {
                    diag_loc(path, source, index, &n.location(), "E-MAILER-ATTACHMENT", "`content_type:` must be a string")
                })?,
            };
            if content_type.trim().is_empty() || has_control_char(&content_type) {
                return Err(diag_loc(path, source, index, &child.loc, "E-MAILER-ATTACHMENT", format!("invalid attachment content_type on {owner}")));
            }
            attachments.push(MailAttachmentSpec { filename, content_type });
        } else {
            arg_dsls.push(child);
        }
    }
    let args = parse_arg_list(path, source, owner, &arg_dsls, index)?;
    Ok((args, attachments))
}

/// Parse a `preview :welcome, to: "alice@example.com", name: "Alice"` declaration inside `mailer`.
pub(crate) fn parse_mailer_preview(
    path: &str,
    source: &str,
    mailer_name: &str,
    child: &DslCall<'_>,
    index: &LineIndex,
) -> Result<MailerPreviewSpec, CompileError> {
    let mail = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &child.loc, "E-MAIL-PREVIEW", format!("`preview` in mailer `{mailer_name}` requires a mail name"))
    })?;
    let mut params = BTreeMap::new();
    for (k, kloc, v) in &child.kw {
        let val = scalar_to_string(v).ok_or_else(|| {
            diag_loc(path, source, index, kloc, "E-MAIL-PREVIEW", format!("preview param `{k}` must be a string, symbol, integer, or boolean"))
        })?;
        params.insert(k.clone(), val);
    }
    let line = prism_util::node_token_span(index, source, &child.loc).line;
    Ok(MailerPreviewSpec { mail, params, line })
}

#[cfg(test)]
mod tests {
    #[test]
    fn retry_on_wait_supports_duration_literals_and_rejects_invalid() {
        let ok_src = r##"jobs "dur_retry" do
  job :RetryJob do
    retry_on :TimeoutError, wait: 30.seconds, attempts: 3
    retry_on "Transient", wait: 2.minutes
    retry_on :ZeroWait, wait: 0.seconds
    retry_on :RateLimitError, wait: :polynomially_longer, attempts: 4
    arg :id, :i64
  end
end"##;
        let ir = crate::compile("dur_retry.rbst", ok_src).expect("retry_on durations compile");
        let rules = &ir.jobs[0].retry_on;
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].wait_secs, 30);
        assert!(!rules[0].polynomial);
        assert_eq!(rules[1].wait_secs, 120);
        assert!(!rules[1].polynomial);
        assert_eq!(rules[2].wait_secs, 0);
        assert!(!rules[2].polynomial);
        assert_eq!(rules[3].wait_secs, 0);
        assert!(rules[3].polynomial);

        let neg_src = r##"jobs "neg_retry" do
  job :RetryJob do
    retry_on :TimeoutError, wait: -1.seconds
    arg :id, :i64
  end
end"##;
        let neg_err = crate::compile("neg_retry.rbst", neg_src).unwrap_err();
        assert_eq!(neg_err.diagnostics[0].code.as_deref(), Some("E-JOBS-RETRY"));

        let sub_src = r##"jobs "sub_retry" do
  job :RetryJob do
    retry_on :TimeoutError, wait: 250.milliseconds
    arg :id, :i64
  end
end"##;
        let sub_err = crate::compile("sub_retry.rbst", sub_src).unwrap_err();
        assert_eq!(sub_err.diagnostics[0].code.as_deref(), Some("E-JOBS-RETRY"));
    }
}
