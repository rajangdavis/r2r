use crate::ir::{
    CronSpec, JobArgSpec, JobSpec, JobsBackend, JobsIr, MailSpec, MailTransport, MailerSpec,
    DEFAULT_BACKOFF_SECS, DEFAULT_QUEUE, DEFAULT_RETRIES, MAX_BACKOFF_SECS, MAX_RETRIES,
    MIN_BACKOFF_SECS,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::effects::normalize_effects;
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::reflect::Effect;
use r2r_core::type_def_reader::{
    parse_effects_value, parse_newtype_call, parse_resource_budget_call, parse_tagged_enum_call,
};
use r2r_core::types::{ScalarType, RUST_KW};
use std::collections::BTreeSet;

const KNOWN_JOBS_DECLS: &[&str] = &[
    "set", "job", "cron", "mailer", "enum", "newtype", "budget", "resource_budget",
];

pub(crate) fn diag_loc(path: &str, src: &str, idx: &LineIndex, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, prism_util::node_token_span(idx, src, loc), code, msg))
}

fn diag_line(path: &str, line: usize, code: &str, msg: impl Into<String>) -> Diagnostic {
    let l = line.max(1);
    Diagnostic::at(path, Span { line: l, col: 1, end_line: l, end_col: 1 }, code, msg)
}

fn is_camel_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_uppercase()) && cs.all(|c| c.is_ascii_alphanumeric())
}

pub(crate) fn is_snake_ident(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub(crate) fn is_queue_ident(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_lowercase())
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub(crate) fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn parse_allowed_arg_type(ty_name: &str) -> Option<ScalarType> {
    match ty_name {
        "string" => Some(ScalarType::String),
        "i64" => Some(ScalarType::I64),
        "f64" => Some(ScalarType::F64),
        "bool" => Some(ScalarType::Bool),
        _ => None,
    }
}

pub(crate) fn parse_arg_type_diag(
    path: &str, source: &str, index: &LineIndex, loc: &ruby_prism::Location<'_>, ty_name: &str, ctx: &str,
) -> Result<ScalarType, CompileError> {
    if matches!(ty_name.strip_suffix('?').unwrap_or(ty_name), "secret_string" | "secret_bytes" | "SecretString" | "SecretBytes") {
        return Err(diag_loc(path, source, index, loc, "E-SECRET-LEAK", format!("secret type `{ty_name}` cannot be passed as a serialized `payload_json` job argument in {ctx}")));
    }
    parse_allowed_arg_type(ty_name).ok_or_else(|| diag_loc(path, source, index, loc, "E-JOBS-ARG-TYPE", format!("unsupported arg type `{ty_name}` in {ctx} (allowed: :string, :i64, :f64, :bool)")))
}

pub(crate) fn parse_arg_list(
    path: &str,
    source: &str,
    owner_label: &str,
    children: &[DslCall<'_>],
    index: &LineIndex,
) -> Result<Vec<JobArgSpec>, CompileError> {
    let mut args = Vec::with_capacity(children.len());
    let mut seen = BTreeSet::new();
    for child in children {
        if child.name != "arg" {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-SYNTAX",
                format!("unexpected `{}` inside {owner_label} (expected `arg`)", child.name),
            ));
        }
        let name = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-JOBS-ARG", "`arg` requires a snake_case name")
        })?;
        if !is_snake_ident(&name) || RUST_KW.contains(&name.as_str()) {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-JOBS-ARG",
                format!("invalid arg name `{name}` in {owner_label}: must be snake_case and not a Rust keyword"),
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-JOBS-DUP-ARG",
                format!("duplicate arg `{name}` in {owner_label}"),
            ));
        }
        let ty_name = child.pos.get(1).and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-JOBS-ARG-TYPE", "`arg` requires a type symbol (:string, :i64, :f64, :bool)")
        })?;
        let ty = parse_arg_type_diag(path, source, index, &child.loc, &ty_name, owner_label)?;
        let line = prism_util::node_token_span(index, source, &child.loc).line;
        args.push(JobArgSpec { name, ty, line });
    }
    Ok(args)
}

/// Parse a `job :SendWelcome, queue: :mailers, retries: 3, effects: %i[...] do arg ... end` call.
pub fn parse_job_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<JobSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-JOBS-NAME", "`job` requires a CamelCase job name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-JOBS-NAME",
            format!("invalid job name `{name}`: expected CamelCase non-keyword identifier"),
        ));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "queue" | "retries" | "backoff" | "priority" | "effects" | "args") {
            return Err(diag_loc(
                path, source, index, kloc, "E-SYNTAX",
                format!("unknown keyword `{k}` on `job :{name}`"),
            ));
        }
    }
    let queue = match call.kw_get("queue") {
        None => DEFAULT_QUEUE.to_string(),
        Some(n) => prism_util::as_symbol_or_string(n).ok_or_else(|| {
            diag_loc(path, source, index, &n.location(), "E-JOBS-QUEUE", "`queue:` must be a symbol or string")
        })?,
    };
    if !is_queue_ident(&queue) {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-JOBS-QUEUE",
            format!("invalid job queue `{queue}`: expected lowercase identifier (max 128 chars)"),
        ));
    }
    let retries = match call.kw_get("retries") {
        None => DEFAULT_RETRIES,
        Some(n) => {
            let raw = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-JOBS-RETRIES", "`retries:` must be an integer in 0..=50")
            })?;
            if !(0..=(MAX_RETRIES as i64)).contains(&raw) {
                return Err(diag_loc(
                    path, source, index, &n.location(), "E-JOBS-RETRIES",
                    format!("invalid `retries: {raw}` on job `{name}` (must be in 0..={MAX_RETRIES})"),
                ));
            }
            raw as u32
        }
    };
    let backoff_secs = match call.kw_get("backoff") {
        None => DEFAULT_BACKOFF_SECS,
        Some(n) => {
            let raw = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(
                    path, source, index, &n.location(), "E-JOBS-BACKOFF",
                    format!("`backoff:` must be an integer in {MIN_BACKOFF_SECS}..={MAX_BACKOFF_SECS}"),
                )
            })?;
            if !(MIN_BACKOFF_SECS as i64..=MAX_BACKOFF_SECS as i64).contains(&raw) {
                return Err(diag_loc(
                    path, source, index, &n.location(), "E-JOBS-BACKOFF",
                    format!("invalid `backoff: {raw}` on job `{name}` (must be in {MIN_BACKOFF_SECS}..={MAX_BACKOFF_SECS})"),
                ));
            }
            raw as u64
        }
    };
    let kw_priority = match call.kw_get("priority") {
        None => 0i32,
        Some(n) => {
            let raw = prism_util::as_i64(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-JOBS-PRIORITY", "`priority:` must be an integer")
            })?;
            i32::try_from(raw).map_err(|_| {
                diag_loc(path, source, index, &n.location(), "E-JOBS-PRIORITY", format!("invalid `priority: {raw}` on job `{name}`"))
            })?
        }
    };
    let declared_effects = match call.kw_get("effects") {
        None => None,
        Some(n) => Some(parse_effects_value(path, source, n)?),
    };
    let owner = format!("job `{name}`");
    let has_clauses = call.block.as_ref().is_some_and(crate::reader_clauses::block_has_job_clauses);
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    if has_clauses {
        let parsed = crate::reader_clauses::parse_job_clauses_and_body(path, source, &owner, call, index)?;
        return Ok(JobSpec {
            name,
            queue: parsed.queue_as.unwrap_or(queue),
            retries,
            backoff_secs,
            priority: parsed.priority.unwrap_or(kw_priority),
            retry_on: parsed.retry_on,
            discard_on: parsed.discard_on,
            concurrency: parsed.concurrency,
            steps: parsed.steps,
            args: parsed.args,
            body_source: parsed.body_source,
            body_params: parsed.body_params,
            effects: vec![Effect::Io],
            declared_effects,
            line,
        });
    }
    let body = crate::reader_body::parse_job_body(path, source, &owner, call, index)?;
    Ok(JobSpec {
        name,
        queue,
        retries,
        backoff_secs,
        priority: kw_priority,
        retry_on: Vec::new(),
        discard_on: Vec::new(),
        concurrency: None,
        steps: Vec::new(),
        args: body.args,
        body_source: body.body_source,
        body_params: body.body_params,
        effects: vec![Effect::Io],
        declared_effects,
        line,
    })
}

/// Parse a `mailer :UserMailer, from: "..." do mail :welcome, subject: "..." do arg ... end end` call.
pub fn parse_mailer_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<MailerSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-MAILER-NAME", "`mailer` requires a CamelCase name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-MAILER-NAME",
            format!("invalid mailer name `{name}`: expected CamelCase non-keyword identifier"),
        ));
    }
    let from_node = call.kw_get("from").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-MAILER-HEADER", format!("mailer `{name}` requires `from:`"))
    })?;
    let from = prism_util::as_string(from_node).ok_or_else(|| {
        diag_loc(path, source, index, &from_node.location(), "E-MAILER-HEADER", "`from:` must be a string")
    })?;
    if from.trim().is_empty() || has_control_char(&from) {
        return Err(diag_loc(
            path, source, index, &from_node.location(), "E-MAILER-HEADER",
            format!("invalid `from:` header on mailer `{name}`"),
        ));
    }
    let Some(ref blk) = call.block else {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-SYNTAX",
            format!("`mailer :{name}` requires a `do ... end` block with `mail` declarations"),
        ));
    };
    let children = prism_util::block_children(blk, index, path, source)?;
    let mut mails = Vec::with_capacity(children.len());
    let mut previews = Vec::new();
    let mut seen_mails = BTreeSet::new();
    for child in &children {
        if child.name == "preview" {
            previews.push(crate::reader_clauses::parse_mailer_preview(path, source, &name, child, index)?);
            continue;
        }
        if child.name != "mail" {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-SYNTAX",
                format!("unexpected `{}` inside `mailer :{name}` (expected `mail` or `preview`)", child.name),
            ));
        }
        let mname = child.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-MAILER-MAIL-NAME", "`mail` requires a snake_case name")
        })?;
        if !is_snake_ident(&mname) || RUST_KW.contains(&mname.as_str()) {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-MAILER-MAIL-NAME",
                format!("invalid mail name `{mname}` in mailer `{name}`"),
            ));
        }
        if !seen_mails.insert(mname.clone()) {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-MAILER-DUP-MAIL",
                format!("duplicate mail `{mname}` in mailer `{name}`"),
            ));
        }
        let subj_node = child.kw_get("subject").ok_or_else(|| {
            diag_loc(path, source, index, &child.loc, "E-MAILER-HEADER", format!("mail `{mname}` requires `subject:`"))
        })?;
        let subject = prism_util::as_string(subj_node).ok_or_else(|| {
            diag_loc(path, source, index, &subj_node.location(), "E-MAILER-HEADER", "`subject:` must be a string")
        })?;
        if subject.trim().is_empty() || has_control_char(&subject) {
            return Err(diag_loc(
                path, source, index, &subj_node.location(), "E-MAILER-HEADER",
                format!("invalid `subject:` header on mail `{name}::{mname}`"),
            ));
        }
        for (k, kloc, _) in &child.kw {
            if !matches!(k.as_str(), "subject" | "body" | "text" | "html" | "effects") {
                return Err(diag_loc(
                    path, source, index, kloc, "E-SYNTAX",
                    format!("unknown keyword `{k}` on `mail :{mname}` in mailer `{name}`"),
                ));
            }
        }
        if child.kw_get("body").is_some() && child.kw_get("text").is_some() {
            return Err(diag_loc(
                path, source, index, &child.loc, "E-MAILER-BODY",
                format!("cannot specify both `body:` and `text:` on mail `{name}::{mname}`"),
            ));
        }
        let body = match child.kw_get("body").or_else(|| child.kw_get("text")) {
            None => String::new(),
            Some(n) => {
                let text = prism_util::as_string(n).ok_or_else(|| {
                    diag_loc(path, source, index, &n.location(), "E-MAILER-BODY", "`body:`/`text:` must be a string")
                })?;
                if text.as_bytes().contains(&0) {
                    return Err(diag_loc(
                        path, source, index, &n.location(), "E-MAILER-BODY",
                        format!("invalid NUL byte in body on mail `{name}::{mname}`"),
                    ));
                }
                text
            }
        };
        let html_body = match child.kw_get("html") {
            None => None,
            Some(n) => {
                let html = prism_util::as_string(n).ok_or_else(|| {
                    diag_loc(path, source, index, &n.location(), "E-MAILER-BODY", "`html:` must be a string")
                })?;
                if html.as_bytes().contains(&0) {
                    return Err(diag_loc(
                        path, source, index, &n.location(), "E-MAILER-BODY",
                        format!("invalid NUL byte in `html:` on mail `{name}::{mname}`"),
                    ));
                }
                Some(html)
            }
        };
        let declared_effects = match child.kw_get("effects") {
            None => None,
            Some(n) => Some(parse_effects_value(path, source, n)?),
        };
        let (args, attachments) = match child.block {
            None => (Vec::new(), Vec::new()),
            Some(ref mblk) => {
                crate::reader_clauses::parse_mail_block(path, source, &format!("mail `{name}::{mname}`"), mblk, index)?
            }
        };
        let mline = prism_util::node_token_span(index, source, &child.loc).line;
        mails.push(MailSpec {
            name: mname,
            subject,
            body,
            html_body,
            attachments,
            args,
            effects: vec![Effect::Io],
            declared_effects,
            line: mline,
        });
    }
    for prev in &previews {
        if !seen_mails.contains(&prev.mail) {
            return Err(CompileError::from_diagnostic(diag_line(
                path,
                prev.line,
                "E-MAIL-PREVIEW",
                format!("preview references unknown mail `{}` in mailer `{name}`", prev.mail),
            )));
        }
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(MailerSpec { name, from, mails, previews, line })
}

pub use crate::emit_cron::validate_cron_schedule;

/// Parse a `cron :NightlyCleanup, schedule: "0 3 * * *", job: :CleanupJob` declaration.
pub fn parse_cron_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<CronSpec, CompileError> {
    let name = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-CRON-NAME", "`cron` requires a CamelCase name")
    })?;
    if !is_camel_ident(&name) || RUST_KW.contains(&name.as_str()) {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-CRON-NAME",
            format!("invalid cron name `{name}`: expected CamelCase non-keyword identifier"),
        ));
    }
    if call.block.is_some() {
        return Err(diag_loc(
            path, source, index, &call.loc, "E-SYNTAX",
            format!("`cron :{name}` does not accept a block"),
        ));
    }
    for (k, kloc, _) in &call.kw {
        if !matches!(k.as_str(), "schedule" | "job" | "payload") {
            return Err(diag_loc(
                path, source, index, kloc, "E-SYNTAX",
                format!("unknown keyword `{k}` on `cron :{name}`"),
            ));
        }
    }
    let sched_node = call.kw_get("schedule").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-CRON-SCHEDULE", format!("cron `{name}` requires `schedule:`"))
    })?;
    let schedule = prism_util::as_string(sched_node).ok_or_else(|| {
        diag_loc(path, source, index, &sched_node.location(), "E-CRON-SCHEDULE", "`schedule:` must be a 5-field cron string")
    })?;
    if let Err(msg) = validate_cron_schedule(&schedule) {
        return Err(diag_loc(path, source, index, &sched_node.location(), "E-CRON-SCHEDULE", msg));
    }
    let job_node = call.kw_get("job").ok_or_else(|| {
        diag_loc(path, source, index, &call.loc, "E-CRON-JOB", format!("cron `{name}` requires `job:`"))
    })?;
    let job = prism_util::as_symbol_or_string(job_node).ok_or_else(|| {
        diag_loc(path, source, index, &job_node.location(), "E-CRON-JOB", "`job:` must be a job symbol or string")
    })?;
    if !is_camel_ident(&job) {
        return Err(diag_loc(
            path, source, index, &job_node.location(), "E-CRON-JOB",
            format!("invalid target job `{job}` on cron `{name}`"),
        ));
    }
    let payload_json = match call.kw_get("payload") {
        None => "{}".to_string(),
        Some(n) => {
            let raw = prism_util::as_string(n).ok_or_else(|| {
                diag_loc(path, source, index, &n.location(), "E-CRON-PAYLOAD", "`payload:` must be a JSON string")
            })?;
            serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| {
                diag_loc(path, source, index, &n.location(), "E-CRON-PAYLOAD", format!("invalid JSON in cron `{name}` payload: {e}"))
            })?;
            raw
        }
    };
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    Ok(CronSpec { name, schedule, job, payload_json, line })
}

/// Validate jobs, crons & mailers IR: uniqueness, retry/backoff ceilings, cron syntax, and job refs.
pub fn validate_jobs_ir(path: &str, _source: &str, ir: &JobsIr) -> Result<(), CompileError> {
    let mut diags = Vec::new();
    let mut job_names = BTreeSet::new();
    for job in &ir.jobs {
        if !is_camel_ident(&job.name) || RUST_KW.contains(&job.name.as_str()) {
            diags.push(diag_line(path, job.line, "E-JOBS-NAME", format!("invalid job name `{}`", job.name)));
        }
        if !job_names.insert(job.name.as_str()) {
            diags.push(diag_line(path, job.line, "E-JOBS-DUP", format!("duplicate job `{}`", job.name)));
        }
        if job.retries > MAX_RETRIES {
            diags.push(diag_line(
                path, job.line, "E-JOBS-RETRIES",
                format!("job `{}` retries {} exceeds max {MAX_RETRIES}", job.name, job.retries),
            ));
        }
        if !(MIN_BACKOFF_SECS..=MAX_BACKOFF_SECS).contains(&job.backoff_secs) {
            diags.push(diag_line(
                path, job.line, "E-JOBS-BACKOFF",
                format!("job `{}` backoff_secs {} out of range {MIN_BACKOFF_SECS}..={MAX_BACKOFF_SECS}", job.name, job.backoff_secs),
            ));
        }
        if !is_queue_ident(&job.queue) {
            diags.push(diag_line(path, job.line, "E-JOBS-QUEUE", format!("invalid queue `{}` on job `{}`", job.queue, job.name)));
        }
        validate_args(path, &format!("job `{}`", job.name), &job.args, &mut diags);
    }

    let mut cron_names = BTreeSet::new();
    for cron in &ir.crons {
        if !is_camel_ident(&cron.name) || RUST_KW.contains(&cron.name.as_str()) {
            diags.push(diag_line(path, cron.line, "E-CRON-NAME", format!("invalid cron name `{}`", cron.name)));
        }
        if !cron_names.insert(cron.name.as_str()) {
            diags.push(diag_line(path, cron.line, "E-CRON-DUP", format!("duplicate cron `{}`", cron.name)));
        }
        if let Err(msg) = validate_cron_schedule(&cron.schedule) {
            diags.push(diag_line(path, cron.line, "E-CRON-SCHEDULE", format!("cron `{}`: {msg}", cron.name)));
        }
        if !job_names.contains(cron.job.as_str()) {
            diags.push(diag_line(
                path, cron.line, "E-CRON-UNKNOWN-JOB",
                format!("cron `{}` references undeclared job `{}`", cron.name, cron.job),
            ));
        }
        if let Err(e) = serde_json::from_str::<serde_json::Value>(&cron.payload_json) {
            diags.push(diag_line(
                path, cron.line, "E-CRON-PAYLOAD",
                format!("cron `{}` has invalid JSON payload: {e}", cron.name),
            ));
        }
    }

    let mut mailer_names = BTreeSet::new();
    for mailer in &ir.mailers {
        if !is_camel_ident(&mailer.name) || RUST_KW.contains(&mailer.name.as_str()) {
            diags.push(diag_line(path, mailer.line, "E-MAILER-NAME", format!("invalid mailer name `{}`", mailer.name)));
        }
        if !mailer_names.insert(mailer.name.as_str()) {
            diags.push(diag_line(path, mailer.line, "E-MAILER-DUP", format!("duplicate mailer `{}`", mailer.name)));
        }
        if mailer.from.trim().is_empty() || has_control_char(&mailer.from) {
            diags.push(diag_line(path, mailer.line, "E-MAILER-HEADER", format!("invalid `from:` on mailer `{}`", mailer.name)));
        }
        let mut mail_names = BTreeSet::new();
        for mail in &mailer.mails {
            if !mail_names.insert(mail.name.as_str()) {
                diags.push(diag_line(path, mail.line, "E-MAILER-DUP-MAIL", format!("duplicate mail `{}` in mailer `{}`", mail.name, mailer.name)));
            }
            validate_args(path, &format!("mail `{}::{}`", mailer.name, mail.name), &mail.args, &mut diags);
        }
    }

    if diags.is_empty() { Ok(()) } else { Err(CompileError::from_diagnostics(diags)) }
}

fn validate_args(path: &str, owner: &str, args: &[JobArgSpec], diags: &mut Vec<Diagnostic>) {
    let mut seen = BTreeSet::new();
    for a in args {
        if !is_snake_ident(&a.name) || RUST_KW.contains(&a.name.as_str()) {
            diags.push(diag_line(path, a.line, "E-JOBS-ARG", format!("invalid arg `{}` in {owner}", a.name)));
        }
        if !seen.insert(a.name.as_str()) {
            diags.push(diag_line(path, a.line, "E-JOBS-DUP-ARG", format!("duplicate arg `{}` in {owner}", a.name)));
        }
        if a.ty == ScalarType::I32 {
            diags.push(diag_line(path, a.line, "E-JOBS-ARG-TYPE", format!("unsupported arg type `:i32` on `{}` in {owner}", a.name)));
        }
    }
}

fn collect_block_call_nodes<'a>(block: &ruby_prism::BlockNode<'a>, index: &LineIndex, path: &str, source: &str) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    let Some(body) = block.body() else { return Ok(Vec::new()); };
    let Some(stmts) = body.as_statements_node() else {
        return Err(diag_loc(path, source, index, &body.location(), "E-SYNTAX", "expected DSL calls inside block"));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            return Err(diag_loc(path, source, index, &node.location(), "E-SYNTAX", "expected a DSL call statement"));
        };
        out.push(call);
    }
    Ok(out)
}

/// Parse and validate a complete `jobs "name", version: "0.1.0" do ... end` file.
pub fn read(path: &str, source: &str) -> Result<JobsIr, CompileError> {
    let parsed = ParsedFile::parse(path, source)?;
    let top = parsed.top_level_calls()?;
    if top.is_empty() {
        return Err(CompileError::new(format!("{path}: expected a top-level `jobs \"name\" do ... end` declaration")));
    }
    if top.len() > 1 {
        return Err(diag_loc(path, source, &parsed.index, &top[1].loc, "E-SYNTAX", "expected a single top-level `jobs` declaration"));
    }
    let root = &top[0];
    if root.name != "jobs" {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-ROOT", format!("expected root keyword `jobs`, found `{}`", root.name)));
    }
    let name = root.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, &parsed.index, &root.loc, "E-SYNTAX", "`jobs` requires a unit name string"))?;
    let version = root.kw_get("version").and_then(prism_util::as_string).unwrap_or_else(|| "0.1.0".to_string());
    let Some(ref root_block) = root.block else {
        return Err(diag_loc(path, source, &parsed.index, &root.loc, "E-SYNTAX", format!("`jobs \"{name}\"` requires a `do ... end` block")));
    };
    let raw_calls = collect_block_call_nodes(root_block, &parsed.index, path, source)?;
    let mut ir = JobsIr::new(name, path);
    ir.version = version;

    for raw in &raw_calls {
        let dsl = DslCall::from_call(raw, &parsed.index, path, source)?;
        if !KNOWN_JOBS_DECLS.contains(&dsl.name.as_str()) {
            return Err(diag_loc(path, source, &parsed.index, &dsl.loc, "E-DECL", format!("unknown declaration `{}` inside `jobs`", dsl.name)));
        }
        match dsl.name.as_str() {
            "set" => apply_set(path, source, &dsl, &parsed.index, &mut ir)?,
            "job" => ir.jobs.push(parse_job_call(path, source, &dsl, &parsed.index)?),
            "cron" => ir.crons.push(parse_cron_call(path, source, &dsl, &parsed.index)?),
            "mailer" => ir.mailers.push(parse_mailer_call(path, source, &dsl, &parsed.index)?),
            "enum" => ir.tagged_enums.push(parse_tagged_enum_call(path, source, raw)?),
            "newtype" => ir.newtypes.push(parse_newtype_call(path, source, raw)?),
            "budget" | "resource_budget" => ir.resource_budget = Some(parse_resource_budget_call(path, source, raw)?),
            _ => unreachable!(),
        }
    }

    if ir.backend != JobsBackend::Memory {
        for job in &mut ir.jobs {
            job.effects = normalize_effects([Effect::Io, Effect::DbWrite]);
        }
    }
    validate_jobs_ir(path, source, &ir)?;
    Ok(ir)
}

fn apply_set(path: &str, source: &str, dsl: &DslCall<'_>, index: &LineIndex, ir: &mut JobsIr) -> Result<(), CompileError> {
    let key = dsl.pos.first().and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &dsl.loc, "E-SYNTAX", "`set` requires a setting name"))?;
    let val = dsl.pos.get(1).and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| diag_loc(path, source, index, &dsl.loc, "E-SYNTAX", "`set` requires a value symbol"))?;
    match (key.as_str(), val.as_str()) {
        ("rust", "none") => ir.pure_dsl = true,
        ("rust", "allow") => ir.pure_dsl = false,
        ("fips", "strict") => ir.fips_strict = true,
        ("fips", "off") => ir.fips_strict = false,
        ("pqc", "strict") => ir.pqc_strict = true,
        ("pqc", "off") => ir.pqc_strict = false,
        ("backend", other) => {
            ir.backend = JobsBackend::from_dsl(other).ok_or_else(|| {
                diag_loc(path, source, index, &dsl.loc, "E-JOBS-BACKEND", format!("unsupported jobs backend `{other}` (expected :memory, :sqlite, :mysql, or :postgres)"))
            })?;
        }
        ("mail_transport", other) => {
            ir.mail_transport = MailTransport::from_dsl(other).ok_or_else(|| {
                diag_loc(path, source, index, &dsl.loc, "E-MAIL-TRANSPORT", format!("unsupported mail transport `{other}` (expected :dev, :smtp, or :lettre)"))
            })?;
        }
        _ => return Err(diag_loc(path, source, index, &dsl.loc, "E-SETTING", format!("unsupported setting `set :{key}, :{val}`"))),
    }
    Ok(())
}
