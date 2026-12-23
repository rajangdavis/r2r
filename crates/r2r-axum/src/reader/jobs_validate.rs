//! Compile-time guards for `later do` blocks, `job` bodies, Sokuryu jobs, and Sokuryu mailers.

use crate::ir::AxumIr;
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use std::collections::BTreeSet;

const HTTP_RESPONSE_HELPERS: &[&str] = &[
    "render",
    "redirect_to",
    "head",
    "text",
    "send_file",
    "send_data",
    "respond_to",
];

struct JobsWalker<'a> {
    declared: &'a BTreeSet<String>,
    mailers: &'a std::collections::BTreeMap<String, BTreeSet<String>>,
    in_job: bool,
    later_depth: usize,
    findings: Vec<(&'static str, String)>,
}

impl<'pr> ruby_prism::Visit<'pr> for JobsWalker<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice()).into_owned();
        if name == "later" {
            self.visit_later(node);
            return;
        }
        if self.later_depth > 0 && HTTP_RESPONSE_HELPERS.contains(&name.as_str()) {
            self.findings.push((
                "E-AXUM-LATER",
                format!("`{name}` is an HTTP response helper and cannot be called inside `later do ... end`; `later` runs after the response is sent"),
            ));
        }
        if self.in_job && HTTP_RESPONSE_HELPERS.contains(&name.as_str()) {
            self.findings.push((
                "E-JOBS-BODY",
                format!("`{name}` is an HTTP response helper and cannot be called inside a `job` body"),
            ));
        }
        self.check_job_enqueue(node, &name);
        self.check_mail_deliver(node, &name);
        self.check_sokuryu_batch(node, &name);
        ruby_prism::visit_call_node(self, node);
    }
}

impl JobsWalker<'_> {
    fn visit_later(&mut self, node: &ruby_prism::CallNode<'_>) {
        if node.block().is_none() {
            self.findings.push(("E-AXUM-LATER", "`later` requires a `do ... end` block".to_string()));
        } else if self.in_job {
            self.findings.push(("E-JOBS-BODY", "`later do ... end` cannot be called inside a `job` body".to_string()));
        } else if self.later_depth > 0 {
            self.findings.push(("E-AXUM-LATER", "nested `later do ... end` blocks are not supported".to_string()));
        }
        self.later_depth += 1;
        ruby_prism::visit_call_node(self, node);
        self.later_depth -= 1;
    }

    fn check_delay_kwargs(&mut self, node: &ruby_prism::CallNode<'_>) {
        let Some(args) = node.arguments() else { return };
        for arg in args.arguments().iter() {
            let Some(hash) = arg.as_keyword_hash_node() else { continue };
            for elem in hash.elements().iter() {
                let Some(assoc) = elem.as_assoc_node() else { continue };
                let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) else { continue };
                if k == "wait" || k == "wait_until" {
                    let v = assoc.value();
                    let bad_int = v.as_integer_node().and_then(|n| {
                        let s = std::str::from_utf8(n.location().as_slice()).ok()?;
                        s.replace('_', "").parse::<i64>().ok().filter(|&x| x < 0)
                    }).is_some();
                    let bad_type = v.as_string_node().is_some() || v.as_true_node().is_some() || v.as_false_node().is_some() || v.as_nil_node().is_some();
                    if bad_int || bad_type {
                        self.findings.push((
                            "E-JOBS-DELAY",
                            format!("`{k}:` expects a non-negative integer number of seconds"),
                        ));
                    }
                }
            }
        }
    }

    fn check_job_enqueue(&mut self, node: &ruby_prism::CallNode<'_>, name: &str) {
        if name != "perform_later" && name != "perform_later_in" {
            return;
        }
        self.check_delay_kwargs(node);
        if let Some(recv) = node.receiver().and_then(|r| r.as_call_node()) {
            if recv.name().as_slice() == b"set" {
                self.check_delay_kwargs(&recv);
            }
        }
        let Some(job) = enqueued_job_name(node, name) else { return };
        if job == "SokuryuJob" || job == "ActiveJob" {
            self.findings.push((
                "E-JOBS-UNKNOWN",
                format!("`{job}.{name}` requires a job name symbol as its first argument"),
            ));
            return;
        }
        if !self.declared.contains(&job) {
            self.findings.push((
                "E-JOBS-UNKNOWN",
                format!("`{name}` references unknown job `{job}`; declare it with `job :{job} do ... end`"),
            ));
        }
    }

    fn check_mail_deliver(&mut self, node: &ruby_prism::CallNode<'_>, name: &str) {
        if name == "deliver_later" || name == "deliver_now" {
            self.check_delay_kwargs(node);
            let Some(recv) = node.receiver().and_then(|r| r.as_call_node()) else { return };
            let Some(mailer_node) = recv.receiver() else { return };
            let Some(mailer) = constant_job_name(&mailer_node) else { return };
            let action = String::from_utf8_lossy(recv.name().as_slice()).into_owned();
            let Some(actions) = self.mailers.get(&mailer) else {
                self.findings.push((
                    "E-MAIL-UNKNOWN",
                    format!("`{name}` references unknown mailer `{mailer}`; declare it with `mailer :{mailer} do ... end`"),
                ));
                return;
            };
            if !actions.contains(&action) {
                self.findings.push((
                    "E-MAIL-UNKNOWN",
                    format!("`{name}` references unknown mail action `{mailer}.{action}`; declare it with `mail :{action}`"),
                ));
            }
            return;
        }
        if name == "deliver_mail" && node.receiver().is_none() {
            self.check_delay_kwargs(node);
            let pos: Vec<ruby_prism::Node<'_>> = node
                .arguments()
                .map(|args| args.arguments().iter().collect())
                .unwrap_or_default();
            let Some(mailer) = pos.first().and_then(prism_util::as_symbol_or_string) else { return };
            let Some(action) = pos.get(1).and_then(prism_util::as_symbol_or_string) else { return };
            let Some(actions) = self.mailers.get(&mailer) else {
                self.findings.push((
                    "E-MAIL-UNKNOWN",
                    format!("`deliver_mail` references unknown mailer `{mailer}`"),
                ));
                return;
            };
            if !actions.contains(&action) {
                self.findings.push((
                    "E-MAIL-UNKNOWN",
                    format!("`deliver_mail` references unknown mail action `{mailer}.{action}`"),
                ));
            }
        }
    }

    fn check_sokuryu_batch(&mut self, node: &ruby_prism::CallNode<'_>, name: &str) {
        let Some(recv) = node.receiver() else { return };
        if constant_job_name(&recv).as_deref() != Some("SokuryuBatch") {
            return;
        }
        if name == "enqueue" {
            let pos: Vec<ruby_prism::Node<'_>> = node
                .arguments()
                .map(|args| args.arguments().iter().collect())
                .unwrap_or_default();
            if let Some(job) = pos.get(1).and_then(prism_util::as_symbol_or_string) {
                if !self.declared.contains(&job) {
                    self.findings.push((
                        "E-JOBS-UNKNOWN",
                        format!("`SokuryuBatch.enqueue` references unknown job `{job}`"),
                    ));
                }
            }
        } else if name == "create" {
            let Some(args) = node.arguments() else { return };
            for arg in args.arguments().iter() {
                let Some(hash) = arg.as_keyword_hash_node() else { continue };
                for elem in hash.elements().iter() {
                    let Some(assoc) = elem.as_assoc_node() else { continue };
                    let Some(k) = prism_util::as_symbol_or_string(&assoc.key()) else { continue };
                    if k == "on_complete" || k == "on_success" {
                        if let Some(job) = prism_util::as_symbol_or_string(&assoc.value()) {
                            if !self.declared.contains(&job) {
                                self.findings.push((
                                    "E-JOBS-UNKNOWN",
                                    format!("`SokuryuBatch.create` `{k}:` references unknown job `{job}`"),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn constant_job_name(node: &ruby_prism::Node<'_>) -> Option<String> {
    let constant = node.as_constant_read_node()?;
    Some(String::from_utf8_lossy(constant.name().as_slice()).into_owned())
}

fn enqueued_job_name(node: &ruby_prism::CallNode<'_>, name: &str) -> Option<String> {
    let pos: Vec<ruby_prism::Node<'_>> = node
        .arguments()
        .map(|args| args.arguments().iter().collect())
        .unwrap_or_default();
    if name == "perform_later_in" {
        return pos.get(1).and_then(prism_util::as_symbol_or_string);
    }
    if let Some(first) = pos.first() {
        if let Some(sym) = prism_util::as_symbol_or_string(first) {
            return Some(sym);
        }
    }
    let receiver = node.receiver()?;
    if let Some(constant) = constant_job_name(&receiver) {
        return Some(constant);
    }
    let setter = receiver.as_call_node()?;
    if setter.name().as_slice() != b"set" {
        return None;
    }
    setter.receiver().and_then(|inner| constant_job_name(&inner))
}

fn scan(
    source: &str,
    line: usize,
    in_job: bool,
    declared: &BTreeSet<String>,
    mailers: &std::collections::BTreeMap<String, BTreeSet<String>>,
    findings: &mut Vec<(usize, &'static str, String)>,
) {
    if source.trim().is_empty() {
        return;
    }
    let direct = ruby_prism::parse(source.as_bytes());
    if direct.errors().next().is_none() {
        collect(&direct.node(), in_job, declared, mailers, line, findings);
        return;
    }
    let wrapped_text = format!("__r2r_route {}", source);
    let wrapped = ruby_prism::parse(wrapped_text.as_bytes());
    if wrapped.errors().next().is_some() {
        return;
    }
    collect(&wrapped.node(), in_job, declared, mailers, line, findings);
}

fn collect(
    node: &ruby_prism::Node<'_>,
    in_job: bool,
    declared: &BTreeSet<String>,
    mailers: &std::collections::BTreeMap<String, BTreeSet<String>>,
    line: usize,
    findings: &mut Vec<(usize, &'static str, String)>,
) {
    let mut walker = JobsWalker { declared, mailers, in_job, later_depth: 0, findings: Vec::new() };
    ruby_prism::Visit::visit(&mut walker, node);
    for (code, message) in walker.findings {
        findings.push((line, code, message));
    }
}

/// Reject HTTP helpers inside `later`/`job` bodies and undeclared Sokuryu job/mailer targets.
pub(crate) fn validate_jobs_and_later(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    let declared: BTreeSet<String> = ir.jobs.jobs.iter().map(|job| job.name.clone()).collect();
    let mailers: std::collections::BTreeMap<String, BTreeSet<String>> = ir
        .jobs
        .mailers
        .iter()
        .map(|m| (m.name.clone(), m.mails.iter().map(|a| a.name.clone()).collect()))
        .collect();
    let mut findings: Vec<(usize, &'static str, String)> = Vec::new();
    for route in &ir.routes {
        scan(&route.body_source, route.line, false, &declared, &mailers, &mut findings);
    }
    if let Some(ref not_found) = ir.not_found {
        scan(&not_found.body_source, not_found.line, false, &declared, &mailers, &mut findings);
    }
    for job in &ir.jobs.jobs {
        if let Some(ref body) = job.body_source {
            scan(body, job.line, true, &declared, &mailers, &mut findings);
        }
    }
    if let Some((line, code, message)) = findings.into_iter().next() {
        return Err(CompileError::from_diagnostic(super::line_diag(path, line, code, message)));
    }
    Ok(())
}
