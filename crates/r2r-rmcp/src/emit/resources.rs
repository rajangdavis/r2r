use crate::emit::handlers::params_is_checked;
use crate::emit::otel::{emit_resource_otel_close, emit_resource_otel_open};
use crate::ir::{McpIr, ResourceSpec};
use crate::reader::body_ext::to_snake_case;
use r2r_core::body::rust_string_literal;
use std::fmt::Write as _;

pub struct TemplateVar {
    pub name: String,
    pub op: Option<char>,
    pub explode: bool,
    pub group: usize,
}

pub struct CompiledTemplate {
    pub regex_id: String,
    pub pattern: String,
    pub vars: Vec<TemplateVar>,
}

pub fn compile_template(res: &ResourceSpec) -> CompiledTemplate {
    let regex_id = format!("RE_RES_{}", to_snake_case(&res.name).to_ascii_uppercase());
    let mut pattern = String::from("^");
    let mut vars = Vec::new();
    let mut group: usize = 0;
    let bytes = res.uri.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(rel_end) = res.uri[i + 1..].find('}') {
                let inner = &res.uri[i + 1..i + 1 + rel_end];
                let (op, rest) = if let Some(r) = inner.strip_prefix('?') {
                    (Some('?'), r)
                } else if let Some(r) = inner.strip_prefix('+') {
                    (Some('+'), r)
                } else {
                    (None, inner)
                };
                let parts: Vec<(&str, bool)> = rest
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| match s.strip_suffix('*') {
                        Some(n) => (n, true),
                        None => (s, false),
                    })
                    .collect();
                match op {
                    Some('?') => {
                        group += 1;
                        pattern.push_str(r"(?:\?([^#]*))?");
                        for (name, _) in parts {
                            vars.push(TemplateVar {
                                name: name.to_string(),
                                op: Some('?'),
                                explode: false,
                                group,
                            });
                        }
                    }
                    Some('+') => {
                        group += 1;
                        pattern.push_str("([^?#]*)");
                        if let Some((name, explode)) = parts.first() {
                            vars.push(TemplateVar {
                                name: (*name).to_string(),
                                op: Some('+'),
                                explode: *explode,
                                group,
                            });
                        }
                    }
                    None => {
                        let multi = parts.len() > 1;
                        for (idx, (name, explode)) in parts.iter().enumerate() {
                            if idx > 0 {
                                pattern.push(',');
                            }
                            group += 1;
                            pattern.push_str(if multi { "([^/?#,]*)" } else { "([^/?#]*)" });
                            vars.push(TemplateVar {
                                name: (*name).to_string(),
                                op: None,
                                explode: *explode,
                                group,
                            });
                        }
                    }
                    _ => {}
                }
                i = i + 1 + rel_end + 1;
                continue;
            }
        }
        let ch = res.uri[i..].chars().next().unwrap();
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '#' | '&' | '-' | '~'
        ) {
            pattern.push('\\');
        }
        pattern.push(ch);
        i += ch.len_utf8();
    }
    pattern.push('$');
    CompiledTemplate {
        regex_id,
        pattern,
        vars,
    }
}

pub fn emit_template_helpers(out: &mut String, templates: &[(&ResourceSpec, CompiledTemplate)]) {
    let needs_query = templates
        .iter()
        .any(|(_, ct)| ct.vars.iter().any(|v| v.op == Some('?')));
    let needs_list = templates
        .iter()
        .any(|(_, ct)| ct.vars.iter().any(|v| v.explode));
    for (_, ct) in templates {
        let _ = writeln!(
            out,
            "static {}: LazyLock<Regex> = LazyLock::new(|| Regex::new({}).unwrap());",
            ct.regex_id,
            rust_string_literal(&ct.pattern)
        );
    }
    out.push_str(
        r#"
fn percent_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()));
            match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                Some(b) => out.push(b),
                None => return Err(format!("{:?} is not a valid escape", s.get(i..(i + 3).min(s.len())).unwrap_or("%"))),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "the decoded bytes are not valid UTF-8".to_string())
}

"#,
    );
    if needs_list {
        out.push_str(
            r#"fn percent_list(s: &str) -> Result<Vec<String>, String> {
    if s.is_empty() { return Ok(Vec::new()); }
    s.split(',').map(percent_decode).collect()
}

"#,
        );
    }
    if needs_query {
        out.push_str(
            r#"fn query_param(query: Option<&str>, name: &str) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key)? == name {
            if found.is_some() { return Err("it appears twice in the query".to_string()); }
            found = Some(percent_decode(value)?);
        }
    }
    Ok(found)
}

"#,
        );
    }
}

pub fn emit_resource_fn(out: &mut String, res: &ResourceSpec, ir: &McpIr) {
    let verb = if res.body.uses_async { "async fn" } else { "fn" };
    let spec = res.params.as_deref().and_then(|n| ir.find_params(n));
    let param_arg = match spec {
        Some(p) if res.is_template => format!(", params: {}", p.name),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "    #[allow(unused_variables)]\n    {verb} resource_{}(&self{param_arg}, uri: &str) -> Result<Vec<ResourceContents>, String> {{",
        res.name
    );
    if let Some(p) = spec {
        if res.is_template {
            let fnames: Vec<&str> = p.fields.iter().map(|f| f.name.as_str()).collect();
            if !fnames.is_empty() {
                let _ = writeln!(
                    out,
                    "        let {} {{ {} }} = params;",
                    p.name,
                    fnames.join(", ")
                );
            }
        }
    }
    let (open, close) = if res.body.uses_async {
        ("(async || -> ", "})().await")
    } else {
        ("(|| -> ", "})()")
    };
    let _ = writeln!(
        out,
        "        let __text: String = {open}Result<String, String> {{ Ok({}) {close}?;",
        res.body.rust_code
    );
    let mime = match &res.mime_type {
        Some(m) => format!(".with_mime_type({})", rust_string_literal(m)),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "        Ok(vec![ResourceContents::text(__text, uri){mime}])\n    }}"
    );
}

fn resource_attrs_chain(res: &ResourceSpec) -> String {
    let mut out = String::new();
    if let Some(ref t) = res.title {
        let _ = write!(out, ".with_title({})", rust_string_literal(t));
    }
    if let Some(ref d) = res.description {
        let _ = write!(out, ".with_description({})", rust_string_literal(d));
    }
    if let Some(ref m) = res.mime_type {
        let _ = write!(out, ".with_mime_type({})", rust_string_literal(m));
    }
    if !res.audience.is_empty() {
        let roles: Vec<&str> = res
            .audience
            .iter()
            .map(|a| {
                if a.eq_ignore_ascii_case("assistant") {
                    "rmcp::model::Role::Assistant"
                } else {
                    "rmcp::model::Role::User"
                }
            })
            .collect();
        let _ = write!(
            out,
            ".with_annotations(rmcp::model::Annotations::default().with_audience(vec![{}]))",
            roles.join(", ")
        );
    }
    out
}

pub fn emit_resource_handler_methods(
    out: &mut String,
    ir: &McpIr,
    templates: &[(&ResourceSpec, CompiledTemplate)],
) {
    let statics: Vec<&ResourceSpec> = ir.resources.iter().filter(|r| !r.is_template).collect();
    out.push_str("    async fn list_resources(&self, _request: Option<PaginatedRequestParams>, _context: RequestContext<RoleServer>) -> Result<ListResourcesResult, rmcp::ErrorData> {\n        Ok(ListResourcesResult {\n            resources: vec![\n");
    for res in &statics {
        let _ = writeln!(
            out,
            "                Resource::new({}, {}){},",
            rust_string_literal(&res.uri),
            rust_string_literal(&res.name),
            resource_attrs_chain(res)
        );
    }
    out.push_str("            ],\n            ..Default::default()\n        })\n    }\n");

    if !templates.is_empty() {
        out.push_str("\n    async fn list_resource_templates(&self, _request: Option<PaginatedRequestParams>, _context: RequestContext<RoleServer>) -> Result<ListResourceTemplatesResult, rmcp::ErrorData> {\n        Ok(ListResourceTemplatesResult {\n            resource_templates: vec![\n");
        for (res, _) in templates {
            let _ = writeln!(
                out,
                "                ResourceTemplate::new({}, {}){},",
                rust_string_literal(&res.uri),
                rust_string_literal(&res.name),
                resource_attrs_chain(res)
            );
        }
        out.push_str("            ],\n            ..Default::default()\n        })\n    }\n");
    }

    let ctx_arg = if ir.has_telemetry() { "context" } else { "_context" };
    let _ = writeln!(out, "\n    async fn read_resource(&self, request: ReadResourceRequestParams, {ctx_arg}: RequestContext<RoleServer>) -> Result<ReadResourceResponse, rmcp::ErrorData> {{");
    if ir.has_telemetry() {
        emit_resource_otel_open(out);
    }
    for (res, ct) in templates {
        let Some(ref pname) = res.params else {
            continue;
        };
        let checked = ir
            .find_params(pname)
            .is_some_and(|p| params_is_checked(p, ir));
        let _ = writeln!(
            out,
            "        if let Some(caps) = {}.captures(request.uri.as_str()) {{",
            ct.regex_id
        );
        let _ = writeln!(out, "            let params = {pname} {{");
        for v in &ct.vars {
            let expr = if v.op == Some('?') {
                format!(
                    "query_param(caps.get({}).map(|m| m.as_str()), {})",
                    v.group,
                    rust_string_literal(&v.name)
                )
            } else if v.explode {
                format!("percent_list(&caps[{}])", v.group)
            } else {
                format!("percent_decode(&caps[{}])", v.group)
            };
            let what = if v.op == Some('?') {
                format!("invalid query parameter '{}'", v.name)
            } else {
                format!("invalid percent-encoding in {{{{{}}}}}", v.name)
            };
            let _ = writeln!(
                out,
                r#"                {}: {expr}.map_err(|e| rmcp::ErrorData::invalid_params(format!("{what}: {{e}}"), None))?,"#,
                v.name
            );
        }
        out.push_str("            };\n");
        if checked {
            out.push_str("            if let Err(e) = params.check() { return Err(rmcp::ErrorData::invalid_params(e, None)); }\n");
        }
        let await_kw = if res.body.uses_async { ".await" } else { "" };
        let _ = writeln!(
            out,
            "            return match self.resource_{}(params, &request.uri){await_kw} {{",
            res.name
        );
        out.push_str("                Ok(contents) => Ok(ReadResourceResult::new(contents).into()),\n");
        out.push_str("                Err(e) => Err(rmcp::ErrorData::resource_not_found(e, Some(rmcp::serde_json::json!({ \"uri\": request.uri })))),\n            };\n        }\n");
    }
    out.push_str("        match request.uri.as_str() {\n");
    for res in &statics {
        let await_kw = if res.body.uses_async { ".await" } else { "" };
        let _ = writeln!(
            out,
            "            {} => match self.resource_{}(&request.uri){await_kw} {{",
            rust_string_literal(&res.uri),
            res.name
        );
        out.push_str("                Ok(contents) => Ok(ReadResourceResult::new(contents).into()),\n");
        out.push_str("                Err(e) => Err(rmcp::ErrorData::internal_error(e, None)),\n            },\n");
    }
    out.push_str("            _ => Err(rmcp::ErrorData::resource_not_found(format!(\"unknown resource {}\", request.uri), Some(rmcp::serde_json::json!({ \"uri\": request.uri })))),\n        }\n");
    if ir.has_telemetry() {
        emit_resource_otel_close(out);
    }
    out.push_str("    }\n");
}
