use crate::ir::McpIr;
use std::fmt::Write as _;

/// Returns true if any tool, resource, prompt, or helper emits a call to mcp_progress.
pub fn uses_progress(ir: &McpIr) -> bool {
    ir.tools.iter().any(|t| t.body.rust_code.contains("mcp_progress("))
        || ir.helpers.iter().any(|h| h.body.rust_code.contains("mcp_progress("))
}

/// Returns true if any tool, resource, prompt, or helper emits a call to mcp_http_fetch.
pub fn uses_http_fetch(ir: &McpIr) -> bool {
    ir.tools.iter().any(|t| t.body.rust_code.contains("mcp_http_fetch("))
        || ir.resources.iter().any(|r| r.body.rust_code.contains("mcp_http_fetch("))
        || ir.helpers.iter().any(|h| h.body.rust_code.contains("mcp_http_fetch("))
        || ir.prompts.iter().any(|p| p.messages.iter().any(|m| m.body.rust_code.contains("mcp_http_fetch(")))
}

/// Emit the dual-mode elicitation runtime supporting both stdio server-to-client
/// create_elicitation and Streamable HTTP SEP-2322 MRTR InputRequiredResult rounds.
pub fn emit_elicit_runtime(out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "struct ElicitAnswer {{");
    let _ = writeln!(out, "    action: String,");
    let _ = writeln!(out, "    content: Option<serde_json::Value>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "struct ElicitState {{");
    let _ = writeln!(out, "    step: usize,");
    let _ = writeln!(out, "    request_state: Option<String>,");
    let _ = writeln!(out, "    input_responses: rmcp::handler::server::tool::InputResponses,");
    let _ = writeln!(out, "    pending: Option<rmcp::model::InputRequiredResult>,");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "impl ElicitState {{");
    let _ = writeln!(
        out,
        "    fn new(request_state: Option<String>, input_responses: rmcp::handler::server::tool::InputResponses) -> Self {{"
    );
    let _ = writeln!(
        out,
        "        Self {{ step: 0, request_state, input_responses, pending: None }}"
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "async fn elicit_call(");
    let _ = writeln!(out, "    ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,");
    let _ = writeln!(out, "    state: &mut ElicitState,");
    let _ = writeln!(out, "    message: String,");
    let _ = writeln!(out, "    schema: serde_json::Value,");
    let _ = writeln!(out, ") -> Result<ElicitAnswer, String> {{");
    let _ = writeln!(
        out,
        "    let requested_schema = rmcp::serde_json::from_value::<rmcp::model::ElicitationSchema>(schema)"
    );
    let _ = writeln!(
        out,
        r#"        .map_err(|e| format!("elicitation schema is not valid: {{e}}"))?;"#
    );
    let _ = writeln!(
        out,
        "    let req_params = rmcp::model::ElicitRequestParams::FormElicitationParams {{"
    );
    let _ = writeln!(out, "        meta: None,");
    let _ = writeln!(out, "        message,");
    let _ = writeln!(out, "        requested_schema,");
    let _ = writeln!(out, "    }};");
    let _ = writeln!(
        out,
        "    let elicit = if ctx.protocol_version().is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28) {{"
    );
    let _ = writeln!(out, "        let step = state.step;");
    let _ = writeln!(out, "        state.step += 1;");
    let _ = writeln!(out, "        if step > 0 {{");
    let _ = writeln!(
        out,
        r#"            return Err("multiple sequential elicit() calls in one tool body are not supported over MCP 2026-07-28 MRTR".to_string());"#
    );
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, r#"        let key = format!("elicit_{{step}}");"#);
    let _ = writeln!(out, r#"        let expected_state = format!("elicit:{{step}}");"#);
    let _ = writeln!(
        out,
        "        if let Some(raw) = (state.request_state.as_deref() == Some(expected_state.as_str()))"
    );
    let _ = writeln!(
        out,
        "            .then(|| state.input_responses.0.as_ref().and_then(|m| m.get(&key)))"
    );
    let _ = writeln!(out, "            .flatten()");
    let _ = writeln!(out, "        {{");
    let _ = writeln!(
        out,
        "            rmcp::serde_json::from_value::<rmcp::model::ElicitResult>(raw.clone())"
    );
    let _ = writeln!(
        out,
        r#"                .map_err(|e| format!("invalid elicitation response: {{e}}"))?"#
    );
    let _ = writeln!(out, "        }} else {{");
    let _ = writeln!(out, "            let mut reqs = rmcp::model::InputRequests::new();");
    let _ = writeln!(
        out,
        "            reqs.insert(key, rmcp::model::InputRequest::Elicitation(rmcp::model::ElicitRequest::new(req_params)));"
    );
    let _ = writeln!(
        out,
        "            state.pending = Some(rmcp::model::InputRequiredResult::new(Some(reqs), Some(expected_state)));"
    );
    let _ = writeln!(out, "            return Err(String::new());");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(
        out,
        r#"        ctx.peer.create_elicitation(req_params).await.map_err(|e| format!("elicitation failed: {{e}}"))?"#
    );
    let _ = writeln!(out, "    }};");
    let _ = writeln!(out, "    let action = match elicit.action {{");
    let _ = writeln!(out, r#"        rmcp::model::ElicitationAction::Accept => "accept","#);
    let _ = writeln!(out, r#"        rmcp::model::ElicitationAction::Decline => "decline","#);
    let _ = writeln!(out, r#"        rmcp::model::ElicitationAction::Cancel => "cancel","#);
    let _ = writeln!(out, r#"        _ => "unknown","#);
    let _ = writeln!(out, "    }}.to_string();");
    let _ = writeln!(
        out,
        "    Ok(ElicitAnswer {{ action, content: elicit.content }})"
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

/// Emit the MCP progress notification helper used by progress(...) statements.
pub fn emit_progress_runtime(out: &mut String) {
    let _ = writeln!(out, "async fn mcp_progress(");
    let _ = writeln!(out, "    ctx: &rmcp::service::RequestContext<rmcp::RoleServer>,");
    let _ = writeln!(out, "    progress: f64,");
    let _ = writeln!(out, "    total: Option<f64>,");
    let _ = writeln!(out, "    message: Option<String>,");
    let _ = writeln!(out, ") -> Result<(), String> {{");
    let _ = writeln!(out, "    if let Some(token) = ctx.meta.get_progress_token() {{");
    let _ = writeln!(
        out,
        "        let mut param = rmcp::model::ProgressNotificationParam::new(token, progress);"
    );
    let _ = writeln!(out, "        if let Some(t) = total {{");
    let _ = writeln!(out, "            param = param.with_total(t);");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        if let Some(m) = message {{");
    let _ = writeln!(out, "            param = param.with_message(m);");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        ctx.peer");
    let _ = writeln!(out, "            .notify_progress(param)");
    let _ = writeln!(out, "            .await");
    let _ = writeln!(
        out,
        r#"            .map_err(|e| format!("progress notification failed: {{e}}"))?;"#
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(())");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

/// Emit a lightweight fallback helper when a tool body uses fetch/http_get/http_post.
pub fn emit_http_fetch_runtime(out: &mut String) {
    let _ = writeln!(out, "async fn mcp_http_fetch(url: &str) -> Result<String, String> {{");
    let _ = writeln!(
        out,
        r#"    Err(format!("http fetch for {{url}} requires a configured HTTP binding"))"#
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
