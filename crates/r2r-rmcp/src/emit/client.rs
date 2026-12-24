use crate::emit::cargo::RMCP_VERSION;
use crate::emit::client_template::{CLIENT_ADDR_TEMPLATE, CLIENT_RUNTIME_TEMPLATE};
use crate::ir::{McpIr, TransportSpec};
use r2r_core::body::rust_string_literal;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::types::Type;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Emitted Streamable HTTP MCP client module and required Cargo dependencies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientArtifact {
    pub source: String,
    pub default_addr: Option<String>,
    pub deps: BTreeMap<String, String>,
}

/// A single typed parameter exposed by an emitted client tool wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientParamSpec {
    pub name: String,
    pub ty: Type,
    pub optional: bool,
}

/// A callable MCP tool signature exposed on an emitted client module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientOpSpec {
    pub name: String,
    pub params: Vec<ClientParamSpec>,
}

/// Emit a real `rmcp` Streamable HTTP client module for an analyzed `McpIr`.
pub fn client_rs(
    ir: &McpIr,
    part_name: &str,
    bin_name: &str,
) -> Result<ClientArtifact, CompileError> {
    let TransportSpec::Http {
        host,
        bind,
        port,
        port_setting,
        path,
        auth_setting,
        ..
    } = &ir.transport
    else {
        let mut diag = Diagnostic::error(format!(
            "MCP server `{}` uses `:stdio` transport; client generation requires `transport :http`",
            ir.name
        ));
        diag.code = Some("E-RMCP-CLIENT-HTTP".to_string());
        return Err(CompileError::from_diagnostic(diag));
    };

    let effective_port = port_setting
        .as_deref()
        .and_then(|ps| ir.find_setting(ps))
        .and_then(|spec| spec.default.as_deref())
        .and_then(|d| d.trim().parse::<u16>().ok())
        .unwrap_or(*port);
    let connect_host = client_connect_host(bind.as_deref().unwrap_or(host.as_str()));
    let default_addr = format!("{connect_host}:{effective_port}");
    let auth_env = auth_setting.as_deref().map(|sname| {
        ir.find_setting(sname)
            .map(|s| s.env_var.clone())
            .unwrap_or_else(|| sname.to_ascii_uppercase())
    });
    let http_path = normalize_http_path(path);

    let ops: Vec<ClientOpSpec> = ir
        .tools
        .iter()
        .map(|tool| {
            let params = tool
                .params
                .as_deref()
                .and_then(|pname| ir.find_params(pname))
                .map(|spec| {
                    spec.fields
                        .iter()
                        .map(|f| ClientParamSpec {
                            name: f.name.clone(),
                            ty: f.ty.clone(),
                            optional: f.optional || f.ty.is_opt() || f.default.is_some(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            ClientOpSpec {
                name: tool.name.clone(),
                params,
            }
        })
        .collect();

    let read_only_tools: std::collections::BTreeSet<String> = ir
        .tools
        .iter()
        .filter(|tool| tool.annotations.read_only == Some(true))
        .map(|tool| tool.name.clone())
        .collect();

    Ok(render_client(
        &ir.name,
        part_name,
        bin_name,
        &http_path,
        Some(default_addr),
        auth_env.as_deref(),
        ir.effective_events_route(),
        &ops,
        &read_only_tools,
    ))
}

/// Emit a contract-only Streamable HTTP MCP client with no compiled `DEFAULT_ADDR`.
pub fn client_rs_for_contract(
    part_name: &str,
    bin_name: &str,
    ops: &[ClientOpSpec],
) -> ClientArtifact {
    let no_read_only = std::collections::BTreeSet::new();
    render_client(
        part_name,
        part_name,
        bin_name,
        "/mcp",
        None,
        None,
        None,
        ops,
        &no_read_only,
    )
}

/// Return the vetted Cargo dependencies required to compile an emitted MCP HTTP client.
pub fn client_deps() -> BTreeMap<String, String> {
    let mut deps = BTreeMap::new();
    deps.insert(
        "rmcp".to_string(),
        format!(
            r#"{{ version = "={RMCP_VERSION}", features = ["client", "transport-streamable-http-client"] }}"#
        ),
    );
    deps.insert(
        "hyper".to_string(),
        r#"{ version = "1", features = ["client", "http1"] }"#.to_string(),
    );
    deps.insert(
        "hyper-util".to_string(),
        r#"{ version = "0.1", features = ["tokio"] }"#.to_string(),
    );
    deps.insert("http-body-util".to_string(), r#""0.1""#.to_string());
    deps.insert("bytes".to_string(), r#""1""#.to_string());
    deps.insert("flate2".to_string(), r#""1.1""#.to_string());
    deps.insert("http".to_string(), r#""1""#.to_string());
    deps.insert("futures".to_string(), r#""0.3""#.to_string());
    deps.insert("sse-stream".to_string(), r#""0.2.4""#.to_string());
    deps.insert("serde_json".to_string(), r#""1""#.to_string());
    deps.insert(
        "tokio".to_string(),
        r#"{ version = "1", features = ["full"] }"#.to_string(),
    );
    deps
}

fn render_client(
    server_name: &str,
    part_name: &str,
    bin_name: &str,
    http_path: &str,
    default_addr: Option<String>,
    auth_env: Option<&str>,
    events_route: Option<&str>,
    ops: &[ClientOpSpec],
    read_only_tools: &std::collections::BTreeSet<String>,
) -> ClientArtifact {
    let default_const = match &default_addr {
        Some(addr) => format!("const DEFAULT_ADDR: &str = {};\n", rust_string_literal(addr)),
        None => String::new(),
    };
    let fallback_expr = if default_addr.is_some() {
        "Some(DEFAULT_ADDR)"
    } else {
        "None::<&'static str>"
    };
    let auth_const = match auth_env {
        Some(var) => format!("const AUTH_VAR: &str = {};\n", rust_string_literal(var)),
        None => String::new(),
    };
    let auth_config = if auth_env.is_some() {
        [
            "    let token = match std::env::var(AUTH_VAR) {",
            "        Ok(value) if !value.is_empty() => value,",
            r#"        _ => return Err(format!("the {SERVER} server requires {AUTH_VAR} to be set (bearer token)")),"#,
            "    };",
            r#"    let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}{HTTP_PATH}")).auth_header(token);"#,
        ]
        .join("\n")
    } else {
        r#"    let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}{HTTP_PATH}"));"#.to_string()
    };

    let events_route_lit = match events_route {
        Some(route) => format!("Some({})", rust_string_literal(route)),
        None => "None".to_string(),
    };
    let sse_auth = if auth_env.is_some() {
        [
            "fn sse_auth_token() -> Result<Option<String>, String> {",
            "    match std::env::var(AUTH_VAR) {",
            "        Ok(value) if !value.is_empty() => Ok(Some(value)),",
            r#"        _ => Err(format!("missing {AUTH_VAR}")),"#,
            "    }",
            "}",
        ]
        .join("\n")
    } else {
        "fn sse_auth_token() -> Result<Option<String>, String> { Ok(None) }".to_string()
    };

    let flag_name = format!("{}-addr", part_name.replace('_', "-"));
    let addr_var = format!("{}_ADDR", part_name.to_ascii_uppercase());
    let addr_fn = CLIENT_ADDR_TEMPLATE
        .replace("__FLAG__", &rust_string_literal(&flag_name))
        .replace("__DEFAULT__", fallback_expr)
        .replace("__PART__", &rust_string_literal(part_name));

    let mut source = CLIENT_RUNTIME_TEMPLATE
        .replace("__DEFAULT_ADDR__", &default_const)
        .replace("__AUTH_VAR__", &auth_const)
        .replace("__ADDR_FN__", &addr_fn)
        .replace("__CLIENT_CONFIG__", &auth_config)
        .replace("__NAME__", &rust_string_literal(server_name))
        .replace("__BIN__", &rust_string_literal(bin_name))
        .replace("__ADDR_VAR__", &rust_string_literal(&addr_var))
        .replace("__PART_NAME__", &rust_string_literal(part_name))
        .replace("__EVENTS_ROUTE__", &events_route_lit)
        .replace("__SSE_AUTH__", &sse_auth)
        .replace("__HTTP_PATH__", &rust_string_literal(http_path));

    for op in ops {
        source.push('\n');
        render_client_op(&mut source, op, read_only_tools.contains(&op.name));
    }

    ClientArtifact {
        source,
        default_addr,
        deps: client_deps(),
    }
}

fn render_client_op(out: &mut String, op: &ClientOpSpec, read_only: bool) {
    let sig_params: Vec<String> = op
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, client_param_type(&p.ty, p.optional)))
        .collect();
    let mut_kw = if op.params.is_empty() { "" } else { "mut " };
    let _ = writeln!(
        out,
        "pub async fn {}({}) -> Result<String, String> {{",
        op.name,
        sig_params.join(", ")
    );
    let _ = writeln!(out, "    let {mut_kw}args = serde_json::Map::new();");
    for p in &op.params {
        let key_lit = rust_string_literal(&p.name);
        if p.optional || p.ty.is_opt() {
            let _ = writeln!(out, "    if let Some(v) = {} {{", p.name);
            let _ = writeln!(
                out,
                "        args.insert({key_lit}.to_string(), serde_json::json!(v));"
            );
            let _ = writeln!(out, "    }}");
        } else {
            let _ = writeln!(
                out,
                "    args.insert({key_lit}.to_string(), serde_json::json!({}));",
                p.name
            );
        }
    }
    let _ = writeln!(
        out,
        "    call({}, args, {read_only}).await",
        rust_string_literal(&op.name)
    );
    let _ = writeln!(out, "}}");
}

fn client_param_type(ty: &Type, optional: bool) -> String {
    match ty {
        Type::Opt(inner) => format!("Option<{}>", client_base_type(inner)),
        other if optional => format!("Option<{}>", client_base_type(other)),
        other => client_base_type(other),
    }
}

fn client_base_type(ty: &Type) -> String {
    match ty {
        Type::Scalar(s) => s.as_rust().to_string(),
        Type::List(inner) => format!("Vec<{}>", client_base_type(inner)),
        Type::Map(inner) => format!("std::collections::BTreeMap<String, {}>", client_base_type(inner)),
        Type::Set(inner) => format!("std::collections::BTreeSet<{}>", client_base_type(inner)),
        Type::Opt(inner) => format!("Option<{}>", client_base_type(inner)),
        Type::Enum { scalar, .. } | Type::Newtype { inner: scalar, .. } => scalar.as_rust().to_string(),
        Type::Struct(_) | Type::TaggedEnum(_) | Type::Opaque(_) | Type::Secret(_) => "serde_json::Value".to_string(),
        Type::Result(_, _) | Type::Nil | Type::Unit | Type::IntLit => "serde_json::Value".to_string(),
    }
}

fn client_connect_host(raw: &str) -> String {
    if raw == "0.0.0.0" || raw.is_empty() {
        "127.0.0.1".to_string()
    } else if raw == "::" || raw == "[::]" {
        "[::1]".to_string()
    } else if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{raw}]")
    } else {
        raw.to_string()
    }
}

fn normalize_http_path(path: &str) -> String {
    if path.is_empty() {
        "/mcp".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}
