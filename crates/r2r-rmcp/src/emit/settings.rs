use crate::ir::{EnvSpec, McpIr, TransportSpec};
use r2r_core::body::rust_string_literal;
use r2r_core::types::{ScalarType, Type};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Return the settings that belong in the process-wide Settings struct
/// (excluding settings used solely as transport :http, port: setting(:...)).
pub fn active_settings(ir: &McpIr) -> Vec<&EnvSpec> {
    let port_setting = match &ir.transport {
        TransportSpec::Http { port_setting, .. } => port_setting.as_deref(),
        TransportSpec::Stdio => None,
    };
    let auth_setting = match &ir.transport {
        TransportSpec::Http { auth_setting, .. } => auth_setting.as_deref(),
        TransportSpec::Stdio => None,
    };
    let mut used: BTreeSet<&str> = BTreeSet::new();
    if let Some(a) = auth_setting {
        used.insert(a);
    }
    for t in &ir.tools {
        for s in &t.body.used_settings {
            used.insert(s.as_str());
        }
    }
    for r in &ir.resources {
        for s in &r.body.used_settings {
            used.insert(s.as_str());
        }
    }
    for p in &ir.prompts {
        for m in &p.messages {
            for s in &m.body.used_settings {
                used.insert(s.as_str());
            }
        }
    }
    for h in &ir.helpers {
        for s in &h.body.used_settings {
            used.insert(s.as_str());
        }
    }

    ir.envs
        .iter()
        .filter(|e| {
            if port_setting == Some(e.name.as_str()) && !used.contains(e.name.as_str()) {
                false
            } else {
                true
            }
        })
        .collect()
}

pub fn has_settings(ir: &McpIr) -> bool {
    !active_settings(ir).is_empty()
}

/// Emit Settings, SETTINGS OnceLock, settings(), and fail-closed load_settings().
pub fn emit_settings_runtime(out: &mut String, ir: &McpIr) {
    let list = active_settings(ir);
    if list.is_empty() {
        return;
    }

    let has_typed = list.iter().any(|s| is_typed_setting(&s.ty));
    let needs_missing = list.iter().any(|s| !s.optional && s.default.is_none());

    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "struct Settings {{");
    for s in &list {
        let base = setting_rust_type(&s.ty);
        let ty = if s.optional && !s.ty.is_opt() {
            format!("Option<{base}>")
        } else {
            base.to_string()
        };
        let _ = writeln!(out, "    {}: {ty},", s.name);
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "static SETTINGS: std::sync::OnceLock<Settings> = std::sync::OnceLock::new();"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "fn settings() -> &'static Settings {{");
    let _ = writeln!(
        out,
        r#"    SETTINGS.get().expect("settings are loaded before the server starts")"#
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "fn load_settings() -> Result<Settings, String> {{");
    let _ = writeln!(
        out,
        "    fn read(env: &str, problems: &mut Vec<String>) -> Option<String> {{"
    );
    let _ = writeln!(out, "        match std::env::var(env) {{");
    let _ = writeln!(out, "            Ok(value) if !value.is_empty() => Some(value),");
    let _ = writeln!(
        out,
        "            Ok(_) | Err(std::env::VarError::NotPresent) => None,"
    );
    let _ = writeln!(out, "            Err(std::env::VarError::NotUnicode(_)) => {{");
    let _ = writeln!(
        out,
        r#"                problems.push(format!("  {{env}} is not valid UTF-8"));"#
    );
    let _ = writeln!(out, "                None");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    if has_typed {
        let _ = writeln!(
            out,
            "    fn parse_setting<T: std::str::FromStr>(env: &str, raw: Option<String>, expect: &str, problems: &mut Vec<String>) -> Option<T> {{"
        );
        let _ = writeln!(out, "        let raw = raw?;");
        let _ = writeln!(out, "        match raw.trim().parse::<T>() {{");
        let _ = writeln!(out, "            Ok(value) => Some(value),");
        let _ = writeln!(out, "            Err(_) => {{");
        let _ = writeln!(
            out,
            r#"                problems.push(format!("  {{env}} is not {{expect}}"));"#
        );
        let _ = writeln!(out, "                None");
        let _ = writeln!(out, "            }}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }
    let mut_kw = if needs_missing { "mut " } else { "" };
    let _ = writeln!(out, "    let {mut_kw}missing: Vec<&str> = Vec::new();");
    let _ = writeln!(out, "    let mut problems: Vec<String> = Vec::new();");

    for s in &list {
        let env_lit = rust_string_literal(&s.env_var);
        let what = match &s.description {
            Some(d) => format!("{}: {d}", s.name),
            None => s.name.clone(),
        };
        let missing_entry = rust_string_literal(&format!("  {}  ({what})", s.env_var));
        if is_typed_setting(&s.ty) {
            let rust_ty = setting_rust_type(&s.ty);
            let expect = setting_expect(&s.ty);
            let _ = writeln!(out, "    let {}_raw = read({env_lit}, &mut problems);", s.name);
            if let Some(ref def) = s.default {
                let def_lit = typed_default_literal(&s.ty, def);
                let _ = writeln!(
                    out,
                    "    let {} = parse_setting::<{rust_ty}>({env_lit}, {}_raw, {}, &mut problems).unwrap_or({def_lit});",
                    s.name,
                    s.name,
                    rust_string_literal(expect)
                );
            } else if s.optional {
                let _ = writeln!(
                    out,
                    "    let {} = parse_setting::<{rust_ty}>({env_lit}, {}_raw, {}, &mut problems);",
                    s.name,
                    s.name,
                    rust_string_literal(expect)
                );
            } else {
                let _ = writeln!(out, "    if {}_raw.is_none() {{", s.name);
                let _ = writeln!(out, "        missing.push({missing_entry});");
                let _ = writeln!(out, "    }}");
                let _ = writeln!(
                    out,
                    "    let {} = parse_setting::<{rust_ty}>({env_lit}, {}_raw, {}, &mut problems);",
                    s.name,
                    s.name,
                    rust_string_literal(expect)
                );
            }
        } else if let Type::Secret(sk) = s.ty {
            let ctor = match sk {
                r2r_core::types::SecretKind::String => "R2rSecretString::new",
                r2r_core::types::SecretKind::Bytes => "R2rSecretBytes::from_str_bytes",
            };
            if let Some(ref def) = s.default {
                let def_lit = rust_string_literal(def);
                let _ = writeln!(out, "    let {} = {ctor}(read({env_lit}, &mut problems).unwrap_or_else(|| {def_lit}.to_string()));", s.name);
            } else if s.optional {
                let _ = writeln!(out, "    let {} = read({env_lit}, &mut problems).map({ctor});", s.name);
            } else {
                let _ = writeln!(out, "    let {} = read({env_lit}, &mut problems).map({ctor});", s.name);
                let _ = writeln!(out, "    if {}.is_none() {{ missing.push({missing_entry}); }}", s.name);
            }
        } else if let Some(ref def) = s.default {
            let def_lit = rust_string_literal(def);
            let _ = writeln!(
                out,
                "    let {} = read({env_lit}, &mut problems).unwrap_or_else(|| {def_lit}.to_string());",
                s.name
            );
        } else if s.optional {
            let _ = writeln!(out, "    let {} = read({env_lit}, &mut problems);", s.name);
        } else {
            let _ = writeln!(out, "    let {} = read({env_lit}, &mut problems);", s.name);
            let _ = writeln!(out, "    if {}.is_none() {{", s.name);
            let _ = writeln!(out, "        missing.push({missing_entry});");
            let _ = writeln!(out, "    }}");
        }
    }

    let _ = writeln!(out, "    if !missing.is_empty() || !problems.is_empty() {{");
    let _ = writeln!(out, "        let mut message = String::new();");
    let _ = writeln!(out, "        if !missing.is_empty() {{");
    let _ = writeln!(
        out,
        r#"            message.push_str("error: the server needs these environment variables:\n");"#
    );
    let _ = writeln!(out, r#"            message.push_str(&missing.join("\n"));"#);
    let _ = writeln!(out, "            message.push('\\n');");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        if !problems.is_empty() {{");
    let _ = writeln!(
        out,
        r#"            message.push_str("error: unreadable environment variables:\n");"#
    );
    let _ = writeln!(out, r#"            message.push_str(&problems.join("\n"));"#);
    let _ = writeln!(out, "            message.push('\\n');");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(
        out,
        r#"        message.push_str("Set them in the environment of the process that starts this server (a .env file is not read).");"#
    );
    let _ = writeln!(out, "        return Err(message);");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    Ok(Settings {{");
    for s in &list {
        let unwrap_tail = if s.optional || s.default.is_some() {
            ""
        } else if s.ty.is_secret() {
            ".expect(\"checked above\")"
        } else {
            ".unwrap_or_default()"
        };
        let _ = writeln!(out, "        {}: {}{unwrap_tail},", s.name, s.name);
    }
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

/// Emit http_port() when transport :http uses port: setting(:name).
pub fn emit_http_port_fn(out: &mut String, ir: &McpIr) {
    let TransportSpec::Http {
        port,
        port_setting: Some(ref ps),
        ..
    } = ir.transport
    else {
        return;
    };
    let Some(spec) = ir.find_setting(ps) else {
        return;
    };
    let env_lit = rust_string_literal(&spec.env_var);
    let default_port: u16 = spec
        .default
        .as_deref()
        .and_then(|d| d.trim().parse::<u16>().ok())
        .unwrap_or(port);

    let _ = writeln!(out, "fn http_port() -> Result<u16, String> {{");
    let _ = writeln!(out, "    match std::env::var({env_lit}) {{");
    let _ = writeln!(out, "        Ok(value) if !value.is_empty() => value");
    let _ = writeln!(out, "            .trim()");
    let _ = writeln!(out, "            .parse::<u16>()");
    let _ = writeln!(
        out,
        r#"            .map_err(|_| format!("error: {{}} is not a port number (0 to 65535): {{value}}", {env_lit})),"#
    );
    let _ = writeln!(
        out,
        "        Ok(_) | Err(std::env::VarError::NotPresent) => Ok({default_port}),"
    );
    let _ = writeln!(
        out,
        r#"        Err(std::env::VarError::NotUnicode(_)) => Err(format!("error: {{}} is not valid UTF-8", {env_lit})),"#
    );
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

/// Emit constant-time Bearer token middleware when transport :http specifies auth_setting.
pub fn emit_http_auth_runtime(out: &mut String, ir: &McpIr) {
    if ir.auth.is_some() {
        return;
    }
    let TransportSpec::Http {
        auth_setting: Some(ref field),
        ..
    } = ir.transport
    else {
        return;
    };
    let _ = writeln!(out, "fn bearer_token(value: &str) -> Option<&str> {{");
    let _ = writeln!(out, "    let (scheme, token) = value.split_once(' ')?;");
    let _ = writeln!(
        out,
        r#"    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())"#
    );
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {{");
    let _ = writeln!(out, "    use subtle::ConstantTimeEq as _;");
    let _ = writeln!(out, "    if a.len() == b.len() {{");
    let _ = writeln!(out, "        bool::from(a.ct_eq(b))");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(out, "        let _ = core::hint::black_box(b.ct_eq(b));");
    let _ = writeln!(out, "        false");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "async fn require_bearer(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {{"
    );
    let _ = writeln!(out, "    let allowed = req");
    let _ = writeln!(out, "        .headers()");
    let _ = writeln!(out, "        .get(axum::http::header::AUTHORIZATION)");
    let _ = writeln!(out, "        .and_then(|value| value.to_str().ok())");
    let _ = writeln!(out, "        .and_then(bearer_token)");
    let _ = writeln!(
        out,
        "        .is_some_and(|token| constant_time_eq(token.as_bytes(), settings().{field}.as_bytes()));"
    );
    let _ = writeln!(out, "    if allowed {{");
    let _ = writeln!(out, "        next.run(req).await");
    let _ = writeln!(out, "    }} else {{");
    let _ = writeln!(out, "        axum::response::IntoResponse::into_response((");
    let _ = writeln!(out, "            axum::http::StatusCode::UNAUTHORIZED,");
    let _ = writeln!(
        out,
        r#"            [(axum::http::header::WWW_AUTHENTICATE, "Bearer")],"#
    );
    let _ = writeln!(out, r#"            "unauthorized","#);
    let _ = writeln!(out, "        ))");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn is_typed_setting(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Scalar(ScalarType::I64 | ScalarType::I32 | ScalarType::F64 | ScalarType::Bool)
    )
}

fn setting_rust_type(ty: &Type) -> &'static str {
    match ty {
        Type::Scalar(ScalarType::I64) => "i64",
        Type::Scalar(ScalarType::I32) => "i32",
        Type::Scalar(ScalarType::F64) => "f64",
        Type::Scalar(ScalarType::Bool) => "bool",
        Type::Secret(r2r_core::types::SecretKind::String) => "R2rSecretString",
        Type::Secret(r2r_core::types::SecretKind::Bytes) => "R2rSecretBytes",
        _ => "String",
    }
}

fn setting_expect(ty: &Type) -> &'static str {
    match ty {
        Type::Scalar(ScalarType::I64 | ScalarType::I32) => "an integer",
        Type::Scalar(ScalarType::F64) => "a number",
        Type::Scalar(ScalarType::Bool) => "true or false",
        _ => "a string",
    }
}

fn typed_default_literal(ty: &Type, def: &str) -> String {
    match ty {
        Type::Scalar(ScalarType::F64) => {
            if def.contains('.') || def.contains('e') || def.contains('E') {
                def.to_string()
            } else {
                format!("{def}.0")
            }
        }
        Type::Scalar(ScalarType::I64 | ScalarType::I32) => {
            if def.starts_with('-') {
                format!("({def})")
            } else {
                def.to_string()
            }
        }
        _ => def.to_string(),
    }
}
