//! RFC 2045/2046/5322 MIME builder, base64 folding, and mailer preview emission.

use crate::emit::{rust_str_lit, to_pascal};
use crate::ir::JobsIr;
use r2r_core::emit_util::to_snake_case as to_snake;
use r2r_core::types::ScalarType;
use std::fmt::Write as _;

const MAIL_MIME_RUNTIME: &str = r##"#[allow(dead_code)]
pub fn fold_base64_76(b64: &str) -> String {
    let bytes = b64.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 38 + 4);
    for (idx, chunk) in bytes.chunks(76).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

fn validate_mime_field(label: &str, value: &str) -> Result<(), String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid {label}: CR/LF/NUL not allowed in MIME header"));
    }
    Ok(())
}

fn build_body_mime_part(msg: &MailMessage) -> (String, String) {
    let has_text = !msg.text_body.is_empty();
    let has_html = !msg.html_body.is_empty();
    if has_text && has_html {
        let b = "----=_sokuryu_alt_boundary_1";
        let ct = format!("multipart/alternative; boundary=\"{b}\"");
        let body = format!(
            "--{b}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}\r\n--{b}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}\r\n--{b}--\r\n",
            msg.text_body, msg.html_body
        );
        (ct, body)
    } else if has_html {
        ("text/html; charset=utf-8".to_string(), msg.html_body.clone())
    } else if has_text {
        ("text/plain; charset=utf-8".to_string(), msg.text_body.clone())
    } else {
        ("application/json; charset=utf-8".to_string(), msg.payload_json.clone())
    }
}

#[allow(dead_code)]
pub fn build_raw_mime(msg: &MailMessage) -> Result<String, String> {
    validate_mime_field("from", &msg.from)?;
    validate_mime_field("subject", &msg.subject)?;
    let to = msg.to_address();
    if let Some(ref addr) = to {
        validate_mime_field("to", addr)?;
    }
    for att in &msg.attachments {
        validate_mime_field("attachment.filename", &att.filename)?;
        validate_mime_field("attachment.content_type", &att.content_type)?;
    }
    let to_hdr = to.map(|a| format!("To: {a}\r\n")).unwrap_or_default();
    let (body_ct, body_content) = build_body_mime_part(msg);
    if msg.attachments.is_empty() {
        return Ok(format!(
            "From: {}\r\n{to_hdr}Subject: {}\r\nMIME-Version: 1.0\r\nContent-Type: {body_ct}\r\n\r\n{body_content}",
            msg.from, msg.subject
        ));
    }
    let mix = "----=_sokuryu_mixed_boundary_1";
    let mut out = format!(
        "From: {}\r\n{to_hdr}Subject: {}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{mix}\"\r\n\r\n--{mix}\r\nContent-Type: {body_ct}\r\n\r\n{body_content}\r\n",
        msg.from, msg.subject
    );
    for att in &msg.attachments {
        let b64 = fold_base64_76(&r2r_base64_encode(&att.data));
        let safe_name = att.filename.replace('"', "'");
        out.push_str(&format!(
            "--{mix}\r\nContent-Type: {}; name=\"{safe_name}\"\r\nContent-Disposition: attachment; filename=\"{safe_name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n",
            att.content_type
        ));
    }
    out.push_str(&format!("--{mix}--\r\n"));
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MailPreviewEntry {
    pub mailer: &'static str,
    pub action: &'static str,
    pub params_json: &'static str,
}
"##;

/// Emit MIME builder functions and preview registry into \`src/jobs.rs\`.
pub(crate) fn emit_mail_mime_runtime(ir: &JobsIr, out: &mut String) {
    out.push_str(MAIL_MIME_RUNTIME);
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn registered_mail_previews() -> &'static [MailPreviewEntry] {{");
    let _ = writeln!(out, "    &[");
    for mailer in &ir.mailers {
        for prev in &mailer.previews {
            let mut pairs = Vec::with_capacity(prev.params.len());
            for (k, v) in &prev.params {
                let kj = format!("\"{}\"", k.replace('\\', "\\\\").replace('"', "\\\""));
                let vj = format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""));
                pairs.push(format!("{kj}:{vj}"));
            }
            let json = format!("{{{}}}", pairs.join(","));
            let _ = writeln!(
                out,
                "        MailPreviewEntry {{ mailer: {}, action: {}, params_json: {} }},",
                rust_str_lit(&mailer.name),
                rust_str_lit(&prev.mail),
                rust_str_lit(&json)
            );
        }
    }
    let _ = writeln!(out, "    ]");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn render_mail_preview(mailer: &str, action: &str) -> Option<MailMessage> {{");
    let _ = writeln!(out, "    match (mailer, action) {{");
    for mailer in &ir.mailers {
        let mailer_snake = to_snake(&mailer.name);
        for prev in &mailer.previews {
            if let Some(mail) = mailer.mails.iter().find(|m| m.name == prev.mail) {
                let struct_name = format!("{}{}Args", mailer.name, to_pascal(&mail.name));
                let mut fields = Vec::with_capacity(mail.args.len());
                for a in &mail.args {
                    let val_expr = match a.ty {
                        ScalarType::String => {
                            let v = prev.params.get(&a.name).map(String::as_str).unwrap_or("");
                            format!("{}.to_string()", rust_str_lit(v))
                        }
                        ScalarType::I64 => {
                            let v = prev.params.get(&a.name).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
                            format!("{v}i64")
                        }
                        ScalarType::F64 => {
                            let v = prev.params.get(&a.name).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                            format!("{v:?}f64")
                        }
                        ScalarType::Bool => {
                            let v = prev.params.get(&a.name).is_some_and(|s| s == "true");
                            format!("{v}")
                        }
                        ScalarType::I32 => {
                            let v = prev.params.get(&a.name).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
                            format!("{v}i32")
                        }
                    };
                    fields.push(format!("{}: {val_expr}", a.name));
                }
                let _ = writeln!(
                    out,
                    "        ({}, {}) => {{ let args = {struct_name} {{ {} }}; r2r_mail_build_{mailer_snake}_{}(&args).ok() }}",
                    rust_str_lit(&mailer.name),
                    rust_str_lit(&prev.mail),
                    fields.join(", "),
                    mail.name
                );
            }
        }
    }
    let _ = writeln!(out, "        _ => None,");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
