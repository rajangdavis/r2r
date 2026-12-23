use crate::emit::{rust_str_lit, to_pascal};
use crate::ir::{JobsIr, MailTransport};
use r2r_core::emit_util::to_snake_case as to_snake;
use std::fmt::Write as _;

const MAIL_CORE_RUNTIME: &str = r#"#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct MailAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct MailMessage {
    pub id: u64,
    pub mailer: String,
    pub mail: String,
    pub from: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub payload_json: String,
    pub sent_at_unix: i64,
    #[serde(default)]
    pub attachments: Vec<MailAttachment>,
}

#[allow(dead_code)]
impl MailMessage {
    pub fn to_address(&self) -> Option<String> {
        let v: serde_json::Value = serde_json::from_str(&self.payload_json).ok()?;
        v.get("to").and_then(|x| x.as_str()).map(str::to_string)
    }
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct DevMailInbox {
    next_id: u64,
    messages: VecDeque<MailMessage>,
}

#[allow(dead_code)]
impl DevMailInbox {
    pub fn new() -> Self { Self::default() }
    pub fn record(&mut self, mut msg: MailMessage) -> MailMessage {
        self.next_id += 1;
        msg.id = self.next_id;
        if msg.sent_at_unix == 0 {
            msg.sent_at_unix = now_unix_secs();
        }
        if self.messages.len() >= DEV_INBOX_LIMIT { self.messages.pop_front(); }
        self.messages.push_back(msg.clone());
        msg
    }
    pub fn list(&self) -> Vec<MailMessage> { self.messages.iter().cloned().collect() }
    pub fn get(&self, id: u64) -> Option<&MailMessage> { self.messages.iter().find(|m| m.id == id) }
    pub fn clear(&mut self) { self.messages.clear(); }
    pub fn len(&self) -> usize { self.messages.len() }
    pub fn is_empty(&self) -> bool { self.messages.is_empty() }
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.list()).unwrap_or_else(|_| "[]".to_string())
    }
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct SharedMailInbox {
    inner: std::sync::Arc<std::sync::RwLock<DevMailInbox>>,
}

#[allow(dead_code)]
impl SharedMailInbox {
    pub fn new() -> Self { Self::default() }
    pub fn record(&self, msg: MailMessage) -> MailMessage {
        match self.inner.write() {
            Ok(mut g) => g.record(msg),
            Err(p) => p.into_inner().record(msg),
        }
    }
    pub fn list(&self) -> Vec<MailMessage> {
        match self.inner.read() {
            Ok(g) => g.list(),
            Err(p) => p.into_inner().list(),
        }
    }
    pub fn get(&self, id: u64) -> Option<MailMessage> {
        match self.inner.read() {
            Ok(g) => g.get(id).cloned(),
            Err(p) => p.into_inner().get(id).cloned(),
        }
    }
    pub fn clear(&self) {
        match self.inner.write() {
            Ok(mut g) => g.clear(),
            Err(p) => p.into_inner().clear(),
        }
    }
    pub fn len(&self) -> usize {
        match self.inner.read() {
            Ok(g) => g.len(),
            Err(p) => p.into_inner().len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        match self.inner.read() {
            Ok(g) => g.is_empty(),
            Err(p) => p.into_inner().is_empty(),
        }
    }
    pub fn to_json(&self) -> String {
        match self.inner.read() {
            Ok(g) => g.to_json(),
            Err(p) => p.into_inner().to_json(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
    pub helo: String,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("pass", &self.pass.as_ref().map(|_| "[REDACTED]"))
            .field("helo", &self.helo)
            .finish()
    }
}

impl Drop for SmtpConfig {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.pass {
            zeroize::Zeroize::zeroize(p);
        }
    }
}

#[allow(dead_code)]
impl SmtpConfig {
    pub fn from_env() -> Result<Self, String> {
        let host = std::env::var("SMTP_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "missing SMTP_HOST environment variable".to_string())?;
        let port = std::env::var("SMTP_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(587);
        let user = std::env::var("SMTP_USER").ok().filter(|s| !s.is_empty());
        let pass = std::env::var("SMTP_PASS").ok().filter(|s| !s.is_empty());
        let helo = std::env::var("SMTP_HELO")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "localhost".to_string());
        Ok(Self { host, port, user, pass, helo })
    }
}

#[allow(dead_code)]
pub fn r2r_base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

#[allow(dead_code)]
pub fn validate_smtp_header_value(label: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("smtp {label} must not be empty"));
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("smtp {label} contains forbidden CRLF or NUL characters"));
    }
    Ok(())
}

#[allow(dead_code)]
pub fn dot_stuff_smtp_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 16);
    for (idx, raw_line) in body.split('\n').enumerate() {
        if idx > 0 { out.push_str("\r\n"); }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with('.') { out.push('.'); }
        out.push_str(line);
    }
    out
}

#[allow(dead_code)]
async fn smtp_read_response<R: ::tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<(u16, String), String> {
    use ::tokio::io::AsyncBufReadExt as _;
    let mut full = String::new();
    let mut code: u16 = 0;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| format!("smtp read: {e}"))?;
        if n == 0 { return Err("smtp unexpected EOF".to_string()); }
        let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if trimmed.len() >= 3 {
            code = trimmed[..3].parse::<u16>().map_err(|_| format!("smtp invalid reply: {trimmed}"))?;
        }
        full.push_str(trimmed);
        full.push('\n');
        if trimmed.as_bytes().get(3) != Some(&b'-') { break; }
    }
    Ok((code, full))
}

#[allow(dead_code)]
fn smtp_host_is_loopback(host: &str) -> bool {
    let trimmed = host.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.eq_ignore_ascii_case("localhost") || inner == "127.0.0.1" || inner == "::1" {
        return true;
    }
    inner.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[allow(dead_code)]
fn smtp_allow_insecure_auth() -> bool {
    std::env::var("SMTP_ALLOW_INSECURE_AUTH")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

#[allow(dead_code)]
pub async fn smtp_send_async(cfg: &SmtpConfig, msg: &MailMessage) -> Result<(), String> {
    use ::tokio::io::AsyncWriteExt as _;
    let to = msg.to_address().ok_or_else(|| "missing `to` recipient in mail payload".to_string())?;
    validate_smtp_header_value("helo", &cfg.helo)?;
    validate_smtp_header_value("from", &msg.from)?;
    validate_smtp_header_value("to", &to)?;
    validate_smtp_header_value("subject", &msg.subject)?;

    if cfg.user.is_some()
        && cfg.pass.is_some()
        && !smtp_host_is_loopback(&cfg.host)
        && !smtp_allow_insecure_auth()
    {
        return Err(format!(
            "refusing SMTP AUTH PLAIN over unencrypted TCP to non-loopback host `{}` (use TLS transport or set SMTP_ALLOW_INSECURE_AUTH=1 for dev)",
            cfg.host
        ));
    }

    let stream = ::tokio::net::TcpStream::connect((cfg.host.as_str(), cfg.port))
        .await
        .map_err(|e| format!("smtp connect {}:{}: {e}", cfg.host, cfg.port))?;
    let (rd, mut wr) = stream.into_split();
    let mut reader = ::tokio::io::BufReader::new(rd);

    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 220 { return Err(format!("smtp greeting error ({code}): {resp}")); }

    wr.write_all(format!("EHLO {}\r\n", cfg.helo).as_bytes()).await.map_err(|e| format!("smtp ehlo: {e}"))?;
    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 250 { return Err(format!("smtp EHLO error ({code}): {resp}")); }

    if let (Some(user), Some(pass)) = (&cfg.user, &cfg.pass) {
        let mut auth_buf = zeroize::Zeroizing::new(Vec::with_capacity(user.len() + pass.len() + 2));
        auth_buf.push(0);
        auth_buf.extend_from_slice(user.as_bytes());
        auth_buf.push(0);
        auth_buf.extend_from_slice(pass.as_bytes());
        let b64 = zeroize::Zeroizing::new(r2r_base64_encode(auth_buf.as_slice()));
        let cmd = zeroize::Zeroizing::new(format!("AUTH PLAIN {}\r\n", &*b64));
        wr.write_all(cmd.as_bytes()).await.map_err(|e| format!("smtp auth: {e}"))?;
        let (code, resp) = smtp_read_response(&mut reader).await?;
        if code != 235 { return Err(format!("smtp AUTH PLAIN failed ({code}): {resp}")); }
    }

    wr.write_all(format!("MAIL FROM:<{}>\r\n", msg.from).as_bytes()).await.map_err(|e| format!("smtp mail from: {e}"))?;
    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 250 { return Err(format!("smtp MAIL FROM error ({code}): {resp}")); }

    wr.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes()).await.map_err(|e| format!("smtp rcpt to: {e}"))?;
    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 250 && code != 251 { return Err(format!("smtp RCPT TO error ({code}): {resp}")); }

    wr.write_all(b"DATA\r\n").await.map_err(|e| format!("smtp data: {e}"))?;
    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 354 { return Err(format!("smtp DATA error ({code}): {resp}")); }

    let raw_mime = build_raw_mime(msg)?;
    let stuffed = dot_stuff_smtp_body(&raw_mime);
    let data = format!("{stuffed}\r\n.\r\n");
    wr.write_all(data.as_bytes()).await.map_err(|e| format!("smtp body: {e}"))?;
    let (code, resp) = smtp_read_response(&mut reader).await?;
    if code != 250 { return Err(format!("smtp DATA commit error ({code}): {resp}")); }

    let _ = wr.write_all(b"QUIT\r\n").await;
    Ok(())
}
"#;

const LETTRE_SHIM_RUNTIME: &str = r#"
#[allow(dead_code, unexpected_cfgs)]
#[cfg(feature = "lettre")]
pub fn lettre_send(cfg: &SmtpConfig, msg: &MailMessage) -> Result<(), String> {
    use ::lettre::transport::smtp::authentication::Credentials;
    use ::lettre::{Message, SmtpTransport, Transport};
    let to = msg.to_address().ok_or_else(|| "missing `to` recipient in mail payload".to_string())?;
    let body = if !msg.text_body.is_empty() {
        msg.text_body.clone()
    } else if !msg.html_body.is_empty() {
        msg.html_body.clone()
    } else {
        msg.payload_json.clone()
    };
    let email = Message::builder()
        .from(msg.from.parse().map_err(|e| format!("lettre from: {e}"))?)
        .to(to.parse().map_err(|e| format!("lettre to: {e}"))?)
        .subject(msg.subject.as_str())
        .body(body)
        .map_err(|e| format!("lettre build: {e}"))?;
    let mut builder = SmtpTransport::relay(&cfg.host)
        .map_err(|e| format!("lettre relay: {e}"))?
        .port(cfg.port);
    if let (Some(u), Some(p)) = (&cfg.user, &cfg.pass) {
        builder = builder.credentials(Credentials::new(u.clone(), p.clone()));
    }
    builder.build().send(&email).map_err(|e| format!("lettre send: {e}"))?;
    Ok(())
}

#[allow(dead_code, unexpected_cfgs)]
#[cfg(not(feature = "lettre"))]
pub fn lettre_send(cfg: &SmtpConfig, msg: &MailMessage) -> Result<(), String> {
    let _ = (cfg, msg);
    Err("lettre transport requires Cargo feature `lettre` (or set :mail_transport, :smtp)".to_string())
}
"#;

/// Emit `MailMessage`, `DevMailInbox`, `SharedMailInbox`, `SmtpConfig`, pure-Rust async
/// `smtp_send_async`, optional `lettre_send` shim, and typed mailer builders/deliverers.
pub(crate) fn emit_mail_runtime(ir: &JobsIr, out: &mut String) {
    out.push_str(MAIL_CORE_RUNTIME);
    crate::emit_mail_mime::emit_mail_mime_runtime(ir, out);
    if ir.mail_transport == MailTransport::Lettre {
        out.push_str(LETTRE_SHIM_RUNTIME);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub async fn deliver_mail_async(inbox: &SharedMailInbox, msg: MailMessage) -> Result<MailMessage, String> {{");
    match ir.mail_transport {
        MailTransport::Dev => {
            let _ = writeln!(out, "    Ok(inbox.record(msg))");
        }
        MailTransport::Smtp => {
            let _ = writeln!(out, "    let cfg = SmtpConfig::from_env()?;");
            let _ = writeln!(out, "    smtp_send_async(&cfg, &msg).await?;");
            let _ = writeln!(out, "    Ok(inbox.record(msg))");
        }
        MailTransport::Lettre => {
            let _ = writeln!(out, "    let cfg = SmtpConfig::from_env()?;");
            let _ = writeln!(out, "    lettre_send(&cfg, &msg)?;");
            let _ = writeln!(out, "    Ok(inbox.record(msg))");
        }
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    for mailer in &ir.mailers {
        let mailer_snake = to_snake(&mailer.name);
        for mail in &mailer.mails {
            let struct_name = format!("{}{}Args", mailer.name, to_pascal(&mail.name));
            let derive = if mail.contains_f64() {
                "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
            } else {
                "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
            };
            let _ = writeln!(out, "{derive}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub struct {struct_name} {{");
            for a in &mail.args {
                let _ = writeln!(out, "    pub {}: {},", a.name, a.ty.as_rust());
            }
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn r2r_mail_build_{mailer_snake}_{}(args: &{struct_name}) -> Result<MailMessage, String> {{", mail.name);
            let _ = writeln!(out, "    let payload_json = serde_json::to_string(args).map_err(|e| e.to_string())?;");
            if let Some(ref html_tmpl) = mail.html_body {
                let bind_t = if mail.args.is_empty() { "let text_body" } else { "let mut text_body" };
                let _ = writeln!(out, "    {bind_t} = {}.to_string();", rust_str_lit(&mail.body));
                let bind_h = if mail.args.is_empty() { "let html_body" } else { "let mut html_body" };
                let _ = writeln!(out, "    {bind_h} = {}.to_string();", rust_str_lit(html_tmpl));
                for a in &mail.args {
                    let placeholder = format!("{{{}}}", a.name);
                    let _ = writeln!(out, "    text_body = text_body.replace({}, &args.{}.to_string());", rust_str_lit(&placeholder), a.name);
                    let _ = writeln!(out, "    html_body = html_body.replace({}, &args.{}.to_string());", rust_str_lit(&placeholder), a.name);
                }
            } else if mail.body.is_empty() {
                let _ = writeln!(out, "    let text_body = String::new();");
                let _ = writeln!(out, "    let html_body = String::new();");
            } else {
                let bind = if mail.args.is_empty() { "let rendered" } else { "let mut rendered" };
                let _ = writeln!(out, "    {bind} = {}.to_string();", rust_str_lit(&mail.body));
                for a in &mail.args {
                    let placeholder = format!("{{{}}}", a.name);
                    let _ = writeln!(out, "    rendered = rendered.replace({}, &args.{}.to_string());", rust_str_lit(&placeholder), a.name);
                }
                let _ = writeln!(out, "    let (text_body, html_body) = if rendered.contains('<') && rendered.contains('>') {{");
                let _ = writeln!(out, "        (rendered.clone(), rendered)");
                let _ = writeln!(out, "    }} else {{");
                let _ = writeln!(out, "        (rendered, String::new())");
                let _ = writeln!(out, "    }};");
            }
            let _ = writeln!(out, "    Ok(MailMessage {{");
            let _ = writeln!(out, "        id: 0, mailer: {}.to_string(), mail: {}.to_string(),", rust_str_lit(&mailer.name), rust_str_lit(&mail.name));
            let _ = writeln!(out, "        from: {}.to_string(), subject: {}.to_string(),", rust_str_lit(&mailer.from), rust_str_lit(&mail.subject));
            let _ = writeln!(out, "        text_body, html_body, payload_json, sent_at_unix: now_unix_secs(), attachments: Vec::new(),");
            let _ = writeln!(out, "    }})");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn r2r_mail_deliver_{mailer_snake}_{}(inbox: &mut DevMailInbox, args: &{struct_name}) -> Result<MailMessage, String> {{", mail.name);
            let _ = writeln!(out, "    let msg = r2r_mail_build_{mailer_snake}_{}(args)?;", mail.name);
            let _ = writeln!(out, "    Ok(inbox.record(msg))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "#[allow(dead_code)]");
            let _ = writeln!(out, "pub fn r2r_mail_deliver_shared_{mailer_snake}_{}(inbox: &SharedMailInbox, args: &{struct_name}) -> Result<MailMessage, String> {{", mail.name);
            let _ = writeln!(out, "    let msg = r2r_mail_build_{mailer_snake}_{}(args)?;", mail.name);
            let _ = writeln!(out, "    Ok(inbox.record(msg))");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out);
        }
    }
}
