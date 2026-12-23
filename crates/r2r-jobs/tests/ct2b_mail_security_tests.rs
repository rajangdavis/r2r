//! Executable-oracle security tests for Sokuryu Mail (`SmtpConfig` Debug/Drop zeroization + plaintext-auth guard).

use r2r_jobs::{cargo_jobs_deps, emit_jobs_rs, JobsBackend, MailTransport};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn emitted_smtp_runtime_enforces_redacted_debug_zeroize_and_plaintext_auth_guard() {
    let dsl = r##"jobs "ct2b_mail_oracle" do
  set :backend, :memory
  set :mail_transport, :smtp

  mailer :AlertMailer, from: "alerts@example.com" do
    mail :notice, subject: "Notice", text: "Hello {name}" do
      arg :to, :string
      arg :name, :string
    end
  end
end"##;
    let ir = r2r_jobs::compile("ct2b_mail.rbst", dsl).expect("mail spec compiles");
    assert_eq!(ir.backend, JobsBackend::Memory);
    assert_eq!(ir.mail_transport, MailTransport::Smtp);
    let jobs_rs = emit_jobs_rs(&ir);
    assert!(jobs_rs.contains("zeroize::Zeroize::zeroize"));
    assert!(jobs_rs.contains("zeroize::Zeroizing::new"));

    let deps = cargo_jobs_deps(&ir);
    assert!(deps.iter().any(|(k, _)| *k == "zeroize"));

    let dir = std::env::temp_dir().join(format!("r2r_ct2b_mail_oracle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("create src");

    let mut cargo_toml = String::from(
        "[package]\nname = \"ct2b_mail_oracle\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\nserde_json = \"1\"\n",
    );
    for (name, spec) in deps {
        cargo_toml.push_str(&format!("{name} = {spec}\n"));
    }
    fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write Cargo.toml");
    fs::write(dir.join("src/jobs.rs"), jobs_rs).expect("write src/jobs.rs");
    fs::write(dir.join("src/main.rs"), MAIN_ORACLE_SRC).expect("write src/main.rs");

    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    assert!(lock_path.exists(), "missing vetted Cargo.lock at {lock_path:?}");
    let lock_src = fs::read_to_string(&lock_path).expect("read vetted Cargo.lock");
    let adjusted = lock_src.replace("name = \"sokuryu-app\"", "name = \"ct2b_mail_oracle\"");
    fs::write(dir.join("Cargo.lock"), adjusted).expect("write Cargo.lock");

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_ct2b_mail_oracle_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_ct2b_mail_oracle_shared"));

    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.env("RUSTFLAGS", "-Dwarnings").arg("run");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir)
            .output()
            .expect("run cargo oracle")
    };
    let mut out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
            .iter()
            .any(|p| stderr.contains(p))
        {
            out = run(false);
        }
    }
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "ct2b mail security oracle failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const MAIN_ORACLE_SRC: &str = r##"mod jobs;

use jobs::{r2r_base64_encode, smtp_send_async, MailMessage, SmtpConfig};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn sample_msg() -> MailMessage {
    MailMessage {
        id: 1,
        mailer: "AlertMailer".to_string(),
        mail: "notice".to_string(),
        from: "alerts@example.com".to_string(),
        subject: "Security Check".to_string(),
        text_body: "Hello".to_string(),
        html_body: String::new(),
        payload_json: r#"{"to":"bob@example.com","name":"Bob"}"#.to_string(),
        sent_at_unix: 1_700_000_000,
        attachments: Vec::new(),
    }
}

#[tokio::main]
async fn main() {
    let secret = "super-secret-smtp-password-xyz";
    let cfg = SmtpConfig {
        host: "smtp.example.com".to_string(),
        port: 587,
        user: Some("mailer_user".to_string()),
        pass: Some(secret.to_string()),
        helo: "localhost".to_string(),
    };
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"), "Debug must redact pass: {dbg}");
    assert!(!dbg.contains(secret), "Debug leaked secret password: {dbg}");
    let no_pass = SmtpConfig {
        host: "127.0.0.1".to_string(),
        port: 2525,
        user: None,
        pass: None,
        helo: "localhost".to_string(),
    };
    assert!(format!("{no_pass:?}").contains("pass: None"));

    std::env::remove_var("SMTP_ALLOW_INSECURE_AUTH");
    let msg = sample_msg();
    let remote_err = smtp_send_async(&cfg, &msg).await.expect_err("must fail closed");
    assert!(
        remote_err.contains("refusing SMTP AUTH PLAIN"),
        "unexpected remote error: {remote_err}"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let port = listener.local_addr().unwrap().port();
    let expected_b64 = r2r_base64_encode(format!("\0mailer_user\0{}", secret).as_bytes());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut reader = BufReader::new(rd);
        wr.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("EHLO "));
        wr.write_all(b"250 OK\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("AUTH PLAIN {}\r\n", expected_b64));
        wr.write_all(b"235 Auth OK\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("MAIL FROM:"));
        wr.write_all(b"250 OK\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("RCPT TO:"));
        wr.write_all(b"250 OK\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, "DATA\r\n");
        wr.write_all(b"354 End data\r\n").await.unwrap();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == ".\r\n" { break; }
        }
        wr.write_all(b"250 Queued\r\n").await.unwrap();
    });

    let local_cfg = SmtpConfig {
        host: "127.0.0.1".to_string(),
        port,
        user: Some("mailer_user".to_string()),
        pass: Some(secret.to_string()),
        helo: "localhost".to_string(),
    };
    smtp_send_async(&local_cfg, &msg).await.expect("loopback AUTH PLAIN succeeds");
    server.await.unwrap();

    std::env::set_var("SMTP_ALLOW_INSECURE_AUTH", "1");
    if let Ok(res) = tokio::time::timeout(Duration::from_millis(150), smtp_send_async(&cfg, &msg)).await {
        let err = res.expect_err("unreachable remote host must still error");
        assert!(
            !err.contains("refusing SMTP AUTH PLAIN"),
            "guard should allow when SMTP_ALLOW_INSECURE_AUTH=1, got: {err}"
        );
    }
}
"##;
