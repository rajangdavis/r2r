//! Wave R4a Stage 2 live offline HTTP + SQLite E2E and negative validation tests.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r4a_e2e_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn first_code(source: &str) -> String {
    let err = compile("r4a_probe.rbst", source).expect_err("source must fail closed");
    err.diagnostics.first().and_then(|d| d.code.clone()).unwrap_or_default()
}

#[test]
fn negative_jobs_mail_validation_guards() {
    let unknown_job = r#"
application "bad_job" do
  set :rust, :none
  set :jobs_backend, :memory
  job :OkJob do arg :id, :i64 end
  post "/run" do
    SokuryuJob.perform_later(:MissingJob, id: 1)
    text("ok")
  end
end
"#;
    assert_eq!(first_code(unknown_job), "E-JOBS-UNKNOWN");

    let unknown_mailer = r#"
application "bad_mailer" do
  set :rust, :none
  set :jobs_backend, :memory
  post "/send" do
    MissingMailer.welcome(to: "a@b.c").deliver_later
    text("ok")
  end
end
"#;
    assert_eq!(first_code(unknown_mailer), "E-MAIL-UNKNOWN");

    let unknown_mail_action = r#"
application "bad_mail_action" do
  set :rust, :none
  set :jobs_backend, :memory
  mailer :WelcomeMailer, from: "noreply@example.com" do
    mail :welcome, subject: "Hi", text: "Hello"
  end
  post "/send" do
    WelcomeMailer.missing(to: "a@b.c").deliver_later
    text("ok")
  end
end
"#;
    assert_eq!(first_code(unknown_mail_action), "E-MAIL-UNKNOWN");

    let unknown_deliver_mail = r#"
application "bad_deliver_mail" do
  set :rust, :none
  set :jobs_backend, :memory
  mailer :WelcomeMailer, from: "noreply@example.com" do
    mail :welcome, subject: "Hi", text: "Hello"
  end
  post "/send" do
    deliver_mail(:WelcomeMailer, :missing, "a@b.c", later: true)
    text("ok")
  end
end
"#;
    assert_eq!(first_code(unknown_deliver_mail), "E-MAIL-UNKNOWN");

    let bad_delay = r#"
application "bad_delay" do
  set :rust, :none
  set :jobs_backend, :memory
  job :OkJob do arg :id, :i64 end
  post "/run" do
    SokuryuJob.perform_later(:OkJob, id: 1, wait: -5)
    text("ok")
  end
end
"#;
    assert_eq!(first_code(bad_delay), "E-JOBS-DELAY");

    let bad_batch = r#"
application "bad_batch" do
  set :rust, :none
  set :jobs_backend, :memory
  job :OkJob do arg :id, :i64 end
  post "/batch" do
    SokuryuBatch.create(id: "b1", name: "n", total: 1, on_complete: :MissingJob)
    text("ok")
  end
end
"#;
    assert_eq!(first_code(bad_batch), "E-JOBS-UNKNOWN");
}

const E2E_APP: &str = r##"
application "r4a_e2e" do
  set :rust, :none
  set :jobs_backend, :sqlite
  job :PriorityJob do
    priority 10
    arg :label, :string
  end
  job :RetryDiscardJob do
    priority 1
    retry_on :TransientErr, wait: 0, attempts: 2
    discard_on :FatalErr, dlq: true
    limits_concurrency to: 1, key: :account_id, duration: 10
    step :charge
    arg :account_id, :string
  end
  mailer :WelcomeMailer, from: "noreply@example.com" do
    mail :welcome, subject: "Welcome {name}", text: "Hello {name}", html: "<h1>Hello {name}</h1>" do
      arg :name, :string
      attachment "guide.pdf", content_type: "application/pdf"
    end
    preview :welcome, name: "Ada"
  end
  get "/health" do
    text("ok")
  end
  post "/enqueue_now" do
    SokuryuJob.perform_later(:PriorityJob, label: "now", wait: 0)
    text("queued")
  end
  post "/enqueue_future" do
    PriorityJob.perform_later(label: "later", wait: 3600)
    text("queued")
  end
  post "/mail_later" do
    WelcomeMailer.welcome(to: "ada@example.com", name: "Ada").deliver_later
    text("queued")
  end
end
"##;

#[test]
fn r4a_live_jobs_mail_http_sqlite_e2e() {
    let ir = compile("r4a_e2e.rbst", E2E_APP).expect("R4a E2E app must compile");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"));
    assert!(files.contains_key("src/job_handlers.rs"));
    assert!(files.contains_key("src/mail_inbox.rs"));
    assert!(files["src/main.rs"].contains("job_handlers::spawn_sokuryu_worker_loop("));
    assert!(files["src/routes.rs"].contains("enqueue_with_options"));
    assert!(files["src/routes.rs"].contains("__sokuryu_mail_delivery"));
    files.get_mut("src/main.rs").unwrap().push_str(R4A_LIVE_TESTS);

    let dir = make_temp_dir("http_e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        test_out.status.success(),
        "R4a E2E emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:
STDOUT:
{}
STDERR:
{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
}

const R4A_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod r4a_e2e_oracle {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn raw_http(addr: std::net::SocketAddr, method: &str, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
        (status, body.to_string())
    }

    #[tokio::test]
    async fn live_http_sqlite_jobs_mail_and_prod_404() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let db_path = std::env::temp_dir().join(format!("r4a_jobs_{}_{nanos}.sqlite3", std::process::id()));
        let store = jobs::DurableJobStore::open(db_path.to_str().unwrap()).unwrap();
        store.init_schema().unwrap();
        routes::init_job_store(store.clone());
        let inbox = jobs::SharedMailInbox::new();
        routes::init_mail_inbox(inbox.clone());
        let (shutdown_tx, shutdown_rx) = ::tokio::sync::watch::channel(false);
        let handler = std::sync::Arc::new(job_handlers::AppJobHandler::new());
        let worker = job_handlers::spawn_sokuryu_worker_loop(
            store.clone(),
            vec![String::from("default"), String::from("mailers")],
            handler,
            shutdown_rx,
        );

        let app = routes::router().merge(mail_inbox::mail_inbox_router(inbox.clone()));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(tcp, app).await; });

        let (st, _) = raw_http(addr, "POST", "/enqueue_future").await;
        assert_eq!(st, 200);
        let (st, _) = raw_http(addr, "POST", "/enqueue_now").await;
        assert_eq!(st, 200);
        let (st, _) = raw_http(addr, "POST", "/mail_later").await;
        assert_eq!(st, 200);

        for _ in 0..40 {
            if !inbox.is_empty() && store.counts().unwrap_or((0, 0, 0, 0)).0 == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let (queued, _running, done, _dead) = store.counts().unwrap();
        assert_eq!(queued, 1, "future job (wait: 3600) must stay queued");
        assert!(done >= 2, "immediate job and deliver_later mail must complete, got done={done}");

        let (st, mails_json) = raw_http(addr, "GET", "/sokuryu/mails.json").await;
        assert_eq!(st, 200);
        assert!(mails_json.contains("Hello Ada"), "got: {mails_json}");
        assert!(mails_json.contains("<h1>Hello Ada</h1>"), "got: {mails_json}");
        assert!(mails_json.contains("guide.pdf"), "got: {mails_json}");

        let (st, mail_detail) = raw_http(addr, "GET", "/sokuryu/mails/1").await;
        assert_eq!(st, 200);
        assert!(mail_detail.contains("ada@example.com"));
        assert!(mail_detail.contains("guide.pdf"));
        assert!(mail_detail.contains("<iframe sandbox="));

        let (st, mailers_idx) = raw_http(addr, "GET", "/sokuryu/mailers").await;
        assert_eq!(st, 200);
        assert!(mailers_idx.contains("WelcomeMailer::welcome"));

        let (st, prev_html) = raw_http(addr, "GET", "/sokuryu/mailers/WelcomeMailer/welcome").await;
        assert_eq!(st, 200);
        assert!(prev_html.contains("<iframe sandbox="));

        let (st, prev_text) = raw_http(addr, "GET", "/sokuryu/mailers/WelcomeMailer/welcome?part=text").await;
        assert_eq!(st, 200);
        assert!(prev_text.contains("Hello Ada"));

        let (st, prev_raw) = raw_http(addr, "GET", "/sokuryu/mailers/WelcomeMailer/welcome?part=raw").await;
        assert_eq!(st, 200);
        assert!(prev_raw.contains("multipart/alternative"), "got: {prev_raw}");
        let text_pos = prev_raw.find("Content-Type: text/plain").unwrap();
        let html_pos = prev_raw.find("Content-Type: text/html").unwrap();
        assert!(text_pos < html_pos, "text/plain must precede text/html in multipart/alternative");
        let delivered_mime = jobs::build_raw_mime(&inbox.get(1).unwrap()).unwrap();
        assert!(delivered_mime.contains("multipart/mixed"));
        assert!(delivered_mime.contains("multipart/alternative"));
        assert!(delivered_mime.contains("guide.pdf"));
        assert_eq!(inbox.len(), 1, "mail previews must not pollute DevMailInbox");

        std::env::set_var("SOKURYU_ENV", "production");
        for p in ["/sokuryu/mails", "/sokuryu/mails/1", "/sokuryu/mailers", "/sokuryu/mailers/WelcomeMailer/welcome"] {
            let (st, _) = raw_http(addr, "GET", p).await;
            assert_eq!(st, 404, "expected 404 in production for {p}");
        }
        std::env::remove_var("SOKURYU_ENV");

        let _ = shutdown_tx.send(true);
        let _ = worker.await;
        server.abort();
        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
