//! Live HTTP loopback E2E tests for Wave R3b Sokuryu Controller filter chains, conditional GET, and XML responses.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r3b_ctrl_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const E2E_APP_DSL: &str = r##"
application "r3b_ctrl_fresh_xml", version: "0.1.0" do
  set :rust, :none
  set :format_extensions, true
  database :sqlite, path: ":memory:"

  table :audit_logs do
    column :id, :bigint, primary_key: true
    column :tag, :string, null: false
  end

  execute :log_step, args: { tag: :string }, sql: "INSERT INTO audit_logs (tag) VALUES (:tag)"
  execute :clear_logs, args: {}, sql: "DELETE FROM audit_logs"
  record :AuditRow do
    field :tag, :string
  end
  query :list_logs, args: {}, returns: list(:AuditRow), sql: "SELECT tag FROM audit_logs ORDER BY id ASC"

  params :AuditWriteParams do
    field :fail, :i64, in: :query, optional: true
  end

  controller "WebChain" do
    before_action :check_auth
    around_action :outer_wrap
    around_action :inner_wrap
    after_action :after_one
    after_action :after_two
    skip_around_action :inner_wrap, only: [:skipped]
    skip_after_action :after_two, only: [:skipped]

    def check_auth
      return head(401) if params[:deny] == "1"
      set_header("X-Before", "ok")
    end

    def outer_wrap
      return head(403) if params[:halt_around] == "1"
      set_header("X-Outer-Pre", "1")
      set_header("X-Pre-Order", "outer")
      yield
      set_header("X-Outer-Post", "1")
      set_header("X-Post-Order", "outer_post")
      set_header("X-Final-Phase", "outer_post")
    end

    def inner_wrap
      set_header("X-Inner-Pre", "1")
      set_header("X-Pre-Order", "inner")
      yield
      set_header("X-Inner-Post", "1")
      set_header("X-Post-Order", "inner_post")
    end

    def after_one
      set_header("X-After-One", "1")
      set_header("X-Final-Phase", "after_1")
    end

    def after_two
      set_header("X-After-Two", "1")
      set_header("X-Final-Phase", "after_2")
    end

    def normal
      render plain: "ok"
    end

    def early_redir
      return redirect_to("/target") if params[:go] == "1"
      render plain: "fallback"
    end

    def early_422
      return render(plain: "invalid", status: 422)
    end

    def skipped
      render plain: "skipped-ok"
    end
  end

  controller "SqlAudit" do
    before_action :sql_before
    around_action :sql_around
    after_action :sql_after_1
    after_action :sql_after_2

    def sql_before
      db.log_step(tag: "before")
    end

    def sql_around
      db.log_step(tag: "around_pre")
      yield
      db.log_step(tag: "around_post")
      set_header("X-Sql-Around", "done")
    end

    def sql_after_1
      db.log_step(tag: "after_1")
      set_header("X-Sql-After", "1")
    end

    def sql_after_2
      db.log_step(tag: "after_2")
      set_header("X-Sql-After", "2")
    end

    def create_item
      db.log_step(tag: "action")
      if (params[:fail] || 0) == 1
        return render(json: { error: "bad" }, status: 422)
      end
      render json: { created: true }, status: 201
    end

    def sql_fresh
      fresh_when(etag: "sql-v1", last_modified: 1797595200, public: true)
      render xml: "<sql_ok/>"
    end

    def sql_stale_xml
      if stale?(strong_etag: "sql-s1")
        respond_to do |format|
          format.xml { render xml: "<stale_xml/>" }
          format.json { render json: { stale: true } }
        end
      end
    end
  end

  controller "Fresh" do
    def show_public
      fresh_when(etag: "doc-v1", last_modified: 1797595200, public: true)
      render plain: "fresh-public-body"
    end

    def show_private
      fresh_when(etag: "priv-v1", last_modified: "2026-12-18T12:00:00Z")
      render plain: "fresh-private-body"
    end

    def update_check
      fresh_when(etag: "post-v1")
      render plain: "post-ok"
    end

    def stale_strong
      if stale?(strong_etag: "strong-v9", public: true)
        render plain: "computed"
      end
    end
  end

  controller "Formats" do
    def feed
      respond_to do |format|
        format.html { render plain: "<h1>hi</h1>", content_type: "text/html; charset=utf-8" }
        format.json { render json: { kind: "feed" } }
        format.xml { render xml: "<feed><item>1</item></feed>" }
      end
    end

    def item
      id = params[:id]
      respond_to do |format|
        format.xml { render xml: "<item id=\"#{id}\"/>" }
        format.json { render json: { id: id } }
      end
    end

    def direct_xml
      render xml: "<ok/>", status: 201
    end
  end

  get "/chain/normal", controller: "WebChain", action: :normal
  get "/chain/redir", controller: "WebChain", action: :early_redir
  get "/chain/early422", controller: "WebChain", action: :early_422
  get "/chain/skipped", controller: "WebChain", action: :skipped

  post "/sql/items", controller: "SqlAudit", action: :create_item, params: :AuditWriteParams
  get "/sql/fresh", controller: "SqlAudit", action: :sql_fresh
  get "/sql/stale_xml", controller: "SqlAudit", action: :sql_stale_xml
  get "/sql/logs" do
    logs = db.list_logs
    render json: logs
  end
  post "/sql/logs/clear" do
    db.clear_logs
    head 204
  end

  get "/fresh/public", controller: "Fresh", action: :show_public
  get "/fresh/private", controller: "Fresh", action: :show_private
  post "/fresh/post", controller: "Fresh", action: :update_check
  get "/fresh/stale", controller: "Fresh", action: :stale_strong

  get "/feed", controller: "Formats", action: :feed
  get "/items/:id", controller: "Formats", action: :item
  get "/direct_xml", controller: "Formats", action: :direct_xml
end
"##;

const LOOPBACK_HARNESS: &str = r##"
#[cfg(test)]
mod r3b_live_e2e_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    async fn http_req(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, BTreeMap<String, String>, String) {
        let m = method.to_string();
        let p = path.to_string();
        let hdrs_in: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let b = body.to_string();
        tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(addr).expect("connect loopback");
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let crlf = std::str::from_utf8(&[13, 10]).unwrap();
            let hdr_sep = std::str::from_utf8(&[13, 10, 13, 10]).unwrap();
            let mut req = format!("{m} {p} HTTP/1.1{crlf}Host: {addr}{crlf}Connection: close{crlf}");
            for (k, v) in &hdrs_in {
                req.push_str(&format!("{k}: {v}{crlf}"));
            }
            req.push_str(&format!("Content-Length: {}{hdr_sep}{b}", b.len()));
            stream.write_all(req.as_bytes()).unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let (head, resp_body) = text.split_once(hdr_sep).unwrap_or((&text, ""));
            let mut lines = head.lines();
            let status: u16 = lines.next().unwrap_or("").split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut hdrs = BTreeMap::new();
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            (status, hdrs, resp_body.to_string())
        }).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn e2e_filters_freshness_and_xml_negotiation() {
        let mut db = db::open_db().await.expect("open memory sqlite");
        db::run_migrations(&mut db).await.expect("migrations");
        db::prepare_all_queries(&mut db).await.expect("prepare");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (st, h, body) = http_req(addr, "GET", "/chain/normal", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "ok");
        assert_eq!(h.get("x-before").map(String::as_str), Some("ok"));
        assert_eq!(h.get("x-pre-order").map(String::as_str), Some("inner"));
        assert_eq!(h.get("x-post-order").map(String::as_str), Some("outer_post"));
        assert_eq!(h.get("x-final-phase").map(String::as_str), Some("after_2"));
        assert_eq!(h.get("x-after-one").map(String::as_str), Some("1"));
        assert_eq!(h.get("x-after-two").map(String::as_str), Some("1"));

        let (st, h, body) = http_req(addr, "GET", "/chain/redir?go=1", &[], "").await;
        assert_eq!(st, 302);
        assert!(body.is_empty());
        assert_eq!(h.get("location").map(String::as_str), Some("/target"));
        assert_eq!(h.get("x-outer-post").map(String::as_str), Some("1"));
        assert_eq!(h.get("x-after-two").map(String::as_str), Some("1"));

        let (st, h, body) = http_req(addr, "GET", "/chain/early422", &[], "").await;
        assert_eq!(st, 422);
        assert_eq!(body, "invalid");
        assert_eq!(h.get("x-inner-post").map(String::as_str), Some("1"));
        assert_eq!(h.get("x-outer-post").map(String::as_str), Some("1"));
        assert_eq!(h.get("x-after-one").map(String::as_str), Some("1"));

        let (st, h, _) = http_req(addr, "GET", "/chain/normal?deny=1", &[], "").await;
        assert_eq!(st, 401);
        assert!(!h.contains_key("x-outer-pre"));
        assert!(!h.contains_key("x-outer-post"));
        assert!(!h.contains_key("x-after-one"));

        let (st, h, body) = http_req(addr, "GET", "/chain/normal?halt_around=1", &[], "").await;
        assert_eq!(st, 403);
        assert!(body.is_empty());
        assert_eq!(h.get("x-before").map(String::as_str), Some("ok"));
        assert!(!h.contains_key("x-inner-pre"));
        assert!(!h.contains_key("x-outer-post"));
        assert!(!h.contains_key("x-after-one"));

        let (st, h, body) = http_req(addr, "GET", "/chain/skipped", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "skipped-ok");
        assert_eq!(h.get("x-outer-post").map(String::as_str), Some("1"));
        assert!(!h.contains_key("x-inner-post"));
        assert_eq!(h.get("x-after-one").map(String::as_str), Some("1"));
        assert!(!h.contains_key("x-after-two"));

        let (st, h, body) = http_req(addr, "POST", "/sql/items?fail=1", &[], "").await;
        assert_eq!(st, 422);
        assert!(body.contains("bad"));
        assert_eq!(h.get("x-sql-around").map(String::as_str), Some("done"));
        assert_eq!(h.get("x-sql-after").map(String::as_str), Some("2"));
        let (st, _, logs_body) = http_req(addr, "GET", "/sql/logs", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(logs_body, r#"[{"tag":"before"},{"tag":"around_pre"},{"tag":"action"},{"tag":"around_post"},{"tag":"after_1"},{"tag":"after_2"}]"#);

        let (st, h, body) = http_req(addr, "GET", "/fresh/public", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "fresh-public-body");
        let etag_pub = h.get("etag").expect("ETag header").clone();
        assert!(etag_pub.starts_with("W/") && etag_pub.len() > 4, "expected weak etag, got {etag_pub}");
        assert_eq!(h.get("last-modified").map(String::as_str), Some("Fri, 18 Dec 2026 12:00:00 GMT"));
        assert_eq!(h.get("cache-control").map(String::as_str), Some("public"));

        let (st, h, body) = http_req(addr, "GET", "/fresh/public", &[("If-None-Match", &etag_pub)], "").await;
        assert_eq!(st, 304);
        assert!(body.is_empty());
        assert_eq!(h.get("etag").map(String::as_str), Some(etag_pub.as_str()));
        assert_eq!(h.get("cache-control").map(String::as_str), Some("public"));

        let (st, _, body) = http_req(addr, "GET", "/fresh/public", &[("If-None-Match", r#"W/"other""#), ("If-Modified-Since", "Fri, 18 Dec 2026 12:00:00 GMT")], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "fresh-public-body");

        let (st, _, body) = http_req(addr, "GET", "/fresh/public", &[("If-Modified-Since", "Fri, 18 Dec 2026 12:00:00 GMT")], "").await;
        assert_eq!(st, 304);
        assert!(body.is_empty());

        let (st, h, body) = http_req(addr, "GET", "/fresh/private", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "fresh-private-body");
        assert_eq!(h.get("cache-control").map(String::as_str), Some("private, no-cache"));
        assert_eq!(h.get("last-modified").map(String::as_str), Some("Fri, 18 Dec 2026 12:00:00 GMT"));

        let (st, h, _) = http_req(addr, "POST", "/fresh/post", &[], "").await;
        assert_eq!(st, 200);
        let post_etag = h.get("etag").expect("post etag").clone();
        let (st, _, body) = http_req(addr, "POST", "/fresh/post", &[("If-None-Match", &post_etag)], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "post-ok");

        let (st, h, body) = http_req(addr, "GET", "/fresh/stale", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "computed");
        let strong_etag = h.get("etag").expect("strong etag").clone();
        assert!(strong_etag.starts_with('"') && !strong_etag.starts_with("W/"), "expected strong etag, got {strong_etag}");
        let (st, _, body) = http_req(addr, "GET", "/fresh/stale", &[("If-None-Match", &strong_etag)], "").await;
        assert_eq!(st, 304);
        assert!(body.is_empty());

        let (st, h, body) = http_req(addr, "GET", "/feed?format=xml", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(h.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
        assert_eq!(body, "<feed><item>1</item></feed>");

        for accept in ["application/xml", "text/xml", "application/atom+xml"] {
            let (st, h, body) = http_req(addr, "GET", "/feed", &[("Accept", accept)], "").await;
            assert_eq!(st, 200);
            assert_eq!(h.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
            assert_eq!(body, "<feed><item>1</item></feed>");
        }

        let (st, h, body) = http_req(addr, "GET", "/feed", &[("Accept", "application/json")], "").await;
        assert_eq!(st, 200);
        assert!(h.get("content-type").is_some_and(|c| c.contains("application/json")));
        assert!(body.contains(r#""kind":"feed""#));

        let (st, h, body) = http_req(addr, "GET", "/items/42.xml", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(h.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
        assert_eq!(body, r#"<item id="42"/>"#);

        let (st, h, body) = http_req(addr, "GET", "/direct_xml", &[], "").await;
        assert_eq!(st, 201);
        assert_eq!(h.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
        assert_eq!(body, "<ok/>");

        let (st, h, body) = http_req(addr, "GET", "/sql/fresh", &[], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "<sql_ok/>");
        assert_eq!(h.get("x-sql-around").map(String::as_str), Some("done"));
        assert_eq!(h.get("x-sql-after").map(String::as_str), Some("2"));
        let sql_etag = h.get("etag").expect("sql etag").clone();
        let (st, h, body) = http_req(addr, "GET", "/sql/fresh", &[("If-None-Match", &sql_etag)], "").await;
        assert_eq!(st, 304);
        assert!(body.is_empty());
        assert_eq!(h.get("etag").map(String::as_str), Some(sql_etag.as_str()));
        assert_eq!(h.get("x-sql-after").map(String::as_str), Some("2"));

        let (st, h, body) = http_req(addr, "GET", "/sql/stale_xml", &[("Accept", "application/rss+xml")], "").await;
        assert_eq!(st, 200);
        assert_eq!(body, "<stale_xml/>");
        assert_eq!(h.get("content-type").map(String::as_str), Some("application/xml; charset=utf-8"));
        let sql_s_etag = h.get("etag").expect("sql stale etag").clone();
        let (st, _, body) = http_req(addr, "GET", "/sql/stale_xml", &[("Accept", "application/rss+xml"), ("If-None-Match", &sql_s_etag)], "").await;
        assert_eq!(st, 304);
        assert!(body.is_empty());
    }
}
"##;

#[test]
fn r3b_controllers_fresh_xml_live_http_oracle() {
    let ir = compile("r3b_ctrl_fresh_xml.rbst", E2E_APP_DSL).expect("R3b app must compile");
    let mut files = emit::files(&ir);
    files.get_mut("src/main.rs").unwrap().push_str(LOOPBACK_HARNESS);
    let dir = make_temp_dir("e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(out.status.success(), "emitted crate failed cargo test --locked:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}
