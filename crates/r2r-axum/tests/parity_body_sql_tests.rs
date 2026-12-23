//! Executable-oracle tests for r2r-axum local-var branch reassignment and bool SliceLocals stringification.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::common;

const PARITY_APP: &str = r##"
application "parity_body_sql_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"

  table :flags do
    column :id, :i64, primary_key: true
    column :rec_flag, :bool, null: false
  end

  record :FlagRow do
    field :id, :i64
    field :rec_flag, :bool
  end

  query :find_flag, args: { id: :i64 }, returns: :FlagRow?, sql: "SELECT id, rec_flag FROM flags WHERE id = :id LIMIT 1"

  params :SearchParams do
    field :filter, :string, in: :query, optional: true
    field :query, :string, in: :query, optional: true
  end

  view :flags_view, locals: { enabled: :string, disabled: :string, rec_flag: :string, item: :string }, template: <<~HTML
    <input name="en" value="{{ enabled }}">
    <input name="dis" value="{{ disabled }}">
    <input name="rf" value="{{ rec_flag }}">
    <input name="item_rf" value="{{ item.rec_flag }}">
    {% if enabled %}<span id="en-on">EN_ON</span>{% endif %}
    {% if disabled %}<span id="dis-on">DIS_ON</span>{% endif %}
    {% if rec_flag %}<span id="rf-on">RF_ON</span>{% endif %}
    {% if item.rec_flag %}<span id="item-rf-on">ITEM_RF_ON</span>{% endif %}
  HTML

  get "/search", params: :SearchParams do
    term = params[:filter].to_s
    term = params[:query].to_s if term.empty?
    render plain: term
  end

  get "/unless_fallback", params: :SearchParams do
    label = "default"
    label = params[:query].to_s unless params[:query].nil?
    render plain: label
  end

  get "/unless_opt_unused", params: :SearchParams do
    q = params[:query]
    label = "default"
    unless q.nil?
      label = "has_q"
    end
    render plain: label
  end

  get "/guard_then_mutate", params: :SearchParams do
    rec = db.find_flag(id: 1)
    return head :not_found if rec.nil?
    other = db.find_flag(id: 1)
    return head :not_found if other.nil?
    if params[:filter].present?
      rec = other
    end
    render plain: rec.id.to_s
  end

  get "/guard_then_rebind" do
    rec = db.find_flag(id: 1)
    return head :not_found if rec.nil?
    rec = db.find_flag(id: 1)
    return head :not_found if rec.nil?
    render plain: rec.id.to_s
  end

  get "/flags" do
    rec = db.find_flag(id: 1)
    return head :not_found if rec.nil?
    @enabled = true
    @disabled = false
    @item = rec
    render :flags_view, layout: false, from: rec
  end
end
"##;

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r_axum_parity_body_sql_{prefix}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn local_reassignment_in_branch_and_bool_slice_locals_live_oracle() {
    let dir = make_temp_dir("live");
    let cfg = dir.join("app.rbst");
    std::fs::write(&cfg, PARITY_APP).unwrap();
    let ir = compile(cfg.to_str().unwrap(), PARITY_APP).expect("parity app must compile");
    let mut files = emit_files(&ir);

    let routes_rs = &files["src/routes.rs"];
    assert!(
        routes_rs.contains("let mut term ="),
        "expected outer `let mut term =` in routes.rs:\n{routes_rs}"
    );
    assert!(
        routes_rs.contains("        term = "),
        "expected non-shadowing branch mutation `term = ...` in routes.rs:\n{routes_rs}"
    );
    assert!(
        !routes_rs.contains("        let mut term ="),
        "branch reassignment must not shadow outer `term` in routes.rs:\n{routes_rs}"
    );
    assert!(
        routes_rs.contains("let mut label = \"default\".to_string();"),
        "expected mutable owned String literal binding for `label` in routes.rs:\n{routes_rs}"
    );
    assert!(
        !routes_rs.contains("if __ivar_enabled { \"1\" }"),
        "bool SliceLocals must not emit \"1\"/\"\" in routes.rs:\n{routes_rs}"
    );
    assert!(
        routes_rs.contains("if __ivar_enabled { \"true\" } else { \"false\" }"),
        "expected \"true\"/\"false\" for bool SliceLocals in routes.rs:\n{routes_rs}"
    );
    assert!(
        routes_rs.contains("rec_flag { \"true\" } else { \"false\" }"),
        "expected \"true\"/\"false\" for record bool SliceLocals in routes.rs:\n{routes_rs}"
    );

    files.get_mut("src/main.rs").unwrap().push_str(LIVE_E2E_TESTS);

    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    assert!(
        out.status.success(),
        "emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let _ = std::fs::remove_dir_all(&dir);
}

const LIVE_E2E_TESTS: &str = r##"
#[cfg(test)]
mod parity_body_sql_e2e {
    use super::*;
    use std::io::{Read as _, Write as _};

    fn raw_req(addr: std::net::SocketAddr, req: &str) -> (u16, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let st = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        (st, body.to_string())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn search_reassignment_and_flags_view_oracle() {
        let db_path = std::env::temp_dir().join(format!("parity_body_sql_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let p = db_path.to_string_lossy().into_owned();
        let mut db = db::open_db_at(&p, 2).unwrap();
        db::run_migrations(&mut db).await.unwrap();
        {
            let c = rusqlite::Connection::open(&p).unwrap();
            c.execute("INSERT INTO flags (id, rec_flag) VALUES (1, 0)", []).unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (st, body) = raw_req(addr, "GET /search?query=j HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "j", "GET /search?query=j must return \"j\"");

        let (st, body) = raw_req(addr, "GET /search?filter=f&query=j HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "f", "GET /search?filter=f&query=j must return \"f\"");

        let (st, body) = raw_req(addr, "GET /search HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "", "GET /search must return \"\"");

        let (st, body) = raw_req(addr, "GET /unless_fallback HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "default", "GET /unless_fallback must return \"default\"");

        let (st, body) = raw_req(addr, "GET /unless_fallback?query=custom HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "custom", "GET /unless_fallback?query=custom must return \"custom\"");

        let (st, body) = raw_req(addr, "GET /unless_opt_unused HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "default");
        let (st, body) = raw_req(addr, "GET /unless_opt_unused?query=hi HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "has_q");
        let (st, body) = raw_req(addr, "GET /guard_then_mutate HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "1");
        let (st, body) = raw_req(addr, "GET /guard_then_rebind HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(body, "1");

        let (st, body) = raw_req(addr, "GET /flags HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 200);
        assert!(body.contains("<input name=\"en\" value=\"true\">"), "expected value=\"true\" for enabled:\n{body}");
        assert!(body.contains("<input name=\"dis\" value=\"false\">"), "expected value=\"false\" for disabled:\n{body}");
        assert!(body.contains("<input name=\"rf\" value=\"false\">"), "expected value=\"false\" for rec_flag:\n{body}");
        assert!(body.contains("<input name=\"item_rf\" value=\"false\">"), "expected value=\"false\" for item.rec_flag:\n{body}");
        assert!(body.contains("EN_ON"), "expected {{% if enabled %}} to render:\n{body}");
        assert!(!body.contains("DIS_ON"), "expected {{% if disabled %}} to be omitted:\n{body}");
        assert!(!body.contains("RF_ON"), "expected {{% if rec_flag %}} to be omitted:\n{body}");
        assert!(!body.contains("ITEM_RF_ON"), "expected {{% if item.rec_flag %}} to be omitted:\n{body}");
        assert!(!body.contains("value=\"1\""), "must not render legacy \"1\" for bool:\n{body}");

        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
