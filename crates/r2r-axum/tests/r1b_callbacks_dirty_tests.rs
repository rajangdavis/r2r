//! Executable-oracle E2E tests for R1b tracked dirty tracking, partial UPDATE, Rails 8.1 callbacks, and UpdateAll static-signal pruning.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r1b_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_live_oracle(tag: &str, dsl_src: &str, rust_tests: &str) -> std::collections::BTreeMap<String, String> {
    let ir = compile(&format!("{tag}.rbst"), dsl_src).expect("R1b app must compile");
    let mut files = emit::files(&ir);
    let snapshot = files.clone();
    files.get_mut("src/main.rs").unwrap().push_str(rust_tests);
    let dir = make_temp_dir(tag);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &dir.join("Cargo.toml"), Some(&target_dir), true);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{tag} emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    snapshot
}

const DIRTY_APP: &str = r##"
application "r1b_dirty_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  table :articles do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
    column :views, :bigint, null: false, default: 0
  end

  execute :bump_views_raw, args: { id: :i64 }, sql: "UPDATE articles SET views = views + 50 WHERE id = :id"
  query :count_articles, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM articles"

  model :Article, table: :articles do
    validates :title, presence: true
  end

  params :CreateParams do
    field :title, :string, in: :json
    field :views, :i64, in: :json
  end
  params :EditParams do
    field :id, :i64, in: :path
    field :title, :string, in: :json
    field :restore, :bool, in: :json
  end
  params :QuickParams do
    field :id, :i64, in: :path
    field :title, :string, in: :json
  end
  params :IdPath do
    field :id, :i64, in: :path
  end

  post "/articles", params: :CreateParams do
    art = Article.new(id: 0, title: params[:title], views: params[:views]).track
    was_persisted = art.persisted?
    art.save!
    render json: {
      id: art.id,
      title: art.title,
      views: art.views,
      was_persisted: was_persisted,
      now_persisted: art.persisted?,
      changed_after: art.changed?
    }
  end

  post "/articles/:id/edit", params: :EditParams do
    art = Article.find_by!(id: params[:id]).track
    initial_changed = art.changed?
    art.title = params[:title]
    title_dirty = art.title_changed?
    views_dirty = art.views_changed?
    old_title = art.title_was
    cols = art.changed_columns
    diff = art.changes
    if params[:restore]
      art.restore_attributes
      return render json: { restored: true, title: art.title, changed: art.changed?, title_dirty: title_dirty, old_title: old_title }
    end
    db.bump_views_raw(id: params[:id])
    art.save!
    fresh = Article.find_by!(id: params[:id])
    render json: {
      initial_changed: initial_changed,
      title_dirty: title_dirty,
      views_dirty: views_dirty,
      old_title: old_title,
      cols: cols,
      diff: diff,
      saved_title: art.saved_change_to_title?,
      saved_views: art.saved_change_to_views?,
      before_last: art.title_before_last_save,
      db_title: fresh.title,
      db_views: fresh.views
    }
  end

  post "/articles/:id/quick", params: :QuickParams do
    row = Article.find_by!(id: params[:id])
    art = Article.track(row)
    art.update!(title: params[:title])
    render json: { title: art.title, saved_title: art.saved_change_to_title? }
  end

  post "/articles/:id/delete", params: :IdPath do
    art = Article.find_by!(id: params[:id]).track
    art.destroy!
    render json: { remaining: db.count_articles() }
  end
end
"##;

const DIRTY_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod dirty_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn build_app() -> axum::Router {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        routes::router(std::sync::Arc::new(handle))
    }

    async fn json_req(app: &axum::Router, method: Method, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri);
        let req = if let Some(val) = body {
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(axum::body::Body::from(val.to_string())).unwrap()
        } else {
            b.body(axum::body::Body::empty()).unwrap()
        };
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, v)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tracked_dirty_partial_update_and_destroy_e2e() {
        let app = build_app().await;
        let (st, created) = json_req(&app, Method::POST, "/articles", Some(serde_json::json!({ "title": "First", "views": 10 }))).await;
        assert_eq!(st, StatusCode::OK, "create failed: {created}");
        let id = created["id"].as_i64().unwrap();
        assert_eq!(created["was_persisted"], false);
        assert_eq!(created["now_persisted"], true);
        assert_eq!(created["changed_after"], false);

        let (st_inv, inv_body) = json_req(&app, Method::POST, "/articles", Some(serde_json::json!({ "title": "", "views": 0 }))).await;
        assert_eq!(st_inv, StatusCode::UNPROCESSABLE_ENTITY, "blank title must 422: {inv_body}");
        assert!(inv_body.get("errors").is_some(), "422 must carry ValidationErrors JSON: {inv_body}");

        let (st_res, restored) = json_req(&app, Method::POST, &format!("/articles/{id}/edit"), Some(serde_json::json!({ "title": "Temp", "restore": true }))).await;
        assert_eq!(st_res, StatusCode::OK);
        assert_eq!(restored["title"], "First");
        assert_eq!(restored["changed"], false);
        assert_eq!(restored["title_dirty"], true);
        assert_eq!(restored["old_title"], "First");

        let (st_ed, ed) = json_req(&app, Method::POST, &format!("/articles/{id}/edit"), Some(serde_json::json!({ "title": "Second", "restore": false }))).await;
        assert_eq!(st_ed, StatusCode::OK, "edit failed: {ed}");
        assert_eq!(ed["initial_changed"], false);
        assert_eq!(ed["title_dirty"], true);
        assert_eq!(ed["views_dirty"], false);
        assert_eq!(ed["old_title"], "First");
        assert_eq!(ed["cols"], serde_json::json!(["title"]));
        assert_eq!(ed["saved_title"], true);
        assert_eq!(ed["saved_views"], false);
        assert_eq!(ed["before_last"], "First");
        assert_eq!(ed["db_title"], "Second");
        assert_eq!(ed["db_views"], 60, "partial UPDATE must preserve concurrent views bump: {ed}");

        let (st_q, q) = json_req(&app, Method::POST, &format!("/articles/{id}/quick"), Some(serde_json::json!({ "title": "Third" }))).await;
        assert_eq!(st_q, StatusCode::OK);
        assert_eq!(q["title"], "Third");
        assert_eq!(q["saved_title"], true);

        let (st_del, del) = json_req(&app, Method::POST, &format!("/articles/{id}/delete"), None).await;
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(del["remaining"], 0);
    }
}
"##;

#[test]
fn tracked_dirty_and_partial_update_e2e() {
    run_live_oracle("dirty", DIRTY_APP, DIRTY_ORACLE_TESTS);
}

const LIFECYCLE_APP: &str = r##"
application "r1b_lifecycle_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  table :posts do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
    column :views, :bigint, null: false, default: 0
    column :trace, :string, null: false, default: ""
  end
  table :audit_logs do
    column :id, :bigint, primary_key: true
    column :post_id, :bigint, null: false
    column :event, :string, null: false
  end

  record :AuditRow do
    field :event, :string
  end

  execute :log_after_create_tx, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'after_create_tx')"
  execute :log_after_create_commit, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'after_create_commit')"
  execute :log_title_updated, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'title_updated')"
  execute :log_any_commit, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'any_commit')"
  execute :log_create_rollback, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'create_rollback')"
  execute :log_after_destroy_commit, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'after_destroy_commit')"
  execute :log_destroy_rollback, args: { post_id: :i64 }, sql: "INSERT INTO audit_logs (post_id, event) VALUES (:post_id, 'destroy_rollback')"
  execute :clear_audits, args: {}, sql: "DELETE FROM audit_logs"
  query :list_audits, args: {}, returns: list(:AuditRow), sql: "SELECT event FROM audit_logs ORDER BY id ASC"
  query :count_posts, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM posts"

  model :Post, table: :posts do
    validates :title, presence: true
    before_validation :step_bv
    after_validation :step_av
    before_save :step_bs
    around_save :step_ar
    before_create :step_bc
    after_create :log_after_create_tx
    after_save :step_as
    after_create_commit :log_after_create_commit
    after_update_commit :log_title_updated, if: :saved_change_to_title?
    after_commit :log_any_commit, on: [:create, :update]
    after_rollback :log_create_rollback, on: :create
    before_destroy :step_bd
    after_destroy_commit :log_after_destroy_commit
    after_rollback :log_destroy_rollback, on: :destroy

    def step_bv
      self.trace = trace + "bv,"
    end
    def step_av
      self.trace = trace + "av,"
    end
    def step_bs
      throw :abort if title == "FORBIDDEN"
      self.trace = trace + "bs,"
    end
    def step_ar
      self.trace = trace + "ar_b,"
      yield
      self.trace = trace + "ar_a,"
    end
    def step_bc
      self.trace = trace + "bc,"
    end
    def step_as
      self.trace = trace + "as"
    end
    def step_bd
      throw :abort if title == "LOCKED"
    end
  end

  params :PostParams do
    field :title, :string, in: :json
    field :views, :i64, in: :json
  end
  params :UpdatePostParams do
    field :id, :i64, in: :path
    field :title, :string, in: :json
    field :views, :i64, in: :json
  end
  params :IdPath do
    field :id, :i64, in: :path
  end

  post "/posts", params: :PostParams do
    p = Post.new(id: 0, title: params[:title], views: params[:views], trace: "").track
    ok = p.save
    render json: { ok: ok, id: p.id, trace: p.trace, posts: db.count_posts() }
  end

  post "/posts_bang", params: :PostParams do
    p = Post.new(id: 0, title: params[:title], views: params[:views], trace: "").track
    p.save!
    render json: { id: p.id, trace: p.trace }
  end

  post "/posts/:id/update_views", params: :UpdatePostParams do
    p = Post.find_by!(id: params[:id]).track
    p.views = params[:views]
    p.save!
    render json: { views: p.views, saved_title: p.saved_change_to_title?, saved_views: p.saved_change_to_views? }
  end

  post "/posts/:id/update_title", params: :UpdatePostParams do
    p = Post.find_by!(id: params[:id]).track
    p.title = params[:title]
    p.save!
    render json: { title: p.title, saved_title: p.saved_change_to_title? }
  end

  post "/tx_abort" do
    transaction do
      Post.insert!(title: "Ghost", views: 1, trace: "", returning: :id)
      raise "boom"
    end
    render json: { ok: true }
  end

  post "/bulk_views/:id", params: :IdPath do
    n = Post.where(id: params[:id]).update_all(views: 99)
    render json: { updated: n }
  end

  post "/bulk_title/:id", params: :IdPath do
    n = Post.where(id: params[:id]).update_all(title: "Bulk")
    render json: { updated: n }
  end

  post "/posts/:id/destroy", params: :IdPath do
    p = Post.find_by!(id: params[:id]).track
    ok = p.destroy
    render json: { ok: ok, posts: db.count_posts() }
  end

  post "/clear_audits" do
    db.clear_audits()
    render json: { ok: true }
  end

  get "/audits" do
    rows = db.list_audits()
    render json: { posts: db.count_posts(), events: rows.map { |r| r.event } }
  end
end
"##;

const LIFECYCLE_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod lifecycle_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn build_app() -> axum::Router {
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        db::prepare_all_queries(&mut handle).await.unwrap();
        routes::router(std::sync::Arc::new(handle))
    }

    async fn json_req(app: &axum::Router, method: Method, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder().method(method).uri(uri);
        let req = if let Some(val) = body {
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(axum::body::Body::from(val.to_string())).unwrap()
        } else {
            b.body(axum::body::Body::empty()).unwrap()
        };
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (st, v)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rails_81_callbacks_abort_tx_rollback_and_update_all_pruning_e2e() {
        let app = build_app().await;
        let (st, created) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "title": "Hello", "views": 1 }))).await;
        assert_eq!(st, StatusCode::OK, "create failed: {created}");
        assert_eq!(created["ok"], true);
        let id = created["id"].as_i64().unwrap();
        assert_eq!(created["trace"], "bv,av,bs,ar_b,bc,ar_a,as", "exact Rails 8.1 callback order");
        let (_, aud) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud["events"], serde_json::json!(["after_create_tx", "after_create_commit", "any_commit"]));

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_v, uv) = json_req(&app, Method::POST, &format!("/posts/{id}/update_views"), Some(serde_json::json!({ "title": "", "views": 5 }))).await;
        assert_eq!(st_v, StatusCode::OK);
        assert_eq!(uv["saved_title"], false);
        assert_eq!(uv["saved_views"], true);
        let (_, aud_v) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_v["events"], serde_json::json!(["any_commit"]), "title_updated must be skipped when only views changed");

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_t, ut) = json_req(&app, Method::POST, &format!("/posts/{id}/update_title"), Some(serde_json::json!({ "title": "Updated", "views": 0 }))).await;
        assert_eq!(st_t, StatusCode::OK);
        assert_eq!(ut["saved_title"], true);
        let (_, aud_t) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_t["events"], serde_json::json!(["title_updated", "any_commit"]));

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_ab, ab) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "title": "FORBIDDEN", "views": 0 }))).await;
        assert_eq!(st_ab, StatusCode::OK);
        assert_eq!(ab["ok"], false, "throw :abort must return false on .save");
        assert_eq!(ab["posts"], 1, "aborted save must not insert row");
        let (_, aud_ab) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_ab["events"], serde_json::json!(["create_rollback"]), "throw :abort must fire after_rollback only");

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_ab2, ab2) = json_req(&app, Method::POST, "/posts_bang", Some(serde_json::json!({ "title": "FORBIDDEN", "views": 0 }))).await;
        assert_eq!(st_ab2, StatusCode::UNPROCESSABLE_ENTITY, "throw :abort on save! must return 422: {ab2}");
        assert_eq!(ab2["error"], "aborted");
        let (_, aud_ab2) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_ab2["events"], serde_json::json!(["create_rollback"]));

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_inv, _) = json_req(&app, Method::POST, "/posts_bang", Some(serde_json::json!({ "title": "", "views": 0 }))).await;
        assert_eq!(st_inv, StatusCode::UNPROCESSABLE_ENTITY);
        let (_, aud_inv) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_inv["events"], serde_json::json!([]), "validation failure must NOT fire after_rollback");

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_tx, _) = json_req(&app, Method::POST, "/tx_abort", None).await;
        assert_eq!(st_tx, StatusCode::INTERNAL_SERVER_ERROR);
        let (_, aud_tx) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_tx["posts"], 1, "tx rollback must undo inserted post");
        assert_eq!(aud_tx["events"], serde_json::json!(["create_rollback"]), "in-tx after_create row must roll back and only after_rollback fires");

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_bv, _) = json_req(&app, Method::POST, &format!("/bulk_views/{id}"), None).await;
        assert_eq!(st_bv, StatusCode::OK);
        let (_, aud_bv) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_bv["events"], serde_json::json!(["any_commit"]), "views-only update_all must not fire title_updated");

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_bt, _) = json_req(&app, Method::POST, &format!("/bulk_title/{id}"), None).await;
        assert_eq!(st_bt, StatusCode::OK);
        let (_, aud_bt) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_bt["events"], serde_json::json!(["title_updated", "any_commit"]));

        let (st_lk, lk) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "title": "LOCKED", "views": 0 }))).await;
        assert_eq!(st_lk, StatusCode::OK);
        let locked_id = lk["id"].as_i64().unwrap();
        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_dh, dh) = json_req(&app, Method::POST, &format!("/posts/{locked_id}/destroy"), None).await;
        assert_eq!(st_dh, StatusCode::OK);
        assert_eq!(dh["ok"], false, "before_destroy throw :abort must halt destroy");
        assert_eq!(dh["posts"], 2, "halted destroy must leave row in DB");
        let (_, aud_dh) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_dh["events"], serde_json::json!(["destroy_rollback"]));

        json_req(&app, Method::POST, "/clear_audits", None).await;
        let (st_dok, dok) = json_req(&app, Method::POST, &format!("/posts/{id}/destroy"), None).await;
        assert_eq!(st_dok, StatusCode::OK);
        assert_eq!(dok["ok"], true);
        assert_eq!(dok["posts"], 1);
        let (_, aud_dok) = json_req(&app, Method::GET, "/audits", None).await;
        assert_eq!(aud_dok["events"], serde_json::json!(["after_destroy_commit"]));
    }
}
"##;

#[test]
fn rails_81_callbacks_tx_rollback_and_update_all_static_pruning_e2e() {
    let files = run_live_oracle("lifecycle", LIFECYCLE_APP, LIFECYCLE_ORACLE_TESTS);
    let routes = files.get("src/routes.rs").expect("routes.rs");
    let methods = files.get("src/model_methods.rs").expect("model_methods.rs");
    assert!(!methods.contains("post_step_bv"), "pure callback defs must be skipped in model_methods.rs");
    assert!(!methods.contains("post_step_ar"), "pure around callback defs must be skipped in model_methods.rs");
    let extract_handler = |route_pat: &str| -> String {
        let marker = format!("route(\"{route_pat}\", axum::routing::post(");
        let start = routes.find(&marker).or_else(|| routes.find(&format!("route(\"{route_pat}\", routing::post("))).expect(route_pat);
        let after = &routes[start..];
        let open = after.find("post(").unwrap() + 5;
        let close = after[open..].find(')').unwrap();
        let hname = &after[open..open + close];
        let fn_start = routes.find(&format!("async fn {hname}(")).expect(hname);
        let fn_end = routes[fn_start + 1..].find("\npub async fn ").or_else(|| routes[fn_start + 1..].find("\nasync fn ")).map(|o| fn_start + 1 + o).unwrap_or(routes.len());
        routes[fn_start..fn_end].to_string()
    };
    let bulk_views_fn = extract_handler("/bulk_views/{id}");
    let bulk_title_fn = extract_handler("/bulk_title/{id}");
    assert!(!bulk_views_fn.contains("PostCommit::Cb08"), "views-only update_all must statically prune title_updated callback:\n{bulk_views_fn}");
    assert!(bulk_title_fn.contains("PostCommit::Cb08"), "title update_all must emit title_updated callback:\n{bulk_title_fn}");
}

#[test]
fn mysql_and_postgres_tracked_lifecycle_runs_after_persist_after_sql() {
    for (tag, db_line) in [
        ("pg", r#"database :postgres, env: "DATABASE_URL""#),
        ("mysql", r#"database :mysql, env: "DATABASE_URL""#),
    ] {
        let src = LIFECYCLE_APP.replace(r#"database :sqlite, path: ":memory:""#, db_line);
        let ir = compile(&format!("{tag}_lifecycle.rbst"), &src).expect("adapter lifecycle compiles");
        let files = emit::files(&ir);
        let mm = files.get("src/model_methods.rs").expect("model_methods.rs");
        assert!(!mm.contains("run_save_lifecycle(ctx, |_| Ok(()))"), "{tag} must not run after_save before SQL");
        assert!(!mm.contains("run_destroy_lifecycle(|_| Ok(()))"), "{tag} must not run after_destroy before SQL");
        let save_fn = mm.find("pub async fn save_tracked_post(").expect("save_tracked_post");
        let save_slice = &mm[save_fn..save_fn + 2400.min(mm.len() - save_fn)];
        let sb = save_slice.find("run_save_before_persist").expect("before_persist");
        let ins = save_slice.find("insert_record_post_on_tx").expect("insert_on_tx");
        let sa = save_slice.find("run_save_after_persist").expect("after_persist");
        let cm = save_slice.find("tx.commit().await").expect("tx.commit");
        assert!(sb < ins && ins < sa && sa < cm, "{tag} save order wrong: {sb}<{ins}<{sa}<{cm}");
        let dest_fn = mm.find("pub async fn destroy_tracked_post(").expect("destroy_tracked_post");
        let dest_slice = &mm[dest_fn..dest_fn + 2000.min(mm.len() - dest_fn)];
        let dbp = dest_slice.find("run_destroy_before_persist").expect("destroy_before");
        let del = dest_slice.find("destroy_record_post_on_tx").expect("destroy_on_tx");
        let dap = dest_slice.find("run_destroy_after_persist").expect("destroy_after");
        let dcm = dest_slice.find("tx.commit().await").expect("destroy tx.commit");
        assert!(dbp < del && del < dap && dap < dcm, "{tag} destroy order wrong: {dbp}<{del}<{dap}<{dcm}");
    }
}
