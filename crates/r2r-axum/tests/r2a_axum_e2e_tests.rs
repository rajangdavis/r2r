//! Executable-oracle E2E tests for Wave R2a in `r2r-axum`: `normalizes`, optimistic locking (`409 Conflict`),
//! `counter_cache` + `reset_counters`, `accepts_nested_attributes_for`, `find_each`/`in_batches`,
//! multi/nested `includes`, and compile-time `strict_loading` (`E-STRICT-LOADING`).

use crate::common;

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r2a_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_live_oracle(tag: &str, dsl_src: &str, rust_tests: &str) {
    let ir = compile(&format!("{tag}.rbst"), dsl_src).expect("R2a app must compile");
    let mut files = emit::files(&ir);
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
}

const R2A_ORACLE_APP: &str = r##"
application "r2a_axum_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    column :email, :string, null: false
  end
  table :docs do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
    column :lock_version, :bigint, null: false, default: 0
  end
  table :posts do
    column :id, :bigint, primary_key: true
    column :author_id, :bigint, null: false
    column :title, :string, null: false
    column :comments_count, :bigint, null: false, default: 0
  end
  table :comments do
    column :id, :bigint, primary_key: true
    column :post_id, :bigint, null: false
    column :user_id, :bigint, null: false, default: 1
    column :body, :string, null: false
  end
  table :batch_log do
    column :id, :bigint, primary_key: true
    column :tag, :string, null: false
    column :val, :bigint, null: false
  end

  execute :corrupt_comments_count, args: { id: :i64 }, sql: "UPDATE posts SET comments_count = 999 WHERE id = :id"
  execute :clear_batch_log, args: {}, sql: "DELETE FROM batch_log"
  execute :log_batch, args: { tag: :string, val: :i64 }, sql: "INSERT INTO batch_log (tag, val) VALUES (:tag, :val)"
  query :count_posts, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM posts"
  query :count_docs, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM docs"
  model :User, table: :users do
    normalizes :email, with: ->(e) { e.strip.downcase }
    validates :email, presence: true
  end
  model :Doc, table: :docs do
    validates :title, presence: true
  end
  model :Post, table: :posts do
    belongs_to :author, model: :User, foreign_key: :author_id
    has_many :comments, model: :Comment, foreign_key: :post_id
    accepts_nested_attributes_for :comments, allow_destroy: true, reject_if: :all_blank, limit: 2
    validates :title, presence: true
  end
  model :Comment, table: :comments do
    belongs_to :post, model: :Post, foreign_key: :post_id, counter_cache: true
    belongs_to :user, model: :User, foreign_key: :user_id
    validates :body, presence: true, length: { minimum: 3 }
  end
  model :BatchLog, table: :batch_log do
  end
  params :CreateUserParams do
    field :name, :string, in: :json
    field :email, :string, in: :json
  end
  params :EmailQuery do
    field :email, :string, in: :query
  end
  params :UserEmailParams do
    field :id, :i64, in: :path
    field :email, :string, in: :json
  end
  params :DocCreateParams do
    field :title, :string, in: :json
  end
  params :IdPath do
    field :id, :i64, in: :path
  end
  params :CreatePostParams do
    field :author_id, :i64, in: :json
    field :title, :string, in: :json
  end
  params :CreateCommentParams do
    field :post_id, :i64, in: :json
    field :user_id, :i64, in: :json
    field :body, :string, in: :json
  end
  params :MoveCommentParams do
    field :id, :i64, in: :path
    field :post_id, :i64, in: :json
  end
  params :NestedCreateParams do
    field :author_id, :i64, in: :json
    field :title, :string, in: :json
    field :comments_json, :string, in: :json
  end
  params :NestedUpdateParams do
    field :id, :i64, in: :path
    field :comments_json, :string, in: :json
  end
  params :BatchRangeParams do
    field :start_id, :i64, in: :query
    field :finish_id, :i64, in: :query
  end
  post "/users", params: :CreateUserParams do
    u = User.new(id: 0, name: params[:name], email: params[:email]).track
    u.save!
    render json: { id: u.id, name: u.name, email: u.email }
  end
  post "/users/:id/check_norm", params: :UserEmailParams do
    u = User.find_by!(id: params[:id]).track
    u.email = params[:email]
    changed = u.changed?
    dirty = u.dirty_bits
    u.save!
    render json: { email: u.email, changed: changed, dirty: dirty }
  end
  get "/users/lookup", params: :EmailQuery do
    one = User.find_by(email: params[:email])
    many = User.where(email: params[:email])
    ex = User.where(email: params[:email]).exists?
    upd = User.where(email: params[:email]).update_all(name: "Alice")
    render json: { found: !one.nil?, count: many.length, exists: ex, updated: upd }
  end
  post "/docs", params: :DocCreateParams do
    d = Doc.new(id: 0, title: params[:title], lock_version: 0).track
    d.save!
    render json: { id: d.id, title: d.title, lock_version: d.lock_version }
  end
  get "/docs/:id", params: :IdPath do
    d = Doc.find_by!(id: params[:id])
    render json: { id: d.id, title: d.title, lock_version: d.lock_version, total: db.count_docs() }
  end
  post "/docs/:id/stale_update", params: :IdPath do
    d1 = Doc.find_by!(id: params[:id]).track
    d2 = Doc.find_by!(id: params[:id]).track
    d1.update!(title: "winner")
    d2.update!(title: "stale")
    render json: { ok: true }
  end
  post "/docs/:id/stale_destroy", params: :IdPath do
    d1 = Doc.find_by!(id: params[:id]).track
    d2 = Doc.find_by!(id: params[:id]).track
    d1.update!(title: "v2_alive")
    d2.destroy!
    render json: { ok: true }
  end
  post "/posts", params: :CreatePostParams do
    p = Post.new(id: 0, author_id: params[:author_id], title: params[:title], comments_count: 0).track
    p.save!
    render json: { id: p.id, title: p.title, comments_count: p.comments_count }
  end
  get "/posts/:id", params: :IdPath do
    p = Post.find_by!(id: params[:id])
    render json: { id: p.id, title: p.title, comments_count: p.comments_count }
  end
  post "/comments", params: :CreateCommentParams do
    c = Comment.new(id: 0, post_id: params[:post_id], user_id: params[:user_id], body: params[:body]).track
    c.save!
    render json: { id: c.id, post_id: c.post_id }
  end
  post "/comments/:id/move", params: :MoveCommentParams do
    c = Comment.find_by!(id: params[:id]).track
    c.update!(post_id: params[:post_id])
    render json: { id: c.id, post_id: c.post_id }
  end
  post "/comments/:id/delete", params: :IdPath do
    c = Comment.find_by!(id: params[:id]).track
    c.destroy!
    render json: { deleted: true }
  end
  post "/posts/:id/corrupt_and_reset", params: :IdPath do
    db.corrupt_comments_count(id: params[:id])
    corrupted = Post.find_by!(id: params[:id]).comments_count
    Post.reset_counters(params[:id], :comments)
    restored = Post.find_by!(id: params[:id]).comments_count
    render json: { corrupted: corrupted, restored: restored }
  end
  post "/posts/nested", params: :NestedCreateParams do
    p = Post.new(id: 0, author_id: params[:author_id], title: params[:title], comments_count: 0).track
    p.save_with_nested!(:comments, params[:comments_json])
    comments = Comment.where(post_id: p.id)
    render json: { id: p.id, comments_len: comments.length, total_posts: db.count_posts() }
  end
  post "/posts/:id/nested", params: :NestedUpdateParams do
    p = Post.find_by!(id: params[:id]).track
    p.save_with_nested!(:comments, params[:comments_json])
    comments = Comment.where(post_id: p.id).order(:id)
    render json: { comments: comments }
  end
  get "/posts_count" do
    render json: { count: db.count_posts() }
  end
  get "/posts/preloaded" do
    rows = Post.includes(:author, comments: :user).order(:id)
    render json: rows
  end
  post "/batches/find_each" do
    db.clear_batch_log()
    visited = 0
    Post.find_each(batch_size: 2) do |p|
      visited = visited + 1
      db.log_batch(tag: "fe", val: p.id)
    end
    logs = BatchLog.where(tag: "fe").order(:id)
    render json: { visited: visited, ids: logs.map { |r| r.val } }
  end
  post "/batches/find_each_range", params: :BatchRangeParams do
    db.clear_batch_log()
    Post.find_each(batch_size: 2, start: params[:start_id], finish: params[:finish_id]) do |p|
      db.log_batch(tag: "rng", val: p.id)
    end
    logs = BatchLog.where(tag: "rng").order(:id)
    render json: { ids: logs.map { |r| r.val } }
  end
  post "/batches/in_batches" do
    db.clear_batch_log()
    batches = 0
    Post.in_batches(of: 2) do |batch|
      batches = batches + 1
      db.log_batch(tag: "ib", val: batch.length)
    end
    logs = BatchLog.where(tag: "ib").order(:id)
    render json: { batches: batches, sizes: logs.map { |r| r.val } }
  end
end
"##;

const R2A_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod r2a_oracle {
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
    async fn r2a_all_five_features_e2e() {
        let app = build_app().await;

        let (st, u1) = json_req(&app, Method::POST, "/users", Some(serde_json::json!({ "name": "Alice", "email": "  ALICE@Example.COM  " }))).await;
        assert_eq!(st, StatusCode::OK, "create user failed: {u1}");
        assert_eq!(u1["email"], "alice@example.com");
        let u1_id = u1["id"].as_i64().unwrap();

        let (st, norm_same) = json_req(&app, Method::POST, &format!("/users/{u1_id}/check_norm"), Some(serde_json::json!({ "email": "  alice@example.com " }))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(norm_same["changed"], false);
        assert_eq!(norm_same["dirty"], 0);

        let (st, lu) = json_req(&app, Method::GET, "/users/lookup?email=%20%20ALICE%40EXAMPLE.COM%20%20", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(lu["found"], true);
        assert_eq!(lu["count"], 1);
        assert_eq!(lu["exists"], true);
        assert_eq!(lu["updated"], 1);

        let (st, u2) = json_req(&app, Method::POST, "/users", Some(serde_json::json!({ "name": "Bob", "email": "bob@example.com" }))).await;
        assert_eq!(st, StatusCode::OK);
        let u2_id = u2["id"].as_i64().unwrap();

        let (st, doc) = json_req(&app, Method::POST, "/docs", Some(serde_json::json!({ "title": "v0" }))).await;
        assert_eq!(st, StatusCode::OK);
        let doc_id = doc["id"].as_i64().unwrap();
        assert_eq!(doc["lock_version"], 0);

        let (st, conflict) = json_req(&app, Method::POST, &format!("/docs/{doc_id}/stale_update"), None).await;
        assert_eq!(st, StatusCode::CONFLICT, "stale update must return 409: {conflict}");
        assert_eq!(conflict["error"], "stale_object");
        assert_eq!(conflict["model"], "Doc");
        assert_eq!(conflict["expected_version"], 0);
        let (st, after_u) = json_req(&app, Method::GET, &format!("/docs/{doc_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(after_u["title"], "winner");
        assert_eq!(after_u["lock_version"], 1);

        let (st, del_conf) = json_req(&app, Method::POST, &format!("/docs/{doc_id}/stale_destroy"), None).await;
        assert_eq!(st, StatusCode::CONFLICT, "stale destroy must return 409: {del_conf}");
        assert_eq!(del_conf["error"], "stale_object");
        let (st, after_d) = json_req(&app, Method::GET, &format!("/docs/{doc_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(after_d["title"], "v2_alive");
        assert_eq!(after_d["lock_version"], 2);
        assert_eq!(after_d["total"], 1);

        let (st, p1) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "author_id": u1_id, "title": "P1" }))).await;
        assert_eq!(st, StatusCode::OK);
        let p1_id = p1["id"].as_i64().unwrap();
        let (st, p2) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "author_id": u2_id, "title": "P2" }))).await;
        assert_eq!(st, StatusCode::OK);
        let p2_id = p2["id"].as_i64().unwrap();

        let (st, c1) = json_req(&app, Method::POST, "/comments", Some(serde_json::json!({ "post_id": p1_id, "user_id": u2_id, "body": "hello" }))).await;
        assert_eq!(st, StatusCode::OK);
        let c1_id = c1["id"].as_i64().unwrap();
        let (st, c2) = json_req(&app, Method::POST, "/comments", Some(serde_json::json!({ "post_id": p1_id, "user_id": u1_id, "body": "world" }))).await;
        assert_eq!(st, StatusCode::OK);
        let c2_id = c2["id"].as_i64().unwrap();
        let (_, p1_row) = json_req(&app, Method::GET, &format!("/posts/{p1_id}"), None).await;
        assert_eq!(p1_row["comments_count"], 2);

        let (st, _) = json_req(&app, Method::POST, &format!("/comments/{c2_id}/move"), Some(serde_json::json!({ "post_id": p2_id }))).await;
        assert_eq!(st, StatusCode::OK);
        let (_, p1_row) = json_req(&app, Method::GET, &format!("/posts/{p1_id}"), None).await;
        let (_, p2_row) = json_req(&app, Method::GET, &format!("/posts/{p2_id}"), None).await;
        assert_eq!(p1_row["comments_count"], 1);
        assert_eq!(p2_row["comments_count"], 1);

        let (st, _) = json_req(&app, Method::POST, &format!("/comments/{c2_id}/delete"), None).await;
        assert_eq!(st, StatusCode::OK);
        let (_, p2_row) = json_req(&app, Method::GET, &format!("/posts/{p2_id}"), None).await;
        assert_eq!(p2_row["comments_count"], 0);

        let (st, rst) = json_req(&app, Method::POST, &format!("/posts/{p1_id}/corrupt_and_reset"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rst["corrupted"], 999);
        assert_eq!(rst["restored"], 1);

        let nested_ok = serde_json::json!([{ "user_id": u2_id, "body": "first nested" }, { "body": "   " }]).to_string();
        let (st, p3) = json_req(&app, Method::POST, "/posts/nested", Some(serde_json::json!({ "author_id": u1_id, "title": "P3", "comments_json": nested_ok }))).await;
        assert_eq!(st, StatusCode::OK, "nested create failed: {p3}");
        let p3_id = p3["id"].as_i64().unwrap();
        assert_eq!(p3["comments_len"], 1, "all_blank child must be rejected: {p3}");
        let pre_count = p3["total_posts"].as_i64().unwrap();

        let too_many = serde_json::json!([{ "user_id": u1_id, "body": "one" }, { "user_id": u1_id, "body": "two" }, { "user_id": u1_id, "body": "three" }]).to_string();
        let (st, lim_err) = json_req(&app, Method::POST, "/posts/nested", Some(serde_json::json!({ "author_id": u1_id, "title": "P_lim", "comments_json": too_many }))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "limit exceeded must 422: {lim_err}");
        let (_, pc) = json_req(&app, Method::GET, "/posts_count", None).await;
        assert_eq!(pc["count"], pre_count, "parent must roll back on limit 422");

        let bad_child = serde_json::json!([{ "user_id": u1_id, "body": "no" }]).to_string();
        let (st, inv_err) = json_req(&app, Method::POST, "/posts/nested", Some(serde_json::json!({ "author_id": u1_id, "title": "P_inv", "comments_json": bad_child }))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "invalid child must 422: {inv_err}");
        let (_, pc2) = json_req(&app, Method::GET, "/posts_count", None).await;
        assert_eq!(pc2["count"], pre_count, "parent must roll back on invalid child 422");

        let (_, p3_upd) = json_req(&app, Method::POST, &format!("/posts/{p3_id}/nested"), Some(serde_json::json!({
            "comments_json": serde_json::json!([{ "user_id": u2_id, "body": "second nested" }]).to_string()
        }))).await;
        let p3_comments = p3_upd["comments"].as_array().unwrap();
        assert_eq!(p3_comments.len(), 2);
        let first_cid = p3_comments[0]["id"].as_i64().unwrap();
        let second_cid = p3_comments[1]["id"].as_i64().unwrap();
        let (st, p3_upd2) = json_req(&app, Method::POST, &format!("/posts/{p3_id}/nested"), Some(serde_json::json!({
            "comments_json": serde_json::json!([{ "id": first_cid, "body": "edited nested" }, { "id": second_cid, "_destroy": true }]).to_string()
        }))).await;
        assert_eq!(st, StatusCode::OK);
        let rem = p3_upd2["comments"].as_array().unwrap();
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0]["body"], "edited nested");

        let (st, idor_res) = json_req(&app, Method::POST, &format!("/posts/{p3_id}/nested"), Some(serde_json::json!({
            "comments_json": serde_json::json!([{ "id": c1_id, "_destroy": true }]).to_string()
        }))).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "cross-parent _destroy must be rejected: {idor_res}");
        let (_, p1_after_idor) = json_req(&app, Method::GET, &format!("/posts/{p1_id}"), None).await;
        assert_eq!(p1_after_idor["comments_count"], 1, "other parent's child must survive cross-parent _destroy");

        let (st, pre) = json_req(&app, Method::GET, "/posts/preloaded", None).await;
        assert_eq!(st, StatusCode::OK, "preloaded failed: {pre}");
        let arr = pre.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0]["author"]["name"], "Alice");
        assert_eq!(arr[0]["comments"][0]["id"], c1_id);
        assert_eq!(arr[0]["comments"][0]["user"]["name"], "Bob");
        assert_eq!(arr[2]["comments"][0]["user"]["name"], "Bob");

        let (st, p4) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "author_id": u1_id, "title": "P4" }))).await;
        assert_eq!(st, StatusCode::OK);
        let p4_id = p4["id"].as_i64().unwrap();
        let (st, p5) = json_req(&app, Method::POST, "/posts", Some(serde_json::json!({ "author_id": u1_id, "title": "P5" }))).await;
        assert_eq!(st, StatusCode::OK);
        let p5_id = p5["id"].as_i64().unwrap();

        let (st, fe) = json_req(&app, Method::POST, "/batches/find_each", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fe["visited"], 5);
        assert_eq!(fe["ids"], serde_json::json!([p1_id, p2_id, p3_id, p4_id, p5_id]));

        let (st, rng) = json_req(&app, Method::POST, &format!("/batches/find_each_range?start_id={p2_id}&finish_id={p4_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(rng["ids"], serde_json::json!([p2_id, p3_id, p4_id]));

        let (st, ib) = json_req(&app, Method::POST, "/batches/in_batches", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ib["batches"], 3);
        assert_eq!(ib["sizes"], serde_json::json!([2, 2, 1]));
    }
}
"##;

#[test]
fn r2a_axum_e2e_live_oracle() {
    run_live_oracle("r2a_all", R2A_ORACLE_APP, R2A_ORACLE_TESTS);
}

const STRICT_BASE: &str = r##"
application "strict_test", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :posts do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
  end
  table :comments do
    column :id, :bigint, primary_key: true
    column :post_id, :bigint, null: false
    column :body, :string, null: false
  end
  model :Post, table: :posts do
    strict_loading :all
    has_many :comments, model: :Comment, foreign_key: :post_id
  end
  model :Comment, table: :comments do
    belongs_to :post, model: :Post, foreign_key: :post_id
  end
"##;

#[test]
fn strict_loading_compile_time_negative_and_positive() {
    let bad_assoc = format!("{STRICT_BASE}\n  get \"/bad\" do\n    posts = Post.all\n    posts.each do |p|\n      p.comments\n    end\n    render json: {{ ok: true }}\n  end\nend\n");
    let err = compile("bad_assoc.rbst", &bad_assoc).expect_err("un-preloaded assoc must fail");
    assert!(err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-STRICT-LOADING")), "expected E-STRICT-LOADING, got: {err}");

    let bad_n1 = format!("{STRICT_BASE}\n  get \"/bad_n1\" do\n    posts = Post.all\n    posts.each do |p|\n      Comment.where(post_id: p.id)\n    end\n    render json: {{ ok: true }}\n  end\nend\n");
    let err2 = compile("bad_n1.rbst", &bad_n1).expect_err("N+1 query in strict loop must fail");
    assert!(err2.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-STRICT-LOADING")), "expected E-STRICT-LOADING, got: {err2}");

    let query_strict = r##"
application "qstrict", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :posts do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
  end
  table :comments do
    column :id, :bigint, primary_key: true
    column :post_id, :bigint, null: false
  end
  model :Post, table: :posts do
    has_many :comments, model: :Comment, foreign_key: :post_id
  end
  model :Comment, table: :comments do
    belongs_to :post, model: :Post, foreign_key: :post_id
  end
  get "/qstrict" do
    posts = Post.strict_loading.all
    posts.each do |p|
      p.comments
    end
    render json: { ok: true }
  end
end
"##;
    let err3 = compile("qstrict.rbst", query_strict).expect_err("query .strict_loading violation must fail");
    assert!(err3.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-STRICT-LOADING")), "expected E-STRICT-LOADING, got: {err3}");

    let good = format!("{STRICT_BASE}\n  get \"/good\" do\n    posts = Post.includes(:comments)\n    render json: posts\n  end\nend\n");
    compile("good.rbst", &good).expect("preloaded includes(:comments) must compile cleanly");
}
