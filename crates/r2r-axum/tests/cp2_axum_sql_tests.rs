//! End-to-end Axum + SQLite oneshot runtime oracle and negative compile tests for Wave CP2.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp2_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cp2_axum_sqlite_live_oneshot_runtime_oracle() {
    let app_src = r##"
application "cp2_sql_app", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  table :rooms do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    column :topic, :string, null: true
    column :score, :int, null: false, default: "10"
    column :updated_at, :timestamp, null: false, default: "2026-01-01 00:00:00"
    index [:name], unique: true
  end

  table :messages do
    column :id, :bigint, primary_key: true
    column :room_id, :bigint, null: false
    column :body, :text, null: false
  end

  table :attachments do
    column :id, :bigint, primary_key: true
    column :record_type, :string, null: false
    column :record_id, :bigint, null: false
    column :filename, :string, null: false
  end

  table :audit_logs do
    column :id, :bigint, primary_key: true
    column :room_id, :bigint, null: true
    column :note, :string, null: false
  end

  table :locks do
    column :id, :bigint, primary_key: true
    column :room_id, :bigint, null: false
    column :reason, :string, null: false
  end

  table :room_members do
    column :id, :bigint, primary_key: true
    column :room_id, :bigint, null: false
    column :member_name, :string, null: false
    column :created_at, :timestamp, null: false
    index [:room_id, :member_name], unique: true
  end

  create_virtual_table :message_search_index, :fts5, ["body", "tokenize=porter"]

  model :Room do
    has_many :messages, dependent: :destroy
    has_many :attachments, as: :record, dependent: :delete_all
    has_many :audit_logs, dependent: :nullify
    has_many :locks, dependent: :restrict_with_error
    has_many :room_members, dependent: :delete_all
  end

  model :Message do
    belongs_to :room
    has_one :search_entry, table: :message_search_index, foreign_key: :rowid, dependent: :delete_all
  end

  model :Attachment do
  end

  model :AuditLog do
  end

  model :Lock do
  end

  model :RoomMember do
    belongs_to :room
  end

  record :SearchHit do
    field :id, :i64
    field :room_id, :i64
    field :body, :string
  end

  execute :index_msg,
    sql: "INSERT INTO message_search_index(rowid, body) VALUES (:rowid, :body)",
    args: { rowid: :i64, body: :string }

  query :search_msgs,
    sql: "SELECT m.id, m.room_id, m.body FROM messages m JOIN message_search_index idx ON idx.rowid = m.id WHERE message_search_index MATCH :q ORDER BY m.id ASC",
    args: { q: :string },
    returns: list(:SearchHit)

  query :fts_count,
    sql: "SELECT COUNT(*) FROM message_search_index",
    returns: :i64

  params :CreateRoom do
    field :name, :string, in: :json
    field :topic, :string, in: :json, optional: true
    field :score, :i32, in: :json
    field :body, :string, in: :json
  end

  params :FailRoom do
    field :name, :string, in: :json
  end

  params :NameQuery do
    field :name, :string, in: :query
  end

  params :SearchQuery do
    field :q, :string, in: :query
  end

  params :ShowcaseQuery do
    field :cursor, :i64, in: :query
    field :ids_csv, :string, in: :query
  end

  params :RoomIdPath do
    field :id, :i64, in: :path
  end

  post "/rooms", params: :CreateRoom do
    created = transaction do
      room_id = Room.insert!(name: params[:name], topic: params[:topic], score: params[:score], returning: :id)
      msg_id = Message.insert!(room_id: room_id, body: params[:body], returning: :id)
      db.index_msg(rowid: msg_id, body: params[:body])
      { room_id: room_id, message_id: msg_id }
    end
    render json: created, status: :created
  end

  post "/rooms/fail", params: :FailRoom do
    transaction do
      Room.insert!(name: params[:name], score: 1)
      raise "boom"
    end
    render json: { ok: true }
  end

  get "/rooms/exists", params: :NameQuery do
    found = Room.where(name: params[:name]).exists?
    render json: { exists: found }
  end

  get "/search", params: :SearchQuery do
    hits = db.search_msgs(q: params[:q])
    render json: { hits: hits }
  end

  get "/query_showcase", params: :ShowcaseQuery do
    joined = Room.left_joins(:room_members).where(room_members: { member_name: "alice" }).distinct.order(:id, :asc).pluck(:name)
    not_alpha = Room.where.not(name: "alpha").order(:id, :asc).pluck(:name)
    has_topic = Room.where.not(topic: nil).order(:id, :asc).pluck(:name)
    no_topic = Room.where(topic: nil).order(:id, :asc).pluck(:name)
    in_csv = Room.in_ids(params[:ids_csv]).order(:id, :asc).pluck(:name)
    all_ids = Room.order(:id, :asc).ids
    in_vec = Room.in_ids(all_ids).count
    not_in = Room.not_in_ids(params[:ids_csv]).order(:id, :asc).pluck(:name)
    liked = Room.like(:name, "a%").order(:id, :asc).pluck(:name)
    not_liked = Room.not_like(:name, "a%").order(:id, :asc).pluck(:name)
    first_room = Room.order(:id, :asc).first!
    found_beta = Room.find_by(name: "beta")
    picked = Room.where(name: "gamma").pick(:score)
    picked_topic_some = Room.where(name: "alpha").pick(:topic)
    picked_topic_none = Room.where(name: "beta").pick(:topic)
    distinct_scores = Room.distinct.order(:score, :asc).pluck(:score)
    sum_s = Room.sum(:score)
    avg_s = Room.average(:score)
    min_s = Room.minimum(:score)
    max_s = Room.maximum(:score)
    cursor_page = Room.where(id_lt: params[:cursor]).order(:id, :desc).limit(2).pluck(:name)
    last_one = Room.order(:id, :asc).last
    last_two = Room.order(:id, :asc).last(2)
    render json: {
      joined: joined,
      not_alpha: not_alpha,
      has_topic: has_topic,
      no_topic: no_topic,
      in_csv: in_csv,
      all_ids: all_ids,
      in_vec: in_vec,
      not_in: not_in,
      liked: liked,
      not_liked: not_liked,
      first_name: first_room.name,
      found_beta: found_beta,
      picked: picked,
      picked_topic_some: picked_topic_some,
      picked_topic_none: picked_topic_none,
      distinct_scores: distinct_scores,
      sum_s: sum_s,
      avg_s: avg_s,
      min_s: min_s,
      max_s: max_s,
      cursor_page: cursor_page,
      last_one: last_one,
      last_two_names: last_two.map { |r| r.name },
    }
  end

  post "/writes_showcase" do
    first_id = Room.insert(name: "delta", topic: nil, score: 40, on_duplicate: :skip, returning: :id)
    dup_id = Room.insert(name: "delta", topic: nil, score: 40, on_duplicate: :skip, returning: :id)
    n_from_1 = RoomMember.insert_from(Room.where(score_gte: 10), room_id: :id, member_name: "alice", created_at: :now, on_duplicate: :skip)
    n_from_2 = RoomMember.insert_from(Room.where(score_gte: 10), room_id: :id, member_name: "alice", created_at: :now, on_duplicate: :skip)
    n_upd = Room.where(name: "delta").update_all(topic: "updated", score: 45)
    n_touch = Room.where(name: "delta").touch_all
    touched_ts = Room.where(name: "delta").pick(:updated_at)
    n_del = Room.where(name: "delta").delete_all
    render json: {
      first_id: first_id,
      dup_id: dup_id,
      n_from_1: n_from_1,
      n_from_2: n_from_2,
      n_upd: n_upd,
      n_touch: n_touch,
      touched_ts: touched_ts,
      n_del: n_del,
    }
  end

  post "/rooms/:id/seed_deps", params: :RoomIdPath do
    transaction do
      Attachment.insert!(record_type: "Room", record_id: params[:id], filename: "pic.png")
      AuditLog.insert!(room_id: params[:id], note: "created")
      Lock.insert!(room_id: params[:id], reason: "hold")
    end
    render json: { seeded: true }
  end

  delete "/rooms/:id/locks", params: :RoomIdPath do
    n = Lock.where(room_id: params[:id]).delete_all
    render json: { unlocked: n }
  end

  delete "/rooms/:id", params: :RoomIdPath do
    n = Room.destroy(params[:id])
    render json: { deleted: n }
  end

  get "/inspect_cleanup" do
    att_cnt = Attachment.count
    msg_cnt = Message.count
    fts_cnt = db.fts_count
    null_logs = AuditLog.where(room_id: nil).count
    render json: { att_cnt: att_cnt, msg_cnt: msg_cnt, fts_cnt: fts_cnt, null_logs: null_logs }
  end
end
"##;
    let ir = compile("cp2_sql_app.rbst", app_src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "emitted crate must pin Cargo.lock");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
        }
    }
    files.get_mut("src/main.rs").unwrap().push_str(CP2_LIVE_TESTS);

    let dir = make_temp_dir("sqlite_e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_emitted_cp2_sql"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_emitted_cp2_sql"));
    let out = Command::new("cargo")
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo test should run");
    assert!(
        out.status.success(),
        "CP2 SQL emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const CP2_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp2_e2e {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn build_app() -> axum::Router {
        assert!(db::schema_check().await.unwrap() > 0);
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

    #[tokio::test]
    async fn tx_fts5_queries_writes_and_cascade_destroy_oracle() {
        let app = build_app().await;

        let (st, r1) = json_req(&app, Method::POST, "/rooms", Some(serde_json::json!({
            "name": "alpha", "topic": "intro", "score": 10, "body": "We are running fast tests"
        }))).await;
        assert_eq!(st, StatusCode::CREATED);
        let r1_id = r1["room_id"].as_i64().unwrap();
        assert!(r1["message_id"].as_i64().unwrap() > 0);

        let (st, r2) = json_req(&app, Method::POST, "/rooms", Some(serde_json::json!({
            "name": "beta", "topic": null, "score": 20, "body": "Another quiet room"
        }))).await;
        assert_eq!(st, StatusCode::CREATED);
        let r2_id = r2["room_id"].as_i64().unwrap();

        let (st, r3) = json_req(&app, Method::POST, "/rooms", Some(serde_json::json!({
            "name": "gamma", "topic": "ops", "score": 20, "body": "Runners sprint daily"
        }))).await;
        assert_eq!(st, StatusCode::CREATED);
        let r3_id = r3["room_id"].as_i64().unwrap();

        let (st, _) = json_req(&app, Method::POST, "/rooms/fail", Some(serde_json::json!({
            "name": "ghost_room"
        }))).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        let (st, ex) = json_req(&app, Method::GET, "/rooms/exists?name=ghost_room", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ex["exists"], serde_json::json!(false));

        let (st, search) = json_req(&app, Method::GET, "/search?q=running", None).await;
        assert_eq!(st, StatusCode::OK);
        let hits = search["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["room_id"], serde_json::json!(r1_id));

        let (st, wr) = json_req(&app, Method::POST, "/writes_showcase", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(wr["first_id"].as_i64().unwrap() > 0);
        assert!(wr["dup_id"].is_null());
        assert_eq!(wr["n_from_1"], serde_json::json!(4));
        assert_eq!(wr["n_from_2"], serde_json::json!(0));
        assert_eq!(wr["n_upd"], serde_json::json!(1));
        assert_eq!(wr["n_touch"], serde_json::json!(1));
        assert_ne!(wr["touched_ts"], serde_json::json!("2026-01-01 00:00:00"));
        assert_eq!(wr["n_del"], serde_json::json!(1));

        let uri = format!("/query_showcase?cursor={r3_id}&ids_csv={r1_id},{r3_id}");
        let (st, qs) = json_req(&app, Method::GET, &uri, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(qs["joined"], serde_json::json!(["alpha", "beta", "gamma"]));
        assert_eq!(qs["not_alpha"], serde_json::json!(["beta", "gamma"]));
        assert_eq!(qs["has_topic"], serde_json::json!(["alpha", "gamma"]));
        assert_eq!(qs["no_topic"], serde_json::json!(["beta"]));
        assert_eq!(qs["in_csv"], serde_json::json!(["alpha", "gamma"]));
        assert_eq!(qs["in_vec"], serde_json::json!(3));
        assert_eq!(qs["not_in"], serde_json::json!(["beta"]));
        assert_eq!(qs["liked"], serde_json::json!(["alpha"]));
        assert_eq!(qs["not_liked"], serde_json::json!(["beta", "gamma"]));
        assert_eq!(qs["first_name"], serde_json::json!("alpha"));
        assert_eq!(qs["found_beta"]["id"], serde_json::json!(r2_id));
        assert_eq!(qs["picked"], serde_json::json!(20));
        assert_eq!(qs["picked_topic_some"], serde_json::json!("intro"));
        assert!(qs["picked_topic_none"].is_null());
        assert_eq!(qs["distinct_scores"], serde_json::json!([10, 20]));
        assert_eq!(qs["sum_s"], serde_json::json!(50));
        assert!((qs["avg_s"].as_f64().unwrap() - (50.0 / 3.0)).abs() < 1e-6);
        assert_eq!(qs["min_s"], serde_json::json!(10));
        assert_eq!(qs["max_s"], serde_json::json!(20));
        assert_eq!(qs["cursor_page"], serde_json::json!(["beta", "alpha"]));
        assert_eq!(qs["last_one"]["name"], serde_json::json!("gamma"));
        assert_eq!(qs["last_two_names"], serde_json::json!(["beta", "gamma"]));

        let (st, _) = json_req(&app, Method::POST, &format!("/rooms/{r1_id}/seed_deps"), None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, err) = json_req(&app, Method::DELETE, &format!("/rooms/{r1_id}"), None).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(err["error"].as_str().unwrap().contains("locks"));

        let (st, _) = json_req(&app, Method::DELETE, &format!("/rooms/{r1_id}/locks"), None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, del) = json_req(&app, Method::DELETE, &format!("/rooms/{r1_id}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(del["deleted"], serde_json::json!(1));

        let (st, cln) = json_req(&app, Method::GET, "/inspect_cleanup", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cln["att_cnt"], serde_json::json!(0));
        assert_eq!(cln["msg_cnt"], serde_json::json!(2));
        assert_eq!(cln["fts_cnt"], serde_json::json!(2));
        assert_eq!(cln["null_logs"], serde_json::json!(1));
    }
}
"##;

#[test]
fn cp2_negative_compile_errors_rejected() {
    let nested_tx = r#"
application "bad_nested_tx", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  model :Item do end
  post "/items" do
    transaction do
      transaction do
        Item.insert!(name: "x")
      end
    end
    render json: { ok: true }
  end
end
"#;
    let err = compile("bad_nested_tx.rbst", nested_tx).unwrap_err().to_string();
    assert!(err.contains("E-SQL-TX"), "expected E-SQL-TX, got: {err}");

    let return_in_tx = r#"
application "bad_return_tx", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  model :Item do end
  post "/items" do
    transaction do
      Item.insert!(name: "x")
      return render json: { ok: true }
    end
    render json: { ok: true }
  end
end
"#;
    let err = compile("bad_return_tx.rbst", return_in_tx).unwrap_err().to_string();
    assert!(err.contains("E-SQL-TX"), "expected E-SQL-TX, got: {err}");

    let mysql_vtab = r#"
application "bad_mysql_vtab", version: "0.1.0" do
  database :mysql, url: "mysql://localhost/test"
  create_virtual_table :idx, :fts5, ["body"]
  get "/up" do
    render plain: "ok"
  end
end
"#;
    let err = compile("bad_mysql_vtab.rbst", mysql_vtab).unwrap_err().to_string();
    assert!(err.contains("E-SQL-SCHEMA"), "expected E-SQL-SCHEMA, got: {err}");

    let bad_ins_from = r#"
application "bad_ins_from", version: "0.1.0" do
  database :sqlite, path: ":memory:"
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  table :copies do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  model :Item do end
  model :Copy do end
  post "/copy" do
    Copy.insert_from(Item.limit(1), name: :name)
    render json: { ok: true }
  end
end
"#;
    let err = compile("bad_ins_from.rbst", bad_ins_from).unwrap_err().to_string();
    assert!(err.contains("E-MODEL-QUERY"), "expected E-MODEL-QUERY, got: {err}");
}

#[test]
fn cp2_postgres_and_mysql_tx_emission() {
    for (adapter, url) in [("postgres", "postgres://localhost/app"), ("mysql", "mysql://localhost/app")] {
        let src = format!(r#"
application "tx_{adapter}", version: "0.1.0" do
  database :{adapter}, url: "{url}"
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  model :Item do end
  post "/items" do
    n = transaction do
      Item.insert!(name: "a")
      Item.count
    end
    render json: {{ n: n }}
  end
end
"#);
        let ir = compile(&format!("tx_{adapter}.rbst"), &src).unwrap();
        let files = emit_files(&ir);
        let routes_rs = &files["src/routes.rs"];
        assert!(routes_rs.contains("db.begin_tx().await"), "{adapter}: missing begin_tx");
        assert!(routes_rs.contains("_on_tx(&mut *__tx"), "{adapter}: missing _on_tx");
        assert!(routes_rs.contains("__tx.commit().await"), "{adapter}: missing commit");
        assert!(routes_rs.contains("__tx.rollback().await"), "{adapter}: missing rollback");
    }
}
