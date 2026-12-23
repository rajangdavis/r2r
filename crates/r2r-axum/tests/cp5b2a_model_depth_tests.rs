//! CP5b-2a compile guards, zero-bloat check, and live -Dwarnings Axum + SQLite model-depth oracle.
use r2r_axum::{compile, emit};
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicUsize, Ordering};
static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);
fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp5b2a_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
fn first_code(source: &str) -> String {
    let err = compile("cp5b2a_neg.rbst", source).expect_err("source must fail closed");
    err.diagnostics.first().and_then(|d| d.code.clone()).unwrap_or_default()
}
const APP: &str = r##"
application "cp5b2a_axum_depth", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    column :status, :i64, null: false, default: "0"
    column :role, :i64, null: false, default: "0"
    column :involvement, :string, null: false, default: "invisible"
    column :created_at, :string, null: false, default: "2026-01-01 00:00:00"
  end
  table :rooms do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    column :type, :string, null: false, default: "Room"
    column :created_at, :string, null: false, default: "2026-01-01 00:00:00"
  end
  table :memberships do
    column :id, :bigint, primary_key: true
    column :user_id, :bigint, null: false
    column :room_id, :bigint, null: false
    column :involvement, :string, null: false, default: "invisible"
    foreign_key :user_id, references: :users
    foreign_key :room_id, references: :rooms
  end
  concern :Named do
    expr :lower_name, type: :string, sql: "LOWER({t}.name)"
  end
  expr :mentioned_in, type: :bool, args: { body: :string }, of: :User,
    sql: "{t}.id IN (SELECT value FROM json_each(action_text_attachable_ids(:body, 'User')))"
  expr :is_alice, type: :bool, of: :User, sql: "LOWER({t}.name) = 'alice'"
  model :User, table: :users do
    include :Named
    has_many :memberships, model: :Membership, foreign_key: :user_id
    has_many :rooms, model: :Room, foreign_key: :room_id, through: :memberships
    enum :status, %i[active deactivated banned]
    enum :role, %i[member administrator bot]
    scope :active_bots, -> { active.bot }
  end
  model :Room, table: :rooms do
    include :Named
    has_many :memberships, model: :Membership, foreign_key: :room_id
    scope :min_id, ->(n) { where(id: { gte: n }) }
  end
  model :"Rooms::Open", inherits_from: :Room do
  end
  model :"Rooms::Closed", inherits_from: :Room do
  end
  model :Membership, table: :memberships do
    belongs_to :user, model: :User, foreign_key: :user_id
    belongs_to :room, model: :Room, foreign_key: :room_id
    enum :involvement, %w[invisible nothing mentions everything].index_by(&:itself), prefix: :involved_in
    scope :visible, -> { not_involved_in_invisible }
  end
  params :IdPath do
    field :id, :i64, in: :path
  end
  params :MinPath do
    field :n, :i64, in: :path
  end
  params :MentionBody do
    field :body, :string, in: :json
  end
  post "/seed" do
    alice_id = User.insert!(name: "Alice", status: 0, role: 0, involvement: "mentions", returning: :id)
    bob_id = User.insert!(name: "Bob", status: 0, role: 2, involvement: "nothing", returning: :id)
    carol_id = User.insert!(name: "Carol", status: 1, role: 2, involvement: "invisible", returning: :id)
    open_id = Rooms::Open.insert!(name: "Lobby", returning: :id)
    closed_id = Rooms::Closed.insert!(name: "Vault", returning: :id)
    m1 = Membership.insert!(user_id: alice_id, room_id: open_id, involvement: "mentions", returning: :id)
    m2 = Membership.insert!(user_id: bob_id, room_id: open_id, involvement: "invisible", returning: :id)
    render json: { alice: alice_id, bob: bob_id, carol: carol_id, open: open_id, closed: closed_id, m1: m1, m2: m2 }
  end
  get "/concern_counts" do
    rooms = Room.where.not(expr(:lower_name)).count
    users = User.where.not(expr(:lower_name)).count
    render json: { rooms: rooms, users: users }
  end
  get "/active_bots" do
    ids = User.active_bots.order(:id, :asc).pluck(:id)
    render json: { ids: ids }
  end
  get "/visible_memberships" do
    ids = Membership.visible.order(:id, :asc).pluck(:id)
    render json: { ids: ids }
  end
  get "/sti_counts" do
    open = Rooms::Open.count
    closed = Rooms::Closed.count
    render json: { open: open, closed: closed }
  end
  get "/is_a/:id", params: :IdPath do
    room = Room.where(id: params[:id]).first!
    render json: { open: room.is_a?(Rooms::Open), closed: room.is_a?(Rooms::Closed) }
  end
  post "/become_closed/:id", params: :IdPath do
    updated = Room.where(id: params[:id]).becomes!(Rooms::Closed)
    render json: { updated: updated }
  end
  get "/predicates/:id", params: :IdPath do
    user = User.where(id: params[:id]).first!
    membership = Membership.where(user_id: params[:id]).first!
    render json: { active: user.active?, bot: user.bot?, invisible: membership.involved_in_invisible? }
  end
  get "/joined_expr" do
    ids = Membership.joins(:user).where(expr(:is_alice, :user)).order(:id, :asc).pluck(:id)
    render json: { ids: ids }
  end
  get "/through_rooms/:id", params: :IdPath do
    ids = User.joins(:rooms).where(rooms: { id: params[:id] }).order(:id, :asc).pluck(:id)
    render json: { ids: ids }
  end
  get "/min_id/:n", params: :MinPath do
    count = Rooms::Open.min_id(params[:n]).count
    render json: { count: count }
  end
  post "/mentioned", params: :MentionBody do
    ids = User.where(expr(:mentioned_in, body: params[:body])).order(:id, :asc).pluck(:id)
    render json: { ids: ids }
  end
end
"##;

const NEG: &str = r##"
application "cp5b2a_neg" do
  set :rust, :none
  table :users do
    column :id, :bigint, primary_key: true
    column :name, :string
    column :status, :int
  end
  table :rooms do
    column :id, :bigint, primary_key: true
    column :name, :string
    column :type, :string
  end
  table :memberships do
    column :id, :bigint, primary_key: true
    column :user_id, :bigint
    column :room_id, :bigint
  end
  concern :Named do
    expr :lower_name, type: :string, sql: "LOWER({t}.name)"
  end
  expr :is_alice, type: :bool, of: :User, sql: "LOWER({t}.name) = 'alice'"
  model :User, table: :users do
    include :Named
    has_many :memberships, model: :Membership, foreign_key: :user_id
    has_many :rooms, model: :Room, foreign_key: :room_id, through: :memberships
    enum :status, %i[active deactivated banned]
  end
  model :Room, table: :rooms do
    has_many :memberships, model: :Membership, foreign_key: :room_id
  end
  model :"Rooms::Open", inherits_from: :Room do
  end
  model :"Rooms::Closed", inherits_from: :Room do
  end
  model :Membership, table: :memberships do
    belongs_to :user, model: :User, foreign_key: :user_id
    belongs_to :room, model: :Room, foreign_key: :room_id
  end
end
"##;
#[test]
fn plain_app_has_zero_model_bloat() {
    let ir = compile(
        "plain_cp5b2a.rbst",
        "application \"plain_cp5b2a\" do\n  set :rust, :none\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n",
    ).expect("plain app compiles");
    let files = emit::files(&ir);
    assert!(!files.contains_key("src/db.rs"), "plain app must not emit src/db.rs");
    assert!(!files["Cargo.toml"].contains("rusqlite"), "plain app must not depend on rusqlite:\n{}", files["Cargo.toml"]);
}
#[test]
fn rejects_invalid_sti_concern_expr_through_and_enum() {
    let cases = [
        (NEG.replace("inherits_from: :Room do", "inherits_from: :Ghost do"), "E-SQL-STI"),
        (NEG.replace("model :\"Rooms::Closed\", inherits_from: :Room do", "model :\"Rooms::Closed\", inherits_from: :\"Rooms::Open\" do"), "E-SQL-STI"),
        (NEG.replace("include :Named", "include :Ghost"), "E-SQL-CONCERN"),
        (NEG.replace("expr :is_alice, type: :bool,", "expr :is_alice, type: :i32,"), "E-SQL-EXPR"),
        (NEG.replace("through: :memberships", "through: :ghost_join"), "E-SQL-THROUGH"),
        (NEG.replace("enum :status, %i[active deactivated banned]", "enum :status, %i[active active]"), "E-SQL-ENUM"),
    ];
    for (idx, (dsl, expected)) in cases.iter().enumerate() {
        let code = first_code(dsl);
        assert_eq!(&code, expected, "case {idx} produced {code}");
    }
}
#[test]
fn model_depth_live_oracle() {
    let ir = compile("cp5b2a_oracle.rbst", APP).expect("CP5b2a oracle app must compile");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"), "oracle app must pin Cargo.lock");
    let db_rs = &files["src/db.rs"];
    assert!(db_rs.contains("action_text_attachable_ids"), "UDF missing");
    assert!(db_rs.contains("pub fn is_a("), "STI is_a missing");
    assert!(db_rs.contains("pub fn is_active("), "status predicate missing");
    assert!(db_rs.contains("pub fn is_involved_in_invisible("), "prefixed predicate missing");
    assert!(db_rs.contains("pub r#type: String,"), "type column must be escaped");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
        }
    }
    files.get_mut("src/main.rs").unwrap().push_str(LIVE_TESTS);
    let dir = make_temp_dir("oracle");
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
        "CP5b2a emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
const LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp5b2a_oracle {
    use super::*;
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt as _;

    fn b64url(input: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i + 3 <= input.len() {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | input[i + 2] as u32;
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
            out.push(A[((n >> 6) & 63) as usize] as char);
            out.push(A[(n & 63) as usize] as char);
            i += 3;
        }
        let rem = input.len() - i;
        if rem == 1 {
            let n = (input[i] as u32) << 16;
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
        } else if rem == 2 {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
            out.push(A[((n >> 6) & 63) as usize] as char);
        }
        out
    }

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
    async fn model_depth_oracle() {
        let app = build_app().await;
        let (st, seed) = json_req(&app, Method::POST, "/seed", None).await;
        assert_eq!(st, StatusCode::OK, "seed failed: {seed}");
        let alice = seed["alice"].as_i64().unwrap();
        let bob = seed["bob"].as_i64().unwrap();
        let open_id = seed["open"].as_i64().unwrap();
        let closed_id = seed["closed"].as_i64().unwrap();
        let m1 = seed["m1"].as_i64().unwrap();

        let (st, cc) = json_req(&app, Method::GET, "/concern_counts", None).await;
        assert_eq!(st, StatusCode::OK, "concern failed: {cc}");
        assert_eq!(cc["rooms"], serde_json::json!(2), "concern expr must resolve on Room");
        assert_eq!(cc["users"], serde_json::json!(3), "concern expr must resolve on User");

        let (_, ab) = json_req(&app, Method::GET, "/active_bots", None).await;
        assert_eq!(ab["ids"], serde_json::json!([bob]), "active.bot enum scope chain");

        let (_, vm) = json_req(&app, Method::GET, "/visible_memberships", None).await;
        assert_eq!(vm["ids"], serde_json::json!([m1]), "not_involved_in_invisible enum scope");

        let (_, sc) = json_req(&app, Method::GET, "/sti_counts", None).await;
        assert_eq!(sc["open"], serde_json::json!(1));
        assert_eq!(sc["closed"], serde_json::json!(1));

        let (_, oa) = json_req(&app, Method::GET, &format!("/is_a/{open_id}"), None).await;
        assert_eq!(oa["open"], serde_json::json!(true));
        assert_eq!(oa["closed"], serde_json::json!(false));
        let (_, ca) = json_req(&app, Method::GET, &format!("/is_a/{closed_id}"), None).await;
        assert_eq!(ca["open"], serde_json::json!(false));
        assert_eq!(ca["closed"], serde_json::json!(true));

        let (_, pa) = json_req(&app, Method::GET, &format!("/predicates/{alice}"), None).await;
        assert_eq!(pa["active"], serde_json::json!(true));
        assert_eq!(pa["bot"], serde_json::json!(false));
        assert_eq!(pa["invisible"], serde_json::json!(false));
        let (_, pb) = json_req(&app, Method::GET, &format!("/predicates/{bob}"), None).await;
        assert_eq!(pb["active"], serde_json::json!(true));
        assert_eq!(pb["bot"], serde_json::json!(true));
        assert_eq!(pb["invisible"], serde_json::json!(true));

        let (_, je) = json_req(&app, Method::GET, "/joined_expr", None).await;
        assert_eq!(je["ids"], serde_json::json!([m1]), "2-arg joined expr");

        let (_, th_open) = json_req(&app, Method::GET, &format!("/through_rooms/{open_id}"), None).await;
        assert_eq!(th_open["ids"], serde_json::json!([alice, bob]), "through join hop");
        let (_, th_closed) = json_req(&app, Method::GET, &format!("/through_rooms/{closed_id}"), None).await;
        assert_eq!(th_closed["ids"], serde_json::json!([]), "through join must filter by room");

        let (_, mi) = json_req(&app, Method::GET, &format!("/min_id/{open_id}"), None).await;
        assert_eq!(mi["count"], serde_json::json!(1), "parameterized STI parent scope");

        let sgid = b64url(format!("gid://app/User/{alice}").as_bytes());
        let html = format!("<action-text-attachment sgid=\"{sgid}\"></action-text-attachment>");
        let (st, men) = json_req(&app, Method::POST, "/mentioned", Some(serde_json::json!({ "body": html }))).await;
        assert_eq!(st, StatusCode::OK, "mentioned failed: {men}");
        assert_eq!(men["ids"], serde_json::json!([alice]), "json_each(action_text_attachable_ids) expr");

        let (_, bc) = json_req(&app, Method::POST, &format!("/become_closed/{open_id}"), None).await;
        assert_eq!(bc["updated"], serde_json::json!(1), "becomes! must update one row");
        let (_, sc2) = json_req(&app, Method::GET, "/sti_counts", None).await;
        assert_eq!(sc2["open"], serde_json::json!(0));
        assert_eq!(sc2["closed"], serde_json::json!(2));
        let (_, oa2) = json_req(&app, Method::GET, &format!("/is_a/{open_id}"), None).await;
        assert_eq!(oa2["open"], serde_json::json!(false));
        assert_eq!(oa2["closed"], serde_json::json!(true));
    }
}
"##;
