use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    build_destroy_plan, compile, emit_db_rs, validate_models_and_serializers, AggregateFn,
    DestroyStep, FilterOp, InsertFromExpr, JoinClause, JoinKind, ModelQueryKind, ModelQuerySpec,
    OrderClause, SqlAdapter, SqlIr, WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

const RICH_DSL: &str = r##"sql "cp2_queries", version: "0.2.0" do
  database :sqlite, path: ":memory:", pool: 2
  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, limit: 120, null: false
    index [:name], unique: true
    column :score, :f64, null: false
    column :meta, :json
    column :payload, :blob
    column :created_at, :timestamp, null: false
    column :updated_at, :timestamp, null: false
  end
  table :memberships do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :user_id, :i64, null: false
    column :role, :string, limit: 32, null: false
    column :note, :string, limit: 200
    column :created_at, :timestamp, null: false
    column :updated_at, :timestamp, null: false
    index [:room_id, :user_id], unique: true
  end
  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :body, :text, null: false
    column :pinned, :bool, null: false
    column :parent_id, :i64
    column :created_at, :timestamp, null: false
    column :updated_at, :timestamp, null: false
  end
  table :boosts do
    column :id, :i64, primary_key: true
    column :record_type, :string, limit: 64, null: false
    column :record_id, :i64, null: false
    column :content, :string, limit: 32, null: false
  end
  table :locks do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :reason, :string, limit: 120, null: false
  end
  table :audit_notes do
    column :id, :i64, primary_key: true
    column :room_id, :i64
    column :note, :string, limit: 200, null: false
  end
  table :archived_memberships do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :user_id, :i64, null: false
    column :tag, :string, limit: 64, null: false
    column :archived_at, :timestamp, null: false
    index [:room_id, :user_id], unique: true
  end
  create_virtual_table :message_search_index, :fts5, ["body", "tokenize=porter"]
  model :Room, table: :rooms do
    has_many :messages, model: :Message, foreign_key: :room_id, dependent: :destroy
    has_many :memberships, model: :Membership, foreign_key: :room_id, dependent: :delete_all
    has_many :locks, model: :Lock, foreign_key: :room_id, dependent: :restrict_with_error
    has_many :audit_notes, model: :AuditNote, foreign_key: :room_id, dependent: :nullify
  end
  model :Membership, table: :memberships do
    belongs_to :room, model: :Room, foreign_key: :room_id
  end
  model :Message, table: :messages do
    belongs_to :room, model: :Room, foreign_key: :room_id
    has_many :boosts, model: :Boost, as: :record, foreign_key: :record_id, dependent: :delete_all
    has_one :search_index, table: :message_search_index, foreign_key: :rowid, dependent: :delete_all
  end
  model :Boost, table: :boosts do end
  model :Lock, table: :locks do
    belongs_to :room, model: :Room, foreign_key: :room_id
  end
  model :AuditNote, table: :audit_notes do end
  model :ArchivedMembership, table: :archived_memberships do end
  record :FtsHit do
    field :id, :i64
  end
  execute :insert_fts, args: { id: :i64, body: :string }, sql: "INSERT INTO message_search_index(rowid, body) VALUES (:id, :body)"
  query :search_fts, args: { q: :string }, returns: list(:FtsHit), sql: "SELECT rowid AS id FROM message_search_index WHERE message_search_index MATCH :q ORDER BY rowid ASC"
end"##;

fn wf(col: &str, op: FilterOp, param: &str, ty: ScalarType) -> WhereFilter {
    WhereFilter { column: col.into(), op, param_name: param.into(), ty, table_alias: None, negated: false }
}

fn wf_ext(col: &str, op: FilterOp, param: &str, ty: ScalarType, alias: Option<&str>, neg: bool) -> WhereFilter {
    WhereFilter { column: col.into(), op, param_name: param.into(), ty, table_alias: alias.map(str::to_string), negated: neg }
}

fn mq(fn_name: &str, model: &str, kind: ModelQueryKind) -> ModelQuerySpec {
    ModelQuerySpec { fn_name: fn_name.into(), model: model.into(), kind, line: 1 }
}

fn list_q(filters: Vec<WhereFilter>, joins: Vec<JoinClause>, distinct: bool, desc: bool, has_limit: bool, rev: bool) -> ModelQueryKind {
    ModelQueryKind::List {
        filters, joins, distinct,
        order: vec![OrderClause { column: "id".into(), desc }],
        has_limit, has_offset: false, reverse_rows: rev, eager_load: None,
    }
}

fn build_rich_ir(adapter: SqlAdapter) -> SqlIr {
    let mut ir = compile("cp2_queries.rbst", RICH_DSL).expect("rich DSL compiles");
    ir.database.as_mut().unwrap().adapter = adapter;
    ir.model_queries = vec![
        mq("insert_room", "Room", ModelQueryKind::Insert {
            columns: vec!["name".into(), "score".into(), "meta".into(), "payload".into(), "created_at".into(), "updated_at".into()],
            returning_col: Some("id".into()), on_duplicate_skip: false,
        }),
        mq("insert_membership_skip", "Membership", ModelQueryKind::Insert {
            columns: vec!["room_id".into(), "user_id".into(), "role".into(), "note".into(), "created_at".into(), "updated_at".into()],
            returning_col: Some("id".into()), on_duplicate_skip: true,
        }),
        mq("insert_message", "Message", ModelQueryKind::Insert {
            columns: vec!["room_id".into(), "body".into(), "pinned".into(), "parent_id".into(), "created_at".into(), "updated_at".into()],
            returning_col: Some("id".into()), on_duplicate_skip: false,
        }),
        mq("insert_boost", "Boost", ModelQueryKind::Insert { columns: vec!["record_type".into(), "record_id".into(), "content".into()], returning_col: None, on_duplicate_skip: false }),
        mq("insert_lock", "Lock", ModelQueryKind::Insert { columns: vec!["room_id".into(), "reason".into()], returning_col: None, on_duplicate_skip: false }),
        mq("insert_audit", "AuditNote", ModelQueryKind::Insert { columns: vec!["room_id".into(), "note".into()], returning_col: Some("id".into()), on_duplicate_skip: false }),
        mq("archive_memberships", "ArchivedMembership", ModelQueryKind::InsertFrom {
            source_model: "Membership".into(),
            source_filters: vec![wf("room_id", FilterOp::Eq, "room_id", ScalarType::I64)],
            source_joins: vec![],
            dest_columns: vec!["room_id".into(), "user_id".into(), "tag".into(), "archived_at".into()],
            select_exprs: vec![InsertFromExpr::Column("room_id".into()), InsertFromExpr::Column("user_id".into()), InsertFromExpr::Param { name: "tag".into(), ty: ScalarType::String }, InsertFromExpr::Now],
            on_duplicate_skip: true,
        }),
        mq("count_rooms_with_members", "Room", ModelQueryKind::Count {
            filters: vec![wf_ext("role", FilterOp::Eq, "role", ScalarType::String, Some("memberships"), false)],
            joins: vec![JoinClause { kind: JoinKind::Inner, assoc: "memberships".into() }],
            distinct: true,
        }),
        mq("list_rooms_left_join", "Room", list_q(vec![wf_ext("id", FilterOp::IsNull, "", ScalarType::I64, Some("memberships"), false)], vec![JoinClause { kind: JoinKind::Left, assoc: "memberships".into() }], true, false, false, false)),
        mq("list_msgs_in_ids", "Message", list_q(vec![wf("id", FilterOp::InIds, "ids", ScalarType::String)], vec![], false, false, false, false)),
        mq("list_msgs_not_in_ids", "Message", list_q(vec![wf_ext("id", FilterOp::InIds, "ids", ScalarType::String, None, true)], vec![], false, false, false, false)),
        mq("list_msgs_like_not_null", "Message", list_q(vec![wf("body", FilterOp::Like, "pattern", ScalarType::String), wf_ext("parent_id", FilterOp::IsNull, "", ScalarType::I64, None, true)], vec![], false, false, false, false)),
        mq("list_msgs_cursor_last", "Message", list_q(vec![wf("id", FilterOp::Lt, "cursor", ScalarType::I64)], vec![], false, true, true, true)),
        mq("room_exists_by_name", "Room", ModelQueryKind::Exists { filters: vec![wf("name", FilterOp::Eq, "name", ScalarType::String)], joins: vec![] }),
        mq("first_room_by_name", "Room", ModelQueryKind::First { filters: vec![wf("name", FilterOp::Eq, "name", ScalarType::String)], joins: vec![], order: vec![OrderClause { column: "id".into(), desc: false }], bang: false }),
        mq("first_room_bang", "Room", ModelQueryKind::First { filters: vec![wf("name", FilterOp::Eq, "name", ScalarType::String)], joins: vec![], order: vec![OrderClause { column: "id".into(), desc: false }], bang: true }),
        mq("pick_room_name", "Room", ModelQueryKind::Pick { column: "name".into(), filters: vec![wf("id", FilterOp::Eq, "id", ScalarType::I64)], joins: vec![], order: vec![OrderClause { column: "id".into(), desc: false }] }),
        mq("pluck_distinct_roles", "Membership", ModelQueryKind::Pluck { column: "role".into(), distinct: true, filters: vec![], joins: vec![], order: vec![OrderClause { column: "role".into(), desc: false }], has_limit: false }),
        mq("sum_room_scores", "Room", ModelQueryKind::Aggregate { func: AggregateFn::Sum, column: "score".into(), filters: vec![wf("id", FilterOp::Gte, "min_id", ScalarType::I64)], joins: vec![] }),
        mq("avg_room_scores", "Room", ModelQueryKind::Aggregate { func: AggregateFn::Avg, column: "score".into(), filters: vec![wf("id", FilterOp::Gte, "min_id", ScalarType::I64)], joins: vec![] }),
        mq("min_room_id", "Room", ModelQueryKind::Aggregate { func: AggregateFn::Min, column: "id".into(), filters: vec![wf("id", FilterOp::Gte, "min_id", ScalarType::I64)], joins: vec![] }),
        mq("max_room_name", "Room", ModelQueryKind::Aggregate { func: AggregateFn::Max, column: "name".into(), filters: vec![wf("id", FilterOp::Gte, "min_id", ScalarType::I64)], joins: vec![] }),
        mq("update_room_score", "Room", ModelQueryKind::UpdateAll { set_columns: vec!["score".into()], touch_updated_at: false, filters: vec![wf("id", FilterOp::Eq, "id", ScalarType::I64)] }),
        mq("touch_all_rooms", "Room", ModelQueryKind::UpdateAll { set_columns: vec![], touch_updated_at: true, filters: vec![wf("id", FilterOp::Eq, "id", ScalarType::I64)] }),
        mq("delete_locks_for_room", "Lock", ModelQueryKind::DeleteAll { filters: vec![wf("room_id", FilterOp::Eq, "room_id", ScalarType::I64)] }),
        mq("destroy_room", "Room", ModelQueryKind::Destroy),
        mq("list_boosts", "Boost", list_q(vec![], vec![], false, false, false, false)),
        mq("list_audits", "AuditNote", list_q(vec![], vec![], false, false, false, false)),
        mq("count_archived", "ArchivedMembership", ModelQueryKind::Count { filters: vec![], joins: vec![], distinct: false }),
    ];
    validate_models_and_serializers("cp2_queries.rbst", &ir).expect("all rich model queries valid");
    ir
}

#[test]
fn validates_rejects_bad_rich_queries_and_handles_descendant_restrict_nullify() {
    let base = compile("cp2_queries.rbst", RICH_DSL).expect("compiles");
    let cases = vec![
        mq("q", "Room", ModelQueryKind::Count { filters: vec![], joins: vec![JoinClause { kind: JoinKind::Inner, assoc: "ghost".into() }], distinct: false }),
        mq("q", "Room", ModelQueryKind::Exists { filters: vec![wf_ext("role", FilterOp::Eq, "role", ScalarType::String, Some("memberships"), false)], joins: vec![] }),
        mq("q", "Room", ModelQueryKind::Aggregate { func: AggregateFn::Sum, column: "name".into(), filters: vec![], joins: vec![] }),
        mq("q", "Boost", ModelQueryKind::UpdateAll { set_columns: vec![], touch_updated_at: true, filters: vec![] }),
        mq("q", "Room", ModelQueryKind::UpdateAll { set_columns: vec![], touch_updated_at: false, filters: vec![] }),
        mq("q", "ArchivedMembership", ModelQueryKind::InsertFrom { source_model: "Membership".into(), source_filters: vec![], source_joins: vec![], dest_columns: vec!["room_id".into()], select_exprs: vec![], on_duplicate_skip: false }),
    ];
    for bad in cases {
        let mut ir = base.clone();
        ir.model_queries = vec![bad];
        assert!(validate_models_and_serializers("t.rbst", &ir).is_err());
    }

    let desc_dsl = r##"sql "desc", version: "0.1.0" do
      database :sqlite, path: ":memory:"
      table :orgs do column :id, :i64, primary_key: true end
      table :teams do column :id, :i64, primary_key: true; column :org_id, :i64, null: false end
      table :guards do column :id, :i64, primary_key: true; column :team_id, :i64, null: false end
      table :logs do column :id, :i64, primary_key: true; column :team_id, :i64 end
      model :Org, table: :orgs do has_many :teams, model: :Team, foreign_key: :org_id, dependent: :destroy end
      model :Team, table: :teams do
        belongs_to :org, model: :Org, foreign_key: :org_id
        has_many :guards, model: :Guard, foreign_key: :team_id, dependent: :restrict_with_error
        has_many :logs, model: :Log, foreign_key: :team_id, dependent: :nullify
      end
      model :Guard, table: :guards do end
      model :Log, table: :logs do end
    end"##;
    let desc_ir = compile("desc.rbst", desc_dsl).expect("desc compiles");
    let plan = build_destroy_plan("Org", &desc_ir).expect("plan");
    assert!(matches!(plan[0], DestroyStep::CascadeSubqueryRestrict { ref table, .. } if table == "guards"));
    assert!(matches!(plan[1], DestroyStep::CascadeSubqueryNullify { ref table, ref fk_col, .. } if table == "logs" && fk_col == "team_id"));
    assert!(matches!(plan[2], DestroyStep::DeleteChild { ref table, .. } if table == "teams"));
}

#[test]
fn live_sqlite_runtime_oracle_executes_all_queries_fts5_cascades_and_tx_rollback() {
    let ir = build_rich_ir(SqlAdapter::Sqlite);
    let db_rs = emit_db_rs(&ir);
    let dir = std::env::temp_dir().join(format!("r2r_sql_cp2_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Cargo.toml"), LIVE_CARGO_TOML).unwrap();
    std::fs::write(dir.join("src/db.rs"), &db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), LIVE_SQLITE_DRIVER).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let run_cargo = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("run");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo run live sqlite oracle")
    };
    let mut out = run_cargo(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
            || err.contains("failed to select a version")
            || err.contains("cannot access the network")
        {
            out = run_cargo(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "live SQLite oracle failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn mysql_and_postgres_rich_queries_and_on_tx_compile_deny_warnings() {
    let ext_sqlx = SQLX_STUB.replace(
        "pub fn rows_affected(&self) -> u64 { 1 }",
        "pub fn rows_affected(&self) -> u64 { 1 }\n        pub fn last_insert_id(&self) -> u64 { 1 }",
    );
    let my_ir = build_rich_ir(SqlAdapter::Mysql);
    let my_db = emit_db_rs(&my_ir);
    assert!(my_db.contains("FIND_IN_SET"));
    assert!(my_db.contains("INSERT IGNORE INTO"));
    check_unmodified_db_with_serde_proc_macro("cp2_my_queries", &my_db, "sqlx", &ext_sqlx, Some(SQLX_TX_DRIVER));

    let pg_ir = build_rich_ir(SqlAdapter::Postgres);
    let pg_db = emit_db_rs(&pg_ir);
    assert!(pg_db.contains("string_to_array"));
    assert!(pg_db.contains("ON CONFLICT DO NOTHING"));
    check_unmodified_db_with_serde_proc_macro("cp2_pg_queries", &pg_db, "sqlx", &ext_sqlx, Some(SQLX_TX_DRIVER));
}

const LIVE_CARGO_TOML: &str = r##"[package]
name = "cp2_live_sqlite"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
"##;

const SQLX_TX_DRIVER: &str = r##"
async fn _exercise_sqlx(h: &db::DbHandle) -> Result<(), String> {
    let mut tx = h.begin_tx().await?;
    let _id: i64 = db::insert_room_on_tx(&mut *tx, &db::InsertRoomParams { name: "r".into(), score: 1.5, meta: None, payload: None, created_at: "t".into(), updated_at: "t".into() }).await?;
    let _mid: Option<i64> = db::insert_membership_skip_on_tx(&mut *tx, &db::InsertMembershipSkipParams { room_id: 1, user_id: 2, role: "member".into(), note: None, created_at: "t".into(), updated_at: "t".into() }).await?;
    let _n: u64 = db::archive_memberships_on_tx(&mut *tx, &db::ArchiveMembershipsParams { tag: "a".into(), room_id: 1 }).await?;
    let _c: i64 = db::count_rooms_with_members_on_tx(&mut *tx, &db::CountRoomsWithMembersParams { role: "member".into() }).await?;
    let _e: bool = db::room_exists_by_name_on_tx(&mut *tx, &db::RoomExistsByNameParams { name: "r".into() }).await?;
    let _f: Option<db::Room> = db::first_room_by_name_on_tx(&mut *tx, &db::FirstRoomByNameParams { name: "r".into() }).await?;
    let _fb: db::Room = db::first_room_bang_on_tx(&mut *tx, &db::FirstRoomBangParams { name: "r".into() }).await?;
    let _p: Option<String> = db::pick_room_name_on_tx(&mut *tx, &db::PickRoomNameParams { id: 1 }).await?;
    let _pl: Vec<String> = db::pluck_distinct_roles_on_tx(&mut *tx).await?;
    let _s: Option<f64> = db::sum_room_scores_on_tx(&mut *tx, &db::SumRoomScoresParams { min_id: 1 }).await?;
    let _a: Option<f64> = db::avg_room_scores_on_tx(&mut *tx, &db::AvgRoomScoresParams { min_id: 1 }).await?;
    let _mn: Option<i64> = db::min_room_id_on_tx(&mut *tx, &db::MinRoomIdParams { min_id: 1 }).await?;
    let _mx: Option<String> = db::max_room_name_on_tx(&mut *tx, &db::MaxRoomNameParams { min_id: 1 }).await?;
    let _u: u64 = db::update_room_score_on_tx(&mut *tx, &db::UpdateRoomScoreParams { set_score: 9.0, id: 1 }).await?;
    let _t: u64 = db::touch_all_rooms_on_tx(&mut *tx, &db::TouchAllRoomsParams { id: 1 }).await?;
    let _d: u64 = db::delete_locks_for_room_on_tx(&mut *tx, &db::DeleteLocksForRoomParams { room_id: 1 }).await?;
    let _k: u64 = db::destroy_room_on_tx(&mut *tx, &db::DestroyRoomParams { id: 1 }).await?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}
let _ = _exercise_sqlx;
"##;

const LIVE_SQLITE_DRIVER: &str = r##"mod db;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("sqlite future must resolve synchronously"),
    }
}

fn main() {
    let mut h = db::open_db_at(":memory:", 1).expect("open memory sqlite");
    block_on(db::run_migrations(&mut h)).expect("apply schema");
    block_on(db::prepare_all_queries(&mut h)).expect("prepare all model queries");

    let r1 = block_on(db::insert_room(&h, &db::InsertRoomParams { name: "lobby".into(), score: 10.0, meta: Some("{\"k\":1}".into()), payload: Some("bin".into()), created_at: "2020-01-01 00:00:00".into(), updated_at: "2020-01-01 00:00:00".into() })).unwrap();
    let r2 = block_on(db::insert_room(&h, &db::InsertRoomParams { name: "dev".into(), score: 30.0, meta: None, payload: None, created_at: "2020-01-01 00:00:00".into(), updated_at: "2020-01-01 00:00:00".into() })).unwrap();
    let r3 = block_on(db::insert_room(&h, &db::InsertRoomParams { name: "empty".into(), score: 20.0, meta: None, payload: None, created_at: "2020-01-01 00:00:00".into(), updated_at: "2020-01-01 00:00:00".into() })).unwrap();
    assert_eq!((r1, r2, r3), (1, 2, 3));

    let m1 = block_on(db::insert_membership_skip(&h, &db::InsertMembershipSkipParams { room_id: r1, user_id: 10, role: "admin".into(), note: Some("lead".into()), created_at: "t".into(), updated_at: "t".into() })).unwrap();
    let m1_dup = block_on(db::insert_membership_skip(&h, &db::InsertMembershipSkipParams { room_id: r1, user_id: 10, role: "admin".into(), note: None, created_at: "t".into(), updated_at: "t".into() })).unwrap();
    let m2 = block_on(db::insert_membership_skip(&h, &db::InsertMembershipSkipParams { room_id: r1, user_id: 11, role: "member".into(), note: None, created_at: "t".into(), updated_at: "t".into() })).unwrap();
    let m3 = block_on(db::insert_membership_skip(&h, &db::InsertMembershipSkipParams { room_id: r2, user_id: 10, role: "member".into(), note: None, created_at: "t".into(), updated_at: "t".into() })).unwrap();
    assert!(m1.is_some() && m1_dup.is_none() && m2.is_some() && m3.is_some());

    assert_eq!(block_on(db::archive_memberships(&h, &db::ArchiveMembershipsParams { tag: "v1".into(), room_id: r1 })).unwrap(), 2);
    assert_eq!(block_on(db::archive_memberships(&h, &db::ArchiveMembershipsParams { tag: "v1".into(), room_id: r1 })).unwrap(), 0);
    assert_eq!(block_on(db::count_archived(&h)).unwrap(), 2);

    let msg1 = block_on(db::insert_message(&h, &db::InsertMessageParams { room_id: r1, body: "the runner runs fast".into(), pinned: true, parent_id: None, created_at: "t".into(), updated_at: "t".into() })).unwrap();
    let msg2 = block_on(db::insert_message(&h, &db::InsertMessageParams { room_id: r1, body: "reply to runner".into(), pinned: false, parent_id: Some(msg1), created_at: "t".into(), updated_at: "t".into() })).unwrap();
    let msg3 = block_on(db::insert_message(&h, &db::InsertMessageParams { room_id: r2, body: "rust compiler notes".into(), pinned: false, parent_id: Some(msg1), created_at: "t".into(), updated_at: "t".into() })).unwrap();
    block_on(db::insert_fts(&h, &db::InsertFtsParams { id: msg1, body: "the runner runs fast".into() })).unwrap();
    block_on(db::insert_fts(&h, &db::InsertFtsParams { id: msg2, body: "reply to runner".into() })).unwrap();
    block_on(db::insert_fts(&h, &db::InsertFtsParams { id: msg3, body: "rust compiler notes".into() })).unwrap();
    let fts_hits = block_on(db::search_fts(&h, &db::SearchFtsParams { q: "running".into() })).unwrap();
    assert_eq!(fts_hits.iter().map(|x| x.id).collect::<Vec<_>>(), vec![msg1]);

    assert_eq!(block_on(db::count_rooms_with_members(&h, &db::CountRoomsWithMembersParams { role: "member".into() })).unwrap(), 2);
    let empty_rooms = block_on(db::list_rooms_left_join(&h)).unwrap();
    assert_eq!(empty_rooms.iter().map(|r| r.id).collect::<Vec<_>>(), vec![r3]);

    assert_eq!(block_on(db::list_msgs_in_ids(&h, &db::ListMsgsInIdsParams { ids: format!("{msg1},{msg3}") })).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), vec![msg1, msg3]);
    assert!(block_on(db::list_msgs_in_ids(&h, &db::ListMsgsInIdsParams { ids: "".into() })).unwrap().is_empty());
    assert_eq!(block_on(db::list_msgs_not_in_ids(&h, &db::ListMsgsNotInIdsParams { ids: format!("{msg2}") })).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), vec![msg1, msg3]);
    assert_eq!(block_on(db::list_msgs_not_in_ids(&h, &db::ListMsgsNotInIdsParams { ids: "".into() })).unwrap().len(), 3);
    assert_eq!(block_on(db::list_msgs_like_not_null(&h, &db::ListMsgsLikeNotNullParams { pattern: "%runner%".into() })).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), vec![msg2]);
    assert_eq!(block_on(db::list_msgs_cursor_last(&h, &db::ListMsgsCursorLastParams { cursor: msg3 + 1, limit: 2 })).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), vec![msg2, msg3]);

    assert!(block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "lobby".into() })).unwrap());
    assert!(!block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "nope".into() })).unwrap());
    assert_eq!(block_on(db::first_room_by_name(&h, &db::FirstRoomByNameParams { name: "dev".into() })).unwrap().unwrap().id, r2);
    assert!(block_on(db::first_room_by_name(&h, &db::FirstRoomByNameParams { name: "nope".into() })).unwrap().is_none());
    assert_eq!(block_on(db::first_room_bang(&h, &db::FirstRoomBangParams { name: "lobby".into() })).unwrap().id, r1);
    assert_eq!(block_on(db::first_room_bang(&h, &db::FirstRoomBangParams { name: "nope".into() })).unwrap_err(), "model `Room` not found");
    assert_eq!(block_on(db::pick_room_name(&h, &db::PickRoomNameParams { id: r2 })).unwrap().as_deref(), Some("dev"));
    assert_eq!(block_on(db::pick_room_name(&h, &db::PickRoomNameParams { id: 999 })).unwrap(), None);
    assert_eq!(block_on(db::pluck_distinct_roles(&h)).unwrap(), vec!["admin".to_string(), "member".to_string()]);

    assert_eq!(block_on(db::sum_room_scores(&h, &db::SumRoomScoresParams { min_id: 1 })).unwrap(), Some(60.0));
    assert_eq!(block_on(db::avg_room_scores(&h, &db::AvgRoomScoresParams { min_id: 1 })).unwrap(), Some(20.0));
    assert_eq!(block_on(db::min_room_id(&h, &db::MinRoomIdParams { min_id: 1 })).unwrap(), Some(1));
    assert_eq!(block_on(db::max_room_name(&h, &db::MaxRoomNameParams { min_id: 1 })).unwrap().as_deref(), Some("lobby"));
    assert_eq!(block_on(db::sum_room_scores(&h, &db::SumRoomScoresParams { min_id: 999 })).unwrap(), None);
    assert_eq!(block_on(db::avg_room_scores(&h, &db::AvgRoomScoresParams { min_id: 999 })).unwrap(), None);
    assert_eq!(block_on(db::min_room_id(&h, &db::MinRoomIdParams { min_id: 999 })).unwrap(), None);
    assert_eq!(block_on(db::max_room_name(&h, &db::MaxRoomNameParams { min_id: 999 })).unwrap(), None);

    assert_eq!(block_on(db::update_room_score(&h, &db::UpdateRoomScoreParams { set_score: 99.5, id: r1 })).unwrap(), 1);
    assert_eq!(block_on(db::touch_all_rooms(&h, &db::TouchAllRoomsParams { id: r1 })).unwrap(), 1);
    let touched = block_on(db::first_room_bang(&h, &db::FirstRoomBangParams { name: "lobby".into() })).unwrap();
    assert_eq!(touched.score, 99.5);
    assert_ne!(touched.updated_at, "2020-01-01 00:00:00");

    block_on(db::insert_boost(&h, &db::InsertBoostParams { record_type: "Message".into(), record_id: msg1, content: "fire".into() })).unwrap();
    block_on(db::insert_boost(&h, &db::InsertBoostParams { record_type: "Message".into(), record_id: msg3, content: "star".into() })).unwrap();
    block_on(db::insert_lock(&h, &db::InsertLockParams { room_id: r1, reason: "hold".into() })).unwrap();
    let audit_id = block_on(db::insert_audit(&h, &db::InsertAuditParams { room_id: Some(r1), note: "kept".into() })).unwrap();
    assert!(audit_id > 0);

    let blocked = block_on(db::destroy_room(&h, &db::DestroyRoomParams { id: r1 })).unwrap_err();
    assert_eq!(blocked, "cannot delete `Room` because dependent `locks` exist");
    assert!(block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "lobby".into() })).unwrap());
    assert_eq!(block_on(db::delete_locks_for_room(&h, &db::DeleteLocksForRoomParams { room_id: r1 })).unwrap(), 1);
    assert_eq!(block_on(db::destroy_room(&h, &db::DestroyRoomParams { id: r1 })).unwrap(), 1);
    assert!(!block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "lobby".into() })).unwrap());
    let remaining_boosts = block_on(db::list_boosts(&h)).unwrap();
    assert_eq!(remaining_boosts.len(), 1);
    assert_eq!(remaining_boosts[0].record_id, msg3);
    assert!(block_on(db::search_fts(&h, &db::SearchFtsParams { q: "running".into() })).unwrap().is_empty());
    assert_eq!(block_on(db::search_fts(&h, &db::SearchFtsParams { q: "compiler".into() })).unwrap().len(), 1);
    let audits = block_on(db::list_audits(&h)).unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].room_id, None);

    let tx_ok = block_on(db::db_tx(&h, |conn| {
        let id = db::insert_room_on_conn(conn, &db::InsertRoomParams { name: "tx_committed".into(), score: 5.0, meta: None, payload: None, created_at: "t".into(), updated_at: "t".into() })?;
        db::update_room_score_on_conn(conn, &db::UpdateRoomScoreParams { set_score: 7.5, id })?;
        Ok(id)
    })).unwrap();
    assert!(block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "tx_committed".into() })).unwrap());

    let tx_abort: Result<(), String> = block_on(db::db_tx(&h, |conn| {
        let _ = db::insert_room_on_conn(conn, &db::InsertRoomParams { name: "tx_rolled_back".into(), score: 1.0, meta: None, payload: None, created_at: "t".into(), updated_at: "t".into() })?;
        let _ = db::destroy_room_on_conn(conn, &db::DestroyRoomParams { id: tx_ok })?;
        Err("force rollback".to_string())
    }));
    assert!(tx_abort.is_err());
    assert!(!block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "tx_rolled_back".into() })).unwrap());
    assert!(block_on(db::room_exists_by_name(&h, &db::RoomExistsByNameParams { name: "tx_committed".into() })).unwrap());
}
"##;
