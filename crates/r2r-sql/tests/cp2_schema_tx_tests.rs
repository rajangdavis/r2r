use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    build_destroy_plan, compile, emit_db_rs, emit_ddl, parse_schema_file, schema_col_to_scalar,
    AssocKind, DependentAction, DestroyStep, FilterOp, ModelQueryKind, ModelQuerySpec, OrderClause,
    SchemaColType, SqlAdapter, SqlDomain,
};
use r2r_core::Domain;

const CAMPFIRE_SCHEMA: &str = r##"schema version: 2 do
  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, limit: 255, null: false
    column :settings, :json, default: "{}"
    column :avatar_blob, :blob, default: ""
  end

  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :body, :text, null: false
    column :meta, :jsonb
    column :raw_bytes, :binary
    foreign_key :room_id, references: :rooms
  end

  create_virtual_table :message_search_index, :fts5, ["body", "tokenize=porter"]
  virtual_table :room_search_index, using: :fts5, columns: ["name", "tokenize='porter unicode61'"]
end
"##;

#[test]
fn schema_blob_json_and_fts5_virtual_tables() {
    let schema = parse_schema_file("schema.rbst", CAMPFIRE_SCHEMA).expect("valid schema");
    assert_eq!(schema.tables[0].columns[2].col_type, SchemaColType::Json);
    assert_eq!(schema.tables[0].columns[3].col_type, SchemaColType::Blob);
    assert_eq!(schema.tables[1].columns[3].col_type, SchemaColType::Jsonb);
    assert_eq!(schema.tables[1].columns[4].col_type, SchemaColType::Blob);
    assert_eq!(schema_col_to_scalar(SchemaColType::Blob), ScalarType::String);
    assert_eq!(schema_col_to_scalar(SchemaColType::Json), ScalarType::String);
    assert_eq!(schema.virtual_tables.len(), 2);
    assert_eq!(schema.virtual_tables[0].name, "message_search_index");
    assert_eq!(schema.virtual_tables[0].module, "fts5");
    assert_eq!(schema.virtual_tables[1].name, "room_search_index");

    let sqlite_ddl = emit_ddl(&schema, SqlAdapter::Sqlite);
    assert!(sqlite_ddl.contains("settings JSON DEFAULT '{}'"));
    assert!(sqlite_ddl.contains("avatar_blob BLOB DEFAULT ''"));
    assert!(sqlite_ddl.contains("CREATE VIRTUAL TABLE IF NOT EXISTS message_search_index USING fts5(body, tokenize=porter);"));
    assert!(sqlite_ddl.contains("CREATE VIRTUAL TABLE IF NOT EXISTS room_search_index USING fts5(name, tokenize='porter unicode61');"));

    let mysql_ddl = emit_ddl(&schema, SqlAdapter::Mysql);
    assert!(mysql_ddl.contains("settings JSON"));
    assert!(mysql_ddl.contains("avatar_blob LONGBLOB"));
    assert!(!mysql_ddl.contains("LONGBLOB DEFAULT"));
    assert!(!mysql_ddl.contains("JSON DEFAULT"));
    assert!(!mysql_ddl.contains("CREATE VIRTUAL TABLE"));

    let pg_ddl = emit_ddl(&schema, SqlAdapter::Postgres);
    assert!(pg_ddl.contains("settings JSON DEFAULT '{}'"));
    assert!(pg_ddl.contains("meta JSONB"));
    assert!(pg_ddl.contains("avatar_blob BYTEA DEFAULT ''"));
    assert!(!pg_ddl.contains("CREATE VIRTUAL TABLE"));
}

#[test]
fn virtual_table_negative_checks() {
    let dup = r##"schema version: 1 do
  table :messages do
    column :id, :i64, primary_key: true
  end
  create_virtual_table :messages, :fts5, ["body"]
end"##;
    let err = parse_schema_file("schema.rbst", dup).unwrap_err().to_string();
    assert!(err.contains("E-SQL-SCHEMA") && err.contains("duplicate"), "got: {err}");

    let inj = r##"schema version: 1 do
  create_virtual_table :idx, :fts5, ["body; DROP TABLE rooms"]
end"##;
    let err = parse_schema_file("schema.rbst", inj).unwrap_err().to_string();
    assert!(err.contains("E-SQL-SCHEMA"), "got: {err}");

    let unmatched = r##"schema version: 1 do
  create_virtual_table :idx, :fts5, ["tokenize='porter"]
end"##;
    assert!(parse_schema_file("schema.rbst", unmatched).is_err());

    let pg_vtab = r##"sql "pg_vtab", version: "0.1.0" do
  database :postgres, url: "postgres://localhost/db"
  create_virtual_table :idx, :fts5, ["body"]
end"##;
    let err = compile("pg_vtab.rbst", pg_vtab).unwrap_err().to_string();
    assert!(err.contains("E-SQL-SCHEMA") && err.contains("only supported on SQLite"), "got: {err}");
}

const CASCADE_DSL: &str = r##"sql "campfire_cascade", version: "0.1.0" do
  database :sqlite, path: "campfire.sqlite3", env: "DATABASE_PATH", pool: 4

  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
  end

  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :body, :text, null: false
  end

  table :boosts do
    column :id, :i64, primary_key: true
    column :message_id, :i64, null: false
  end

  table :action_text_rich_texts do
    column :id, :i64, primary_key: true
    column :record_type, :string, null: false
    column :record_id, :i64, null: false
    column :body, :text
  end

  table :pins do
    column :id, :i64, primary_key: true
    column :room_id, :i64
  end

  table :webhooks do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
  end

  create_virtual_table :message_search_index, :fts5, ["body", "tokenize=porter"]

  model :Room do
    has_many :messages, model: :Message, foreign_key: :room_id, dependent: :destroy
    has_many :pins, table: :pins, foreign_key: :room_id, dependent: :nullify
    has_many :webhooks, table: :webhooks, foreign_key: :room_id, dependent: :restrict_with_error
  end

  model :Message do
    belongs_to :room, model: :Room, foreign_key: :room_id
    has_many :boosts, model: :Boost, foreign_key: :message_id, dependent: :delete_all
    has_one :rich_text, table: :action_text_rich_texts, as: :record, dependent: :destroy
    has_one :search_index, table: :message_search_index, foreign_key: :rowid, dependent: :delete_all
  end

  model :Boost do
    belongs_to :message, model: :Message, foreign_key: :message_id
  end
end
"##;

#[test]
fn has_one_polymorphic_table_override_and_destroy_plan() {
    let ir = compile("campfire.rbst", CASCADE_DSL).expect("valid cascade models");
    let msg = ir.models.iter().find(|m| m.name == "Message").unwrap();
    let rt = msg.find_assoc("rich_text").unwrap();
    assert_eq!(rt.kind, AssocKind::HasOne);
    assert_eq!(rt.table_override.as_deref(), Some("action_text_rich_texts"));
    assert_eq!(rt.polymorphic_as.as_deref(), Some("record"));
    assert_eq!(rt.foreign_key, "record_id");
    assert_eq!(rt.dependent, Some(DependentAction::Destroy));

    let room_plan = build_destroy_plan("Room", &ir).expect("room destroy plan");
    assert_eq!(
        room_plan,
        vec![
            DestroyStep::RestrictCheck {
                table: "webhooks".to_string(),
                fk_col: "room_id".to_string(),
                poly_type_col: None,
                assoc_name: "webhooks".to_string(),
            },
            DestroyStep::CascadeSubqueryDelete {
                table: "boosts".to_string(),
                where_sql: "message_id IN (SELECT id FROM messages WHERE room_id = :id)".to_string(),
            },
            DestroyStep::CascadeSubqueryDelete {
                table: "action_text_rich_texts".to_string(),
                where_sql: "record_type = 'Message' AND record_id IN (SELECT id FROM messages WHERE room_id = :id)".to_string(),
            },
            DestroyStep::CascadeSubqueryDelete {
                table: "message_search_index".to_string(),
                where_sql: "rowid IN (SELECT id FROM messages WHERE room_id = :id)".to_string(),
            },
            DestroyStep::DeleteChild {
                table: "messages".to_string(),
                fk_col: "room_id".to_string(),
                poly_type_col: None,
            },
            DestroyStep::Nullify {
                table: "pins".to_string(),
                fk_col: "room_id".to_string(),
                poly_type_col: None,
            },
        ]
    );

    let msg_plan = build_destroy_plan("Message", &ir).expect("message destroy plan");
    assert_eq!(msg_plan.len(), 3);
    assert_eq!(
        msg_plan[1],
        DestroyStep::DeleteChild {
            table: "action_text_rich_texts".to_string(),
            fk_col: "record_id".to_string(),
            poly_type_col: Some(("record_type".to_string(), "Message".to_string())),
        }
    );
}

#[test]
fn assoc_negative_cycle_and_missing_poly_col() {
    let cycle_dsl = r##"sql "cycle", version: "0.1.0" do
  database :sqlite, path: "cycle.sqlite3"
  table :alpha do
    column :id, :i64, primary_key: true
    column :beta_id, :i64
  end
  table :beta do
    column :id, :i64, primary_key: true
    column :alpha_id, :i64
  end
  model :Alpha, table: :alpha do
    has_many :betas, model: :Beta, foreign_key: :alpha_id, dependent: :destroy
  end
  model :Beta, table: :beta do
    has_many :alphas, model: :Alpha, foreign_key: :beta_id, dependent: :destroy
  end
end"##;
    let err = compile("cycle.rbst", cycle_dsl).unwrap_err().to_string();
    assert!(err.contains("E-MODEL-ASSOC") && err.contains("circular dependent: :destroy"), "got: {err}");

    let missing_poly = r##"sql "missing_poly", version: "0.1.0" do
  database :sqlite, path: "p.sqlite3"
  table :messages do
    column :id, :i64, primary_key: true
  end
  table :rich_texts do
    column :id, :i64, primary_key: true
    column :record_id, :i64, null: false
  end
  model :Message do
    has_one :rich_text, table: :rich_texts, as: :record, dependent: :destroy
  end
end"##;
    let err = compile("poly.rbst", missing_poly).unwrap_err().to_string();
    assert!(err.contains("E-MODEL-ASSOC") && err.contains("record_type"), "got: {err}");

    let bad_bt = r##"sql "bad_bt", version: "0.1.0" do
  database :sqlite, path: "b.sqlite3"
  table :rooms do
    column :id, :i64, primary_key: true
  end
  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
  end
  model :Room do
  end
  model :Message do
    belongs_to :room, model: :Room, foreign_key: :room_id, dependent: :destroy
  end
end"##;
    let err = compile("bt.rbst", bad_bt).unwrap_err().to_string();
    assert!(err.contains("E-MODEL-ASSOC"), "got: {err}");
}

fn tx_dsl(adapter_line: &str) -> String {
    format!(
        r##"sql "tx_demo", version: "0.1.0" do
  {adapter_line}
  table :messages do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
  end
  record :Msg do
    field :id, :i64
    field :body, :string
  end
  query :get_msg, args: {{ id: :i64 }}, returns: :Msg?, sql: "SELECT id, body FROM messages WHERE id = :id"
  query :list_msgs, returns: list(:Msg), sql: "SELECT id, body FROM messages ORDER BY id"
  query :count_msgs, returns: :i64, sql: "SELECT COUNT(*) FROM messages"
  execute :delete_msg, args: {{ id: :i64 }}, sql: "DELETE FROM messages WHERE id = :id"
  execute :clear_msgs, sql: "DELETE FROM messages"
end"##
    )
}

#[test]
fn rustc_oracle_tx_helpers_sqlite_mysql_postgres() {
    let sqlite_files = SqlDomain.emit("tx_sq.rbst", &tx_dsl("database :sqlite, path: \"tx.sqlite3\"")).unwrap();
    let sqlite_db = sqlite_files.get("src/db.rs").unwrap();
    let sqlite_driver = r#"
    async fn _exercise_sqlite(h: &db::DbHandle) -> Result<u64, String> {
        let n = db::db_tx(h, |conn| {
            let _ = db::count_msgs_on_conn(conn)?;
            let _ = db::get_msg_on_conn(conn, &db::GetMsgParams { id: 1 })?;
            let _ = db::list_msgs_on_conn(conn)?;
            let _ = db::clear_msgs_on_conn(conn)?;
            db::delete_msg_on_conn(conn, &db::DeleteMsgParams { id: 1 })
        }).await?;
        h.with_tx(|conn| db::clear_msgs_on_conn(conn))?;
        Ok(n)
    }
    let _ = _exercise_sqlite;
    "#;
    check_unmodified_db_with_serde_proc_macro("tx_sqlite", sqlite_db, "rusqlite", RUSQLITE_STUB, Some(sqlite_driver));

    let mysql_files = SqlDomain.emit("tx_my.rbst", &tx_dsl("database :mysql, url: \"mysql://localhost/db\"")).unwrap();
    let mysql_db = mysql_files.get("src/db.rs").unwrap();
    let mysql_driver = r#"
    async fn _exercise_mysql(h: &db::DbHandle) -> Result<u64, String> {
        let mut tx = h.begin_tx().await?;
        let _ = db::count_msgs_on_tx(&mut *tx).await?;
        let _ = db::get_msg_on_tx(&mut *tx, &db::GetMsgParams { id: 1 }).await?;
        let _ = db::list_msgs_on_tx(&mut *tx).await?;
        let _ = db::clear_msgs_on_tx(&mut *tx).await?;
        let n = db::delete_msg_on_tx(&mut *tx, &db::DeleteMsgParams { id: 1 }).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(n)
    }
    let _ = _exercise_mysql;
    "#;
    check_unmodified_db_with_serde_proc_macro("tx_mysql", mysql_db, "sqlx", SQLX_STUB, Some(mysql_driver));

    let pg_files = SqlDomain.emit("tx_pg.rbst", &tx_dsl("database :postgres, url: \"postgres://localhost/db\"")).unwrap();
    let pg_db = pg_files.get("src/db.rs").unwrap();
    let pg_driver = r#"
    async fn _exercise_pg(h: &db::DbHandle) -> Result<u64, String> {
        let mut tx = h.begin_tx().await?;
        let _ = db::count_msgs_on_tx(&mut *tx).await?;
        let _ = db::get_msg_on_tx(&mut *tx, &db::GetMsgParams { id: 1 }).await?;
        let _ = db::list_msgs_on_tx(&mut *tx).await?;
        let _ = db::clear_msgs_on_tx(&mut *tx).await?;
        let n = db::delete_msg_on_tx(&mut *tx, &db::DeleteMsgParams { id: 1 }).await?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(n)
    }
    let _ = _exercise_pg;
    "#;
    check_unmodified_db_with_serde_proc_macro("tx_postgres", pg_db, "sqlx", SQLX_STUB, Some(pg_driver));
}

#[test]
fn emitted_sqlite_writer_uses_direct_commits_and_normal_checkpointer() {
    let sqlite_files = SqlDomain.emit("tx_sq_perf.rbst", &tx_dsl("database :sqlite, path: \"tx.sqlite3\"")).unwrap();
    let sqlite_db = sqlite_files.get("src/db.rs").unwrap();
    assert!(sqlite_db.contains("fn run_writer_job("));
    assert!(sqlite_db.contains("type WriterTxJob = Box<"));
    assert!(sqlite_db.contains("open_with_flags(target, ::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | ::rusqlite::OpenFlags::SQLITE_OPEN_CREATE | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)"));
    assert!(sqlite_db.contains("cp_conn) = ::rusqlite::Connection::open_with_flags(target, ::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)"));
    assert!(sqlite_db.contains("cp_conn.execute_batch(\"PRAGMA synchronous = NORMAL;"));
    assert!(!sqlite_db.contains("mmap_size"));
    assert!(!sqlite_db.contains("PRAGMA foreign_keys = ON;\nPRAGMA busy_timeout = 5000;\nPRAGMA query_only = ON;"));
    assert!(sqlite_db.contains("writer.wal_hook(Some(db_note_wal_size))"));
    assert!(sqlite_db.contains("reply.send(Ok(val));"));
    assert!(sqlite_db.contains("reply.send(Err(err));"));
    assert!(!sqlite_db.contains("deliver();"));
    assert!(sqlite_db.contains("struct WalCheckpointState"));
    assert!(sqlite_db.contains("wal.checkpoint_running.lock()"));
    assert!(sqlite_db.contains("db_checkpoint_stats("));
    assert!(sqlite_db.contains("RowIdxMsg::from_stmt(&stmt)"));
    assert!(sqlite_db.contains("decode_row_msg_idx(r, &__idx)"));
    assert!(sqlite_db.contains("fn run_writer_batch("));
    assert!(sqlite_db.contains("prepare_cached(\"SAVEPOINT r2r_j\")"));
    assert!(sqlite_db.contains("catch_unwind"));
    assert!(sqlite_db.contains("DB_WRITE_BATCH_MAX"));
}

#[test]
fn rustc_oracle_sqlite_hoisted_model_decoders() {
    let mut ir = compile("campfire_hoist.rbst", CASCADE_DSL).expect("valid cascade models");
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "list_rooms".to_string(),
            model: "Room".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: false }],
                joins: vec![],
                distinct: false,
                has_limit: false,
                has_offset: false,
                reverse_rows: false,
                eager_load: None,
            },
            line: 10,
        },
        ModelQuerySpec {
            fn_name: "list_messages_with_room".to_string(),
            model: "Message".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: false }],
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: false,
                reverse_rows: false,
                eager_load: Some("room".to_string()),
            },
            line: 11,
        },
        ModelQuerySpec {
            fn_name: "paginate_rooms".to_string(),
            model: "Room".to_string(),
            kind: ModelQueryKind::Paginate {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: false }],
                eager_load: None,
            },
            line: 12,
        },
        ModelQuerySpec {
            fn_name: "rooms_with_messages".to_string(),
            model: "Room".to_string(),
            kind: ModelQueryKind::Includes {
                assoc: "messages".to_string(),
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: false }],
                has_limit: false,
                has_offset: false,
            },
            line: 13,
        },
        ModelQuerySpec {
            fn_name: "room_msg_counts".to_string(),
            model: "Message".to_string(),
            kind: ModelQueryKind::GroupHaving {
                filters: vec![],
                group_by: vec!["room_id".to_string()],
                having_op: FilterOp::Gte,
                having_param: "min_count".to_string(),
                order: vec![],
                has_limit: false,
            },
            line: 14,
        },
    ];
    let sqlite_db = emit_db_rs(&ir);
    assert!(sqlite_db.contains("ModelIdxRoom::from_stmt(&stmt)"));
    assert!(sqlite_db.contains("decode_model_room_idx(r, &__idx)"));
    assert!(sqlite_db.contains("ModelIdxMessageWithRoom::from_stmt(&stmt)"));
    assert!(sqlite_db.contains("decode_model_message_with_room_idx(r, &__idx)"));
    assert!(sqlite_db.contains("ModelIdxMessage::from_stmt(&cstmt)"));
    assert!(sqlite_db.contains("decode_model_message_idx(r, &__c_idx)"));
    let driver = r#"
    async fn _exercise_hoisted(h: &db::DbHandle) -> Result<(), String> {
        let _ = db::list_rooms(h).await?;
        let _ = db::list_messages_with_room(h, &db::ListMessagesWithRoomParams { limit: 10 }).await?;
        let _ = db::paginate_rooms(h, 1, 10).await?;
        let _ = db::rooms_with_messages(h).await?;
        let _ = db::room_msg_counts(h, &db::RoomMsgCountsParams { min_count: 1 }).await?;
        let _ = db::db_tx_async(h, |conn| db::list_rooms_on_conn(conn)).await?;
        Ok(())
    }
    let _ = _exercise_hoisted;
    "#;
    check_unmodified_db_with_serde_proc_macro("hoisted_model_idx", &sqlite_db, "rusqlite", RUSQLITE_STUB, Some(driver));
}
