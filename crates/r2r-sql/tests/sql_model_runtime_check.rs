use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    emit_db_rs, FilterOp, ModelQueryKind, ModelQuerySpec, OrderClause, SqlAdapter, WhereFilter,
};

const FULL_MODELS_DSL: &str = r##"sql "chirper_full", version: "0.2.0" do
  database :sqlite, path: "chirper.sqlite3", env: "DATABASE_PATH", pool: 4

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :bio, :text
    column :role, :string, limit: 32, null: false, default: "user"
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :string, limit: 32, null: false
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :text, :text, null: false
    column :author_id, :i64, null: false
    column :score, :f64, default: 0.0
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :string, limit: 32, null: false
    foreign_key :author_id, references: :authors
  end

  model :Author, table: :authors do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
    validates :username, presence: true, min_length: 1, max_length: 64, format: "^[a-z0-9_]+$"
    validates :role, inclusion: ["user", "admin"]
  end

  model :Chirp, table: :chirps do
    belongs_to :author, model: :Author, foreign_key: :author_id
    validates :text, presence: true, min_length: 1, max_length: 280
    validates :author_id, min: 1
    validates :score, min: 0.0, max: 100.0
  end

  serializer :AuthorSerializer, model: :Author do
    attributes :id, :username, :bio, :created_at, :updated_at
    has_many :chirps, serializer: :ChirpSerializer
  end

  serializer :ChirpSerializer, model: :Chirp do
    attributes :id, :text, :author_id, :created_at, :updated_at
    belongs_to :author, serializer: :AuthorSerializer
  end
end
"##;

fn build_full_ir(adapter: SqlAdapter) -> r2r_sql::SqlIr {
    let mut ir = r2r_sql::compile("chirper_full.rbst", FULL_MODELS_DSL).expect("compiles");
    ir.database.as_mut().unwrap().adapter = adapter;
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "count_chirps".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Count {
                filters: vec![WhereFilter { column: "author_id".to_string(), op: FilterOp::Eq, param_name: "author_id".to_string(), ty: ScalarType::I64, table_alias: None, negated: false }],
                joins: vec![],
                distinct: false,
            },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "find_chirp_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Find { eager_load: Some("author".to_string()) },
            line: 2,
        },
        ModelQuerySpec {
            fn_name: "list_chirps_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![WhereFilter { column: "author_id".to_string(), op: FilterOp::Eq, param_name: "author_id".to_string(), ty: ScalarType::I64, table_alias: None, negated: false }],
                order: vec![OrderClause { column: "id".to_string(), desc: true }],
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: true,
                reverse_rows: false,
                eager_load: Some("author".to_string()),
            },
            line: 3,
        },
        ModelQuerySpec {
            fn_name: "paginate_chirps".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Paginate {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: true }],
                eager_load: Some("author".to_string()),
            },
            line: 4,
        },
        ModelQuerySpec {
            fn_name: "authors_with_chirps".to_string(),
            model: "Author".to_string(),
            kind: ModelQueryKind::Includes {
                assoc: "chirps".to_string(),
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: false }],
                has_limit: true,
                has_offset: false,
            },
            line: 5,
        },
        ModelQuerySpec {
            fn_name: "chirps_by_author_group".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::GroupHaving {
                filters: vec![],
                group_by: vec!["author_id".to_string()],
                having_op: FilterOp::Gte,
                having_param: "min_count".to_string(),
                order: vec![OrderClause { column: "aggregate_count".to_string(), desc: true }],
                has_limit: true,
            },
            line: 6,
        },
        ModelQuerySpec {
            fn_name: "upsert_all_authors".to_string(),
            model: "Author".to_string(),
            kind: ModelQueryKind::UpsertAll {
                columns: vec!["id".to_string(), "username".to_string(), "bio".to_string(), "role".to_string(), "created_at".to_string(), "updated_at".to_string()],
                conflict_cols: vec!["id".to_string()],
                update_cols: vec!["username".to_string(), "bio".to_string(), "updated_at".to_string()],
            },
            line: 7,
        },
    ];
    r2r_sql::validate_models_and_serializers("chirper_full.rbst", &ir).expect("valid");
    ir
}

const RUNTIME_ASSERT_MAIN: &str = r##"
    let good_author = db::Author {
        id: 1,
        username: "ada_01".to_string(),
        bio: None,
        role: "admin".to_string(),
        created_at: "2026-01-01".to_string(),
        updated_at: "2026-01-01".to_string(),
    };
    assert!(good_author.validate().is_ok());

    let bad_author = db::Author {
        id: 2,
        username: "BAD USER!".to_string(),
        bio: None,
        role: "guest".to_string(),
        created_at: "2026-01-01".to_string(),
        updated_at: "2026-01-01".to_string(),
    };
    let errs = bad_author.validate().unwrap_err();
    assert_eq!(errs.len(), 2);

    let row = db::ChirpWithAuthorRef {
        id: 42,
        text: "hi \"world\"\nline2",
        author_id: 1,
        score: Some(9.5),
        created_at: "2026-01-01",
        updated_at: "2026-01-02",
        author: db::AuthorRef {
            id: 1,
            username: "ada_01",
            bio: None,
            role: "admin",
            created_at: "2026-01-01",
            updated_at: "2026-01-01",
        },
    };
    let mut buf = Vec::new();
    db::write_chirp_serializer_with_author_ref(&mut buf, &row);
    let json = String::from_utf8(buf).unwrap();
    assert_eq!(
        json,
        r#"{"id":42,"text":"hi \"world\"\nline2","author_id":1,"created_at":"2026-01-01","updated_at":"2026-01-02","author":{"id":1,"username":"ada_01","bio":null,"created_at":"2026-01-01","updated_at":"2026-01-01"}}"#
    );
"##;
#[test]
fn sqlite_models_serializers_and_queries_compile_bin_deny_warnings_and_run() {
    let ir = build_full_ir(SqlAdapter::Sqlite);
    let db_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro(
        "sqlite_models_bin",
        &db_rs,
        "rusqlite",
        RUSQLITE_STUB,
        Some(RUNTIME_ASSERT_MAIN),
    );
}

#[test]
fn mysql_models_serializers_and_queries_compile_bin_deny_warnings_and_run() {
    let ir = build_full_ir(SqlAdapter::Mysql);
    let db_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro(
        "mysql_models_bin",
        &db_rs,
        "sqlx",
        SQLX_STUB,
        Some(RUNTIME_ASSERT_MAIN),
    );
}

#[test]
fn postgres_models_serializers_and_queries_compile_bin_deny_warnings_and_run() {
    let ir = build_full_ir(SqlAdapter::Postgres);
    let db_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro(
        "postgres_models_bin",
        &db_rs,
        "sqlx",
        SQLX_STUB,
        Some(RUNTIME_ASSERT_MAIN),
    );
}

#[test]
fn postgres_plain_queries_and_executes_compile_deny_warnings() {
    let src = r##"sql "pg_plain", version: "0.1.0" do
  database :postgres, url: "postgres://u@127.0.0.1:5432/app"

  record :Note do
    field :id, :i64
    field :body, :string
    field :tag, :string, optional: true
  end

  query :recent_notes, args: { limit: :i64 }, returns: list(:Note), sql: "SELECT id, body, tag FROM notes ORDER BY id DESC LIMIT :limit"
  query :find_note, args: { id: :i64 }, returns: :Note?, sql: "SELECT id, body, tag FROM notes WHERE id = :id"
  query :add_note, args: { body: :string }, returns: :i64, sql: "INSERT INTO notes (body) VALUES (:body) RETURNING id"
  execute :delete_note, args: { id: :i64 }, sql: "DELETE FROM notes WHERE id = :id"
end
"##;
    let ir = r2r_sql::compile("pg_plain.rbst", src).expect("plain postgres compiles");
    let db_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro("postgres_plain_bin", &db_rs, "sqlx", SQLX_STUB, None);
}

#[test]
fn sqlite_and_mysql_model_attachments_compile_deny_warnings() {
    let dsl = r##"sql "att_runtime", version: "0.2.0" do
  database :sqlite, path: ":memory:"
  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 64, null: false
  end
  model :Author, table: :authors do
    has_one_attached :avatar, content_types: ["image/png", "image/jpeg"], max_bytes: 1024
    has_many_attached :photos, max_bytes: 2048
  end
end
"##;
    let mut ir = r2r_sql::compile("att_runtime.rbst", dsl).expect("compiles");
    let sqlite_rs = emit_db_rs(&ir);
    let att_main = r##"
    assert!(db::SCHEMA_DDL.contains("r2r_storage_blobs"));
    assert!(db::SCHEMA_DDL.contains("r2r_storage_attachments"));
    let _f1 = db::attach_author_avatar;
    let _f2 = db::find_author_avatar;
    let _f3 = db::purge_author_avatar;
    let _f4 = db::attach_author_photos;
    let _f5 = db::list_author_photos;
    let _f6 = db::purge_author_photos;
"##;
    check_unmodified_db_with_serde_proc_macro(
        "sqlite_attachments_bin",
        &sqlite_rs,
        "rusqlite",
        RUSQLITE_STUB,
        Some(att_main),
    );

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Mysql;
    let mysql_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro(
        "mysql_attachments_bin",
        &mysql_rs,
        "sqlx",
        SQLX_STUB,
        Some(att_main),
    );

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Postgres;
    let pg_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro(
        "postgres_attachments_bin",
        &pg_rs,
        "sqlx",
        SQLX_STUB,
        Some(att_main),
    );
}
