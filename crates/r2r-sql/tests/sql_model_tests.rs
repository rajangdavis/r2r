use r2r_core::types::ScalarType;
use r2r_sql::{
    emit_attachments_ddl, emit_db_rs, emit_model_attachments,
    rewrite_placeholders_to_sqlite_positional, AssocKind, AttachmentKind, FilterOp,
    ModelQueryKind, ModelQuerySpec, OrderClause, SqlAdapter, WhereFilter,
};

const CHIRPER_MODELS_DSL: &str = r##"sql "chirper_models", version: "0.2.0" do
  database :sqlite, path: "chirper.sqlite3", env: "DATABASE_PATH", pool: 4

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :role, :string, limit: 32, null: false, default: "user"
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :string, limit: 32, null: false
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :text, :text, null: false
    column :author_id, :i64, null: false
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :string, limit: 32, null: false
    foreign_key :author_id, references: :authors
  end

  model :Author do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
    validates :username, presence: true, min_length: 1, max_length: 255, format: "^[a-z0-9_]+$"
    validates :role, inclusion: ["user", "admin"]
  end

  model :Chirp, table: :chirps do
    belongs_to :author, model: :Author, foreign_key: :author_id
    validates :text, presence: true, length: { min: 1, max: 280 }
    validates :author_id, numericality: { min: 1 }
  end

  serializer :AuthorSerializer, model: :Author do
    attributes :id, :username, :created_at, :updated_at
    has_many :chirps, serializer: :ChirpSerializer
  end

  serializer :ChirpSerializer, model: :Chirp do
    attributes :id, :text, :author_id, :created_at, :updated_at
    belongs_to :author, serializer: :AuthorSerializer
  end
end
"##;

#[test]
fn rewrites_sqlite_positional_placeholders_preserving_trivia_and_order() {
    let sql = "SELECT 'a:b', 'it''s :fake', \"col:name\", id::text -- :comment\nFROM t /* :block */ WHERE id = :id AND tag = :tag OR id = :id";
    let (rewritten, order) = rewrite_placeholders_to_sqlite_positional(sql);
    assert_eq!(order, vec!["id".to_string(), "tag".to_string(), "id".to_string()]);
    assert!(rewritten.contains("'a:b'"));
    assert!(rewritten.contains("'it''s :fake'"));
    assert!(rewritten.contains("id::text"));
    assert!(rewritten.ends_with("WHERE id = ?1 AND tag = ?2 OR id = ?3"));
}

#[test]
fn parses_models_serializers_and_default_table_inference() {
    let ir = r2r_sql::compile("chirper_models.rbst", CHIRPER_MODELS_DSL).expect("models compile");
    assert_eq!(ir.models.len(), 2);
    assert_eq!(ir.models[0].name, "Author");
    assert_eq!(ir.models[0].table, "authors");
    assert_eq!(ir.models[0].associations[0].kind, AssocKind::HasMany);
    assert_eq!(ir.models[0].validations.len(), 2);
    assert_eq!(ir.models[0].validations[0].format.as_deref(), Some("^[a-z0-9_]+$"));
    assert_eq!(ir.models[0].validations[1].inclusion.as_deref(), Some(&["user".to_string(), "admin".to_string()][..]));

    assert_eq!(ir.models[1].name, "Chirp");
    assert_eq!(ir.models[1].table, "chirps");
    assert_eq!(ir.models[1].associations[0].kind, AssocKind::BelongsTo);
    assert_eq!(ir.models[1].validations[0].min_length, Some(1));
    assert_eq!(ir.models[1].validations[0].max_length, Some(280));
    assert_eq!(ir.models[1].validations[1].min_i64, Some(1));

    assert_eq!(ir.serializers.len(), 2);
    assert_eq!(ir.serializers[1].name, "ChirpSerializer");
    assert_eq!(ir.serializers[1].attributes, vec!["id", "text", "author_id", "created_at", "updated_at"]);
    assert_eq!(ir.serializers[1].associations[0].serializer, "AuthorSerializer");
}

#[test]
fn emits_all_model_query_kinds_and_registers_query_specs_for_sqlite_and_mysql() {
    let mut ir = r2r_sql::compile("chirper_models.rbst", CHIRPER_MODELS_DSL).expect("models compile");
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "count_chirps".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Count {
                filters: vec![WhereFilter { column: "author_id".to_string(), op: FilterOp::Eq, param_name: "author_id".to_string(), ty: ScalarType::I64, table_alias: None, negated: false }],
                joins: vec![],
                distinct: false,
            },
            line: 10,
        },
        ModelQuerySpec {
            fn_name: "find_chirp_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Find { eager_load: Some("author".to_string()) },
            line: 11,
        },
        ModelQuerySpec {
            fn_name: "list_chirps_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: true }],
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: true,
                reverse_rows: false,
                eager_load: Some("author".to_string()),
            },
            line: 12,
        },
        ModelQuerySpec {
            fn_name: "paginate_chirps".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Paginate {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: true }],
                eager_load: Some("author".to_string()),
            },
            line: 13,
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
            line: 14,
        },
        ModelQuerySpec {
            fn_name: "active_authors_group".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::GroupHaving {
                filters: vec![],
                group_by: vec!["author_id".to_string()],
                having_op: FilterOp::Gte,
                having_param: "min_count".to_string(),
                order: vec![OrderClause { column: "aggregate_count".to_string(), desc: true }],
                has_limit: true,
            },
            line: 15,
        },
        ModelQuerySpec {
            fn_name: "upsert_all_authors".to_string(),
            model: "Author".to_string(),
            kind: ModelQueryKind::UpsertAll {
                columns: vec!["id".to_string(), "username".to_string(), "role".to_string(), "created_at".to_string(), "updated_at".to_string()],
                conflict_cols: vec!["id".to_string()],
                update_cols: vec!["username".to_string(), "updated_at".to_string()],
            },
            line: 16,
        },
    ];
    r2r_sql::validate_models_and_serializers("chirper_models.rbst", &ir).expect("model queries valid");

    let sqlite_db = emit_db_rs(&ir);
    assert!(sqlite_db.contains("pub struct PageMeta"));
    assert!(sqlite_db.contains("pub struct Page<T>"));
    assert!(sqlite_db.contains("pub struct ChirpWithAuthor"));
    assert!(sqlite_db.contains("pub struct ChirpWithAuthorRef<'a>"));
    assert!(sqlite_db.contains("pub struct AuthorWithChirps"));
    assert!(sqlite_db.contains("pub struct ChirpGroupRow"));
    assert!(sqlite_db.contains("pub fn write_chirp_serializer_with_author_ref("));
    assert!(sqlite_db.contains("pub fn write_author_serializer_with_chirps("));
    assert!(sqlite_db.contains("pub async fn for_each_paginate_chirps_ref<F>("));
    assert!(sqlite_db.contains("pub async fn with_find_chirp_with_author_ref<R, F>("));
    assert!(sqlite_db.contains("pub async fn authors_with_chirps("));
    assert!(sqlite_db.contains("ON CONFLICT(id) DO UPDATE SET username = excluded.username, updated_at = excluded.updated_at"));
    assert!(sqlite_db.contains("SQL_PAGINATE_CHIRPS_COUNT"));
    assert!(sqlite_db.contains("SQL_AUTHORS_WITH_CHIRPS_ASSOC_PROBE"));
    assert!(sqlite_db.contains("SQL_UPSERT_ALL_AUTHORS"));
    assert!(!sqlite_db.contains("unsafe "));

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Mysql;
    let mysql_db = emit_db_rs(&ir);
    assert!(mysql_db.contains("ON DUPLICATE KEY UPDATE username = VALUES(username), updated_at = VALUES(updated_at)"));
    assert!(mysql_db.contains("pub async fn for_each_paginate_chirps_ref<F>("));
    assert!(mysql_db.contains("::sqlx::AssertSqlSafe(in_sql)"));
    assert!(mysql_db.contains("handle.pool.begin().await"));
    assert!(!mysql_db.contains("unsafe "));

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Postgres;
    let pg_db = emit_db_rs(&ir);
    assert!(pg_db.contains("ON CONFLICT (id) DO UPDATE SET username = EXCLUDED.username, updated_at = EXCLUDED.updated_at"));
    assert!(pg_db.contains("SQL_PAGINATE_CHIRPS_COUNT_PG"));
    assert!(pg_db.contains("SQL_AUTHORS_WITH_CHIRPS_ASSOC_PROBE_PG"));
    assert!(pg_db.contains("::sqlx::AssertSqlSafe(in_sql)"));
    assert!(pg_db.contains("in_sql.push('$')"));
    assert!(pg_db.contains("handle.pool.begin().await"));
    assert!(pg_db.contains("PgPoolOptions::new()"));
    assert!(pg_db.contains("pg_col_ordinal("));
    assert!(!pg_db.contains("unsafe "));
}

#[test]
fn refuses_invalid_models_and_serializers_with_exact_codes() {
    let cases = [
        (
            r##"sql "bad_tbl" do
  table :authors do
    column :id, :i64, primary_key: true
  end
  model :Ghost, table: :missing_table do
  end
end"##,
            "E-MODEL-TABLE",
        ),
        (
            r##"sql "bad_fk" do
  table :authors do
    column :id, :i64, primary_key: true
  end
  table :chirps do
    column :id, :i64, primary_key: true
  end
  model :Author do
  end
  model :Chirp do
    belongs_to :author, model: :Author, foreign_key: :author_id
  end
end"##,
            "E-MODEL-ASSOC",
        ),
        (
            r##"sql "bad_val" do
  table :authors do
    column :id, :i64, primary_key: true
  end
  model :Author do
    validates :nonexistent, presence: true
  end
end"##,
            "E-MODEL-VALIDATE",
        ),
        (
            r##"sql "bad_ser_model" do
  serializer :GhostSerializer, model: :Missing do
    attributes :id
  end
end"##,
            "E-SERIALIZER-MODEL",
        ),
        (
            r##"sql "bad_ser_attr" do
  table :authors do
    column :id, :i64, primary_key: true
  end
  model :Author do
  end
  serializer :AuthorSerializer, model: :Author do
    attributes :id, :nope
  end
end"##,
            "E-SERIALIZER-ATTR",
        ),
        (
            r##"sql "bad_ser_assoc" do
  table :authors do
    column :id, :i64, primary_key: true
  end
  model :Author do
  end
  serializer :AuthorSerializer, model: :Author do
    attributes :id
    belongs_to :ghost, serializer: :AuthorSerializer
  end
end"##,
            "E-SERIALIZER-ASSOC",
        ),
    ];

    for (idx, (src, expected)) in cases.iter().enumerate() {
        let err = r2r_sql::compile(&format!("bad_{idx}.rbst"), src).unwrap_err();
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some(*expected),
            "case {idx}: got {:?}",
            err.diagnostics
        );
    }
}

#[test]
fn parses_and_emits_model_attachments_for_sqlite_and_mysql() {
    let plain_ir = r2r_sql::compile("plain.rbst", CHIRPER_MODELS_DSL).unwrap();
    assert!(!plain_ir.has_attachments());
    assert!(emit_model_attachments(&plain_ir).is_empty());
    assert!(!emit_db_rs(&plain_ir).contains("StorageBlob"));

    let src = r##"sql "media_models", version: "0.2.0" do
  database :sqlite, path: "media.sqlite3"

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
  end

  model :Author do
    has_one_attached :avatar, content_types: ["image/png", "image/jpeg"], max_bytes: 5_242_880
    has_many_attached :photos, content_types: ["image/png"], max_bytes: 10_485_760
  end
end
"##;
    let mut ir = r2r_sql::compile("media.rbst", src).expect("attachments compile");
    assert!(ir.has_attachments());
    assert!(ir.models[0].has_attachments());
    assert_eq!(ir.models[0].attachments.len(), 2);
    assert_eq!(ir.models[0].attachments[0].kind, AttachmentKind::HasOne);
    assert_eq!(ir.models[0].attachments[0].name, "avatar");
    assert_eq!(ir.models[0].attachments[0].content_types, vec!["image/png", "image/jpeg"]);
    assert_eq!(ir.models[0].attachments[0].max_bytes, Some(5_242_880));
    assert_eq!(ir.models[0].attachments[1].kind, AttachmentKind::HasMany);
    assert_eq!(ir.models[0].attachments[1].name, "photos");

    let sqlite_ddl = emit_attachments_ddl(SqlAdapter::Sqlite);
    assert!(sqlite_ddl.contains("CREATE TABLE IF NOT EXISTS r2r_storage_blobs"));
    assert!(sqlite_ddl.contains("CREATE TABLE IF NOT EXISTS r2r_storage_attachments"));
    assert!(sqlite_ddl.contains("idx_r2r_storage_attachments_record"));

    let mysql_ddl = emit_attachments_ddl(SqlAdapter::Mysql);
    assert!(mysql_ddl.contains("AUTO_INCREMENT"));
    assert!(mysql_ddl.contains("ENGINE=InnoDB"));
    assert!(mysql_ddl.contains("idx_r2r_storage_attachments_record"));

    let sqlite_rs = emit_db_rs(&ir);
    assert!(!sqlite_rs.contains("unsafe"));
    for sym in [
        "pub struct StorageBlob",
        "pub struct StorageAttachment",
        "pub async fn attach_author_avatar(",
        "pub async fn find_author_avatar(",
        "pub async fn purge_author_avatar(",
        "pub async fn attach_author_photos(",
        "pub async fn list_author_photos(",
        "pub async fn purge_author_photos(",
        "r2r_storage_blobs",
        "r2r_storage_attachments",
    ] {
        assert!(sqlite_rs.contains(sym), "sqlite missing {sym}");
    }

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Mysql;
    let mysql_rs = emit_db_rs(&ir);
    assert!(!mysql_rs.contains("unsafe"));
    assert!(mysql_rs.contains("mysql_attach_blob("));
    assert!(mysql_rs.contains("pub async fn find_author_avatar("));
    assert!(mysql_rs.contains("pub async fn list_author_photos("));
    assert!(mysql_rs.contains("pub async fn purge_author_photos("));

    let pg_ddl = emit_attachments_ddl(SqlAdapter::Postgres);
    assert!(pg_ddl.contains("id BIGSERIAL PRIMARY KEY"));
    assert!(pg_ddl.contains("created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()"));
    assert!(pg_ddl.contains("CREATE INDEX IF NOT EXISTS idx_r2r_storage_attachments_record"));
    assert!(pg_ddl.contains("CONSTRAINT fk_r2r_storage_attachments_blob_id"));

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Postgres;
    let pg_rs = emit_db_rs(&ir);
    assert!(!pg_rs.contains("unsafe"));
    assert!(pg_rs.contains("pg_attach_blob("));
    assert!(pg_rs.contains("ON CONFLICT (storage_key) DO UPDATE SET"));
    assert!(pg_rs.contains("RETURNING id, storage_key, filename"));
    assert!(pg_rs.contains("pub async fn find_author_avatar("));
    assert!(pg_rs.contains("pub async fn list_author_photos("));
    assert!(pg_rs.contains("pub async fn purge_author_photos("));
}

#[test]
fn refuses_invalid_model_attachments() {
    let cases: &[(&str, &str)] = &[
        (
            r##"sql "bad1" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :Avatar end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad2" do
  table :users do column :id, :i64, primary_key: true end
  model :User do
    has_one_attached :avatar
    has_many_attached :avatar
  end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad3" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :avatar, max_bytes: 0 end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad4" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :avatar, content_types: [""] end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad5" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :avatar, content_types: [] end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad6" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :avatar, unknown_opt: 1 end
end"##,
            "E-MODEL-ATTACH",
        ),
        (
            r##"sql "bad7" do
  table :users do column :id, :i64, primary_key: true end
  model :User do has_one_attached :type end
end"##,
            "E-MODEL-ATTACH",
        ),
    ];
    for (idx, (src, expected)) in cases.iter().enumerate() {
        let err = r2r_sql::compile(&format!("bad_att_{idx}.rbst"), src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some(*expected), "case {idx}: {:?}", err.diagnostics);
    }
}

#[test]
fn emit_db_rs_with_otel_instruments_model_queries_for_sqlite_and_mysql() {
    let mut ir =
        r2r_sql::compile("chirper_models_otel.rbst", CHIRPER_MODELS_DSL).expect("models compile");
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "count_chirps".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Count {
                filters: vec![WhereFilter {
                    column: "author_id".to_string(),
                    op: FilterOp::Eq,
                    param_name: "author_id".to_string(),
                    ty: ScalarType::I64,
                    table_alias: None,
                    negated: false,
                }],
                joins: vec![],
                distinct: false,
            },
            line: 10,
        },
        ModelQuerySpec {
            fn_name: "find_chirp_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::Find { eager_load: Some("author".to_string()) },
            line: 11,
        },
        ModelQuerySpec {
            fn_name: "list_chirps_with_author".to_string(),
            model: "Chirp".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: vec![OrderClause { column: "id".to_string(), desc: true }],
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: true,
                reverse_rows: false,
                eager_load: Some("author".to_string()),
            },
            line: 12,
        },
        ModelQuerySpec {
            fn_name: "upsert_all_authors".to_string(),
            model: "Author".to_string(),
            kind: ModelQueryKind::UpsertAll {
                columns: vec![
                    "id".to_string(),
                    "username".to_string(),
                    "role".to_string(),
                    "created_at".to_string(),
                    "updated_at".to_string(),
                ],
                conflict_cols: vec!["id".to_string()],
                update_cols: vec!["username".to_string(), "updated_at".to_string()],
            },
            line: 13,
        },
    ];

    for (adapter, system) in [
        (SqlAdapter::Sqlite, "sqlite"),
        (SqlAdapter::Mysql, "mysql"),
        (SqlAdapter::Postgres, "postgresql"),
    ] {
        ir.database.as_mut().unwrap().adapter = adapter;
        let plain = emit_db_rs(&ir);
        assert!(!plain.contains("crate::otel::"), "{system} plain emit must not call crate::otel");

        let instrumented = r2r_sql::emit_db_rs_with_otel(&ir, true);
        assert!(!instrumented.contains("unsafe"), "{system} emit must not contain unsafe");
        assert!(instrumented.contains("crate::otel::record_child_span("));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "count_chirps", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "find_chirp_with_author", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "with_find_chirp_with_author_ref", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "list_chirps_with_author", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "for_each_list_chirps_with_author_ref", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "upsert_all_authors", __otel_res)"#)));
    }
}
