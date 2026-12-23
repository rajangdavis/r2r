use r2r_core::{CompilePolicy, Domain, Effect, InvariantSuite, Profiler};
use r2r_sql::{
    cargo_sql_deps, emit_ddl, extract_sql_placeholders, parse_schema_file,
    rewrite_placeholders_to_pg_dollar, rewrite_placeholders_to_qmark, SchemaColType, SqlAdapter,
    SqlDomain,
};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const NOTES_SQL_DSL: &str = r##"sql "notes", version: "0.1.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :off

  database :sqlite, path: "notes.sqlite3", env: "DATABASE_PATH", pool: 8
  migrations "db/migrate"

  record :Note do
    field :id, :i64
    field :body, :string
    field :created_at, :string
    field :tag, :string, optional: true
  end

  query :recent_notes, args: { limit: :i64 }, returns: list(:Note), sql: <<~SQL
    SELECT id, body, created_at, tag FROM notes ORDER BY id DESC LIMIT :limit
  SQL

  query :find_note, args: { id: :i64 }, returns: :Note?, sql: "SELECT id, body, created_at, tag FROM notes WHERE id = :id"

  query :add_note, args: { body: :string }, returns: :i64, sql: <<~SQL
    INSERT INTO notes (body, created_at) VALUES (:body, datetime('now')) RETURNING id
  SQL

  execute :delete_note, args: { id: :i64 }, sql: "DELETE FROM notes WHERE id = :id"
end
"##;

const CHIRPER_SCHEMA: &str = r##"schema version: 1 do
  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :active, :bool, null: false, default: true
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :timestamp, null: false
    index [:username], name: "idx_authors_username", unique: true
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :text, :text, null: false
    column :author_id, :i64, null: false
    column :score, :f64, default: 0.0
    column :created_at, :string, limit: 32, null: false
    column :updated_at, :string, limit: 32, null: false
    index [:author_id], name: "index_chirps_on_author_id"
    foreign_key :author_id, references: :authors
  end
end
"##;

#[test]
fn compiles_real_notes_sqlite_wal_and_heredocs() {
    let domain = SqlDomain;
    assert_eq!(domain.root_keyword(), "sql");
    assert_eq!(domain.domain(), "web");
    assert_eq!(domain.name(), "r2r-sql");

    let mut profiler = Profiler::new("notes.rbst", NOTES_SQL_DSL.len());
    let (table, files) = domain
        .compile_emit("notes.rbst", NOTES_SQL_DSL, &mut profiler)
        .expect("notes sql dsl must compile");

    assert_eq!(table.compiler, "r2r-sql");
    assert_eq!(table.domain, "web");
    assert_eq!(table.unit_name, "notes");
    assert!(table.pure_dsl);
    assert!(table.fips_strict);
    assert!(!table.schema_fp.is_empty());

    let recent = table.entrypoints.iter().find(|e| e.name == "recent_notes").unwrap();
    assert_eq!(recent.effects, vec![Effect::DbRead]);
    assert_eq!(recent.return_type, "Vec<Note>");
    assert!(recent.uses_async);

    let find = table.entrypoints.iter().find(|e| e.name == "find_note").unwrap();
    assert_eq!(find.effects, vec![Effect::DbRead]);
    assert_eq!(find.return_type, "Option<Note>");

    let add = table.entrypoints.iter().find(|e| e.name == "add_note").unwrap();
    assert_eq!(add.effects, vec![Effect::DbWrite]);
    assert_eq!(add.return_type, "i64");

    let del = table.entrypoints.iter().find(|e| e.name == "delete_note").unwrap();
    assert_eq!(del.effects, vec![Effect::DbWrite]);
    assert_eq!(del.kind, "execute");

    let cargo = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo.contains("rusqlite"));
    assert!(cargo.contains("bundled"));
    assert!(cargo.contains("tokio"));
    assert!(files.contains_key("src/lib.rs"));

    let db_rs = files.get("src/db.rs").expect("src/db.rs emitted");
    assert!(db_rs.contains("pub struct Note"));
    assert!(db_rs.contains("pub tag: Option<String>"));
    assert!(db_rs.contains("pub const SQL_RECENT_NOTES"));
    assert!(db_rs.contains("pub const SQL_RECENT_NOTES_SQLITE"));
    assert!(db_rs.contains("pub trait ByteSink"));
    assert!(db_rs.contains("pub struct NoteRef<'a>"));
    assert!(db_rs.contains("pub async fn for_each_recent_notes_ref"));
    assert!(db_rs.contains("pub async fn with_find_note_ref"));
    assert!(db_rs.contains("let bound = (params.limit,);"));
    assert!(db_rs.contains("let bound = (params.body.as_str(),);"));
    assert!(db_rs.contains("pub const QUERY_SPECS"));
    assert!(db_rs.contains("pub const DB_DEFAULT_POOL: u32 = 8;"));
    assert!(db_rs.contains("PRAGMA journal_mode = WAL;"));
    assert!(db_rs.contains("PRAGMA query_only = ON;"));
    assert!(db_rs.contains("prepare_cached("));
    assert!(db_rs.contains("pub fn open_db_at("));
    assert!(db_rs.contains("pub async fn open_db()"));
    assert!(db_rs.contains("pub async fn run_migrations("));
    assert!(db_rs.contains("pub async fn prepare_all_queries("));
    assert!(db_rs.contains("pub async fn schema_check()"));
    assert!(db_rs.contains("pub async fn recent_notes(handle: &DbHandle, params: &RecentNotesParams) -> Result<Vec<Note>, String>"));
    assert!(db_rs.contains("pub async fn find_note(handle: &DbHandle, params: &FindNoteParams) -> Result<Option<Note>, String>"));
    assert!(db_rs.contains("pub async fn add_note(handle: &DbHandle, params: &AddNoteParams) -> Result<i64, String>"));
    assert!(db_rs.contains("pub async fn delete_note(handle: &DbHandle, params: &DeleteNoteParams) -> Result<u64, String>"));
    assert!(!db_rs.contains("unsafe "));

    let suite = InvariantSuite::default_universal();
    suite
        .run(&table, &files, &CompilePolicy::default())
        .expect("universal invariants must pass");
}

#[test]
fn compiles_mysql_adapter_url_pool_and_binds() {
    let mysql_src = r##"sql "billing", version: "0.2.0" do
  database :mysql, url: "mysql://root:pass@127.0.0.1:3306/billing", env: "DATABASE_URL", pool: 48

  record :Invoice do
    field :id, :i64
    field :title, :string
    field :paid, :bool
  end

  query :search_invoices, args: { term: :string }, returns: list(:Invoice), sql: <<~SQL
    SELECT id, title, paid FROM invoices WHERE title LIKE :term OR notes LIKE :term
  SQL
  query :ping, returns: :i64, sql: "SELECT 1"
end
"##;
    let ir = r2r_sql::compile("billing.rbst", mysql_src).expect("mysql compiles");
    let db = ir.database.as_ref().unwrap();
    assert_eq!(db.adapter, SqlAdapter::Mysql);
    assert_eq!(db.url.as_deref(), Some("mysql://root:pass@127.0.0.1:3306/billing"));
    assert_eq!(db.pool, Some(48));

    let deps = cargo_sql_deps(&ir);
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0].0, "sqlx");
    assert!(deps[0].1.contains("tls-rustls-ring-webpki"));

    let db_rs = r2r_sql::emit_db_rs(&ir);
    assert!(db_rs.contains("DB_ADAPTER: &str = \"mysql\""));
    assert!(db_rs.contains("DB_DEFAULT_URL: &str = \"mysql://root:pass@127.0.0.1:3306/billing\""));
    assert!(db_rs.contains("DB_DEFAULT_POOL: u32 = 48;"));
    assert!(db_rs.contains("SQL_SEARCH_INVOICES_MYSQL"));
    assert!(db_rs.contains("MySqlPoolOptions::new()"));
    assert!(db_rs.contains(".bind(params.term.as_str()).bind(params.term.as_str())"));
    assert!(db_rs.contains("pub async fn for_each_search_invoices_ref"));
    assert!(db_rs.contains("db_col_ordinal("));
    assert!(db_rs.contains("db_get_borrowed_str("));
    assert!(db_rs.contains("db_decode_mysql_datetime"));
    assert!(db_rs.contains("pub async fn prepare_all_queries("));
    assert!(db_rs.contains("pub async fn schema_check()"));
    assert!(!db_rs.contains("unsafe "));
}

#[test]
fn refuses_invalid_database_adapter_url_path_and_pool() {
    let cases = [
        r##"sql "bad" do database :oracle, env: "DATABASE_URL" end"##,
        r##"sql "bad" do database :sqlite, url: "sqlite://a.db" end"##,
        r##"sql "bad" do database :mysql, path: "a.db" end"##,
        r##"sql "bad" do database :postgres, path: "a.db" end"##,
        r##"sql "bad" do database :postgres, env: "DATABASE_URL", pool: 257 end"##,
        r##"sql "bad" do database :sqlite, path: "a.db", pool: 0 end"##,
        r##"sql "bad" do database :mysql, env: "DATABASE_URL", pool: 257 end"##,
    ];
    for src in cases {
        let err = r2r_sql::compile("bad.rbst", src).expect_err("must reject invalid database spec");
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-ADAPTER"), "src={src}");
    }
}

#[test]
fn parses_schema_file_and_emits_sqlite_and_mysql_ddl() {
    let schema = parse_schema_file("db/schema.rbst", CHIRPER_SCHEMA).expect("valid schema.rbst");
    assert_eq!(schema.version, Some(1));
    assert_eq!(schema.tables.len(), 2);
    assert_eq!(schema.tables[0].name, "authors");
    assert_eq!(schema.tables[0].columns[1].limit, Some(255));
    assert_eq!(schema.tables[0].columns[2].col_type, SchemaColType::Bool);
    assert_eq!(schema.tables[0].columns[4].col_type, SchemaColType::Timestamp);
    assert_eq!(schema.tables[1].foreign_keys[0].references_table, "authors");

    let sqlite_ddl = emit_ddl(&schema, SqlAdapter::Sqlite);
    assert!(sqlite_ddl.contains("CREATE TABLE IF NOT EXISTS authors ("));
    assert!(sqlite_ddl.contains("id INTEGER PRIMARY KEY"));
    assert!(sqlite_ddl.contains("username TEXT NOT NULL"));
    assert!(sqlite_ddl.contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_authors_username ON authors (username);"));
    assert!(sqlite_ddl.contains("FOREIGN KEY (author_id) REFERENCES authors(id)"));
    assert!(sqlite_ddl.contains("CREATE INDEX IF NOT EXISTS index_chirps_on_author_id ON chirps (author_id);"));

    let mysql_ddl = emit_ddl(&schema, SqlAdapter::Mysql);
    assert!(mysql_ddl.contains("CREATE TABLE IF NOT EXISTS authors ("));
    assert!(mysql_ddl.contains("id BIGINT PRIMARY KEY AUTO_INCREMENT"));
    assert!(mysql_ddl.contains("username VARCHAR(255) NOT NULL"));
    assert!(mysql_ddl.contains("active TINYINT(1) NOT NULL DEFAULT 1"));
    assert!(mysql_ddl.contains("updated_at DATETIME(6) NOT NULL"));
    assert!(mysql_ddl.contains("UNIQUE KEY idx_authors_username (username)"));
    assert!(mysql_ddl.contains("INDEX index_chirps_on_author_id (author_id)"));
    assert!(mysql_ddl.contains("CONSTRAINT fk_chirps_author_id FOREIGN KEY (author_id) REFERENCES authors(id)"));
    assert!(mysql_ddl.contains(") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;"));

    let pg_ddl = emit_ddl(&schema, SqlAdapter::Postgres);
    assert!(pg_ddl.contains("CREATE TABLE IF NOT EXISTS authors ("));
    assert!(pg_ddl.contains("id BIGINT PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY"));
    assert!(pg_ddl.contains("username VARCHAR(255) NOT NULL"));
    assert!(pg_ddl.contains("active BOOLEAN NOT NULL DEFAULT TRUE"));
    assert!(pg_ddl.contains("updated_at TIMESTAMPTZ NOT NULL"));
    assert!(pg_ddl.contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_authors_username ON authors (username);"));
    assert!(pg_ddl.contains("CREATE INDEX IF NOT EXISTS index_chirps_on_author_id ON chirps (author_id);"));
    assert!(pg_ddl.contains("CONSTRAINT fk_chirps_author_id FOREIGN KEY (author_id) REFERENCES authors(id)"));
    assert!(!pg_ddl.contains("AUTO_INCREMENT"));
}

#[test]
fn refuses_invalid_schemas_and_sql_injection_identifiers() {
    let bad_cases = [
        r##"schema version: 1 do
          table :users do column :id, :i64, primary_key: true end
          table :users do column :id, :i64, primary_key: true end
        end"##,
        r##"schema version: 1 do
          table :users do
            column :id, :i64, primary_key: true
            column :id, :i64
          end
        end"##,
        r##"schema version: 1 do
          table :users do column :meta, :xml end
        end"##,
        r##"schema version: 1 do
          table :chirps do
            column :id, :i64, primary_key: true
            column :author_id, :i64, null: false
            foreign_key :author_id, references: :ghosts
          end
        end"##,
        r##"schema version: 1 do
          table :authors do column :id, :i64, primary_key: true end
          table :chirps do
            column :id, :i64, primary_key: true
            column :author_id, :i64, null: false
            foreign_key :author_id, references: :authors, column: :missing
          end
        end"##,
        r##"schema version: 1 do
          table "users; DROP TABLE authors" do column :id, :i64, primary_key: true end
        end"##,
        r##"schema version: 1 do
          table :users do
            column :id, :i64, primary_key: true
            index [:id], name: "idx; DROP TABLE users"
          end
        end"##,
        r##"schema version: 1 do
          table :users do column :id, :i64, primary_key: true, null: true end
        end"##,
        r##"schema version: 1 do
          table :users do
            column :id, :i64, primary_key: true
            index [:ghost_col]
          end
        end"##,
    ];
    for (idx, src) in bad_cases.iter().enumerate() {
        let err = parse_schema_file("bad_schema.rbst", src)
            .expect_err(&format!("case {idx} must be rejected"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-SCHEMA"), "case {idx}");
    }
}

#[test]
fn hydrates_schema_and_migrations_from_disk_safely() {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("r2r_sql_hydrate_{}_{seq}", std::process::id()));
    let db_dir = root.join("db");
    let mig_dir = db_dir.join("migrate");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(db_dir.join("schema.rbst"), CHIRPER_SCHEMA).unwrap();
    fs::write(mig_dir.join("002_seed.sql"), "INSERT INTO authors (username, created_at, updated_at) VALUES ('ada', '2026-01-01', '2026-01-01');").unwrap();
    fs::write(mig_dir.join("001_extra.sql"), "CREATE TABLE IF NOT EXISTS tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL);").unwrap();

    let app_path = root.join("app.rbst");
    let app_src = r##"sql "chirper", version: "0.1.0" do
  database :sqlite, path: "chirper.sqlite3"
  schema "db/schema.rbst"
  migrations "db/migrate"
  query :author_count, returns: :i64, sql: "SELECT COUNT(*) FROM authors"
end
"##;
    fs::write(&app_path, app_src).unwrap();

    let ir = r2r_sql::compile(app_path.to_str().unwrap(), app_src).expect("hydrates disk schema + migrations");
    assert_eq!(ir.schema.as_ref().unwrap().tables.len(), 2);
    assert_eq!(ir.migration_files.len(), 2);
    assert_eq!(ir.migration_files[0].name, "001_extra.sql");
    assert_eq!(ir.migration_files[1].name, "002_seed.sql");

    let db_rs = r2r_sql::emit_db_rs(&ir);
    assert!(db_rs.contains("CREATE TABLE IF NOT EXISTS authors"));
    assert!(db_rs.contains("001_extra.sql"));
    assert!(db_rs.contains("002_seed.sql"));

    let bad_traversal = r##"sql "bad" do schema "../outside.rbst" end"##;
    let err = r2r_sql::compile(app_path.to_str().unwrap(), bad_traversal).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-SCHEMA"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rewrites_and_extracts_placeholders_with_repeats_quotes_comments_and_casts() {
    let sql = "SELECT 'a:b', 'it''s :fake', \"col:name\", id::text -- :comment\n/* :block */ FROM notes WHERE id = :id AND tag = :tag OR id = :id";
    assert_eq!(extract_sql_placeholders(sql), vec!["id".to_string(), "tag".to_string()]);

    let (rewritten, order) = rewrite_placeholders_to_qmark(sql);
    assert_eq!(order, vec!["id".to_string(), "tag".to_string(), "id".to_string()]);
    assert!(rewritten.contains("'a:b'"));
    assert!(rewritten.contains("'it''s :fake'"));
    assert!(rewritten.contains("\"col:name\""));
    assert!(rewritten.contains("id::text"));
    assert!(rewritten.contains("-- :comment"));
    assert!(rewritten.contains("/* :block */"));
    assert!(rewritten.ends_with("WHERE id = ? AND tag = ? OR id = ?"));
}

#[test]
fn refuses_missing_and_unused_placeholders() {
    let missing_arg = r##"sql "bad_ph" do
  query :by_id, args: {}, returns: :i64, sql: "SELECT id FROM notes WHERE id = :id"
end
"##;
    let err = r2r_sql::compile("bad_ph.rbst", missing_arg).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-PLACEHOLDER"));
    assert!(err.diagnostics[0].message.contains(":id"));

    let unused_arg = r##"sql "bad_unused" do
  execute :wipe, args: { extra: :i64 }, sql: "DELETE FROM notes"
end
"##;
    let err2 = r2r_sql::compile("bad_unused.rbst", unused_arg).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-SQL-PLACEHOLDER"));
    assert!(err2.diagnostics[0].message.contains("extra"));
}

#[test]
fn refuses_unknown_record_return() {
    let bad = r##"sql "bad_ret" do
  query :ghost, returns: list(:MissingRecord), sql: "SELECT 1"
end
"##;
    let err = r2r_sql::compile("bad_ret.rbst", bad).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-RETURN"));
}

#[test]
fn enforces_declared_effects_via_effect_policy_pass() {
    let bad_eff = r##"sql "eff" do
  execute :del, args: { id: :i64 }, effects: %i[pure], sql: "DELETE FROM notes WHERE id = :id"
end
"##;
    let domain = SqlDomain;
    let mut profiler = Profiler::new("eff.rbst", bad_eff.len());
    let (table, files) = domain.compile_emit("eff.rbst", bad_eff, &mut profiler).unwrap();
    let err = InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EFFECT-UNDECLARED"));
}

#[test]
fn supports_lang2_enum_newtype_budget_and_inline_table_without_database() {
    let src = r##"sql "lang2", version: "0.3.0" do
  enum :NoteState do
    variant :Draft
    variant :Published, :i64
  end
  newtype :NoteSlug, :string, non_empty: true, max_length: 64
  budget max_binary_kb: 4096, max_rss_mb: 64, max_p99_ms: 25
  table :notes do
    column :id, :i64, primary_key: true
    column :title, :string, null: false
  end
  record :Note do
    field :id, :i64
  end
  query :one_note, args: { id: :i64 }, returns: :Note, sql: "SELECT id FROM notes WHERE id = :id"
end
"##;
    let domain = SqlDomain;
    let mut profiler = Profiler::new("lang2.rbst", src.len());
    let (table, files) = domain.compile_emit("lang2.rbst", src, &mut profiler).unwrap();
    assert!(table.types.iter().any(|t| t.name == "NoteState" && t.kind == "enum"));
    assert!(table.types.iter().any(|t| t.name == "NoteSlug" && t.kind == "newtype"));
    assert!(table.resource_budget.is_some());
    let lib_rs = files.get("src/lib.rs").unwrap();
    assert!(lib_rs.contains("pub enum NoteState"));
    assert!(lib_rs.contains("pub struct NoteSlug"));
    let db_rs = files.get("src/db.rs").unwrap();
    assert!(db_rs.contains("pub fn open_db()"));
    assert!(db_rs.contains("CREATE TABLE IF NOT EXISTS notes"));
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("lang2 sql unit passes universal invariants");
}

#[test]
fn emit_db_rs_with_otel_instruments_sqlite_and_mysql_queries_and_executes() {
    for (adapter_dsl, system) in [
        (r#"database :sqlite, path: "app.sqlite3""#, "sqlite"),
        (r#"database :mysql, url: "mysql://root@127.0.0.1:3306/app""#, "mysql"),
        (r#"database :postgres, url: "postgres://root@127.0.0.1:5432/app""#, "postgresql"),
    ] {
        let src = format!(
            r##"sql "otel_db_{system}", version: "0.1.0", effects: [:db_read, :db_write] do
  {adapter_dsl}
  table :users do
    column :id, :i64, primary_key: true
    column :email, :string, null: false
  end
  record :User do
    field :id, :i64
    field :email, :string
  end
  query :find_user, args: {{ id: :i64 }}, returns: :User?, sql: "SELECT id, email FROM users WHERE id = :id"
  query :list_users, returns: list(:User), sql: "SELECT id, email FROM users"
  execute :touch_user, args: {{ id: :i64 }}, sql: "UPDATE users SET email = email WHERE id = :id"
end
"##
        );
        let ir = r2r_sql::compile(&format!("otel_{system}.rbst"), &src).unwrap();

        let plain = r2r_sql::emit_db_rs(&ir);
        assert!(!plain.contains("crate::otel::"), "{system} default emit must not reference crate::otel");

        let instrumented = r2r_sql::emit_db_rs_with_otel(&ir, true);
        assert!(!instrumented.contains("unsafe"), "{system} instrumented emit must not contain unsafe");
        assert!(instrumented.contains("crate::otel::unix_time_nanos()"));
        assert!(instrumented.contains("crate::otel::record_child_span("));
        assert!(instrumented.contains(r#"("db.system", system)"#));
        assert!(instrumented.contains(r#"("db.operation.name", op)"#));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "find_user", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "with_find_user_ref", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "list_users", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "for_each_list_users_ref", __otel_res)"#)));
        assert!(instrumented.contains(&format!(r#"__otel_db_finish(__otel_t0, "{system}", "touch_user", __otel_res)"#)));
    }
}

#[test]
fn foreign_key_on_delete_emits_ddl_and_rejects_invalid_action() {
    let src = r#"
schema version: 1 do
  table :rooms do
    column :id, :i64, primary_key: true
  end
  table :users do
    column :id, :i64, primary_key: true
  end
  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :user_id, :i64
    column :reviewer_id, :i64
    column :audit_id, :i64
    foreign_key :room_id, references: :rooms, on_delete: :cascade
    foreign_key :user_id, references: :users, on_delete: :set_null
    foreign_key :reviewer_id, references: :users, on_delete: :restrict
    foreign_key :audit_id, references: :users, on_delete: :no_action
  end
end
"#;
    let schema = r2r_sql::parse_schema_file("db/schema.rbst", src).expect("valid on_delete schema");
    let sqlite = r2r_sql::emit_ddl(&schema, r2r_sql::SqlAdapter::Sqlite);
    assert!(sqlite.contains("FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE"), "{sqlite}");
    assert!(sqlite.contains("FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL"), "{sqlite}");
    assert!(sqlite.contains("FOREIGN KEY (reviewer_id) REFERENCES users(id) ON DELETE RESTRICT"), "{sqlite}");
    assert!(sqlite.contains("FOREIGN KEY (audit_id) REFERENCES users(id) ON DELETE NO ACTION"), "{sqlite}");
    let mysql = r2r_sql::emit_ddl(&schema, r2r_sql::SqlAdapter::Mysql);
    assert!(mysql.contains("CONSTRAINT fk_messages_room_id FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE"), "{mysql}");
    assert!(mysql.contains("CONSTRAINT fk_messages_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL"), "{mysql}");

    let bad = r#"
schema version: 1 do
  table :rooms do
    column :id, :i64, primary_key: true
  end
  table :messages do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    foreign_key :room_id, references: :rooms, on_delete: :bogus
  end
end
"#;
    let err = r2r_sql::parse_schema_file("db/schema.rbst", bad).expect_err("bogus on_delete must fail");
    assert!(err.to_string().contains("E-SCHEMA-FK"), "unexpected error: {err}");
}

#[test]
fn compiles_postgres_adapter_url_pool_and_pg_placeholders() {
    let pg_src = r##"sql "ledger", version: "0.2.0" do
  database :postgres, url: "postgres://user:pass@127.0.0.1:5432/ledger", env: "DATABASE_URL", pool: 64

  record :Entry do
    field :id, :i64
    field :title, :string
    field :paid, :bool
  end

  query :search_entries, args: { term: :string }, returns: list(:Entry), sql: <<~SQL
    SELECT id, title, paid FROM entries WHERE title LIKE :term OR notes LIKE :term
  SQL
  query :ping, returns: :i64, sql: "SELECT 1"
end
"##;
    let ir = r2r_sql::compile("ledger.rbst", pg_src).expect("postgres compiles");
    let db = ir.database.as_ref().unwrap();
    assert_eq!(db.adapter, SqlAdapter::Postgres);
    assert_eq!(db.adapter.as_str(), "postgres");
    assert_eq!(db.url.as_deref(), Some("postgres://user:pass@127.0.0.1:5432/ledger"));
    assert_eq!(db.pool, Some(64));
    assert_eq!(SqlAdapter::from_dsl("postgres"), Some(SqlAdapter::Postgres));

    let deps = cargo_sql_deps(&ir);
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0].0, "sqlx");
    assert!(deps[0].1.contains("\"postgres\""));
    assert!(deps[0].1.contains("tls-rustls-ring-webpki"));

    let db_rs = r2r_sql::emit_db_rs(&ir);
    assert!(db_rs.contains("DB_ADAPTER: &str = \"postgres\""));
    assert!(db_rs.contains("DB_DEFAULT_URL: &str = \"postgres://user:pass@127.0.0.1:5432/ledger\""));
    assert!(db_rs.contains("DB_DEFAULT_POOL: u32 = 64;"));
    assert!(db_rs.contains("SQL_SEARCH_ENTRIES_PG"));
    assert!(db_rs.contains("SQL_PING_PG"));
    assert!(db_rs.contains("PgPoolOptions::new()"));
    assert!(db_rs.contains("    let q = ::sqlx::query(SQL_SEARCH_ENTRIES_PG).bind(params.term.as_str());"));
    assert!(db_rs.contains("WHERE title LIKE $1 OR notes LIKE $1"));
    assert!(db_rs.contains("pub async fn for_each_search_entries_ref"));
    assert!(db_rs.contains("pg_col_ordinal("));
    assert!(db_rs.contains("pg_get_borrowed_str("));
    assert!(db_rs.contains("pub async fn prepare_all_queries("));
    assert!(db_rs.contains("pub async fn schema_check()"));
    assert!(db_rs.contains("r2r_schema_migrations"));
    assert!(!db_rs.contains("unsafe "));
}

#[test]
fn rewrites_postgres_placeholders_with_dedup_casts_quotes_and_comments() {
    let sql = "SELECT 'a:b', 'it''s :fake', \"col:name\", id::text -- :comment\n/* :block */ FROM notes WHERE id = :id AND tag = :tag OR id = :id";
    let (rewritten, order) = rewrite_placeholders_to_pg_dollar(sql);
    assert_eq!(order, vec!["id".to_string(), "tag".to_string()]);
    assert!(rewritten.contains("'a:b'"));
    assert!(rewritten.contains("'it''s :fake'"));
    assert!(rewritten.contains("\"col:name\""));
    assert!(rewritten.contains("id::text"));
    assert!(rewritten.contains("-- :comment"));
    assert!(rewritten.contains("/* :block */"));
    assert!(rewritten.ends_with("WHERE id = $1 AND tag = $2 OR id = $1"));

    let single = rewrite_placeholders_to_pg_dollar("SELECT :a, :b, :a, :c");
    assert_eq!(single.0, "SELECT $1, $2, $1, $3");
    assert_eq!(single.1, vec!["a".to_string(), "b".to_string(), "c".to_string()]);

    let dq = rewrite_placeholders_to_pg_dollar("SELECT $$literal :fake$$, $tag$body :also_fake$tag$ FROM notes WHERE id = :id AND code = :code");
    assert_eq!(dq.0, "SELECT $$literal :fake$$, $tag$body :also_fake$tag$ FROM notes WHERE id = $1 AND code = $2");
    assert_eq!(dq.1, vec!["id".to_string(), "code".to_string()]);
    assert_eq!(extract_sql_placeholders("SELECT $$:fake$$, $fn$:ignored$fn$ WHERE id = :id"), vec!["id".to_string()]);
}

#[test]
fn mysql_emits_pool_tuning_and_hoisted_row_and_model_idx_decoders() {
    let mysql_src = r##"sql "billing", version: "0.2.0" do
  database :mysql, url: "mysql://root:pass@127.0.0.1:3306/billing", env: "DATABASE_URL", pool: 16

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 64, null: false
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
    column :author_id, :i64, null: false
    foreign_key :author_id, references: :authors
  end

  model :Author, table: :authors do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
  end

  model :Chirp, table: :chirps do
    belongs_to :author, model: :Author, foreign_key: :author_id
  end

  record :Invoice do
    field :id, :i64
    field :title, :string
  end

  query :list_invoices, returns: list(:Invoice), sql: "SELECT id, title FROM invoices"
end
"##;
    let mut ir = r2r_sql::compile("billing.rbst", mysql_src).expect("mysql compiles");
    ir.model_queries.push(r2r_sql::ModelQuerySpec {
        fn_name: "list_chirps_with_author".to_string(),
        model: "Chirp".to_string(),
        kind: r2r_sql::ModelQueryKind::List {
            filters: vec![],
            joins: vec![],
            distinct: false,
            order: vec![],
            has_limit: false,
            has_offset: false,
            reverse_rows: false,
            eager_load: Some("author".to_string()),
        },
        line: 1,
    });
    let db_rs = r2r_sql::emit_db_rs(&ir);
    assert!(db_rs.contains(".test_before_acquire(false)"));
    assert!(db_rs.contains(".idle_timeout(Some(std::time::Duration::from_secs(300)))"));
    assert!(db_rs.contains(".max_lifetime(Some(std::time::Duration::from_secs(1800)))"));
    assert!(db_rs.contains("struct RowIdxInvoice"));
    assert!(db_rs.contains("fn from_cols("));
    assert!(db_rs.contains("RowIdxInvoice::from_cols(::sqlx::Row::columns(&rows[0]))"));
    assert!(db_rs.contains("fn decode_row_invoice_idx("));
    assert!(db_rs.contains("decode_row_invoice_idx(r, &__idx)"));
    assert!(db_rs.contains("struct ModelIdxChirp"));
    assert!(db_rs.contains("struct ModelIdxChirpWithAuthor"));
    assert!(db_rs.contains("fn decode_model_chirp_idx("));
    assert!(db_rs.contains("fn decode_model_chirp_with_author_idx("));
    assert!(db_rs.contains("ModelIdxChirpWithAuthor::from_cols(::sqlx::Row::columns(&rows[0]))"));
    assert!(db_rs.contains("decode_model_chirp_with_author_idx(r, &__idx)"));
}
