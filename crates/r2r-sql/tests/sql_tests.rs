use r2r_core::{CompilePolicy, Domain, Effect, InvariantSuite, Profiler};
use r2r_sql::{extract_sql_placeholders, SqlAdapter, SqlDomain};

const NOTES_SQL_DSL: &str = r##"sql "notes", version: "0.1.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :off

  database :sqlite, path: "notes.sqlite3", env: "DATABASE_PATH"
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

#[test]
fn compiles_real_notes_schema_and_heredocs() {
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

    let find = table.entrypoints.iter().find(|e| e.name == "find_note").unwrap();
    assert_eq!(find.effects, vec![Effect::DbRead]);
    assert_eq!(find.return_type, "Option<Note>");

    let add = table.entrypoints.iter().find(|e| e.name == "add_note").unwrap();
    assert_eq!(add.effects, vec![Effect::DbWrite]);
    assert_eq!(add.return_type, "i64");

    let del = table.entrypoints.iter().find(|e| e.name == "delete_note").unwrap();
    assert_eq!(del.effects, vec![Effect::DbWrite]);
    assert_eq!(del.kind, "execute");

    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/lib.rs"));
    let db_rs = files.get("src/db.rs").expect("src/db.rs emitted");
    assert!(db_rs.contains("pub struct Note"));
    assert!(db_rs.contains("pub tag: Option<String>"));
    assert!(db_rs.contains("pub const SQL_RECENT_NOTES"));
    assert!(db_rs.contains("pub const QUERY_SPECS"));
    assert!(db_rs.contains("pub fn open_db()"));
    assert!(db_rs.contains("pub fn run_migrations("));
    assert!(db_rs.contains("pub fn prepare_all_queries("));

    let suite = InvariantSuite::default_universal();
    suite
        .run(&table, &files, &CompilePolicy::default())
        .expect("universal invariants must pass");
}

#[test]
fn compiles_mysql_adapter_and_rejects_unsupported_adapter() {
    let mysql_src = r##"sql "billing", version: "0.2.0" do
  database :mysql, env: "DATABASE_URL"
  query :ping, returns: :i64, sql: "SELECT 1"
end
"##;
    let ir = r2r_sql::compile("billing.rbst", mysql_src).expect("mysql compiles");
    assert_eq!(ir.database.as_ref().unwrap().adapter, SqlAdapter::Mysql);
    let db_rs = r2r_sql::emit_db_rs(&ir);
    assert!(db_rs.contains("DB_ADAPTER: &str = \"mysql\""));

    let bad_src = r##"sql "bad" do
  database :oracle, env: "DATABASE_URL"
end
"##;
    let err = r2r_sql::compile("bad.rbst", bad_src).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-SQL-ADAPTER"));
}

#[test]
fn extracts_placeholders_ignoring_quotes_and_casts() {
    let sql = "SELECT 'a:b', 'it''s :fake', id::text, body::varchar FROM notes WHERE id = :id AND tag = :tag OR id = :id";
    assert_eq!(extract_sql_placeholders(sql), vec!["id".to_string(), "tag".to_string()]);

    let valid = r##"sql "casts" do
  query :tagged, args: { id: :i64 }, returns: :string, sql: "SELECT 'a:b' || id::text FROM notes WHERE id = :id"
end
"##;
    r2r_sql::compile("casts.rbst", valid).expect("quoted colon and ::text cast must be ignored");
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
fn supports_lang2_enum_newtype_and_budget() {
    let src = r##"sql "lang2", version: "0.3.0" do
  enum :NoteState do
    variant :Draft
    variant :Published, :i64
  end
  newtype :NoteSlug, :string, non_empty: true, max_length: 64
  budget max_binary_kb: 4096, max_rss_mb: 64, max_p99_ms: 25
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
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("lang2 sql unit passes universal invariants");
}
