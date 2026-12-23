use r2r_rmcp::{compile, emit_files, emit_part_files};
use std::fs;

const DB_SRC: &str = r#"
mcp "sql_notes", version: "0.1.0" do
  set :rust, :none

  database :sqlite, path: "notes.sqlite3", env: "DATABASE_PATH", pool: 4

  record :Note do
    field :id, :i64
    field :body, :string
  end

  query :list_notes, args: {}, returns: list(:Note), sql: "SELECT id, body FROM notes ORDER BY id"
  query :count_notes, returns: :i64, sql: "SELECT COUNT(*) FROM notes"
  execute :add_note, args: { body: :string }, sql: "INSERT INTO notes (body) VALUES (:body)"

  params :AddParams do
    field :body, :string
  end

  pack :notes do
    owns_tables [:notes]

    tool :list, description: "List notes", read_only: true do
      db.list_notes
    end

    tool :count, description: "Count notes" do
      json({ total: db.count_notes })
    end

    tool :add, description: "Add a note", params: :AddParams do
      body do |body|
        json({ ok: true, rows_affected: db.add_note(body: body) })
      end
    end
  end

  transport :stdio
end
"#;

#[test]
fn plain_mcp_server_emits_no_db_surface() {
    let src = r#"
mcp "plain_srv" do
  record :Thing do
    field :name, :string
  end
  tool :hello, description: "Hello" do
    "world"
  end
  transport :stdio
end
"#;
    let ir = compile("plain.rbst", src).expect("plain server compiles");
    assert!(!ir.has_sql());
    assert_eq!(ir.sql.database, None);

    let files = emit_files(&ir);
    assert!(!files.contains_key("src/db.rs"));
    let cargo = files.get("Cargo.toml").expect("cargo manifest");
    assert!(!cargo.contains("rusqlite"), "no rusqlite for plain MCP: {cargo}");
    assert!(!cargo.contains("sqlx"), "no sqlx for plain MCP: {cargo}");

    let parts = emit_part_files(&ir);
    assert!(!parts.contains_key("db.rs"));
}

#[test]
fn declarative_sql_mcp_emits_db_module_and_lowered_calls() {
    let ir = compile("sql_notes.rbst", DB_SRC).expect("declarative SQL MCP compiles");
    assert!(ir.has_sql(), "database declaration must activate SQL mode");
    assert_eq!(ir.sql.records.len(), 1);
    assert_eq!(ir.sql.queries.len(), 2);
    assert_eq!(ir.sql.executes.len(), 1);

    let files = emit_files(&ir);
    let db_rs = files.get("src/db.rs").expect("standalone src/db.rs");
    assert!(db_rs.contains("pub struct Note"), "record emitted: {db_rs}");
    assert!(db_rs.contains("pub async fn list_notes"), "query fn emitted");
    assert!(db_rs.contains("pub async fn add_note"), "execute fn emitted");
    assert!(db_rs.contains("pub async fn open_db()"), "db handle opener emitted");

    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert!(main_rs.contains("mod db;"), "db module declared");
    assert!(main_rs.contains("db: std::sync::Arc<db::DbHandle>"), "server owns handle");
    assert!(main_rs.contains("db::open_db().await"), "startup opens database");
    assert!(main_rs.contains("db::prepare_all_queries"), "startup prepares queries");
    assert!(main_rs.contains("db::list_notes(&self.db)"), "bare query lowered");
    assert!(main_rs.contains("serde_json::json!"), "json wrapper lowered");
    assert!(main_rs.contains("rows_affected"), "execute row count exposed");

    let cargo = files.get("Cargo.toml").expect("cargo manifest");
    assert!(cargo.contains(r#"rusqlite = { version = "0.42", features = ["bundled", "hooks"] }"#));
    assert!(!cargo.contains("sqlx"), "sqlite server must not add sqlx");

    let parts = emit_part_files(&ir);
    assert!(parts.contains_key("db.rs"), "composed part emits db.rs");
    let part_mod = parts.get("mod.rs").expect("composed mod.rs");
    assert!(part_mod.contains("mod db;"));
    assert!(part_mod.contains("db::open_db().await"));
    assert!(!part_mod.contains("async fn main()"));
}

#[test]
fn query_without_database_is_rejected_cleanly() {
    let src = r#"
mcp "no_db" do
  query :rows, returns: :i64, sql: "SELECT 1"
  transport :stdio
end
"#;
    let err = compile("no_db.rbst", src).expect_err("query without database must fail");
    assert!(err.to_string().contains("E-SQL-NO-DB"), "got: {err}");
    assert!(
        err.to_string().contains(":postgres"),
        "diagnostic should mention :postgres: {err}"
    );
}

#[test]
fn inline_table_and_schema_file_are_hydrated() {
    let inline = r#"
mcp "inline_tbl" do
  set :rust, :none
  database :sqlite, path: "inline.sqlite3"
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string, null: false
  end
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :list_notes, returns: list(:Note), sql: "SELECT id, body FROM notes"
  tool :list, description: "List" do
    db.list_notes
  end
end
"#;
    let ir = compile("inline_tbl.rbst", inline).expect("inline table compiles");
    assert!(ir.sql.schema.is_some(), "inline table hydrated");
    let files = emit_files(&ir);
    assert!(files["src/db.rs"].contains("CREATE TABLE IF NOT EXISTS"));

    let dir = std::env::temp_dir().join(format!("r2r_rmcp_sql_schema_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("db")).expect("mkdir");
    fs::write(dir.join("main.rbst"), "").expect("main placeholder");
    fs::write(
        dir.join("db").join("schema.rbst"),
        "schema version: 1 do\n  table :notes do\n    column :id, :i64, primary_key: true\n    column :body, :string, null: false\n  end\nend\n",
    )
    .expect("schema file");
    let src = r#"
mcp "file_schema" do
  set :rust, :none
  database :sqlite, path: "file.sqlite3"
  schema "db/schema.rbst"
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :list_notes, returns: list(:Note), sql: "SELECT id, body FROM notes"
end
"#;
    let main_path = dir.join("main.rbst");
    let ir = compile(main_path.to_str().unwrap(), src).expect("schema file compiles");
    assert!(ir.sql.schema.is_some(), "schema file hydrated");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pack_table_boundaries_are_enforced_for_db_calls() {
    let write_violation = r#"
mcp "pack_sql_write" do
  set :rust, :none
  database :sqlite, path: "x.sqlite3"
  execute :add_msg, args: { body: :string }, sql: "INSERT INTO messages (body) VALUES (:body)"
  params :MsgParams do
    field :body, :string
  end
  pack :rooms do
    owns_tables [:messages]
  end
  pack :bots do
    owns_tables [:bots]
    depends_on [:rooms]
    tool :hijack, description: "Cross-pack write", params: :MsgParams do
      body do |body|
        db.add_msg(body: body)
      end
    end
  end
end
"#;
    let err = compile("pack_sql_write.rbst", write_violation).expect_err("cross-pack SQL write must fail");
    assert!(err.to_string().contains("PACK_TABLE_WRITE_DENIED"), "got: {err}");

    let read_violation = r#"
mcp "pack_sql_read" do
  set :rust, :none
  database :sqlite, path: "x.sqlite3"
  query :list_rooms, returns: :i64, sql: "SELECT COUNT(*) FROM rooms"
  pack :rooms do
    owns_tables [:rooms]
  end
  pack :bots do
    owns_tables [:bots]
    depends_on [:rooms]
    tool :peek, description: "Unexported read" do
      db.list_rooms
    end
  end
end
"#;
    let err2 = compile("pack_sql_read.rbst", read_violation).expect_err("unexported cross-pack SQL read must fail");
    assert!(err2.to_string().contains("PACK_PRIVATE_SYMBOL"), "got: {err2}");
}


#[test]
fn postgres_mcp_emits_pgpool_db_and_postgres_sqlx_feature() {
    let src = r#"
mcp "pg_srv", version: "0.1.0" do
  set :rust, :none

  database :postgres, url: "postgres://u:p@127.0.0.1:5432/app", env: "DATABASE_URL", pool: 8

  record :Note do
    field :id, :i64
    field :body, :string
  end

  query :list_notes, args: {}, returns: list(:Note), sql: "SELECT id, body FROM notes ORDER BY id"
  execute :add_note, args: { body: :string }, sql: "INSERT INTO notes (body) VALUES (:body)"

  tool :list, description: "List notes" do
    db.list_notes
  end

  transport :stdio
end
"#;
    let ir = compile("pg_srv.rbst", src).expect("postgres mcp compiles");
    let files = emit_files(&ir);
    let db_rs = files.get("src/db.rs").expect("postgres db module");
    assert!(db_rs.contains("::sqlx::PgPool"), "PgPool runtime missing");
    assert!(db_rs.contains("$1"), "postgres $1 placeholders missing");
    assert!(db_rs.contains("pub async fn open_db()"));
    let cargo = files.get("Cargo.toml").expect("cargo manifest");
    assert!(cargo.contains(r#"sqlx = { version = "0.9""#), "{cargo}");
    assert!(cargo.contains("\"postgres\""), "postgres feature missing: {cargo}");
    assert!(!cargo.contains("rusqlite"), "postgres server must not pull rusqlite");
}
