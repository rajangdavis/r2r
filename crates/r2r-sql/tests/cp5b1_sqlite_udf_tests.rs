use crate::common;

use r2r_sql::emit_sqlite_udf::{
    emit_attachable_pure_fns, sql_mentions_attachable_ids, uses_action_text_attachable_ids,
};
use std::fs;
use std::process::Command;

const FUNCTIONS_MOD: &str = r##"
pub mod functions {
    use std::ops::BitOr;
    use super::types::ValueRef;

    #[derive(Debug, Clone, Copy)]
    pub struct FunctionFlags(pub u32);
    impl FunctionFlags {
        pub const SQLITE_UTF8: Self = Self(1);
        pub const SQLITE_DETERMINISTIC: Self = Self(2);
    }
    impl BitOr for FunctionFlags {
        type Output = Self;
        fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
    }

    pub struct Context<'a>(std::marker::PhantomData<&'a ()>);
    impl<'a> Context<'a> {
        pub fn get_raw(&self, _idx: usize) -> ValueRef<'a> { ValueRef::Text(b"") }
    }
}
"##;

const CREATE_FN: &str = r##"
    pub fn create_scalar_function<T, F>(&self, _name: &str, _n: i32, _flags: functions::FunctionFlags, _f: F) -> Result<()>
    where
        F: FnMut(&functions::Context<'_>) -> Result<T>,
    {
        Ok(())
    }
"##;

fn rusqlite_udf_stub() -> String {
    common::RUSQLITE_STUB
        .replacen("pub struct Connection;", &format!("{FUNCTIONS_MOD}\npub struct Connection;"), 1)
        .replacen(
            "    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>>",
            &format!("{CREATE_FN}\n    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>>"),
            1,
        )
}

fn run_pure_udf_oracle(tag: &str, body: &str) {
    let mut source = String::new();
    emit_attachable_pure_fns(&mut source);
    source.push_str("\n#[test]\nfn udf_oracle() {\n");
    source.push_str(body);
    source.push_str("\n}\n");

    let dir = std::env::temp_dir().join(format!("r2r_udf_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("udf_oracle.rs");
    fs::write(&file, &source).unwrap();
    let bin = dir.join("udf_oracle_bin");

    let compiled = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&bin)
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "pure UDF oracle failed to compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&bin).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "pure UDF oracle failed at runtime:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const UDF_SQLITE_DSL: &str = r##"sql "campfire_udf", version: "0.1.0" do
  database :sqlite, path: "campfire.sqlite3", env: "DATABASE_PATH", pool: 4

  table :messages do
    column :id, :i64, primary_key: true
    column :body, :text
  end

  record :Message do
    field :id, :i64
    field :body, :string
  end

  query :attachable_ids, args: { body: :string, model: :string }, returns: :string, sql: "SELECT action_text_attachable_ids(:body, :model) AS ids"
  query :list_messages, returns: list(:Message), sql: "SELECT id, body FROM messages"
end
"##;

const PLAIN_SQLITE_DSL: &str = r##"sql "plain_sqlite", version: "0.1.0" do
  database :sqlite, path: "plain.sqlite3", env: "DATABASE_PATH", pool: 2

  table :notes do
    column :id, :i64, primary_key: true
    column :body, :text
  end

  record :Note do
    field :id, :i64
    field :body, :string
  end

  query :count_notes, returns: :i64, sql: "SELECT COUNT(*) FROM notes"
end
"##;

#[test]
fn pure_udf_matches_rails7_byte_for_byte() {
    let body = r##"
    let t1 = "Z2lkOi8vY2FtcGZpcmUvVXNlci80Mg==";
    let t2 = "Z2lkOi8vY2FtcGZpcmUvVXNlci85--abcdef";
    let env = "eyJfcmFpbHMiOnsibWVzc2FnZSI6IkJBaEpJaGRuYVdRNkx5OWpZVzF3Wm1seVpTOVZjMlZ5THpjR09nWkZWRDQ9IiwiZXhwIjpudWxsLCJwdXIiOiJhdHRhY2hhYmxlIn19";
    let esc = "Z2lkOlwvXC9jYW1wZmlyZVwvVXNlclwvOQ==";
    let room = "Z2lkOi8vY2FtcGZpcmUvUm9vbS81";
    let nonnumeric = "Z2lkOi8vY2FtcGZpcmUvVXNlci9hYmM=";

    let single = format!("<action-text-attachment sgid=\"{t1}\"></action-text-attachment>");
    assert_eq!(r2r_attachable_ids_json(&single, "User"), "[42]");
    assert_eq!(r2r_attachable_ids_json(&single, "Room"), "[]");

    let signed = format!("<action-text-attachment sgid='{t2}'></action-text-attachment>");
    assert_eq!(r2r_attachable_ids_json(&signed, "User"), "[9]");

    let envelope = format!("<action-text-attachment sgid=\"{env}\"></action-text-attachment>");
    assert_eq!(r2r_attachable_ids_json(&envelope, "User"), "[7]");

    let escaped = format!("<action-text-attachment sgid=\"{esc}\"></action-text-attachment>");
    assert_eq!(r2r_attachable_ids_json(&escaped, "User"), "[9]");

    let upper_and_prefix = format!(
        "<action-text-attachment-extra sgid=\"{t2}\"></action-text-attachment-extra><ACTION-TEXT-ATTACHMENT SGID=\"{t1}\"></ACTION-TEXT-ATTACHMENT>"
    );
    assert_eq!(r2r_attachable_ids_json(&upper_and_prefix, "User"), "[42]");

    let mixed = format!(
        "<p><action-text-attachment sgid=\"{t1}\"></action-text-attachment><action-text-attachment sgid='{t2}' content-type=\"image/png\"></action-text-attachment><action-text-attachment sgid=\"{t1}\"></action-text-attachment><action-text-attachment sgid=\"{room}\"></action-text-attachment><action-text-attachment sgid=\"{nonnumeric}\"></action-text-attachment><action-text-attachment sgid=\"not-base64!!\"></action-text-attachment><action-text-attachment sgid=\"\"></action-text-attachment></p>"
    );
    assert_eq!(r2r_attachable_ids_json(&mixed, "User"), "[42,9]");
    assert_eq!(r2r_attachable_ids_json(&mixed, "Room"), "[5]");

    assert_eq!(r2r_attachable_ids_json("", "User"), "[]");
    assert_eq!(r2r_attachable_ids_json("<p>no attachments</p>", "User"), "[]");

    assert_eq!(r2r_b64_decode("Z2lk"), Some(b"gid".to_vec()));
    assert_eq!(r2r_b64_decode(" Z2 lk "), Some(b"gid".to_vec()));
    assert_eq!(r2r_b64_decode("Z2lk***"), None);
    assert_eq!(r2r_attachable_gid(""), None);
    "##;
    run_pure_udf_oracle("rails7", body);
}

#[test]
fn emitted_sqlite_udf_compiles_and_registers_on_writer_and_readers() {
    let ir = r2r_sql::compile("campfire_udf.rbst", UDF_SQLITE_DSL).expect("udf dsl compiles");
    assert!(uses_action_text_attachable_ids(&ir));
    assert!(sql_mentions_attachable_ids(
        "SELECT action_text_attachable_ids(body, 'User') FROM messages"
    ));
    assert!(!sql_mentions_attachable_ids("SELECT COUNT(*) FROM messages"));

    let files = r2r_sql::emit_files(&ir);
    let db = files.get("src/db.rs").expect("db.rs emitted");
    assert_eq!(db.matches("register_sqlite_udfs(&writer)?;").count(), 1);
    assert_eq!(db.matches("register_sqlite_udfs(&r)?;").count(), 1);
    assert!(db.contains("fn register_sqlite_udfs(conn: &::rusqlite::Connection)"));
    assert!(db.contains("FunctionFlags::SQLITE_UTF8"));
    assert!(db.contains("FunctionFlags::SQLITE_DETERMINISTIC"));
    assert!(db.contains("fn r2r_attachable_ids_json(html: &str, model: &str) -> String"));
    assert!(db.contains("ctx.get_raw(0).as_str().unwrap_or(\"\")"));

    let deps = r2r_sql::cargo_sql_deps(&ir);
    let (_, rusqlite) = deps
        .iter()
        .find(|(name, _)| *name == "rusqlite")
        .expect("rusqlite dep");
    assert!(rusqlite.contains("\"bundled\""));
    assert!(rusqlite.contains("\"functions\""));

    let stub = rusqlite_udf_stub();
    common::check_unmodified_db_with_serde_proc_macro("sqlite_udf", db, "rusqlite", &stub, None);
}

#[test]
fn plain_sqlite_dsl_emits_zero_udf_and_keeps_bundled_only() {
    let ir = r2r_sql::compile("plain_sqlite.rbst", PLAIN_SQLITE_DSL).expect("plain dsl compiles");
    assert!(!uses_action_text_attachable_ids(&ir));

    let files = r2r_sql::emit_files(&ir);
    let db = files.get("src/db.rs").expect("db.rs emitted");
    assert!(!db.contains("r2r_attachable"));
    assert!(!db.contains("register_sqlite_udfs"));
    assert!(!db.contains("action_text_attachable_ids"));
    assert!(!db.contains("\"functions\""));

    let deps = r2r_sql::cargo_sql_deps(&ir);
    let (_, rusqlite) = deps
        .iter()
        .find(|(name, _)| *name == "rusqlite")
        .expect("rusqlite dep");
    assert_eq!(*rusqlite, r#"{ version = "0.42", features = ["bundled", "hooks"] }"#);
    assert!(!rusqlite.contains("\"functions\""));

    let cargo = files.get("Cargo.toml").expect("cargo manifest emitted");
    assert!(cargo.contains(r#"rusqlite = { version = "0.42", features = ["bundled", "hooks"] }"#));
    assert!(!cargo.contains("\"functions\""));
}
