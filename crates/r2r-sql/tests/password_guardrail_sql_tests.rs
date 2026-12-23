//! Compile-time guardrail and executable `Debug`-redaction oracle tests (`r2r-sql`).

use crate::common;

use common::{RUSQLITE_STUB, SERDE_PROC_MACRO_STUB};
use r2r_sql::{compile, emit_db_rs, IncludeNode, ModelQueryKind, ModelQuerySpec};
use std::fs;
use std::process::Command;

fn err_codes(dsl: &str) -> Vec<String> {
    let err = compile("pw_guardrail.rbst", dsl).expect_err("expected compile error");
    err.diagnostics
        .iter()
        .filter_map(|d| d.code.clone())
        .collect()
}

#[test]
fn compile_rejects_plaintext_password_col_and_weak_digests_allows_encrypted_outbound() {
    let plaintext_dsl = r##"sql "bad_pw", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "bad.sqlite3"
  table :users do
    column :id, :i64, primary_key: true
    column :password, :string, null: false
  end
  model :User, table: :users do end
end"##;
    assert!(
        err_codes(plaintext_dsl).iter().any(|c| c == "E-PASSWORD-PLAINTEXT-COL"),
        "expected E-PASSWORD-PLAINTEXT-COL for plaintext :password column"
    );

    let outbound_ok = r##"sql "outbound_pw", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "ok.sqlite3"
  table :mail_configs do
    column :id, :i64, primary_key: true
    column :smtp_password, :string, null: false
  end
  model :MailConfig, table: :mail_configs do
    encrypts :smtp_password
  end
end"##;
    compile("outbound_ok.rbst", outbound_ok).expect("encrypted smtp_password must compile");

    let digests_plain = r##"sql "weak_dig1", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "weak1.sqlite3"
  table :users do
    column :id, :i64, primary_key: true
    column :password, :string, null: false
  end
  model :User, table: :users do
    encrypts :password
    digests :password
  end
end"##;
    assert!(
        err_codes(digests_plain).iter().any(|c| c == "E-PASSWORD-WEAK-HASH"),
        "expected E-PASSWORD-WEAK-HASH for `digests :password`"
    );

    let digests_digest = r##"sql "weak_dig2", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "weak2.sqlite3"
  table :users do
    column :id, :i64, primary_key: true
    column :password_digest, :string, null: false
  end
  model :User, table: :users do
    digests :password_digest
  end
end"##;
    assert!(
        err_codes(digests_digest).iter().any(|c| c == "E-PASSWORD-WEAK-HASH"),
        "expected E-PASSWORD-WEAK-HASH for `digests :password_digest`"
    );
}

const ORACLE_DSL: &str = r##"sql "pw_redaction_oracle", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "oracle.sqlite3"

  table :users do
    column :id, :i64, primary_key: true
    column :email, :string, null: false
    column :password_digest, :string, null: false
    column :password_hash, :string, null: false
    column :custom_auth_digest, :string, null: false
  end

  table :posts do
    column :id, :i64, primary_key: true
    column :user_id, :i64, null: false
    column :title, :string, null: false
  end

  model :User, table: :users do
    has_secure_password validations: false, column: :custom_auth_digest
    has_many :posts, foreign_key: :user_id
  end

  model :Post, table: :posts do
    belongs_to :user, foreign_key: :user_id
  end

  record :UserRow do
    field :email, :string
    field :password_digest, :string
    field :password_hash, :string
    field :smtp_password, :string
  end

  query :check_pw, args: { email: :string, password: :string }, returns: :i64,
    sql: "SELECT id FROM users WHERE email = :email AND password_digest = :password LIMIT 1"

  execute :set_pw, args: { id: :i64, password: :string, password_hash: :string },
    sql: "UPDATE users SET password_digest = :password_hash, custom_auth_digest = :password WHERE id = :id"
end"##;

const ORACLE_MAIN: &str = r##"use db::{
    CheckPwParams, Post, PostWithUserRef, PreloadUsersRow, SetPwParams, User, UserRef, UserRow,
    UserRowRef, UserWithPosts,
};

const S1: &str = "SENTINEL_DIGEST_1";
const S2: &str = "SENTINEL_HASH_2";
const S3: &str = "SENTINEL_CUSTOM_3";
const S4: &str = "SENTINEL_PLAIN_PW";

fn assert_redacted(label: &str, dbg: &str, expected_visible: &str) {
    assert!(dbg.contains("[REDACTED]"), "{label} must contain [REDACTED]: {dbg}");
    assert!(dbg.contains(expected_visible), "{label} must retain {expected_visible}: {dbg}");
    for s in [S1, S2, S3, S4] {
        assert!(!dbg.contains(s), "{label} leaked secret {s}: {dbg}");
    }
}

fn main() {
    let user = User {
        id: 1,
        email: "ada@example.com".to_string(),
        password_digest: S1.to_string(),
        password_hash: S2.to_string(),
        custom_auth_digest: S3.to_string(),
    };
    assert_redacted("User", &format!("{user:?}"), "ada@example.com");

    let user_ref = UserRef {
        id: 1,
        email: "ada@example.com",
        password_digest: S1,
        password_hash: S2,
        custom_auth_digest: S3,
    };
    assert_redacted("UserRef", &format!("{user_ref:?}"), "ada@example.com");

    let user_with_posts = UserWithPosts {
        id: 1,
        email: "ada@example.com".to_string(),
        password_digest: S1.to_string(),
        password_hash: S2.to_string(),
        custom_auth_digest: S3.to_string(),
        posts: vec![Post { id: 10, user_id: 1, title: "hello_post".to_string() }],
    };
    assert_redacted("UserWithPosts", &format!("{user_with_posts:?}"), "hello_post");

    let post_with_user_ref = PostWithUserRef {
        id: 10,
        user_id: 1,
        title: "hello_post",
        user: user_ref,
    };
    assert_redacted("PostWithUserRef", &format!("{post_with_user_ref:?}"), "hello_post");

    let preload_row = PreloadUsersRow {
        id: 1,
        email: "ada@example.com".to_string(),
        password_digest: S1.to_string(),
        password_hash: S2.to_string(),
        custom_auth_digest: S3.to_string(),
        posts: vec![Post { id: 10, user_id: 1, title: "preload_post".to_string() }],
    };
    assert_redacted("PreloadUsersRow", &format!("{preload_row:?}"), "preload_post");

    let user_row = UserRow {
        email: "ada@example.com".to_string(),
        password_digest: S1.to_string(),
        password_hash: S2.to_string(),
        smtp_password: S4.to_string(),
    };
    assert_redacted("UserRow", &format!("{user_row:?}"), "ada@example.com");

    let user_row_ref = UserRowRef {
        email: "ada@example.com",
        password_digest: S1,
        password_hash: S2,
        smtp_password: S4,
    };
    assert_redacted("UserRowRef", &format!("{user_row_ref:?}"), "ada@example.com");

    let set_pw = SetPwParams {
        id: 1,
        password: S4.to_string(),
        password_hash: S2.to_string(),
    };
    assert_redacted("SetPwParams", &format!("{set_pw:?}"), "id: 1");

    let check_pw = CheckPwParams {
        email: "ada@example.com".to_string(),
        password: S4.to_string(),
    };
    assert_redacted("CheckPwParams", &format!("{check_pw:?}"), "ada@example.com");
}
"##;

#[test]
fn compiled_executable_oracle_redacts_debug_everywhere() {
    let mut ir = compile("oracle.rbst", ORACLE_DSL).expect("oracle dsl compiles");
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "preload_users".to_string(),
        model: "User".to_string(),
        kind: ModelQueryKind::Preload {
            includes: vec![IncludeNode { assoc: "posts".to_string(), children: Vec::new() }],
            filters: Vec::new(),
            order: Vec::new(),
            has_limit: false,
            has_offset: false,
        },
        line: 1,
    });
    let db_rs = emit_db_rs(&ir);

    let root = std::env::temp_dir().join(format!("r2r_pw_oracle_{}", std::process::id()));
    let out = root.join("out");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&out).unwrap();
    fs::write(root.join("serde.rs"), SERDE_PROC_MACRO_STUB).unwrap();
    fs::write(root.join("rusqlite.rs"), RUSQLITE_STUB).unwrap();
    fs::write(root.join("db.rs"), &db_rs).unwrap();
    fs::write(root.join("main.rs"), ORACLE_MAIN).unwrap();

    let serde_st = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "proc-macro", "--crate-name", "serde", "-A", "warnings", "--out-dir"])
        .arg(&out)
        .arg(root.join("serde.rs"))
        .output()
        .unwrap();
    assert!(serde_st.status.success(), "serde stub failed: {}", String::from_utf8_lossy(&serde_st.stderr));
    let serde_so = fs::read_dir(&out)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("libserde"))
        .unwrap();

    let rusqlite_st = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "rusqlite", "-A", "warnings", "--out-dir"])
        .arg(&out)
        .arg(root.join("rusqlite.rs"))
        .output()
        .unwrap();
    assert!(rusqlite_st.status.success(), "rusqlite stub failed: {}", String::from_utf8_lossy(&rusqlite_st.stderr));

    let db_st = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--crate-name", "db", "-D", "warnings", "-L"])
        .arg(format!("dependency={}", out.display()))
        .arg("--extern")
        .arg(format!("serde={}", serde_so.display()))
        .arg("--extern")
        .arg(format!("rusqlite={}", out.join("librusqlite.rlib").display()))
        .arg("-o")
        .arg(out.join("libdb.rlib"))
        .arg(root.join("db.rs"))
        .output()
        .unwrap();
    assert!(db_st.status.success(), "db.rs failed -Dwarnings:\n{}", String::from_utf8_lossy(&db_st.stderr));

    let bin_path = out.join("pw_oracle_bin");
    let bin_st = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "bin", "-D", "warnings", "-L"])
        .arg(format!("dependency={}", out.display()))
        .arg("--extern")
        .arg(format!("db={}", out.join("libdb.rlib").display()))
        .arg("-o")
        .arg(&bin_path)
        .arg(root.join("main.rs"))
        .output()
        .unwrap();
    assert!(bin_st.status.success(), "main.rs failed -Dwarnings:\n{}", String::from_utf8_lossy(&bin_st.stderr));

    let run = Command::new(&bin_path).output().unwrap();
    let _ = fs::remove_dir_all(&root);
    assert!(
        run.status.success(),
        "pw_oracle_bin failed:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}
