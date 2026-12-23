//! Tests and executable oracles for `digests :col` (`r2r-sql`)
//! across SQLite, MySQL, and PostgreSQL without `ring` or encryption keys.

use crate::common;

use common::{RUSQLITE_STUB, SERDE_PROC_MACRO_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    cargo_sql_deps, compile, emit_db_rs, FilterOp, ModelQueryKind, ModelQuerySpec, OrderClause,
    SqlAdapter, SqlIr, WhereFilter,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const DIGESTS_DSL: &str = r##"sql "digests_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "digests.sqlite3"
  create_table :users do |t|
    t.string :api_token, null: false
    t.string :recovery_email, null: false
    t.string :secondary_token, null: true
    t.string :label, null: false
  end
  create_table :notes do |t|
    t.bigint :user_id, null: false
    t.string :share_token, null: true
    t.string :title, null: false
  end
  create_table :plain_logs do |t| t.string :msg, null: false end
  model :User, table: :users do
    digests :api_token
    digests :recovery_email, downcase: true
    digests :secondary_token
  end
  model :Note, table: :notes do
    belongs_to :user, foreign_key: :user_id
    digests :share_token
  end
  model :PlainLog, table: :plain_logs do end
end"##;

fn wf(col: &str, op: FilterOp, param: &str) -> WhereFilter {
    WhereFilter { column: col.into(), op, param_name: param.into(), ty: ScalarType::String, negated: false, table_alias: None }
}

fn build_digests_ir(adapter: SqlAdapter) -> SqlIr {
    let mut ir = compile("digests.rbst", DIGESTS_DSL).expect("digests dsl compiles");
    if let Some(ref mut db) = ir.database { db.adapter = adapter; }
    let queries = [
        ("find_user", "User", ModelQueryKind::Find { eager_load: None }),
        ("first_user_by_token", "User", ModelQueryKind::First { filters: vec![wf("api_token", FilterOp::Eq, "api_token")], joins: vec![], order: vec![], bang: false }),
        ("first_user_by_email", "User", ModelQueryKind::First { filters: vec![wf("recovery_email", FilterOp::Eq, "recovery_email")], joins: vec![], order: vec![], bang: false }),
        ("list_users_ne_token", "User", ModelQueryKind::List { filters: vec![wf("api_token", FilterOp::Ne, "api_token")], joins: vec![], distinct: false, order: vec![OrderClause { column: "id".into(), desc: false }], has_limit: false, has_offset: false, reverse_rows: false, eager_load: None }),
        ("list_users_null_secondary", "User", ModelQueryKind::List { filters: vec![wf("secondary_token", FilterOp::IsNull, "secondary_token")], joins: vec![], distinct: false, order: vec![OrderClause { column: "id".into(), desc: false }], has_limit: false, has_offset: false, reverse_rows: false, eager_load: None }),
        ("list_users_not_null_secondary", "User", ModelQueryKind::List { filters: vec![wf("secondary_token", FilterOp::IsNotNull, "secondary_token")], joins: vec![], distinct: false, order: vec![OrderClause { column: "id".into(), desc: false }], has_limit: false, has_offset: false, reverse_rows: false, eager_load: None }),
        ("insert_user_mq", "User", ModelQueryKind::Insert { columns: vec!["api_token".into(), "recovery_email".into(), "secondary_token".into(), "label".into()], returning_col: None, on_duplicate_skip: false }),
        ("update_user_token", "User", ModelQueryKind::UpdateAll { set_columns: vec!["api_token".into()], touch_updated_at: false, filters: vec![wf("api_token", FilterOp::Eq, "old_api_token")] }),
        ("upsert_users", "User", ModelQueryKind::UpsertAll { columns: vec!["id".into(), "api_token".into(), "recovery_email".into(), "secondary_token".into(), "label".into()], conflict_cols: vec!["id".into()], update_cols: vec!["api_token".into(), "recovery_email".into(), "secondary_token".into(), "label".into()] }),
        ("list_notes_with_user", "Note", ModelQueryKind::List { filters: vec![], joins: vec![], distinct: false, order: vec![OrderClause { column: "id".into(), desc: false }], has_limit: false, has_offset: false, reverse_rows: false, eager_load: Some("user".into()) }),
    ];
    for (i, (fn_name, model, kind)) in queries.into_iter().enumerate() {
        ir.model_queries.push(ModelQuerySpec { fn_name: fn_name.into(), model: model.into(), kind, line: i + 1 });
    }
    ir
}

#[test]
fn digests_codegen_deps_and_zero_overhead() {
    let plain_dsl = r##"sql "plain", version: "0.1.0" do
  database :sqlite, path: "p.sqlite3"
  create_table :items do |t| t.string :title, null: false end
  model :Item, table: :items do end
end"##;
    let plain_ir = compile("plain.rbst", plain_dsl).unwrap();
    let plain_deps = cargo_sql_deps(&plain_ir);
    assert!(!plain_deps.iter().any(|(d, _)| *d == "sha2" || *d == "zeroize" || *d == "subtle"));
    let plain_rs = emit_db_rs(&plain_ir);
    assert!(!plain_rs.contains("record_crypto"), "plain app must omit record_crypto");

    for adapter in [SqlAdapter::Sqlite, SqlAdapter::Mysql, SqlAdapter::Postgres] {
        let ir = build_digests_ir(adapter);
        let deps = cargo_sql_deps(&ir);
        assert!(deps.contains(&("sha2", r#"{ version = "0.11", default-features = false }"#)), "{}: missing sha2 dep", adapter.as_str());
        assert!(!deps.iter().any(|(d, _)| *d == "zeroize" || *d == "subtle"), "{}: digest-only must not require zeroize/subtle", adapter.as_str());
        let db_rs = emit_db_rs(&ir);
        assert!(db_rs.contains("pub mod record_crypto"), "{}: missing record_crypto", adapter.as_str());
        assert!(db_rs.contains("pub fn digest_field("), "{}: missing digest_field", adapter.as_str());
        assert!(db_rs.contains("pub fn digest_field_opt("), "{}: missing digest_field_opt", adapter.as_str());
        assert!(!db_rs.contains("encrypt_field"), "{}: digest-only must omit encrypt_field", adapter.as_str());
        assert!(!db_rs.contains("decrypt_field"), "{}: digest-only must omit decrypt_field", adapter.as_str());
        assert!(!db_rs.contains("ring::aead") && !db_rs.contains("ring::digest") && !db_rs.contains("ring::hkdf") && !db_rs.contains("ring::hmac"), "{}: digest-only must not emit ring", adapter.as_str());
        assert!(!db_rs.contains("KeyLen32"), "{}: digest-only must not emit KeyLen32", adapter.as_str());
        assert!(!db_rs.contains("base64::"), "{}: digest-only must not emit base64", adapter.as_str());
    }
}

const SHA2_STUB: &str = r#"
pub trait Digest { fn digest(data: impl AsRef<[u8]>) -> [u8; 32]; }
pub struct Sha256;
impl Digest for Sha256 { fn digest(_data: impl AsRef<[u8]>) -> [u8; 32] { [0u8; 32] } }
"#;

fn check_digests_rustc(tag: &str, db_rs: &str, adapter_crate: &str, adapter_stub: &str) {
    let root = std::env::temp_dir().join(format!("r2r_digests_rustc_{tag}_{}", std::process::id()));
    let out = root.join("out");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&out).unwrap();
    fs::write(root.join("serde.rs"), SERDE_PROC_MACRO_STUB).unwrap();
    fs::write(root.join(format!("{adapter_crate}.rs")), adapter_stub).unwrap();
    fs::write(root.join("sha2.rs"), SHA2_STUB).unwrap();
    fs::write(root.join("db.rs"), db_rs).unwrap();
    assert!(Command::new("rustc").args(["--edition", "2021", "--crate-type", "proc-macro", "--crate-name", "serde", "-A", "warnings", "--out-dir"]).arg(&out).arg(root.join("serde.rs")).output().unwrap().status.success());
    let serde_so = fs::read_dir(&out).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("libserde")).unwrap();
    let mut externs = vec![("serde".to_string(), serde_so)];
    for cname in [adapter_crate, "sha2"] {
        let st = Command::new("rustc").args(["--edition", "2021", "--crate-type", "lib", "--crate-name", cname, "-A", "warnings", "--out-dir"]).arg(&out).arg(root.join(format!("{cname}.rs"))).output().unwrap();
        assert!(st.status.success(), "{cname} stub failed: {}", String::from_utf8_lossy(&st.stderr));
        externs.push((cname.to_string(), out.join(format!("lib{cname}.rlib"))));
    }
    let mut c = Command::new("rustc");
    c.args(["--edition", "2021", "--crate-type", "lib", "--crate-name", tag, "-D", "warnings", "-L"]).arg(format!("dependency={}", out.display()));
    for (n, p) in &externs { c.arg("--extern").arg(format!("{n}={}", p.display())); }
    c.arg("-o").arg(out.join(format!("lib{tag}.rlib"))).arg(root.join("db.rs"));
    let res = c.output().unwrap();
    let _ = fs::remove_dir_all(&root);
    assert!(res.status.success(), "{tag} db.rs failed -Dwarnings:\n{}", String::from_utf8_lossy(&res.stderr));
}

#[test]
fn digests_all_adapters_compile_without_ring() {
    check_digests_rustc("dig_sqlite", &emit_db_rs(&build_digests_ir(SqlAdapter::Sqlite)), "rusqlite", RUSQLITE_STUB);
    check_digests_rustc("dig_mysql", &emit_db_rs(&build_digests_ir(SqlAdapter::Mysql)), "sqlx", SQLX_STUB);
    check_digests_rustc("dig_postgres", &emit_db_rs(&build_digests_ir(SqlAdapter::Postgres)), "sqlx", SQLX_STUB);
}

const LIVE_DIGESTS_MAIN: &str = r##"mod db;
use db::{
    find_user, first_user_by_email, first_user_by_token, insert_record_note, insert_record_plain_log,
    insert_record_user, insert_user_mq, list_notes_with_user, list_users_ne_token,
    list_users_not_null_secondary, list_users_null_secondary, open_db_at, prepare_all_queries,
    run_migrations, update_dirty_user, update_user_token, upsert_users, FindUserParams,
    FirstUserByEmailParams, FirstUserByTokenParams, InsertUserMqParams, ListUsersNeTokenParams,
    Note, NoteWithUserRef, PlainLog, UpdateUserTokenParams, User, UserRef,
};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const DEF_SHA256: &str = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";
const GHI_SHA256: &str = "50ae61e841fac4e8f9e40baf2ad36ec868922ea48368c18f9535e47db56dd7fb";

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("sqlite future must resolve synchronously"),
    }
}

fn main() {
    let mut h = open_db_at(":memory:", 1).unwrap();
    block_on(run_migrations(&mut h)).unwrap();
    block_on(prepare_all_queries(&mut h)).unwrap();

    let u1 = User {
        id: 0, api_token: "abc".into(), recovery_email: "AbC".into(),
        secondary_token: None, label: "u1".into(),
    };
    let u1_id = block_on(insert_record_user(&h, &u1)).unwrap();
    let (raw_tok, raw_email, raw_sec): (String, String, Option<String>) = h.with_tx(|c| {
        c.query_row("SELECT api_token, recovery_email, secondary_token FROM users WHERE id = ?1", (u1_id,), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())
    }).unwrap();
    assert_eq!(raw_tok, ABC_SHA256);
    assert_eq!(raw_email, ABC_SHA256);
    assert_eq!(raw_sec, None);

    let found = block_on(first_user_by_token(&h, &FirstUserByTokenParams { api_token: "abc".into() })).unwrap().unwrap();
    assert_eq!(found.api_token, ABC_SHA256);
    assert_eq!(found.recovery_email, ABC_SHA256);
    assert_eq!(found.secondary_token, None);
    assert!(block_on(first_user_by_email(&h, &FirstUserByEmailParams { recovery_email: "aBc".into() })).unwrap().is_some());
    assert!(block_on(first_user_by_token(&h, &FirstUserByTokenParams { api_token: "AbC".into() })).unwrap().is_none());

    let n_ins = block_on(insert_user_mq(&h, &InsertUserMqParams {
        api_token: "xyz".into(), recovery_email: "XYZ".into(),
        secondary_token: Some("".into()), label: "u2".into(),
    })).unwrap();
    assert_eq!(n_ins, 1);
    let raw_u2_sec: Option<String> = h.with_tx(|c| {
        c.query_row("SELECT secondary_token FROM users WHERE label = 'u2'", (), |r| r.get(0)).map_err(|e| e.to_string())
    }).unwrap();
    assert_eq!(raw_u2_sec.as_deref(), Some(EMPTY_SHA256));

    let ne_rows = block_on(list_users_ne_token(&h, &ListUsersNeTokenParams { api_token: "abc".into() })).unwrap();
    assert_eq!(ne_rows.len(), 1);
    assert_eq!(ne_rows[0].label, "u2");
    let null_rows = block_on(list_users_null_secondary(&h)).unwrap();
    assert_eq!(null_rows.len(), 1);
    assert_eq!(null_rows[0].label, "u1");
    let not_null_rows = block_on(list_users_not_null_secondary(&h)).unwrap();
    assert_eq!(not_null_rows.len(), 1);
    assert_eq!(not_null_rows[0].label, "u2");

    let mut tr = found.clone().track();
    tr.set_api_token("def".into());
    assert_eq!(block_on(update_dirty_user(&h, &tr)).unwrap(), 1);
    let after_dirty = block_on(first_user_by_token(&h, &FirstUserByTokenParams { api_token: "def".into() })).unwrap().unwrap();
    assert_eq!(after_dirty.api_token, DEF_SHA256);

    assert_eq!(block_on(update_user_token(&h, &UpdateUserTokenParams { set_api_token: "ghi".into(), old_api_token: "def".into() })).unwrap(), 1);
    let after_upd = block_on(find_user(&h, &FindUserParams { id: u1_id })).unwrap().unwrap();
    assert_eq!(after_upd.api_token, GHI_SHA256);

    let u1_up = User { id: u1_id, api_token: "abc".into(), recovery_email: "AbC".into(), secondary_token: None, label: "u1".into() };
    assert!(block_on(upsert_users(&h, &[u1_up])).unwrap() >= 1);
    let after_up = block_on(first_user_by_token(&h, &FirstUserByTokenParams { api_token: "abc".into() })).unwrap().unwrap();
    assert_eq!(after_up.api_token, ABC_SHA256);

    let u_dbg = format!("{after_up:?}");
    assert!(u_dbg.contains("[REDACTED]"), "User Debug must redact digests: {u_dbg}");
    assert!(!u_dbg.contains(ABC_SHA256), "User Debug leaked digest: {u_dbg}");
    assert!(u_dbg.contains("label: \"u1\""), "User Debug must keep non-digested fields: {u_dbg}");
    let uref = UserRef {
        id: after_up.id, api_token: &after_up.api_token, recovery_email: &after_up.recovery_email,
        secondary_token: after_up.secondary_token.as_deref(), label: &after_up.label,
    };
    let uref_dbg = format!("{uref:?}");
    assert!(uref_dbg.contains("[REDACTED]"), "UserRef Debug must redact digests: {uref_dbg}");
    assert!(!uref_dbg.contains(ABC_SHA256), "UserRef Debug leaked digest: {uref_dbg}");

    block_on(insert_record_note(&h, &Note { id: 0, user_id: u1_id, share_token: Some("note-secret".into()), title: "t1".into() })).unwrap();
    let joined = block_on(list_notes_with_user(&h)).unwrap();
    assert_eq!(joined.len(), 1);
    let j_dbg = format!("{:?}", joined[0]);
    assert!(j_dbg.contains("[REDACTED]"), "NoteWithUser Debug must redact: {j_dbg}");
    assert!(!j_dbg.contains("note-secret"), "NoteWithUser leaked plaintext: {j_dbg}");
    assert!(!j_dbg.contains(&joined[0].share_token.as_deref().unwrap()), "NoteWithUser leaked share_token hash: {j_dbg}");
    assert!(!j_dbg.contains(ABC_SHA256), "NoteWithUser leaked user hash: {j_dbg}");
    assert!(j_dbg.contains("title: \"t1\""));
    let jref = NoteWithUserRef {
        id: joined[0].id, user_id: joined[0].user_id, share_token: joined[0].share_token.as_deref(),
        title: &joined[0].title, user: uref,
    };
    let jref_dbg = format!("{jref:?}");
    assert!(jref_dbg.contains("[REDACTED]"), "NoteWithUserRef Debug must redact: {jref_dbg}");
    assert!(!jref_dbg.contains(&joined[0].share_token.as_deref().unwrap()), "NoteWithUserRef leaked share_token hash: {jref_dbg}");
    assert!(!jref_dbg.contains(ABC_SHA256), "NoteWithUserRef leaked user hash: {jref_dbg}");

    block_on(insert_record_plain_log(&h, &PlainLog { id: 0, msg: "ok".into() })).unwrap();
}
"##;

#[test]
fn live_sqlite_digests_end_to_end_oracle() {
    let db_rs = emit_db_rs(&build_digests_ir(SqlAdapter::Sqlite));
    let dir = std::env::temp_dir().join(format!("r2r_digests_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "digests_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
sha2 = { version = "0.11", default-features = false }
"##;
    fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    fs::write(dir.join("src/main.rs"), LIVE_DIGESTS_MAIN).unwrap();
    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    if lock_path.exists() {
        let lock_src = fs::read_to_string(&lock_path).unwrap();
        fs::write(dir.join("Cargo.lock"), lock_src.replace("name = \"sokuryu-app\"", "name = \"digests_live\"")).unwrap();
    }
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_digests_live_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_digests_live_shared"));
    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.env("RUSTFLAGS", "-Dwarnings").arg("run");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir)
            .output()
            .unwrap()
    };
    let mut out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
            .iter()
            .any(|p| stderr.contains(p))
        {
            out = run(false);
        }
    }
    let _ = fs::remove_dir_all(&dir);
    assert!(out.status.success(), "live_sqlite_digests_end_to_end_oracle failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
