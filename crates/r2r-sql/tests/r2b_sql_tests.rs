//! Tests and executable oracles for Wave R2b SQL codegen (`encrypts` and `generates_token_for`)
//! across SQLite, MySQL, and PostgreSQL.

use crate::common;

use common::{SERDE_PROC_MACRO_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    compile, emit_db_rs, FilterOp, ModelQueryKind, ModelQuerySpec, OrderClause, SqlAdapter,
    SqlIr, WhereFilter,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const R2B_DSL: &str = r##"sql "r2b_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "r2b.sqlite3"
  create_table :users do |t|
    t.string :ssn, null: false
    t.string :email, null: false
    t.string :phone, null: true
    t.string :legacy_note, null: true
    t.string :password_digest, null: true
    t.integer :updated_at, null: false
  end
  create_table :notes do |t|
    t.bigint :user_id, null: false
    t.string :secret_body, null: false
    t.string :public_tag, null: false
  end
  create_table :audit_logs do |t| t.string :action, null: false end
  model :User, table: :users do
    encrypts :ssn
    encrypts :email, deterministic: true, downcase: true
    encrypts :phone, deterministic: true, ignore_case: true
    encrypts :legacy_note, support_unencrypted_data: true
    generates_token_for :password_reset, expires_in: 15.minutes do password_digest&.last(10) end
  end
  model :Note, table: :notes do
    belongs_to :user, foreign_key: :user_id
    encrypts :secret_body
  end
  model :AuditLog, table: :audit_logs do end
end"##;

fn wf(col: &str, op: FilterOp, param: &str) -> WhereFilter {
    WhereFilter { column: col.into(), op, param_name: param.into(), ty: ScalarType::String, negated: false, table_alias: None }
}

fn build_r2b_ir(adapter: SqlAdapter) -> SqlIr {
    let mut ir = compile("r2b.rbst", R2B_DSL).expect("r2b dsl compiles");
    if let Some(ref mut db) = ir.database { db.adapter = adapter; }
    let queries = [
        ("find_user", "User", ModelQueryKind::Find { eager_load: None }),
        ("first_user_by_email", "User", ModelQueryKind::First { filters: vec![wf("email", FilterOp::Eq, "email")], joins: vec![], order: vec![], bang: false }),
        ("list_users_by_email", "User", ModelQueryKind::List { filters: vec![wf("email", FilterOp::Eq, "email")], joins: vec![], distinct: false, order: vec![], has_limit: false, has_offset: false, reverse_rows: false, eager_load: None }),
        ("user_exists_by_email", "User", ModelQueryKind::Exists { filters: vec![wf("email", FilterOp::Eq, "email")], joins: vec![] }),
        ("count_users_by_email", "User", ModelQueryKind::Count { filters: vec![wf("email", FilterOp::Eq, "email")], joins: vec![], distinct: false }),
        ("pick_user_ssn", "User", ModelQueryKind::Pick { column: "ssn".into(), filters: vec![wf("email", FilterOp::Eq, "email")], joins: vec![], order: vec![] }),
        ("pluck_user_phones", "User", ModelQueryKind::Pluck { column: "phone".into(), distinct: false, filters: vec![], joins: vec![], order: vec![OrderClause { column: "id".into(), desc: false }], has_limit: false }),
        ("insert_user_mq", "User", ModelQueryKind::Insert { columns: vec!["ssn".into(), "email".into(), "phone".into(), "legacy_note".into(), "password_digest".into(), "updated_at".into()], returning_col: None, on_duplicate_skip: false }),
        ("upsert_users", "User", ModelQueryKind::UpsertAll { columns: vec!["id".into(), "ssn".into(), "email".into(), "phone".into(), "legacy_note".into(), "password_digest".into(), "updated_at".into()], conflict_cols: vec!["id".into()], update_cols: vec!["ssn".into(), "email".into()] }),
        ("update_user_email", "User", ModelQueryKind::UpdateAll { set_columns: vec!["email".into()], touch_updated_at: false, filters: vec![wf("email", FilterOp::Eq, "old_email")] }),
        ("delete_user_by_email", "User", ModelQueryKind::DeleteAll { filters: vec![wf("email", FilterOp::Eq, "email")] }),
        ("list_notes_with_user", "Note", ModelQueryKind::List { filters: vec![], joins: vec![], distinct: false, order: vec![], has_limit: false, has_offset: false, reverse_rows: false, eager_load: Some("user".into()) }),
    ];
    for (i, (fn_name, model, kind)) in queries.into_iter().enumerate() {
        ir.model_queries.push(ModelQuerySpec { fn_name: fn_name.into(), model: model.into(), kind, line: i + 1 });
    }
    ir
}

fn assert_adapter_codegen(db_rs: &str, adapter: &str) {
    assert!(db_rs.contains("pub mod record_crypto"), "{adapter}: missing record_crypto");
    assert!(db_rs.contains("pub fn generate_token_for_password_reset"), "{adapter}: missing token helper");
    assert!(db_rs.contains("pub fn verify_token_for_password_reset"), "{adapter}: missing verify helper");
    assert!(db_rs.contains("pub fn token_state_matches_password_reset"), "{adapter}: missing state helper");
    assert!(db_rs.contains("record_crypto::encrypt_field(\"users\", \"ssn\", "), "{adapter}: missing ssn encrypt_field");
    assert!(db_rs.contains("record_crypto::encrypt_field(\"users\", \"email\", "), "{adapter}: missing email encrypt_field");
    assert!(db_rs.contains("record_crypto::encrypt_field_opt(\"users\", \"phone\", "), "{adapter}: missing phone encrypt_field_opt");
    assert!(db_rs.contains("record_crypto::decrypt_field(\"users\", \"ssn\", "), "{adapter}: missing ssn decrypt_field");
    assert!(db_rs.contains("record_crypto::decrypt_field_opt(\"users\", \"legacy_note\", "), "{adapter}: missing legacy_note decrypt_field_opt");
    assert!(db_rs.contains("record_crypto::decrypt_field(\"notes\", \"secret_body\", "), "{adapter}: missing note secret_body decrypt");
    assert!(db_rs.contains(", false, false)"), "{adapter}: missing deterministic=false, support_unencrypted=false");
    assert!(db_rs.contains(", false, true)"), "{adapter}: missing support_unencrypted=true");
    assert!(db_rs.contains(", true, true)"), "{adapter}: missing deterministic=true, downcase=true");
    let audit_dec = db_rs.split("fn decode_model_audit_log(").nth(1).unwrap().split("\n}\n").next().unwrap();
    assert!(!audit_dec.contains("record_crypto"), "{adapter}: plain model decoder must not call record_crypto");
    let audit_upd = db_rs.split("pub async fn update_dirty_audit_log(").nth(1).unwrap().split("\n}\n").next().unwrap();
    assert!(!audit_upd.contains("record_crypto"), "{adapter}: plain model update must not call record_crypto");
}

#[test]
fn r2b_codegen_presence_and_zero_overhead() {
    let plain_dsl = r##"sql "plain", version: "0.1.0" do
  database :sqlite, path: "p.sqlite3"
  create_table :items do |t| t.string :title, null: false end
  model :Item, table: :items do end
end"##;
    let plain_rs = emit_db_rs(&compile("plain.rbst", plain_dsl).unwrap());
    assert!(!plain_rs.contains("record_crypto"), "plain app must omit record_crypto");
    assert!(!plain_rs.contains("generate_token_for"), "plain app must omit token helpers");
    for adapter in [SqlAdapter::Sqlite, SqlAdapter::Mysql, SqlAdapter::Postgres] {
        assert_adapter_codegen(&emit_db_rs(&build_r2b_ir(adapter)), adapter.as_str());
    }
}

const EXTRA_STUBS: [(&str, &str); 5] = [
    ("zeroize", r#"
pub trait Zeroize { fn zeroize(&mut self); }
impl Zeroize for [u8; 32] { fn zeroize(&mut self) { *self = [0; 32]; } }
impl Zeroize for Vec<u8> { fn zeroize(&mut self) { self.clear(); } }
impl Zeroize for String { fn zeroize(&mut self) { self.clear(); } }
#[derive(Clone)] pub struct Zeroizing<T>(T);
impl<T> Zeroizing<T> { pub fn new(v: T) -> Self { Self(v) } }
impl<T> std::ops::Deref for Zeroizing<T> { type Target = T; fn deref(&self) -> &T { &self.0 } }
impl<T> std::ops::DerefMut for Zeroizing<T> { fn deref_mut(&mut self) -> &mut T { &mut self.0 } }
"#),
    ("subtle", r#"
#[derive(Clone, Copy)] pub struct Choice(pub bool);
impl From<Choice> for bool { fn from(c: Choice) -> bool { c.0 } }
pub trait ConstantTimeEq { fn ct_eq(&self, other: &Self) -> Choice; }
impl ConstantTimeEq for [u8] { fn ct_eq(&self, other: &Self) -> Choice { Choice(self == other) } }
"#),
    ("ring", r#"
pub mod hkdf {
    #[derive(Clone, Copy)] pub struct Algorithm; pub static HKDF_SHA256: Algorithm = Algorithm;
    pub trait KeyType { fn len(&self) -> usize; }
    pub struct Salt; pub struct Prk; pub struct Okm;
    impl Salt { pub fn new(_: Algorithm, _: &[u8]) -> Self { Self } pub fn extract(&self, _: &[u8]) -> Prk { Prk } }
    impl Prk { pub fn expand<K: KeyType>(&self, _: &[&[u8]], _: K) -> Result<Okm, ()> { Ok(Okm) } }
    impl Okm { pub fn fill(self, _: &mut [u8]) -> Result<(), ()> { Ok(()) } }
}
pub mod hmac {
    #[derive(Clone, Copy)] pub struct Algorithm; pub static HMAC_SHA256: Algorithm = Algorithm;
    pub struct Key; pub struct Context; pub struct Tag([u8; 32]);
    impl Key { pub fn new(_: Algorithm, _: &[u8]) -> Self { Self } }
    impl Context { pub fn with_key(_: &Key) -> Self { Self } pub fn update(&mut self, _: &[u8]) {} pub fn sign(self) -> Tag { Tag([0; 32]) } }
    impl AsRef<[u8]> for Tag { fn as_ref(&self) -> &[u8] { &self.0 } }
    pub fn sign(_: &Key, _: &[u8]) -> Tag { Tag([0; 32]) }
    pub fn verify(_: &Key, _: &[u8], _: &[u8]) -> Result<(), ()> { Ok(()) }
}
pub mod rand {
    pub trait SecureRandom { fn fill(&self, dest: &mut [u8]) -> Result<(), ()>; }
    pub struct SystemRandom; impl SystemRandom { pub fn new() -> Self { Self } }
    impl SecureRandom for SystemRandom { fn fill(&self, _: &mut [u8]) -> Result<(), ()> { Ok(()) } }
}
pub mod aead {
    pub struct Algorithm; pub static AES_256_GCM: Algorithm = Algorithm;
    pub struct UnboundKey; pub struct LessSafeKey; pub struct Nonce; pub struct Aad<T>(pub T);
    impl UnboundKey { pub fn new(_: &Algorithm, _: &[u8]) -> Result<Self, ()> { Ok(Self) } }
    impl LessSafeKey {
        pub fn new(_: UnboundKey) -> Self { Self }
        pub fn seal_in_place_append_tag<T>(&self, _: Nonce, _: Aad<T>, _: &mut Vec<u8>) -> Result<(), ()> { Ok(()) }
        pub fn open_in_place<'a, T>(&self, _: Nonce, _: Aad<T>, b: &'a mut [u8]) -> Result<&'a mut [u8], ()> { Ok(b) }
    }
    impl Nonce { pub fn assume_unique_for_key(_: [u8; 12]) -> Self { Self } }
    impl<T> From<T> for Aad<T> { fn from(v: T) -> Self { Self(v) } }
}
pub mod digest {
    pub struct Algorithm; pub static SHA256: Algorithm = Algorithm; pub struct Digest([u8; 32]);
    impl AsRef<[u8]> for Digest { fn as_ref(&self) -> &[u8] { &self.0 } }
    pub fn digest(_: &Algorithm, _: &[u8]) -> Digest { Digest([0; 32]) }
}
"#),
    ("base64", r#"
pub trait Engine { fn encode(&self, i: &[u8]) -> String; fn decode(&self, i: &str) -> Result<Vec<u8>, ()>; }
pub mod engine { pub mod general_purpose {
    pub struct B64; pub static URL_SAFE_NO_PAD: B64 = B64;
    impl super::super::Engine for B64 { fn encode(&self, _: &[u8]) -> String { String::new() } fn decode(&self, _: &str) -> Result<Vec<u8>, ()> { Ok(Vec::new()) } }
} }
"#),
    ("serde_json", r#"
#[derive(Clone)] pub struct Value;
impl Value { pub fn get(&self, _: &str) -> Option<&Value> { Some(self) } pub fn is_null(&self) -> bool { false } pub fn as_i64(&self) -> Option<i64> { Some(1) } pub fn as_str(&self) -> Option<&str> { Some("") } }
impl std::fmt::Display for Value { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{{}}") } }
pub fn from_slice(_: &[u8]) -> Result<Value, ()> { Ok(Value) }
#[macro_export] macro_rules! json { ({ $($k:tt : $v:expr),* $(,)? }) => { { $(let _ = &$v;)* $crate::Value } }; ($v:expr) => { { let _ = &$v; $crate::Value } }; ($($tt:tt)*) => { $crate::Value }; }
"#),
];

fn check_sqlx_r2b_rustc(tag: &str, db_rs: &str) {
    let root = std::env::temp_dir().join(format!("r2r_r2b_sqlx_{tag}_{}", std::process::id()));
    let out = root.join("out");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&out).unwrap();
    let sqlx_ext = SQLX_STUB
        .replace("pub struct Error(pub String);", "pub enum Error { Other(String), ColumnDecode { index: String, source: Box<dyn std::error::Error + Send + Sync> } }")
        .replace("write!(f, \"{}\", self.0)", "write!(f, \"{self:?}\")")
        .replace("Error(\"stub\".to_string())", "Error::Other(\"stub\".to_string())");
    fs::write(root.join("serde.rs"), SERDE_PROC_MACRO_STUB).unwrap();
    fs::write(root.join("sqlx.rs"), sqlx_ext).unwrap();
    fs::write(root.join("db.rs"), db_rs).unwrap();
    assert!(Command::new("rustc").args(["--edition", "2021", "--crate-type", "proc-macro", "--crate-name", "serde", "-A", "warnings", "--out-dir"]).arg(&out).arg(root.join("serde.rs")).output().unwrap().status.success());
    let serde_so = fs::read_dir(&out).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.file_name().unwrap().to_string_lossy().starts_with("libserde")).unwrap();
    let mut externs = vec![("serde".to_string(), serde_so)];
    for (cname, src) in std::iter::once(("sqlx", root.join("sqlx.rs"))).chain(EXTRA_STUBS.iter().map(|(n, s)| { let p = root.join(format!("{n}.rs")); fs::write(&p, s).unwrap(); (*n, p) })) {
        let st = Command::new("rustc").args(["--edition", "2021", "--crate-type", "lib", "--crate-name", cname, "-A", "warnings", "--out-dir"]).arg(&out).arg(&src).output().unwrap();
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
fn r2b_mysql_and_postgres_compile_unmodified() {
    check_sqlx_r2b_rustc("r2b_mysql", &emit_db_rs(&build_r2b_ir(SqlAdapter::Mysql)));
    check_sqlx_r2b_rustc("r2b_postgres", &emit_db_rs(&build_r2b_ir(SqlAdapter::Postgres)));
}

const LIVE_R2B_MAIN: &str = r##"mod db;
use db::{
    count_users_by_email, delete_user_by_email, find_user, first_user_by_email, insert_record_audit_log,
    insert_record_note, insert_record_user, insert_user_mq, list_notes_with_user,
    list_users_by_email, open_db_at, pick_user_ssn, pluck_user_phones, prepare_all_queries,
    record_crypto, run_migrations, update_dirty_user, update_user_email, upsert_users,
    user_exists_by_email, AuditLog, CountUsersByEmailParams, DeleteUserByEmailParams,
    FindUserParams, FirstUserByEmailParams, InsertUserMqParams, ListUsersByEmailParams, Note,
    NoteWithUserRef, PickUserSsnParams, UpdateUserEmailParams, User, UserExistsByEmailParams, UserRef,
};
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
    let key_a = b"0123456789abcdef0123456789abcdef";
    let key_b = b"fedcba9876543210fedcba9876543210";
    record_crypto::init_encryption_keys(key_a, None, &[]).unwrap();
    let mut h = open_db_at(":memory:", 1).unwrap();
    block_on(run_migrations(&mut h)).unwrap();
    block_on(prepare_all_queries(&mut h)).unwrap();

    let u1 = User {
        id: 0, ssn: "123-45-6789".into(), email: "Alice@Example.COM".into(), phone: None,
        legacy_note: Some("secret-legacy".into()), password_digest: Some("pw_0123456789".into()), updated_at: 100,
    };
    let u1_id = block_on(insert_record_user(&h, &u1)).unwrap();
    let (raw_ssn, raw_email, raw_phone): (String, String, Option<String>) = h.with_tx(|c| {
        c.query_row("SELECT ssn, email, phone FROM users WHERE id = ?1", (u1_id,), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())
    }).unwrap();
    assert!(raw_ssn.starts_with("sokuryuenc1:") && raw_email.starts_with("sokuryuenc1:"));
    assert_eq!(raw_phone, None);

    let found = block_on(first_user_by_email(&h, &FirstUserByEmailParams { email: "alice@example.com".into() })).unwrap().unwrap();
    let found_dbg = format!("{found:?}");
    assert!(found_dbg.contains("[REDACTED]"), "User Debug must redact encrypted fields: {found_dbg}");
    assert!(!found_dbg.contains("123-45-6789"), "User Debug leaked ssn: {found_dbg}");
    assert!(!found_dbg.contains("alice@example.com"), "User Debug leaked email: {found_dbg}");
    assert!(found_dbg.contains("updated_at: 100"), "User Debug must keep non-encrypted fields: {found_dbg}");
    assert_eq!(found.ssn, "123-45-6789");
    assert_eq!(found.email, "alice@example.com");
    assert_eq!(found.phone, None);
    assert!(block_on(user_exists_by_email(&h, &UserExistsByEmailParams { email: "ALICE@EXAMPLE.COM".into() })).unwrap());
    assert_eq!(block_on(count_users_by_email(&h, &CountUsersByEmailParams { email: "alice@example.com".into() })).unwrap(), 1);
    assert_eq!(block_on(list_users_by_email(&h, &ListUsersByEmailParams { email: "alice@example.com".into() })).unwrap().len(), 1);
    assert_eq!(block_on(pick_user_ssn(&h, &PickUserSsnParams { email: "alice@example.com".into() })).unwrap().as_deref(), Some("123-45-6789"));

    let mut tr = found.clone().track();
    tr.set_phone(Some("555-0100".into()));
    assert_eq!(block_on(update_dirty_user(&h, &tr)).unwrap(), 1);
    assert_eq!(block_on(pluck_user_phones(&h)).unwrap(), vec![Some("555-0100".to_string())]);

    block_on(insert_user_mq(&h, &InsertUserMqParams {
        ssn: "999-00-1111".into(), email: "Bob@Example.COM".into(), phone: None,
        legacy_note: None, password_digest: None, updated_at: 200,
    })).unwrap();
    assert_eq!(block_on(update_user_email(&h, &UpdateUserEmailParams { set_email: "Bob2@Example.COM".into(), old_email: "bob@example.com".into() })).unwrap(), 1);
    assert!(block_on(user_exists_by_email(&h, &UserExistsByEmailParams { email: "bob2@example.com".into() })).unwrap());

    let u1_up = User { id: u1_id, ssn: "111-22-3333".into(), email: "Alice2@Example.COM".into(), ..found.clone() };
    assert!(block_on(upsert_users(&h, &[u1_up])).unwrap() >= 1);
    let u1_after = block_on(first_user_by_email(&h, &FirstUserByEmailParams { email: "alice2@example.com".into() })).unwrap().unwrap();
    assert_eq!(u1_after.ssn, "111-22-3333");

    block_on(insert_record_note(&h, &Note { id: 0, user_id: u1_id, secret_body: "top-secret".into(), public_tag: "pub".into() })).unwrap();
    let joined = block_on(list_notes_with_user(&h)).unwrap();
    let joined_dbg = format!("{:?}", joined[0]);
    assert!(joined_dbg.contains("[REDACTED]"), "NoteWithUser Debug must redact encrypted fields: {joined_dbg}");
    assert!(!joined_dbg.contains("top-secret"), "NoteWithUser Debug leaked secret_body: {joined_dbg}");
    assert!(!joined_dbg.contains("111-22-3333"), "NoteWithUser Debug leaked user.ssn: {joined_dbg}");
    assert!(joined_dbg.contains("public_tag: \"pub\""), "NoteWithUser Debug must keep non-encrypted fields: {joined_dbg}");
    assert_eq!(joined[0].secret_body, "top-secret");
    assert_eq!(joined[0].user.ssn, "111-22-3333");
    let uref = UserRef {
        id: joined[0].user.id,
        ssn: &joined[0].user.ssn,
        email: &joined[0].user.email,
        phone: joined[0].user.phone.as_deref(),
        legacy_note: joined[0].user.legacy_note.as_deref(),
        password_digest: joined[0].user.password_digest.as_deref(),
        updated_at: joined[0].user.updated_at,
    };
    let uref_dbg = format!("{uref:?}");
    assert!(uref_dbg.contains("[REDACTED]"), "UserRef Debug must redact encrypted fields: {uref_dbg}");
    assert!(!uref_dbg.contains("111-22-3333"), "UserRef Debug leaked ssn: {uref_dbg}");
    assert!(!uref_dbg.contains("alice2@example.com"), "UserRef Debug leaked email: {uref_dbg}");
    let jref = NoteWithUserRef {
        id: joined[0].id,
        user_id: joined[0].user_id,
        secret_body: &joined[0].secret_body,
        public_tag: &joined[0].public_tag,
        user: uref,
    };
    let jref_dbg = format!("{jref:?}");
    assert!(jref_dbg.contains("[REDACTED]"), "NoteWithUserRef Debug must redact encrypted fields: {jref_dbg}");
    assert!(!jref_dbg.contains("top-secret"), "NoteWithUserRef Debug leaked secret_body: {jref_dbg}");
    assert!(!jref_dbg.contains("111-22-3333"), "NoteWithUserRef Debug leaked user.ssn: {jref_dbg}");

    h.with_tx(|c| { c.execute("UPDATE users SET legacy_note = 'plain-legacy' WHERE id = ?1", (u1_id,)).map_err(|e| e.to_string()) }).unwrap();
    let leg = block_on(first_user_by_email(&h, &FirstUserByEmailParams { email: "alice2@example.com".into() })).unwrap().unwrap();
    assert_eq!(leg.legacy_note.as_deref(), Some("plain-legacy"));

    let secret = b"tok-signing-secret-material";
    let tok = u1_after.generate_token_for_password_reset(secret).unwrap();
    let (vid, st) = User::verify_token_for_password_reset(secret, &tok).unwrap();
    assert_eq!(vid, u1_id);
    assert!(u1_after.token_state_matches_password_reset(&st));

    assert_eq!(block_on(delete_user_by_email(&h, &DeleteUserByEmailParams { email: "bob2@example.com".into() })).unwrap(), 1);
    assert!(!block_on(user_exists_by_email(&h, &UserExistsByEmailParams { email: "bob2@example.com".into() })).unwrap());

    record_crypto::init_encryption_keys(key_b, None, &[key_a.to_vec()]).unwrap();
    let rotated = block_on(find_user(&h, &FindUserParams { id: u1_id })).unwrap().unwrap();
    assert_eq!(rotated.ssn, "111-22-3333");
    assert_eq!(rotated.email, "alice2@example.com");
    block_on(insert_record_audit_log(&h, &AuditLog { id: 0, action: "ok".into() })).unwrap();
}
"##;

#[test]
fn live_sqlite_r2b_end_to_end_oracle() {
    let db_rs = emit_db_rs(&build_r2b_ir(SqlAdapter::Sqlite));
    let dir = std::env::temp_dir().join(format!("r2r_r2b_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2b_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
ring = "0.17"
base64 = "0.22"
zeroize = "1"
subtle = "2"
"##;
    fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    fs::write(dir.join("src/main.rs"), LIVE_R2B_MAIN).unwrap();
    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    if lock_path.exists() {
        let lock_src = fs::read_to_string(&lock_path).unwrap();
        fs::write(dir.join("Cargo.lock"), lock_src.replace("name = \"sokuryu-app\"", "name = \"r2b_live\"")).unwrap();
    }
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_r2b_live_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_r2b_live_shared"));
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
    assert!(out.status.success(), "live_sqlite_r2b_end_to_end_oracle failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
