//! Tests and executable oracles for Wave R2b-2a Multi-DB read-replica routing,
//! `DbRole` scoping, and runtime write-guarding across SQLite, MySQL, and Postgres.

use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    compile, emit_db_rs, FilterOp, ModelQueryKind, ModelQuerySpec, SqlAdapter, SqlIr, WhereFilter,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const MULTIDB_DSL: &str = r##"sql "multidb_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "primary.db", pool: 4, reading_path: "replica.db", reading_env: "READ_DB", reading_pool: 12
  create_table :users do |t|
    t.string :name, null: false
  end
  create_table :audit_logs do |t|
    t.string :action, null: false
  end
  create_table :posts do |t|
    t.bigint :user_id, null: false
    t.string :title, null: false
  end
  record :UserRow do
    field :id, :i64
    field :name, :string
  end
  query :list_users_by_sql, returns: list(:UserRow), sql: "SELECT id, name FROM users ORDER BY id ASC"
  execute :exec_bump_user, args: { id: :i64, name: :string }, sql: "UPDATE users SET name = :name WHERE id = :id"
  model :User, table: :users do
    connects_to database: { writing: :primary, reading: :replica }
    has_many :posts, foreign_key: :user_id, dependent: :delete_all
  end
  model :Post, table: :posts do
    belongs_to :user, foreign_key: :user_id
  end
  model :AuditLog, table: :audit_logs do end
end"##;

fn wf_i64(col: &str, param: &str) -> WhereFilter {
    WhereFilter {
        column: col.into(),
        op: FilterOp::Eq,
        param_name: param.into(),
        ty: ScalarType::I64,
        negated: false,
        table_alias: None,
    }
}

fn build_multidb_ir(adapter: SqlAdapter) -> SqlIr {
    let mut ir = compile("multidb.rbst", MULTIDB_DSL).expect("multidb dsl compiles");
    if let Some(ref mut db) = ir.database {
        db.adapter = adapter;
        if matches!(adapter, SqlAdapter::Mysql | SqlAdapter::Postgres) {
            db.path = None;
            db.reading_path = None;
            db.url = Some(format!("{}://rw@localhost/app", adapter.as_str()));
            db.reading_url = Some(format!("{}://ro@localhost/app", adapter.as_str()));
            db.env = Some("DATABASE_URL".into());
            db.reading_env = Some("READ_URL".into());
        }
    }
    let queries = [
        ("find_user", "User", ModelQueryKind::Find { eager_load: None }),
        ("list_users", "User", ModelQueryKind::List {
            filters: vec![], joins: vec![], distinct: false, order: vec![],
            has_limit: false, has_offset: false, reverse_rows: false, eager_load: None,
        }),
        ("count_users", "User", ModelQueryKind::Count { filters: vec![], joins: vec![], distinct: false }),
        ("user_exists", "User", ModelQueryKind::Exists { filters: vec![wf_i64("id", "id")], joins: vec![] }),
        ("first_user", "User", ModelQueryKind::First { filters: vec![], joins: vec![], order: vec![], bang: false }),
        ("pick_user_name", "User", ModelQueryKind::Pick { column: "name".into(), filters: vec![wf_i64("id", "id")], joins: vec![], order: vec![] }),
        ("pluck_user_names", "User", ModelQueryKind::Pluck { column: "name".into(), distinct: false, filters: vec![], joins: vec![], order: vec![], has_limit: false }),
        ("paginate_users", "User", ModelQueryKind::Paginate { filters: vec![], order: vec![], eager_load: None }),
        ("insert_user_mq", "User", ModelQueryKind::Insert { columns: vec!["name".into()], returning_col: None, on_duplicate_skip: false }),
        ("upsert_users", "User", ModelQueryKind::UpsertAll { columns: vec!["id".into(), "name".into()], conflict_cols: vec!["id".into()], update_cols: vec!["name".into()] }),
        ("update_all_users", "User", ModelQueryKind::UpdateAll { set_columns: vec!["name".into()], touch_updated_at: false, filters: vec![wf_i64("id", "id")] }),
        ("delete_all_users", "User", ModelQueryKind::DeleteAll { filters: vec![wf_i64("id", "id")] }),
        ("destroy_user", "User", ModelQueryKind::Destroy),
        ("find_audit_log", "AuditLog", ModelQueryKind::Find { eager_load: None }),
        ("list_audit_logs", "AuditLog", ModelQueryKind::List {
            filters: vec![], joins: vec![], distinct: false, order: vec![],
            has_limit: false, has_offset: false, reverse_rows: false, eager_load: None,
        }),
    ];
    for (i, (fn_name, model, kind)) in queries.into_iter().enumerate() {
        ir.model_queries.push(ModelQuerySpec {
            fn_name: fn_name.into(),
            model: model.into(),
            kind,
            line: i + 1,
        });
    }
    ir
}

fn fn_body<'a>(db_rs: &'a str, sig: &str) -> &'a str {
    let after = db_rs
        .split(sig)
        .nth(1)
        .unwrap_or_else(|| panic!("missing function `{sig}`"));
    after.split("\n}\n").next().unwrap_or(after)
}

#[test]
fn multidb_codegen_constants_role_routing_and_write_guards() {
    let sq_rs = emit_db_rs(&build_multidb_ir(SqlAdapter::Sqlite));
    assert!(sq_rs.contains("pub const DB_READING_ENV_VAR: &str = \"READ_DB\";"));
    assert!(sq_rs.contains("pub const DB_READING_DEFAULT_PATH: &str = \"replica.db\";"));
    assert!(sq_rs.contains("pub const DB_READING_DEFAULT_URL: &str = \"\";"));
    assert!(sq_rs.contains("pub const DB_READING_DEFAULT_POOL: u32 = 12;"));
    assert!(sq_rs.contains("pub const DB_HAS_READ_REPLICA: bool = true;"));
    assert!(sq_rs.contains("pub enum DbRole { Writing, Reading }"));
    assert!(sq_rs.contains("pub async fn with_db_role<F, T>"));
    assert!(sq_rs.contains("pub fn guard_write_role(role: DbRole) -> Result<(), String>"));
    assert!(sq_rs.contains("pub fn open_db_with_replica("));
    assert!(sq_rs.contains("fn lock_for_read(&self, role: DbRole)"));
    assert!(sq_rs.contains("pub fn has_read_replica(&self) -> bool"));
    assert!(sq_rs.contains("pub fn read_target(&self) -> &str"));
    assert!(fn_body(&sq_rs, "pub async fn find_user(").contains("lock_for_read(current_db_role_or(DbRole::Reading))"));
    assert!(fn_body(&sq_rs, "pub async fn paginate_users(").contains("lock_for_read(current_db_role_or(DbRole::Reading))"));
    assert!(fn_body(&sq_rs, "pub async fn user_exists(").contains("lock_for_read(current_db_role_or(DbRole::Reading))"));
    assert!(fn_body(&sq_rs, "pub async fn find_audit_log(").contains("lock_for_read(current_db_role())"));
    assert!(fn_body(&sq_rs, "pub async fn list_users_by_sql(").contains("lock_for_read(current_db_role())"));
    assert!(fn_body(&sq_rs, "pub fn with_tx<").contains("guard_write_role(current_db_role())?"));
    assert!(fn_body(&sq_rs, "pub async fn exec_bump_user(").contains("guard_write_role(current_db_role())?"));
    assert!(fn_body(&sq_rs, "pub async fn insert_user_mq(").contains("guard_write_role(current_db_role())?"));
    assert!(fn_body(&sq_rs, "pub async fn upsert_users(").contains("guard_write_role(current_db_role())?"));
    assert!(fn_body(&sq_rs, "pub async fn destroy_user(").contains("guard_write_role(current_db_role())?"));

    for adapter in [SqlAdapter::Mysql, SqlAdapter::Postgres] {
        let rs = emit_db_rs(&build_multidb_ir(adapter));
        let tag = adapter.as_str();
        let expected_url = format!("{tag}://ro@localhost/app");
        assert!(rs.contains("pub const DB_READING_ENV_VAR: &str = \"READ_URL\";"), "{tag}");
        assert!(rs.contains(&format!("pub const DB_READING_DEFAULT_URL: &str = \"{expected_url}\";")), "{tag}");
        assert!(rs.contains("pub const DB_READING_DEFAULT_PATH: &str = \"\";"), "{tag}");
        assert!(rs.contains("pub const DB_READING_DEFAULT_POOL: u32 = 12;"), "{tag}");
        assert!(rs.contains("pub const DB_HAS_READ_REPLICA: bool = true;"), "{tag}");
        assert!(rs.contains("pub fn write_pool(&self)"), "{tag}");
        assert!(rs.contains("pub fn read_pool(&self)"), "{tag}");
        assert!(rs.contains("pub fn pool_for(&self, role: DbRole)"), "{tag}");
        assert!(rs.contains("pub fn has_read_replica(&self) -> bool"), "{tag}");
        assert!(fn_body(&rs, "pub async fn begin_tx(").contains("guard_write_role(current_db_role())?"), "{tag}");
        assert!(fn_body(&rs, "pub async fn find_user(").contains("handle.pool_for(current_db_role_or(DbRole::Reading))"), "{tag}");
        assert!(fn_body(&rs, "pub async fn first_user(").contains("handle.pool_for(current_db_role_or(DbRole::Reading))"), "{tag}");
        assert!(fn_body(&rs, "pub async fn paginate_users(").contains("handle.pool_for(current_db_role_or(DbRole::Reading))"), "{tag}");
        assert!(fn_body(&rs, "pub async fn find_audit_log(").contains("handle.pool_for(current_db_role())"), "{tag}");
        assert!(fn_body(&rs, "pub async fn list_users_by_sql(").contains("handle.pool_for(current_db_role())"), "{tag}");
        assert!(fn_body(&rs, "pub async fn exec_bump_user(").contains("guard_write_role(current_db_role())?"), "{tag}");
        assert!(fn_body(&rs, "pub async fn exec_bump_user(").contains("handle.write_pool()"), "{tag}");
        assert!(fn_body(&rs, "pub async fn insert_user_mq(").contains("guard_write_role(current_db_role())?"), "{tag}");
        assert!(fn_body(&rs, "pub async fn insert_user_mq(").contains("handle.write_pool()"), "{tag}");
        assert!(fn_body(&rs, "pub async fn upsert_users(").contains("guard_write_role(current_db_role())?"), "{tag}");
        assert!(fn_body(&rs, "pub async fn destroy_user(").contains("guard_write_role(current_db_role())?"), "{tag}");
    }
}

#[test]
fn single_db_without_replica_preserves_backwards_compatibility() {
    let single_dsl = r##"sql "single_app", version: "0.1.0" do
  database :sqlite, path: "single.db"
  create_table :items do |t| t.string :title, null: false end
  model :Item, table: :items do end
end"##;
    let mut ir = compile("single.rbst", single_dsl).unwrap();
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "find_item".into(),
        model: "Item".into(),
        kind: ModelQueryKind::Find { eager_load: None },
        line: 1,
    });
    for adapter in [SqlAdapter::Sqlite, SqlAdapter::Mysql, SqlAdapter::Postgres] {
        ir.database.as_mut().unwrap().adapter = adapter;
        let rs = emit_db_rs(&ir);
        assert!(rs.contains("pub const DB_HAS_READ_REPLICA: bool = false;"));
        assert!(rs.contains("pub const DB_READING_ENV_VAR: &str = \"\";"));
        assert!(rs.contains("pub const DB_READING_DEFAULT_PATH: &str = \"\";"));
        assert!(rs.contains("pub const DB_READING_DEFAULT_URL: &str = \"\";"));
        assert!(fn_body(&rs, "pub async fn find_item(").contains("current_db_role()"));
        assert!(!fn_body(&rs, "pub async fn find_item(").contains("DbRole::Reading"));
        if adapter == SqlAdapter::Sqlite {
            assert!(rs.contains("pub fn open_db_at(target: &str, reader_count: usize)"));
            check_unmodified_db_with_serde_proc_macro("r2b2_single_sq", &rs, "rusqlite", RUSQLITE_STUB, None);
        } else {
            check_unmodified_db_with_serde_proc_macro(&format!("r2b2_single_{}", adapter.as_str()), &rs, "sqlx", SQLX_STUB, None);
        }
    }
}

#[test]
fn multidb_mysql_and_postgres_compile_and_run_oracle_checks() {
    let driver = r##"
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    fn block_on<F: Future>(f: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = pin!(f);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("stub future must resolve synchronously"),
        }
    }
    assert!(db::DB_HAS_READ_REPLICA);
    assert_eq!(db::DB_READING_ENV_VAR, "READ_URL");
    assert_eq!(db::DB_READING_DEFAULT_POOL, 12);
    assert_eq!(db::current_db_role(), db::DbRole::Writing);
    assert_eq!(db::current_db_role_or(db::DbRole::Reading), db::DbRole::Reading);
    assert!(db::guard_write_role(db::DbRole::Writing).is_ok());
    let err = db::guard_write_role(db::DbRole::Reading).unwrap_err();
    assert!(err.contains("ReadOnlyError"), "unexpected: {err}");
    std::env::set_var("DATABASE_URL", "db://rw");
    std::env::set_var("READ_URL", "db://ro");
    let handle = block_on(db::open_db()).unwrap();
    assert!(handle.has_read_replica());
    assert_eq!(handle.reading_target.as_deref(), Some("db://ro"));
    let _ = handle.write_pool();
    let _ = handle.read_pool();
    let _ = handle.pool_for(db::DbRole::Writing);
    let _ = handle.pool_for(db::DbRole::Reading);
    let tx_err = block_on(db::with_db_role(db::DbRole::Reading, async {
        assert_eq!(db::current_db_role(), db::DbRole::Reading);
        assert_eq!(db::current_db_role_or(db::DbRole::Writing), db::DbRole::Reading);
        handle.begin_tx().await.map(|_| ())
    })).unwrap_err();
    assert!(tx_err.contains("ReadOnlyError"), "unexpected tx_err: {tx_err}");
    assert_eq!(db::current_db_role(), db::DbRole::Writing);
"##;
    let my_rs = emit_db_rs(&build_multidb_ir(SqlAdapter::Mysql));
    let pg_rs = emit_db_rs(&build_multidb_ir(SqlAdapter::Postgres));
    check_unmodified_db_with_serde_proc_macro("r2b2_mysql_oracle", &my_rs, "sqlx", SQLX_STUB, Some(driver));
    check_unmodified_db_with_serde_proc_macro("r2b2_pg_oracle", &pg_rs, "sqlx", SQLX_STUB, Some(driver));
}

const LIVE_SQLITE_ORACLE_MAIN: &str = r##"mod db;
use db::{
    current_db_role, current_db_role_or, db_tx, db_tx_async, delete_all_users, destroy_user,
    exec_bump_user, find_audit_log, find_user, guard_write_role, insert_record_audit_log,
    insert_record_user, insert_user_mq, list_users, list_users_by_sql, open_db_with_replica,
    paginate_users, pick_user_name, pluck_user_names, prepare_all_queries, run_migrations,
    update_all_users, update_dirty_user, upsert_users, user_exists, with_db_role, AuditLog,
    DbRole, DeleteAllUsersParams, DestroyUserParams, ExecBumpUserParams, FindAuditLogParams,
    FindUserParams, InsertUserMqParams, PickUserNameParams, UpdateAllUsersParams, User,
    UserExistsParams,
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
    let base = std::env::temp_dir().join(format!("r2b2_sqlite_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let primary_path = base.join("primary.db");
    let replica_path = base.join("replica.db");

    {
        let mut rep = db::open_db_at(replica_path.to_str().unwrap(), 1).unwrap();
        block_on(run_migrations(&mut rep)).unwrap();
        block_on(insert_record_user(&rep, &User { id: 0, name: "replica-alice".into() })).unwrap();
        block_on(insert_record_audit_log(&rep, &AuditLog { id: 0, action: "replica-audit".into() })).unwrap();
    }

    let mut h = open_db_with_replica(primary_path.to_str().unwrap(), Some(replica_path.to_str().unwrap()), 2).unwrap();
    assert!(h.has_read_replica());
    assert_eq!(h.read_target(), replica_path.to_str().unwrap());
    block_on(run_migrations(&mut h)).unwrap();
    block_on(prepare_all_queries(&mut h)).unwrap();
    let uid = block_on(insert_record_user(&h, &User { id: 0, name: "primary-alice".into() })).unwrap();
    let aid = block_on(insert_record_audit_log(&h, &AuditLog { id: 0, action: "primary-audit".into() })).unwrap();

    assert_eq!(block_on(find_user(&h, &FindUserParams { id: uid })).unwrap().unwrap().name, "replica-alice");
    assert_eq!(block_on(list_users(&h)).unwrap()[0].name, "replica-alice");
    assert_eq!(block_on(pick_user_name(&h, &PickUserNameParams { id: uid })).unwrap().as_deref(), Some("replica-alice"));
    assert_eq!(block_on(pluck_user_names(&h)).unwrap(), vec!["replica-alice".to_string()]);
    assert_eq!(block_on(paginate_users(&h, 1, 10)).unwrap().items[0].name, "replica-alice");
    assert!(block_on(user_exists(&h, &UserExistsParams { id: uid })).unwrap());

    let u_primary = block_on(with_db_role(DbRole::Writing, find_user(&h, &FindUserParams { id: uid }))).unwrap().unwrap();
    assert_eq!(u_primary.name, "primary-alice");

    assert_eq!(block_on(find_audit_log(&h, &FindAuditLogParams { id: aid })).unwrap().unwrap().action, "primary-audit");
    let a_rep = block_on(with_db_role(DbRole::Reading, find_audit_log(&h, &FindAuditLogParams { id: aid }))).unwrap().unwrap();
    assert_eq!(a_rep.action, "replica-audit");

    assert_eq!(block_on(list_users_by_sql(&h)).unwrap()[0].name, "primary-alice");
    let q_rep = block_on(with_db_role(DbRole::Reading, list_users_by_sql(&h))).unwrap();
    assert_eq!(q_rep[0].name, "replica-alice");

    block_on(with_db_role(DbRole::Reading, async {
        assert_eq!(current_db_role(), DbRole::Reading);
        assert_eq!(current_db_role_or(DbRole::Writing), DbRole::Reading);
        assert!(guard_write_role(current_db_role()).unwrap_err().contains("ReadOnlyError"));
        assert!(insert_record_user(&h, &User { id: 0, name: "x".into() }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(insert_user_mq(&h, &InsertUserMqParams { name: "x".into() }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(exec_bump_user(&h, &ExecBumpUserParams { id: uid, name: "x".into() }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(update_all_users(&h, &UpdateAllUsersParams { set_name: "x".into(), id: uid }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(delete_all_users(&h, &DeleteAllUsersParams { id: uid }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(destroy_user(&h, &DestroyUserParams { id: uid }).await.unwrap_err().contains("ReadOnlyError"));
        assert!(upsert_users(&h, &[]).await.unwrap_err().contains("ReadOnlyError"));
        let mut tr = u_primary.clone().track();
        tr.set_name("x".into());
        assert!(update_dirty_user(&h, &tr).await.unwrap_err().contains("ReadOnlyError"));
        assert!(h.with_tx(|_| Ok(())).unwrap_err().contains("ReadOnlyError"));
        assert!(db_tx(&h, |_| Ok(())).await.unwrap_err().contains("ReadOnlyError"));
        assert!(db_tx_async(&h, |_| Ok(())).await.unwrap_err().contains("ReadOnlyError"));
        with_db_role(DbRole::Writing, async {
            assert_eq!(current_db_role(), DbRole::Writing);
        }).await;
        assert_eq!(current_db_role(), DbRole::Reading);
    }));
    assert_eq!(current_db_role(), DbRole::Writing);

    let mem_h = open_db_with_replica(":memory:", Some(replica_path.to_str().unwrap()), 1).unwrap();
    assert!(mem_h.has_read_replica());
    assert_eq!(block_on(find_user(&mem_h, &FindUserParams { id: uid })).unwrap().unwrap().name, "replica-alice");
    let _ = std::fs::remove_dir_all(&base);
}
"##;

#[test]
fn live_sqlite_multidb_replica_and_write_guard_oracle() {
    let db_rs = emit_db_rs(&build_multidb_ir(SqlAdapter::Sqlite));
    let dir = std::env::temp_dir().join(format!("r2r_r2b2_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2b2_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
"##;
    fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    fs::write(dir.join("src/main.rs"), LIVE_SQLITE_ORACLE_MAIN).unwrap();
    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    if lock_path.exists() {
        let lock_src = fs::read_to_string(&lock_path).unwrap();
        fs::write(dir.join("Cargo.lock"), lock_src.replace("name = \"sokuryu-app\"", "name = \"r2b2_live\"")).unwrap();
    }
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_r2b2_live_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_r2b2_live_shared"));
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
    assert!(
        out.status.success(),
        "live_sqlite_multidb_replica_and_write_guard_oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
