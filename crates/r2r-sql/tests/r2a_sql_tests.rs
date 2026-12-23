//! Executable-oracle tests for Wave R2a SQL codegen across SQLite, MySQL, and PostgreSQL:
//! normalizes, optimistic locking, counter caches, accepts_nested_attributes_for, recursive Preload, and FindBatch.

use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    compile, emit_db_rs, FilterOp, IncludeNode, ModelQueryKind, ModelQuerySpec, OrderClause,
    SqlAdapter, SqlIr, WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

const R2A_BASE_DSL: &str = r##"sql "r2a_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "r2a.sqlite3"

  create_table :authors do |t|
    t.string :name, null: false
    t.string :email, null: false
    t.integer :posts_count, null: false, default: 0
  end

  create_table :posts do |t|
    t.bigint :author_id, null: false
    t.bigint :reviewer_id
    t.string :title, null: false
    t.string :body, null: false
    t.integer :lock_version, null: false, default: 0
    t.integer :comments_count, null: false, default: 0
  end

  create_table :comments do |t|
    t.bigint :post_id, null: false
    t.bigint :author_id, null: false
    t.string :body, null: false
    t.integer :lock_version, null: false, default: 0
  end

  model :Author, table: :authors do
    has_many :posts, foreign_key: :author_id
    normalizes :email, with: ->(e) { e.strip.downcase }
    validates :name, presence: true
  end

  model :Post, table: :posts do
    belongs_to :author, foreign_key: :author_id, counter_cache: :posts_count
    belongs_to :reviewer, model: :Author, foreign_key: :reviewer_id
    has_many :comments, foreign_key: :post_id
    validates :title, presence: true
    accepts_nested_attributes_for :comments, allow_destroy: true, reject_if: :all_blank, limit: 3
  end

  model :Comment, table: :comments do
    belongs_to :post, foreign_key: :post_id, counter_cache: true
    belongs_to :author, foreign_key: :author_id
    validates :body, presence: true
  end
end
"##;

fn build_r2a_ir(adapter: SqlAdapter) -> SqlIr {
    let mut ir = compile("r2a.rbst", R2A_BASE_DSL).expect("r2a dsl compiles");
    if let Some(ref mut db) = ir.database {
        db.adapter = adapter;
    }
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "preload_posts_full".to_string(),
        model: "Post".to_string(),
        kind: ModelQueryKind::Preload {
            includes: vec![
                IncludeNode { assoc: "author".to_string(), children: Vec::new() },
                IncludeNode { assoc: "reviewer".to_string(), children: Vec::new() },
                IncludeNode {
                    assoc: "comments".to_string(),
                    children: vec![IncludeNode { assoc: "author".to_string(), children: Vec::new() }],
                },
            ],
            filters: Vec::new(),
            order: vec![OrderClause { column: "id".to_string(), desc: false }],
            has_limit: false,
            has_offset: false,
        },
        line: 1,
    });
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "find_posts_batch".to_string(),
        model: "Post".to_string(),
        kind: ModelQueryKind::FindBatch {
            filters: vec![WhereFilter {
                column: "author_id".to_string(),
                op: FilterOp::Eq,
                param_name: "author_id".to_string(),
                ty: ScalarType::I64,
                negated: false,
                table_alias: None,
            }],
            has_start: true,
            has_finish: true,
            has_batch_size: true,
        },
        line: 2,
    });
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "find_all_posts_batch".to_string(),
        model: "Post".to_string(),
        kind: ModelQueryKind::FindBatch {
            filters: Vec::new(),
            has_start: false,
            has_finish: false,
            has_batch_size: true,
        },
        line: 3,
    });
    ir
}

fn assert_common_r2a_sql(db_rs: &str) {
    assert!(db_rs.contains("pub fn map_persist_err_for("), "missing map_persist_err_for");
    assert!(db_rs.contains("lock_version = COALESCE(lock_version, 0) + 1"), "missing lock_version increment");
    assert!(db_rs.contains("__r2r_stale_object:"), "missing stale object sentinel");
    assert!(db_rs.contains("pub async fn destroy_record_locked_post("), "missing destroy_record_locked_post");
    assert!(db_rs.contains("COALESCE(comments_count, 0) + 1"), "missing comments_count increment");
    assert!(db_rs.contains("CASE WHEN COALESCE(comments_count, 0) > 0 THEN comments_count - 1 ELSE 0 END"), "missing comments_count decrement");
    assert!(db_rs.contains("COALESCE(posts_count, 0) + 1"), "missing posts_count increment");
    assert!(db_rs.contains("pub async fn reset_counters_post_comments("), "missing reset_counters_post_comments");
    assert!(db_rs.contains("pub async fn reset_counters_author_posts("), "missing reset_counters_author_posts");
    assert!(db_rs.contains("pub struct PreloadPostsFullRow"), "missing PreloadPostsFullRow");
    assert!(db_rs.contains("pub struct PreloadPostsFullComments"), "missing PreloadPostsFullComments");
    assert!(db_rs.contains("pub reviewer: Option<Author>"), "nullable BelongsTo must be Option<Author>");
    assert!(db_rs.contains("pub author: Author"), "non-null BelongsTo must be Author");
    assert!(db_rs.contains("WHERE post_id IN ("), "missing child preload IN clause");
    assert!(db_rs.contains("WHERE id IN ("), "missing belongs_to preload IN clause");
    assert!(db_rs.contains("WHERE author_id = :author_id AND id > :after_id AND id <= :finish ORDER BY id ASC LIMIT :batch_size"), "missing filtered FindBatch canonical SQL");
    assert!(db_rs.contains("WHERE id > :after_id ORDER BY id ASC LIMIT :batch_size"), "missing unfiltered FindBatch canonical SQL");
    assert!(db_rs.contains("pub async fn save_with_nested_post_comments("), "missing save_with_nested_post_comments");
    assert!(db_rs.contains("sync_nested child not found for parent"), "missing nested ownership guard");
    assert!(db_rs.contains("pub fn normalize_email("), "missing Author::normalize_email");
}

#[test]
fn r2a_sqlite_mysql_postgres_rustc_oracle() {
    let sq_rs = emit_db_rs(&build_r2a_ir(SqlAdapter::Sqlite));
    assert_common_r2a_sql(&sq_rs);
    assert!(sq_rs.contains("AND lock_version = ?"), "sqlite lock_version predicate");
    assert!(sq_rs.contains("pub fn sync_nested_post_comments_on_conn("), "sqlite sync_nested");
    check_unmodified_db_with_serde_proc_macro("r2a_sqlite_stub", &sq_rs, "rusqlite", RUSQLITE_STUB, None);

    let my_rs = emit_db_rs(&build_r2a_ir(SqlAdapter::Mysql));
    assert_common_r2a_sql(&my_rs);
    assert!(my_rs.contains("AND lock_version = ?"), "mysql lock_version predicate");
    assert!(my_rs.contains("pub async fn sync_nested_post_comments_on_tx("), "mysql sync_nested");
    check_unmodified_db_with_serde_proc_macro("r2a_mysql_stub", &my_rs, "sqlx", SQLX_STUB, None);

    let pg_rs = emit_db_rs(&build_r2a_ir(SqlAdapter::Postgres));
    assert_common_r2a_sql(&pg_rs);
    assert!(pg_rs.contains("AND lock_version = ${idx_ver}"), "pg lock_version predicate");
    assert!(pg_rs.contains("pub async fn sync_nested_post_comments_on_tx("), "pg sync_nested");
    check_unmodified_db_with_serde_proc_macro("r2a_pg_stub", &pg_rs, "sqlx", SQLX_STUB, None);
}

const LIVE_R2A_MAIN: &str = r##"mod db;
use db::{
    destroy_record_comment, destroy_record_locked_post, find_all_posts_batch, find_posts_batch,
    insert_record_author, insert_record_comment, insert_record_post, map_persist_err_for,
    open_db_at, preload_posts_full, prepare_all_queries, reset_counters_post_comments,
    run_migrations, save_with_nested_post_comments, update_dirty_comment, update_dirty_post,
    Author, Comment, FindAllPostsBatchParams, FindPostsBatchParams, LifecycleError, Post,
    PostCommentsNestedAttr,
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
    let mut h = open_db_at(":memory:", 1).expect("open memory sqlite");
    block_on(run_migrations(&mut h)).expect("migrations");
    block_on(prepare_all_queries(&mut h)).expect("prepare queries");

    assert!(block_on(preload_posts_full(&h)).expect("empty preload").is_empty());

    let a1_tr = Author { id: 0, name: "Alice".into(), email: "  ALICE@Example.COM  ".into(), posts_count: 0 }.track_new();
    assert_eq!(a1_tr.record.email, "alice@example.com");
    let a1_id = block_on(insert_record_author(&h, &a1_tr.record)).expect("insert a1");
    let a2_tr = Author { id: 0, name: "Bob".into(), email: "BOB@EXAMPLE.COM".into(), posts_count: 0 }.track_new();
    let a2_id = block_on(insert_record_author(&h, &a2_tr.record)).expect("insert a2");

    let mut p1_tr = Post {
        id: 0, author_id: a1_id, reviewer_id: Some(a2_id),
        title: "First".into(), body: "Body 1".into(), lock_version: 0, comments_count: 0,
    }.track_new();
    let nested_create = vec![
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("Nice".into()), lock_version: Some(0) },
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a2_id), body: Some("Great".into()), lock_version: Some(0) },
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: None, body: Some("   ".into()), lock_version: None },
    ];
    block_on(save_with_nested_post_comments(&h, &mut p1_tr, &nested_create)).expect("atomic nested create");
    let p1_id = p1_tr.record.id;
    assert!(p1_id > 0);

    let pre = block_on(preload_posts_full(&h)).expect("preload posts");
    assert_eq!(pre.len(), 1);
    assert_eq!(pre[0].author.email, "alice@example.com");
    assert_eq!(pre[0].author.posts_count, 1);
    assert_eq!(pre[0].reviewer.as_ref().map(|r| r.name.as_str()), Some("Bob"));
    assert_eq!(pre[0].comments_count, 2);
    assert_eq!(pre[0].comments.len(), 2);
    assert_eq!(pre[0].comments[0].author.name, "Alice");
    assert_eq!(pre[0].comments[1].author.name, "Bob");

    let mut stale_p1 = Post {
        id: p1_id, author_id: a1_id, reviewer_id: Some(a2_id),
        title: "First".into(), body: "Body 1".into(), lock_version: 0, comments_count: 2,
    }.track();
    p1_tr.set_title("First v2".into());
    assert_eq!(block_on(update_dirty_post(&h, &p1_tr)).expect("fresh update"), 1);
    p1_tr.bump_lock_version();
    p1_tr.commit_changes();
    stale_p1.set_title("Stale overwrite".into());
    let stale_err = block_on(update_dirty_post(&h, &stale_p1)).unwrap_err();
    let mapped = map_persist_err_for("Post", stale_err);
    assert!(matches!(mapped, LifecycleError::StaleObject { model: "Post", id, expected_version: 0 } if id == p1_id));
    assert!(mapped.is_stale_object());

    let stale_del = block_on(destroy_record_locked_post(&h, p1_id, 0)).unwrap_err();
    assert!(map_persist_err_for("Post", stale_del).is_stale_object());

    p1_tr.set_title("Should Rollback".into());
    let bad_nested = vec![
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("".into()), lock_version: Some(0) },
    ];
    let rb_err = block_on(save_with_nested_post_comments(&h, &mut p1_tr, &bad_nested)).unwrap_err();
    assert!(rb_err.is_invalid());
    let after_rb = block_on(preload_posts_full(&h)).expect("preload after rollback");
    assert_eq!(after_rb[0].title, "First v2");
    assert_eq!(after_rb[0].lock_version, 1);
    assert_eq!(after_rb[0].comments.len(), 2);

    p1_tr.restore_attributes();
    let too_many = vec![
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("1".into()), lock_version: Some(0) },
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("2".into()), lock_version: Some(0) },
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("3".into()), lock_version: Some(0) },
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("4".into()), lock_version: Some(0) },
    ];
    assert!(block_on(save_with_nested_post_comments(&h, &mut p1_tr, &too_many)).unwrap_err().is_invalid());

    let cid_to_del = after_rb[0].comments[0].id;
    let del_nested = vec![
        PostCommentsNestedAttr { id: Some(cid_to_del), _destroy: true, author_id: None, body: None, lock_version: None },
    ];
    block_on(save_with_nested_post_comments(&h, &mut p1_tr, &del_nested)).expect("nested destroy");
    let after_del = block_on(preload_posts_full(&h)).expect("preload after nested destroy");
    assert_eq!(after_del[0].comments.len(), 1);
    assert_eq!(after_del[0].comments_count, 1);

    let p2_id = block_on(insert_record_post(&h, &Post {
        id: 0, author_id: a1_id, reviewer_id: None,
        title: "Second".into(), body: "Body 2".into(), lock_version: 0, comments_count: 0,
    })).expect("insert p2");
    let p3_id = block_on(insert_record_post(&h, &Post {
        id: 0, author_id: a2_id, reviewer_id: None,
        title: "Third".into(), body: "Body 3".into(), lock_version: 0, comments_count: 0,
    })).expect("insert p3");

    let moved_c_id = block_on(insert_record_comment(&h, &Comment {
        id: 0, post_id: p1_id, author_id: a1_id, body: "Movable".into(), lock_version: 0,
    })).expect("insert movable comment");
    let mut c_tr = Comment { id: moved_c_id, post_id: p1_id, author_id: a1_id, body: "Movable".into(), lock_version: 0 }.track();
    c_tr.set_post_id(p2_id);
    assert_eq!(block_on(update_dirty_comment(&h, &c_tr)).expect("move comment"), 1);
    let after_move = block_on(preload_posts_full(&h)).expect("preload after move");
    assert_eq!(after_move[0].comments_count, 1);
    assert_eq!(after_move[1].comments_count, 1);
    assert!(after_move[1].reviewer.is_none());

    assert_eq!(block_on(destroy_record_comment(&h, moved_c_id)).expect("destroy moved comment"), 1);
    assert_eq!(block_on(reset_counters_post_comments(&h, p2_id)).expect("reset counters"), 1);
    let after_reset = block_on(preload_posts_full(&h)).expect("preload after reset");
    assert_eq!(after_reset[1].comments_count, 0);

    let b1 = block_on(find_all_posts_batch(&h, &FindAllPostsBatchParams { after_id: 0, batch_size: 2 })).expect("batch 1");
    assert_eq!(b1.len(), 2);
    assert_eq!(b1[0].id, p1_id);
    assert_eq!(b1[1].id, p2_id);
    let b2 = block_on(find_all_posts_batch(&h, &FindAllPostsBatchParams { after_id: b1[1].id, batch_size: 2 })).expect("batch 2");
    assert_eq!(b2.len(), 1);
    assert_eq!(b2[0].id, p3_id);
    let bf = block_on(find_posts_batch(&h, &FindPostsBatchParams { author_id: a1_id, after_id: 0, finish: p1_id, batch_size: 10 })).expect("filtered finish batch");
    assert_eq!(bf.len(), 1);
    assert_eq!(bf[0].id, p1_id);

    let p1_surviving_cid = after_del[0].comments[0].id;
    let idor_del = vec![
        PostCommentsNestedAttr { id: Some(p1_surviving_cid), _destroy: true, author_id: None, body: None, lock_version: None },
    ];
    let mut p2_tr = Post {
        id: p2_id, author_id: a1_id, reviewer_id: None,
        title: "Second".into(), body: "Body 2".into(), lock_version: 0, comments_count: 0,
    }.track();
    let idor_err = block_on(save_with_nested_post_comments(&h, &mut p2_tr, &idor_del)).unwrap_err();
    assert!(idor_err.to_string().contains("sync_nested child not found for parent"), "unexpected IDOR err: {idor_err}");
    let after_idor = block_on(preload_posts_full(&h)).expect("preload after IDOR");
    assert_eq!(after_idor[0].comments.len(), 1, "p1 child must survive cross-parent _destroy");
    assert_eq!(after_idor[0].comments[0].id, p1_surviving_cid);

    let mut new_rb_tr = Post {
        id: 0, author_id: a1_id, reviewer_id: None,
        title: "RollbackCreate".into(), body: "Body RB".into(), lock_version: 0, comments_count: 0,
    }.track_new();
    let bad_child = vec![
        PostCommentsNestedAttr { id: None, _destroy: false, author_id: Some(a1_id), body: Some("".into()), lock_version: Some(0) },
    ];
    let create_rb_err = block_on(save_with_nested_post_comments(&h, &mut new_rb_tr, &bad_child)).unwrap_err();
    assert!(create_rb_err.is_invalid());
    assert_eq!(new_rb_tr.record.id, 0, "create rollback must restore in-memory pk to 0");

    assert_eq!(block_on(destroy_record_locked_post(&h, p3_id, 0)).expect("locked destroy"), 1);
}
"##;

#[test]
fn live_sqlite_r2a_end_to_end_oracle() {
    let db_rs = emit_db_rs(&build_r2a_ir(SqlAdapter::Sqlite));
    let dir = std::env::temp_dir().join(format!("r2r_r2a_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2a_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), LIVE_R2A_MAIN).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let mut out = Command::new("cargo")
        .args(["run", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline") || err.contains("no matching package named") || err.contains("cannot access the network") {
            out = Command::new("cargo")
                .args(["run", "--manifest-path"])
                .arg(dir.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .output()
                .unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "live SQLite R2a binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
