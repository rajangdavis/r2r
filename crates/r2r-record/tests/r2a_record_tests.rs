//! Unit, compile-time diagnostic, and executable-oracle tests for Wave R2a
//! ActiveRecord features inside `r2r-record`.

use r2r_core::prism_util::ParsedFile;
use r2r_core::types::ScalarType;
use r2r_record::{
    apply_sti_filters, counter_cache_column, emit_standalone_models_rs, lower_normalize_expr,
    model_locking_column, parse_model_call, parse_table_call, validate_models_and_serializers,
    FilterOp, IncludeNode, ModelQueryKind, ModelQuerySpec, SchemaSpec, SqlIr, StrictLoadingMode,
    WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_r2a".into(), "0.1.0".into(), "test.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" => {
                let tbl = parse_table_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?;
                ir.schema.get_or_insert_with(|| SchemaSpec::empty("test.rbst")).tables.push(tbl);
            }
            "model" => ir.models.push(parse_model_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?),
            other => return Err(format!("unexpected {other}")),
        }
    }
    validate_models_and_serializers("test.rbst", &ir).map_err(|e| format!("{e:?}"))?;
    Ok(ir)
}

#[test]
fn counter_cache_parses_validates_and_rejects_invalid() {
    let ok_dsl = r##"
create_table :posts do |t|
  t.string :title, null: false
  t.integer :comments_count, null: false
  t.integer :custom_cnt, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
  t.string :body, null: false
end
create_table :reviews do |t|
  t.bigint :post_id, null: false
  t.string :body, null: false
end
model :Post, table: :posts do
  has_many :comments
end
model :Comment, table: :comments do
  belongs_to :post, counter_cache: true
end
model :Review, table: :reviews do
  belongs_to :post, counter_cache: :custom_cnt
end
"##;
    let ir = parse_ir(ok_dsl).expect("valid counter_cache DSL");
    let comment = ir.models.iter().find(|m| m.name == "Comment").unwrap();
    let review = ir.models.iter().find(|m| m.name == "Review").unwrap();
    assert_eq!(counter_cache_column(comment, &comment.associations[0]).as_deref(), Some("comments_count"));
    assert_eq!(counter_cache_column(review, &review.associations[0]).as_deref(), Some("custom_cnt"));

    let missing_col = r##"
create_table :posts do |t|
  t.string :title, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
end
model :Post, table: :posts do
  has_many :comments
end
model :Comment, table: :comments do
  belongs_to :post, counter_cache: true
end
"##;
    let err = parse_ir(missing_col).unwrap_err();
    assert!(err.contains("E-MODEL-COUNTER-CACHE"), "expected E-MODEL-COUNTER-CACHE, got: {err}");

    let on_has_many = r##"
create_table :posts do |t|
  t.integer :comments_count, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
end
model :Post, table: :posts do
  has_many :comments, counter_cache: true
end
model :Comment, table: :comments do
  belongs_to :post
end
"##;
    let err2 = parse_ir(on_has_many).unwrap_err();
    assert!(err2.contains("E-MODEL-COUNTER-CACHE"), "expected E-MODEL-COUNTER-CACHE, got: {err2}");

    let non_int = r##"
create_table :posts do |t|
  t.string :comments_count, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
end
model :Post, table: :posts do
  has_many :comments
end
model :Comment, table: :comments do
  belongs_to :post, counter_cache: true
end
"##;
    let err3 = parse_ir(non_int).unwrap_err();
    assert!(err3.contains("E-MODEL-COUNTER-CACHE"), "expected E-MODEL-COUNTER-CACHE, got: {err3}");
}

#[test]
fn strict_loading_and_preload_tree_validation() {
    let dsl = r##"
create_table :users do |t|
  t.string :name, null: false
end
create_table :posts do |t|
  t.bigint :user_id, null: false
  t.string :title, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
  t.string :body, null: false
end
model :User, table: :users do
  strict_loading :n_plus_one_only
  has_many :posts
end
model :Post, table: :posts do
  strict_loading true
  belongs_to :user
  has_many :comments
end
model :Comment, table: :comments do
  strict_loading false
  belongs_to :post
end
"##;
    let mut ir = parse_ir(dsl).expect("valid strict_loading DSL");
    assert_eq!(ir.models[0].strict_loading, StrictLoadingMode::NPlusOneOnly);
    assert!(ir.models[0].strict_loading.is_enabled());
    assert_eq!(ir.models[1].strict_loading, StrictLoadingMode::All);
    assert_eq!(ir.models[2].strict_loading, StrictLoadingMode::None);
    assert!(!ir.models[2].strict_loading.is_enabled());

    ir.model_queries.push(ModelQuerySpec {
        fn_name: "users_with_posts_comments".into(),
        model: "User".into(),
        kind: ModelQueryKind::Preload {
            includes: vec![IncludeNode {
                assoc: "posts".into(),
                children: vec![IncludeNode { assoc: "comments".into(), children: vec![] }],
            }],
            filters: vec![WhereFilter {
                column: "name".into(),
                op: FilterOp::Eq,
                param_name: "name".into(),
                ty: ScalarType::String,
                table_alias: None,
                negated: false,
            }],
            order: vec![],
            has_limit: true,
            has_offset: false,
        },
        line: 1,
    });
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "posts_batch".into(),
        model: "Post".into(),
        kind: ModelQueryKind::FindBatch {
            filters: vec![WhereFilter {
                column: "title".into(),
                op: FilterOp::Eq,
                param_name: "title".into(),
                ty: ScalarType::String,
                table_alias: None,
                negated: false,
            }],
            has_start: true,
            has_finish: false,
            has_batch_size: true,
        },
        line: 2,
    });
    validate_models_and_serializers("test.rbst", &ir).expect("valid Preload and FindBatch queries");

    ir.model_queries[0].kind = ModelQueryKind::Preload {
        includes: vec![IncludeNode {
            assoc: "posts".into(),
            children: vec![IncludeNode { assoc: "nonexistent".into(), children: vec![] }],
        }],
        filters: vec![],
        order: vec![],
        has_limit: false,
        has_offset: false,
    };
    let perr = validate_models_and_serializers("test.rbst", &ir).unwrap_err();
    assert!(format!("{perr:?}").contains("E-MODEL-QUERY"));

    let mut sti_model = ir.models[1].clone();
    sti_model.inherits_from = Some("BasePost".into());
    let mut k = ModelQueryKind::FindBatch { filters: vec![], has_start: false, has_finish: false, has_batch_size: false };
    apply_sti_filters(&mut k, &sti_model);
    if let ModelQueryKind::FindBatch { filters, .. } = k {
        assert_eq!(filters.len(), 1);
        assert_eq!(filters[0].column, "type");
    } else {
        panic!("expected FindBatch");
    }
}

#[test]
fn negative_diagnostics_for_normalize_nested_lock_strict() {
    let bad_norm_col = r##"
create_table :users do |t|
  t.string :email, null: false
end
model :User, table: :users do
  normalizes :missing_col, with: ->(v) { v.strip }
end
"##;
    assert!(parse_ir(bad_norm_col).unwrap_err().contains("E-MODEL-NORMALIZE"));

    let bad_norm_op = r##"
create_table :users do |t|
  t.string :email, null: false
end
model :User, table: :users do
  normalizes :email, with: ->(v) { v.system_call }
end
"##;
    assert!(parse_ir(bad_norm_op).unwrap_err().contains("E-MODEL-NORMALIZE"));

    let bad_nested_assoc = r##"
create_table :posts do |t|
  t.string :title, null: false
end
model :Post, table: :posts do
  accepts_nested_attributes_for :ghosts
end
"##;
    assert!(parse_ir(bad_nested_assoc).unwrap_err().contains("E-MODEL-NESTED"));

    let bad_nested_limit = r##"
create_table :posts do |t|
  t.string :title, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
end
model :Post, table: :posts do
  has_many :comments
  accepts_nested_attributes_for :comments, limit: 0
end
model :Comment, table: :comments do
  belongs_to :post
end
"##;
    assert!(parse_ir(bad_nested_limit).unwrap_err().contains("E-MODEL-NESTED"));

    let bad_nested_method = r##"
create_table :posts do |t|
  t.string :title, null: false
end
create_table :comments do |t|
  t.bigint :post_id, null: false
end
model :Post, table: :posts do
  has_many :comments
  accepts_nested_attributes_for :comments, reject_if: :missing_pred?
end
model :Comment, table: :comments do
  belongs_to :post
end
"##;
    assert!(parse_ir(bad_nested_method).unwrap_err().contains("E-MODEL-NESTED"));

    let bad_lock_col = r##"
create_table :posts do |t|
  t.string :title, null: false
end
model :Post, table: :posts do
  locking_column :title
end
"##;
    assert!(parse_ir(bad_lock_col).unwrap_err().contains("E-MODEL-LOCK"));

    let bad_strict = r##"
create_table :posts do |t|
  t.string :title, null: false
end
model :Post, table: :posts do
  strict_loading :bogus
end
"##;
    assert!(parse_ir(bad_strict).unwrap_err().contains("E-MODEL-STRICT"));

    assert!(lower_normalize_expr("v", "v.strip.downcase.squeeze(\" \")", true).is_ok());
    assert!(lower_normalize_expr("v", "v.eval(\"bad\")", true).is_err());
}

const ORACLE_DSL: &str = r##"
create_table :users do |t|
  t.string :email, null: false
  t.string :nickname
  t.string :role
  t.string :phone, null: false
  t.integer :score, null: false
  t.bigint :lock_version, null: false
end

create_table :articles do |t|
  t.string :title, null: false
  t.bigint :lock_version, null: false
end

create_table :notes do |t|
  t.bigint :article_id, null: false
  t.string :body, null: false
  t.string :tag
end

create_table :tags do |t|
  t.bigint :article_id, null: false
  t.string :label, null: false
  t.bigint :custom_ver, null: false
end

model :User, table: :users do
  normalizes :email, with: ->(v) { v.strip.downcase }
  normalizes :nickname, with: ->(v) { v.strip.squeeze(" ") }, apply_to_nil: false
  normalizes :role, with: ->(v) { v.replace("member") }, apply_to_nil: true
  normalizes :phone do |v|
    v.delete("-").delete_prefix("+1").tr("A-Z", "a-z").chomp("!")
  end
  normalizes :score, with: ->(v) { v.abs }
  validates :email, presence: true, format: { with: "^[a-z0-9._%+-]+@[a-z0-9.-]+$" }
end

model :Article, table: :articles do
  locking_column false
  has_many :notes
  has_many :tags
  accepts_nested_attributes_for :notes, allow_destroy: true, reject_if: :all_blank, limit: 2
  accepts_nested_attributes_for :tags, reject_if: :is_spam?
end

model :Note, table: :notes do
  belongs_to :article
  normalizes :body, with: ->(v) { v.strip }
  validates :body, presence: true, length: { minimum: 3 }
end

model :Tag, table: :tags do
  locking_column :custom_ver
  belongs_to :article
  def is_spam?
    label == "spam"
  end
end
"##;

const ORACLE_MAIN: &str = r##"
mod models;
use models::*;

fn main() {
    assert_eq!(User::LOCKING_COLUMN, Some("lock_version"));
    assert_eq!(Article::LOCKING_COLUMN, None);
    assert_eq!(User::normalize_email_str("  Alice@Example.COM  "), "alice@example.com");

    let mut u = User {
        id: 1,
        email: "foo@bar.com".into(),
        nickname: None,
        role: None,
        phone: "+1-555-ABC!".into(),
        score: -42,
        lock_version: 3,
    }.track();

    u.set_email("  FOO@BAR.COM  ".into());
    assert_eq!(u.dirty_bits(), 0, "normalizing to identical value must not mark dirty");
    assert_eq!(u.record.email, "foo@bar.com");

    u.set_email("  NEW@BAR.COM ".into());
    assert_eq!(u.record.email, "new@bar.com");
    assert_eq!(u.dirty_bits(), User::DIRTY_EMAIL);

    u.set_nickname(None);
    assert_eq!(u.record.nickname, None, "apply_to_nil: false preserves None");
    u.set_nickname(Some("  hi   there  ".into()));
    assert_eq!(u.record.nickname.as_deref(), Some("hi there"));

    u.set_role(None);
    assert_eq!(u.record.role.as_deref(), Some("member"), "apply_to_nil: true transforms None");

    let mut raw = User {
        id: 2,
        email: "  UPPER@TEST.IO  ".into(),
        nickname: None,
        role: None,
        phone: "+1-555-XYZ!".into(),
        score: -9,
        lock_version: 0,
    }.track();
    raw.run_validate_with_callbacks(ValidationContext::Create).expect("normalized email passes lowercase format validation");
    assert_eq!(raw.record.email, "upper@test.io");
    assert_eq!(raw.record.phone, "555xyz");
    assert_eq!(raw.record.score, 9);
    assert_eq!(raw.record.nickname, None);
    assert_eq!(raw.record.role.as_deref(), Some("member"));

    assert_eq!(u.lock_version_value(), Some(3));
    u.bump_lock_version();
    assert_eq!(u.record.lock_version, 4);
    assert_eq!(u.lock_version_value(), Some(4));

    let stale = LifecycleError::StaleObject { model: "User", id: 1, expected_version: 3 };
    assert!(stale.is_stale_object());
    assert!(!stale.is_halted());
    assert!(format!("{stale}").contains("User#1"));

    let mut art = Article { id: 10, title: "T".into(), lock_version: 0 }.track();
    assert_eq!(art.lock_version_value(), None);
    art.bump_lock_version();
    assert_eq!(art.record.lock_version, 0);

    let blank = ArticleNotesNestedAttr { id: None, _destroy: false, body: Some("   ".into()), tag: None };
    assert!(blank.should_reject());
    let destroyed = ArticleNotesNestedAttr { id: Some(5), _destroy: true, body: Some("x".into()), tag: None };
    assert!(destroyed.is_destroyed());

    let good1 = ArticleNotesNestedAttr { id: None, _destroy: false, body: Some("  hello  ".into()), tag: Some("t1".into()) };
    let good2 = ArticleNotesNestedAttr { id: None, _destroy: false, body: Some("world".into()), tag: None };
    let good3 = ArticleNotesNestedAttr { id: None, _destroy: false, body: Some("third".into()), tag: None };
    assert!(!good1.should_reject());

    let child = good1.to_child_record(10);
    assert_eq!(child.article_id, 10);
    assert_eq!(child.body, "hello");

    let mut tracked_note = Note { id: 7, article_id: 10, body: "old".into(), tag: None }.track();
    good1.apply_to_tracked(&mut tracked_note);
    assert_eq!(tracked_note.record.body, "hello");
    assert_eq!(tracked_note.record.tag.as_deref(), Some("t1"));
    assert!(tracked_note.body_changed());

    Article::validate_nested_notes(&[good1.clone(), blank.clone(), destroyed.clone(), good2.clone()], ValidationContext::Create)
        .expect("blank and destroyed excluded from limit and child validation");

    let lim_err = Article::validate_nested_notes(&[good1.clone(), good2.clone(), good3], ValidationContext::Create).unwrap_err();
    assert!(lim_err.for_field("notes").iter().any(|m| m.contains("maximum is 2")), "got: {lim_err:?}");

    let short_note = ArticleNotesNestedAttr { id: None, _destroy: false, body: Some("hi".into()), tag: None };
    let child_err = Article::validate_nested_notes(&[short_note], ValidationContext::Create).unwrap_err();
    assert!(!child_err.for_field("notes[0].body").is_empty(), "expected notes[0].body error, got: {child_err:?}");

    assert_eq!(Tag::LOCKING_COLUMN, Some("custom_ver"));
    let mut t = Tag { id: 1, article_id: 10, label: "rust".into(), custom_ver: 5 }.track();
    assert_eq!(t.lock_version_value(), Some(5));
    t.bump_lock_version();
    assert_eq!(t.record.custom_ver, 6);
    let spam_tag = ArticleTagsNestedAttr { id: None, _destroy: false, label: Some("spam".into()), custom_ver: Some(0) };
    let real_tag = ArticleTagsNestedAttr { id: None, _destroy: false, label: Some("ok".into()), custom_ver: Some(0) };
    assert!(spam_tag.should_reject());
    assert!(!real_tag.should_reject());
}
"##;

#[test]
fn standalone_r2a_normalizes_locking_and_nested_oracle() {
    let ir = parse_ir(ORACLE_DSL).expect("oracle DSL valid");
    let user_table = ir.schema.as_ref().unwrap().tables.iter().find(|t| t.name == "users");
    let art_table = ir.schema.as_ref().unwrap().tables.iter().find(|t| t.name == "articles");
    assert_eq!(model_locking_column(&ir.models[0], user_table), Some("lock_version"));
    assert_eq!(model_locking_column(&ir.models[1], art_table), None);

    let generated = emit_standalone_models_rs(&ir);
    assert!(!generated.contains("rusqlite") && !generated.contains("sqlx") && !generated.contains("axum"));

    let dir = std::env::temp_dir().join(format!("r2r_record_r2a_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2r_record_r2a_oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", features = ["derive"] }
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/models.rs"), generated).unwrap();
    std::fs::write(dir.join("src/main.rs"), ORACLE_MAIN).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_record_standalone_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_record_standalone_shared"));
    let out = Command::new("cargo")
        .env("RUSTFLAGS", "-Dwarnings")
        .args(["run", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "r2a oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
