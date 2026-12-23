//! Executable-oracle tests for Stage 1B Rails 8.1 validations, ValidationErrors, and live uniqueness.

use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_sql::{compile, emit_db_rs, ComparisonOp, ComparisonTarget, SqlAdapter, ValidationContext};
use std::path::PathBuf;
use std::process::Command;

const VALIDATIONS_DSL: &str = r##"sql "validations_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "validations.sqlite3"

  create_table :users do |t|
    t.integer :org_id, null: false
    t.string :email, null: false
    t.string :first_name, null: false
    t.string :last_name, null: false
    t.string :pin_code, null: false
    t.string :role, null: false
    t.boolean :terms, null: false
    t.integer :age, null: false
    t.integer :qty, null: false
    t.float :score
    t.string :code, null: false
    t.string :tag, null: false
    t.string :starts_at, null: false
    t.string :ends_at, null: false
    t.boolean :published, null: false
    t.boolean :archived, null: false
    t.decimal :budget, precision: 10, scale: 2, null: false
    t.decimal :amount, precision: 10, scale: 2, null: false
    t.timestamps
  end

  model :User, table: :users do
    validates :first_name, :last_name, presence: true
    validates :email, presence: true, format: /\A[^@\s]+@[^@\s]+\.[^@\s]+\z/,
      uniqueness: { scope: :org_id, case_sensitive: false }
    validates :pin_code, confirmation: true
    validates :terms, acceptance: true
    validates :role, exclusion: ["superadmin", "root"]
    validates :ends_at, comparison: { greater_than: :starts_at }
    validates :code, length: { is: 6 }
    validates :tag, length: { in: 2..5 }, allow_blank: true
    validates :qty, numericality: { greater_than: 0, less_than: 100, odd: true }
    validates :score, numericality: { only_integer: true, other_than: 0 }, allow_nil: true
    validates :age, numericality: { min: 18 }, on: :create, message: "must be adult"
    validates :budget, numericality: true, if: :published, unless: :archived?

    def archived?
      archived
    end

    def check_budget
      errors.add(:budget, "exceeded") if amount > budget
    end

    validate :check_budget
  end
end
"##;

#[test]
fn parses_all_rails_81_validation_forms() {
    let ir = compile("validations.rbst", VALIDATIONS_DSL).expect("validations dsl compiles");
    let user = ir.models.iter().find(|m| m.name == "User").expect("User model");
    assert_eq!(user.validations.len(), 13);
    assert_eq!(user.validations[0].column, "first_name");
    assert_eq!(user.validations[1].column, "last_name");
    let email_rule = &user.validations[2];
    assert_eq!(email_rule.format.as_deref(), Some("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$"));
    let uniq = email_rule.uniqueness.as_ref().expect("uniqueness");
    assert_eq!(uniq.scope, vec!["org_id".to_string()]);
    assert!(!uniq.case_sensitive);
    assert!(user.validations[3].confirmation);
    assert!(user.validations[4].acceptance);
    assert_eq!(user.validations[5].exclusion.as_deref(), Some(&["superadmin".to_string(), "root".to_string()][..]));
    assert_eq!(user.validations[6].comparisons[0].op, ComparisonOp::GreaterThan);
    assert_eq!(user.validations[6].comparisons[0].target, ComparisonTarget::Column("starts_at".to_string()));
    assert_eq!(user.validations[7].exact_length, Some(6));
    assert_eq!(user.validations[8].min_length, Some(2));
    assert_eq!(user.validations[8].max_length, Some(5));
    assert!(user.validations[8].allow_blank);
    assert_eq!(user.validations[9].gt_i64, Some(0));
    assert_eq!(user.validations[9].lt_i64, Some(100));
    assert!(user.validations[9].odd);
    assert!(user.validations[10].only_integer);
    assert_eq!(user.validations[10].ne_i64, Some(0));
    assert!(user.validations[10].allow_nil);
    assert_eq!(user.validations[11].on, ValidationContext::Create);
    assert_eq!(user.validations[11].message.as_deref(), Some("must be adult"));
    assert_eq!(user.validations[12].if_cond.as_deref(), Some("published"));
    assert_eq!(user.validations[12].unless_cond.as_deref(), Some("archived?"));
    assert_eq!(user.custom_validations.len(), 1);
    assert_eq!(user.custom_validations[0].method, "check_budget");
}

#[test]
fn emits_and_compiles_for_sqlite_mysql_and_postgres() {
    let mut ir = compile("validations.rbst", VALIDATIONS_DSL).expect("compiles");

    let sqlite_db = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro("val_sqlite", &sqlite_db, "rusqlite", RUSQLITE_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Mysql;
    let mysql_db = emit_db_rs(&ir);
    assert!(mysql_db.contains("pub async fn validate_uniqueness(&self, pool: &::sqlx::MySqlPool, exclude_id: Option<i64>)"));
    check_unmodified_db_with_serde_proc_macro("val_mysql", &mysql_db, "sqlx", SQLX_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Postgres;
    let pg_db = emit_db_rs(&ir);
    assert!(pg_db.contains("pub async fn validate_uniqueness(&self, pool: &::sqlx::PgPool, exclude_id: Option<i64>)"));
    check_unmodified_db_with_serde_proc_macro("val_pg", &pg_db, "sqlx", SQLX_STUB, None);
}

const LIVE_ORACLE_MAIN: &str = r##"mod db;
use db::{User, ValidationContext};

fn valid_user() -> User {
    User {
        id: 1,
        org_id: 10,
        email: "Ada@Example.com".to_string(),
        first_name: "Ada".to_string(),
        last_name: "Lovelace".to_string(),
        pin_code: "secret123".to_string(),
        role: "member".to_string(),
        terms: true,
        age: 25,
        qty: 3,
        score: Some(10.0),
        code: "ABC123".to_string(),
        tag: "vip".to_string(),
        starts_at: "2026-01-01".to_string(),
        ends_at: "2026-01-10".to_string(),
        published: true,
        archived: false,
        budget: "100.00".to_string(),
        amount: "50.00".to_string(),
        created_at: "2026-01-01 00:00:00".to_string(),
        updated_at: "2026-01-01 00:00:00".to_string(),
    }
}

fn main() {
    let ok_u = valid_user();
    assert!(ok_u.validate().is_ok());
    assert!(ok_u.is_valid());
    assert!(!ok_u.is_invalid());
    assert!(ok_u.validate_with_confirmations(ValidationContext::Create, &[("pin_code", "secret123")]).is_ok());

    let mut bad_conf = valid_user();
    bad_conf.tag = "".to_string();
    bad_conf.score = None;
    let ce = bad_conf.validate_with_confirmations(ValidationContext::Create, &[("pin_code", "wrong")]).unwrap_err();
    assert_eq!(ce.for_field("pin_code_confirmation"), vec!["doesn't match pin_code"]);

    let mut bad = valid_user();
    bad.first_name = " ".to_string();
    bad.last_name = "".to_string();
    bad.email = "bad-email".to_string();
    bad.terms = false;
    bad.role = "superadmin".to_string();
    bad.ends_at = "2025-12-31".to_string();
    bad.code = "SHORT".to_string();
    bad.tag = "x".to_string();
    bad.qty = 4;
    bad.score = Some(0.0);
    bad.age = 15;
    bad.budget = "not_num".to_string();
    bad.amount = "200.00".to_string();

    let errs_create = bad.validate_for(ValidationContext::Create).unwrap_err();
    assert!(errs_create.for_field("first_name").contains(&"can't be blank"));
    assert!(errs_create.for_field("last_name").contains(&"can't be blank"));
    assert!(errs_create.for_field("email").contains(&"is invalid"));
    assert!(errs_create.for_field("terms").contains(&"must be accepted"));
    assert!(errs_create.for_field("role").contains(&"is reserved"));
    assert!(errs_create.for_field("ends_at").contains(&"must be greater than starts_at"));
    assert!(errs_create.for_field("code").contains(&"is the wrong length (should be 6 characters)"));
    assert!(errs_create.for_field("tag").contains(&"is too short (minimum is 2 characters)"));
    assert!(errs_create.for_field("qty").contains(&"must be odd"));
    assert!(errs_create.for_field("score").contains(&"must be != 0"));
    assert!(errs_create.for_field("age").contains(&"must be adult"));
    assert!(errs_create.for_field("budget").contains(&"is not a number"));

    bad.budget = "100.00".to_string();
    let errs_update = bad.validate_for(ValidationContext::Update).unwrap_err();
    assert!(errs_update.for_field("age").is_empty(), "on: :create skips update");
    assert!(errs_update.for_field("budget").contains(&"exceeded"), "custom validate ran");

    let mut archived_u = valid_user();
    archived_u.budget = "not_num".to_string();
    archived_u.archived = true;
    assert!(archived_u.validate().is_ok(), "unless: :archived? skips budget check");

    let full = errs_update.full_messages();
    assert!(full.iter().any(|m| m == "First name can't be blank"));
    let json = errs_update.to_json();
    assert!(json.contains("\"errors\":{") && json.contains("\"budget\":[\"exceeded\"]"));
    assert!(errs_update.grouped().contains_key("first_name"));
    assert!(!errs_update.to_string().is_empty());
    assert_eq!(bad.validate().unwrap_err().len(), bad.validate_errors().len());

    let conn = ::rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(db::SCHEMA_DDL).unwrap();
    conn.execute(
        "INSERT INTO users (id, org_id, email, first_name, last_name, pin_code, role, terms, age, qty, score, code, tag, starts_at, ends_at, published, archived, budget, amount, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        ::rusqlite::params![1i64, 10i64, "ada@example.com", "Ada", "Lovelace", "pw", "member", 1i64, 25i64, 3i64, 10.0f64, "ABC123", "vip", "2026-01-01", "2026-01-10", 1i64, 0i64, "100.00", "50.00", "2026-01-01", "2026-01-01"],
    ).unwrap();

    let mut dup_same_org = valid_user();
    dup_same_org.id = 2;
    dup_same_org.email = "ADA@EXAMPLE.COM".to_string();
    let uerr = dup_same_org.validate_uniqueness(&conn, None).unwrap_err();
    assert_eq!(uerr.for_field("email"), vec!["has already been taken"]);

    let mut self_update = valid_user();
    self_update.id = 1;
    self_update.email = "ADA@EXAMPLE.COM".to_string();
    assert!(self_update.validate_uniqueness(&conn, Some(1)).is_ok(), "exclude_id skips self");

    let mut other_org = valid_user();
    other_org.id = 3;
    other_org.org_id = 20;
    other_org.email = "ADA@EXAMPLE.COM".to_string();
    assert!(other_org.validate_uniqueness(&conn, None).is_ok(), "different scope allowed");

    let pool_path = std::env::temp_dir().join(format!("r2r_r1a_val_pool_{}.sqlite3", std::process::id()));
    let _ = std::fs::remove_file(&pool_path);
    {
        let init = ::rusqlite::Connection::open(&pool_path).unwrap();
        init.execute_batch(db::SCHEMA_DDL).unwrap();
        init.execute(
            "INSERT INTO users (id, org_id, email, first_name, last_name, pin_code, role, terms, age, qty, score, code, tag, starts_at, ends_at, published, archived, budget, amount, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            ::rusqlite::params![1i64, 10i64, "ada@example.com", "Ada", "Lovelace", "pw", "member", 1i64, 25i64, 3i64, 10.0f64, "ABC123", "vip", "2026-01-01", "2026-01-10", 1i64, 0i64, "100.00", "50.00", "2026-01-01", "2026-01-01"],
        ).unwrap();
    }
    let pool = db::open_db_at(pool_path.to_str().unwrap(), 1).unwrap();
    assert!(other_org.validate_uniqueness_pool(&pool, None).is_ok());
    assert!(dup_same_org.validate_uniqueness_pool(&pool, None).is_err());
    drop(pool);
    let _ = std::fs::remove_file(&pool_path);
}
"##;

#[test]
fn live_sqlite_validations_and_uniqueness_oracle() {
    let ir = compile("validations.rbst", VALIDATIONS_DSL).expect("compiles");
    let db_rs = emit_db_rs(&ir);

    let dir = std::env::temp_dir().join(format!("r2r_r1a_val_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r1a_val_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), LIVE_ORACLE_MAIN).unwrap();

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
    assert!(out.status.success(), "live validation oracle failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn negative_validation_compile_errors() {
    let cases = [
        ("unknown uniqueness scope", VALIDATIONS_DSL.replace("scope: :org_id", "scope: :missing_col")),
        ("unknown comparison target", VALIDATIONS_DSL.replace("greater_than: :starts_at", "greater_than: :no_such_col")),
        ("unknown custom validator", VALIDATIONS_DSL.replace("validate :check_budget", "validate :no_such_method")),
        ("unknown if predicate", VALIDATIONS_DSL.replace("if: :published", "if: :ghost_pred")),
        ("invalid on context", VALIDATIONS_DSL.replace("on: :create", "on: :destroy")),
        ("invalid length range", VALIDATIONS_DSL.replace("in: 2..5", "in: 10..2")),
        ("unlowerable custom validator", VALIDATIONS_DSL.replace("errors.add(:budget, \"exceeded\") if amount > budget", "puts \"unlowerable\"")),
    ];
    for (label, dsl) in cases {
        let err = compile("bad.rbst", &dsl).expect_err(label).to_string();
        assert!(err.contains("E-MODEL-VALIDATE"), "{label}: {err}");
    }
}
