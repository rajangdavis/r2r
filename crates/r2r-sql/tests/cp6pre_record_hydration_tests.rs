//! Compile-time validation, zero-bloat, multi-adapter, and executable SQLite oracle tests for CP6-Pre record hydration and methods.

use crate::common;

use r2r_core::types::Type;
use r2r_sql::{compile, emit_db_rs, emit_files, record_method_return_type, MigrationFileSpec, SqlIr};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CAMPFIRE_SQL_DSL: &str = r##"sql "campfire_cp6pre", version: "0.1.0" do
  database :sqlite, path: "campfire.sqlite3", env: "DATABASE_PATH", pool: 2

  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
    column :kind, :string, null: false
    column :unread, :bool, null: false, default: false
  end

  table :users do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
  end

  table :memberships do
    column :room_id, :i64, null: false
    column :user_id, :i64, null: false
  end

  table :messages do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
    column :has_boosts, :bool, null: false, default: false
    column :has_mentions, :bool, null: false, default: false
  end

  table :boosts do
    column :id, :i64, primary_key: true
    column :message_id, :i64, null: false
    column :booster_name, :string, null: false
    column :content, :string, null: false
  end

  table :mentions do
    column :id, :i64, primary_key: true
    column :message_id, :i64, null: false
    column :username, :string, null: false
  end

  model :Room do
    record :SidebarRoom do
      field :id, :i64
      field :name, :string
      field :kind, :string
      field :unread, :bool

      def class_names
        if unread
          "align-center gap room btn txt-nowrap unread"
        else
          "align-center gap room btn txt-nowrap"
        end
      end

      def dom_id = "list_rooms_#{kind}_#{id}"
      def unread? = unread
    end
  end

  record :BoostRow do
    field :id, :i64
    field :booster_name, :string
    field :content, :string

    def label = "#{booster_name} boosted #{content}"
  end

  record :MentionRow do
    field :id, :i64
    field :username, :string
  end

  record :MessageRow do
    field :id, :i64
    field :body, :string
    field :has_boosts, :bool
    field :has_mentions, :bool
    field :boosts, list(:BoostRow), from: :message_boosts, only_if: :has_boosts
    field :mentions, list(:MentionRow), from: :message_mentions, only_if: :has_mentions
  end

  record :SidebarUser do
    field :id, :i64
    field :name, :string
  end

  record :SidebarDirect do
    field :room_id, :i64
    field :user_id, :i64
    field :members, list(:SidebarUser), from: :sidebar_direct_members
  end

  query :message_boosts, args: { id: :i64 }, returns: list(:BoostRow), sql: "SELECT id, booster_name, content FROM boosts WHERE message_id = :id ORDER BY id ASC"
  query :message_mentions, args: { id: :i64 }, returns: list(:MentionRow), sql: "SELECT id, username FROM mentions WHERE message_id = :id ORDER BY id ASC"
  query :list_messages, returns: list(:MessageRow), sql: "SELECT id, body, has_boosts, has_mentions FROM messages ORDER BY id ASC"
  query :get_message, args: { id: :i64 }, returns: :MessageRow, sql: "SELECT id, body, has_boosts, has_mentions FROM messages WHERE id = :id"
  query :find_message, args: { id: :i64 }, returns: :MessageRow?, sql: "SELECT id, body, has_boosts, has_mentions FROM messages WHERE id = :id"
  query :sidebar_direct_members, args: { room_id: :i64, user_id: :i64 }, returns: list(:SidebarUser), sql: "SELECT u.id, u.name FROM users u INNER JOIN memberships m ON m.user_id = u.id WHERE m.room_id = :room_id AND u.id != :user_id ORDER BY u.id ASC"
  query :list_directs, args: { user_id: :i64 }, returns: list(:SidebarDirect), sql: "SELECT r.id AS room_id, :user_id AS user_id FROM rooms r WHERE r.kind = 'direct' ORDER BY r.id ASC"
  query :list_sidebar_rooms, returns: list(:SidebarRoom), sql: "SELECT id, name, kind, unread FROM rooms ORDER BY id ASC"
end
"##;

fn err_code(dsl: &str) -> String {
    let err = compile("neg.rbst", dsl).expect_err("expected compile error");
    err.diagnostics
        .first()
        .and_then(|d| d.code.clone())
        .unwrap_or_else(|| err.to_string())
}

#[test]
fn compiles_nested_model_record_hydrations_and_methods() {
    let ir = compile("campfire.rbst", CAMPFIRE_SQL_DSL).expect("campfire DSL compiles");
    let room = ir.records.iter().find(|r| r.name == "SidebarRoom").expect("model record hoisted");
    assert_eq!(record_method_return_type(room, "class_names"), Some(Type::string()));
    assert_eq!(record_method_return_type(room, "dom_id"), Some(Type::string()));
    assert_eq!(record_method_return_type(room, "unread?"), Some(Type::bool()));
    assert_eq!(record_method_return_type(room, "unread_q"), Some(Type::bool()));
    assert_eq!(record_method_return_type(room, "missing"), None);
    let boost = ir.records.iter().find(|r| r.name == "BoostRow").unwrap();
    assert_eq!(record_method_return_type(boost, "label"), Some(Type::string()));
    let json = serde_json::to_string(&ir).expect("ir serializes");
    let back: SqlIr = serde_json::from_str(&json).expect("ir deserializes");
    assert_eq!(ir, back);
}

#[test]
fn zero_bloat_for_plain_records() {
    let dsl = r##"sql "plain", version: "0.1.0" do
      database :sqlite, path: "p.sqlite3"
      record :Item do
        field :id, :i64
        field :name, :string
      end
      query :all_items, returns: list(:Item), sql: "SELECT id, name FROM items"
    end"##;
    let ir = compile("plain.rbst", dsl).expect("plain compiles");
    let db = emit_db_rs(&ir);
    assert!(db.contains("#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]\npub struct Item {"));
    assert!(!db.contains("fn hydrate_"));
    assert!(!db.contains("impl Serialize for"));
}

#[test]
fn contains_f64_propagates_through_hydrated_child_record() {
    let dsl = r##"sql "f64_child", version: "0.1.0" do
      database :sqlite, path: "f.sqlite3"
      record :Metric do
        field :score, :f64
      end
      record :Parent do
        field :id, :i64
        field :metrics, list(:Metric), from: :parent_metrics
      end
      query :parent_metrics, args: { id: :i64 }, returns: list(:Metric), sql: "SELECT score FROM metrics WHERE parent_id = :id"
      query :get_parent, args: { id: :i64 }, returns: :Parent, sql: "SELECT id FROM parents WHERE id = :id"
    end"##;
    let ir = compile("f64.rbst", dsl).expect("f64 child compiles");
    let parent = ir.records.iter().find(|r| r.name == "Parent").unwrap();
    assert!(!parent.contains_f64());
    assert!(parent.contains_f64_in(&ir.records));
    let db = emit_db_rs(&ir);
    assert!(db.contains("#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]\npub struct Parent {"));
}

#[test]
fn rejects_invalid_hydrations_cycles_methods_and_field_kwargs() {
    let bad_item = r##"sql "n", version: "0.1.0" do
      record :P do
        field :id, :i64
        field :kids, list(:Ghost), from: :q
      end
      query :q, args: { id: :i64 }, returns: list(:P), sql: "SELECT id FROM p WHERE id = :id"
    end"##;
    assert_eq!(err_code(bad_item), "E-SQL-HYDRATE");

    let bad_query = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64
        field :kids, list(:C), from: :missing_q
      end
    end"##;
    assert_eq!(err_code(bad_query), "E-SQL-HYDRATE");

    let wrong_ret = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64
        field :kids, list(:C), from: :one_c
      end
      query :one_c, args: { id: :i64 }, returns: :C, sql: "SELECT id FROM c WHERE id = :id"
    end"##;
    assert_eq!(err_code(wrong_ret), "E-SQL-HYDRATE");

    let missing_arg_field = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64
        field :kids, list(:C), from: :q
      end
      query :q, args: { room_id: :i64 }, returns: list(:C), sql: "SELECT id FROM c WHERE room_id = :room_id"
    end"##;
    assert_eq!(err_code(missing_arg_field), "E-SQL-HYDRATE");

    let optional_arg_field = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64, optional: true
        field :kids, list(:C), from: :q
      end
      query :q, args: { id: :i64 }, returns: list(:C), sql: "SELECT id FROM c WHERE id = :id"
    end"##;
    assert_eq!(err_code(optional_arg_field), "E-SQL-HYDRATE");

    let non_bool_only_if = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64
        field :flag, :string
        field :kids, list(:C), from: :q, only_if: :flag
      end
      query :q, args: { id: :i64 }, returns: list(:C), sql: "SELECT id FROM c WHERE id = :id"
    end"##;
    assert_eq!(err_code(non_bool_only_if), "E-SQL-HYDRATE");

    let cycle = r##"sql "n", version: "0.1.0" do
      record :A do
        field :id, :i64
        field :bs, list(:B), from: :get_bs
      end
      record :B do
        field :id, :i64
        field :as_, list(:A), from: :get_as
      end
      query :get_bs, args: { id: :i64 }, returns: list(:B), sql: "SELECT id FROM b WHERE id = :id"
      query :get_as, args: { id: :i64 }, returns: list(:A), sql: "SELECT id FROM a WHERE id = :id"
    end"##;
    assert_eq!(err_code(cycle), "E-SQL-HYDRATE");

    let class_def = r##"sql "n", version: "0.1.0" do
      record :R do
        field :id, :i64
        def self.bad = "no"
      end
    end"##;
    assert_eq!(err_code(class_def), "E-SQL-RECORD");

    let dup_method_field = r##"sql "n", version: "0.1.0" do
      record :R do
        field :label, :string
        def label = "dup"
      end
    end"##;
    assert_eq!(err_code(dup_method_field), "E-SQL-RECORD");

    let bad_method_body = r##"sql "n", version: "0.1.0" do
      record :R do
        field :id, :i64
        def broken = unknown_var_xyz + 1
      end
    end"##;
    assert_eq!(err_code(bad_method_body), "E-SQL-RECORD");

    let bad_kw_hydrated = r##"sql "n", version: "0.1.0" do
      record :C do field :id, :i64 end
      record :P do
        field :id, :i64
        field :kids, list(:C), from: :q, optional: true
      end
      query :q, args: { id: :i64 }, returns: list(:C), sql: "SELECT id FROM c WHERE id = :id"
    end"##;
    assert_eq!(err_code(bad_kw_hydrated), "E-SQL-FIELD");

    let from_on_scalar = r##"sql "n", version: "0.1.0" do
      record :P do
        field :id, :i64, from: :q
      end
    end"##;
    assert_eq!(err_code(from_on_scalar), "E-SQL-FIELD");
}

#[test]
fn mysql_and_postgres_hydrated_db_rs_compile_with_deny_warnings() {
    for (adapter, url) in [("mysql", "mysql://u:p@127.0.0.1:3306/db"), ("postgres", "postgres://u:p@127.0.0.1:5432/db")] {
        let dsl = format!(r##"sql "hyd_{adapter}", version: "0.1.0" do
          database :{adapter}, url: "{url}", env: "DATABASE_URL", pool: 4
          record :Child do
            field :id, :i64
            field :label, :string
          end
          record :Parent do
            field :id, :i64
            field :has_kids, :bool
            field :kids, list(:Child), from: :child_rows, only_if: :has_kids
          end
          query :child_rows, args: {{ id: :i64 }}, returns: list(:Child), sql: "SELECT id, label FROM children WHERE parent_id = :id"
          query :get_parent, args: {{ id: :i64 }}, returns: :Parent, sql: "SELECT id, has_kids FROM parents WHERE id = :id"
          query :find_parent, args: {{ id: :i64 }}, returns: :Parent?, sql: "SELECT id, has_kids FROM parents WHERE id = :id"
          query :list_parents, returns: list(:Parent), sql: "SELECT id, has_kids FROM parents"
        end"##);
        let ir = compile(&format!("{adapter}.rbst"), &dsl).expect("adapter dsl compiles");
        let raw_db = emit_db_rs(&ir);
        assert!(raw_db.contains("async fn hydrate_parent"));
        common::check_unmodified_db_with_serde_proc_macro(&format!("hyd_{adapter}"), &raw_db, "sqlx", common::SQLX_STUB, None);
    }
}

fn shared_sql_oracle_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() { p } else { std::env::current_dir().map(|c| c.join(&p)).unwrap_or(p) };
            abs.join("sql_cp6pre_oracle")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_cp6pre_oracle"))
}

fn run_cargo_offline_first(manifest: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(manifest.parent().unwrap())
            .args(["test", "--manifest-path"])
            .arg(manifest)
            .arg("--target-dir")
            .arg(target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        if offline { cmd.arg("--offline"); }
        cmd.output().expect("cargo test should spawn")
    };
    let out = run(true);
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && (err.contains("--offline") || err.contains("no matching package") || err.contains("cannot access the network")) {
        return run(false);
    }
    out
}

#[test]
fn sqlite_executable_oracle_hydrates_only_if_and_serializes_methods() {
    let mut ir = compile("campfire_oracle.rbst", CAMPFIRE_SQL_DSL).expect("campfire oracle compiles");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_seed.sql".to_string(),
        sql: concat!(
            "INSERT INTO rooms (id, name, kind, unread) VALUES (1, 'General', 'open', 1), (2, 'Random', 'open', 0), (3, 'DM', 'direct', 0);\n",
            "INSERT INTO users (id, name) VALUES (10, 'Alice'), (20, 'Bob'), (30, 'Cara');\n",
            "INSERT INTO memberships (room_id, user_id) VALUES (3, 10), (3, 20), (3, 30);\n",
            "INSERT INTO messages (id, body, has_boosts, has_mentions) VALUES (100, 'hi', 1, 1), (101, 'quiet', 0, 0);\n",
            "INSERT INTO boosts (id, message_id, booster_name, content) VALUES (1, 100, 'Alice', 'rocket'), (2, 101, 'Ghost', 'skipped');\n",
            "INSERT INTO mentions (id, message_id, username) VALUES (1, 100, 'bob');\n",
        ).to_string(),
    });
    let files = emit_files(&ir);
    let dir = std::env::temp_dir().join(format!("r2r_sql_cp6pre_oracle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    for (rel, content) in &files {
        let dest = dir.join(rel);
        if let Some(p) = dest.parent() { fs::create_dir_all(p).unwrap(); }
        fs::write(dest, content).unwrap();
    }
    let oracle_test = r##"use campfire_cp6pre::*;

#[tokio::test]
async fn executes_hydration_only_if_and_record_methods() {
    let mut db = open_db_at(":memory:", 1).expect("open sqlite");
    run_migrations(&mut db).await.expect("apply ddl");
    prepare_all_queries(&mut db).await.expect("prepare all queries");

    let msgs = list_messages(&db).await.expect("list_messages");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].boosts.len(), 1);
    assert_eq!(msgs[0].boosts[0].label(), "Alice boosted rocket");
    let bjson = serde_json::to_value(&msgs[0].boosts[0]).unwrap();
    assert_eq!(bjson["label"], "Alice boosted rocket");
    assert_eq!(msgs[0].mentions.len(), 1);
    assert_eq!(msgs[0].mentions[0].username, "bob");
    assert!(msgs[1].boosts.is_empty(), "only_if: :has_boosts must skip sub-query when false");
    assert!(msgs[1].mentions.is_empty());

    let one = get_message(&db, &GetMessageParams { id: 100 }).await.expect("get_message");
    assert_eq!(one.boosts.len(), 1);
    let opt = find_message(&db, &FindMessageParams { id: 100 }).await.expect("find_message").unwrap();
    assert_eq!(opt.boosts.len(), 1);
    assert!(find_message(&db, &FindMessageParams { id: 999 }).await.expect("find_none").is_none());

    let directs = list_directs(&db, &ListDirectsParams { user_id: 10 }).await.expect("list_directs");
    assert_eq!(directs.len(), 1);
    let member_names: Vec<&str> = directs[0].members.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(member_names, vec!["Bob", "Cara"]);

    let rooms = list_sidebar_rooms(&db).await.expect("list_sidebar_rooms");
    assert_eq!(rooms[0].class_names(), "align-center gap room btn txt-nowrap unread");
    assert_eq!(rooms[0].dom_id(), "list_rooms_open_1");
    assert!(rooms[0].unread_q());
    let r0_json = serde_json::to_value(&rooms[0]).unwrap();
    assert_eq!(r0_json["class_names"], "align-center gap room btn txt-nowrap unread");
    assert_eq!(r0_json["dom_id"], "list_rooms_open_1");
    assert_eq!(r0_json["unread?"], true);
    assert_eq!(rooms[1].class_names(), "align-center gap room btn txt-nowrap");
    assert_eq!(rooms[1].dom_id(), "list_rooms_open_2");
    let r1_json = serde_json::to_value(&rooms[1]).unwrap();
    assert_eq!(r1_json["class_names"], "align-center gap room btn txt-nowrap");
}
"##;
    fs::write(dir.join("tests/oracle.rs"), oracle_test).unwrap();
    let out = run_cargo_offline_first(&dir.join("Cargo.toml"), &shared_sql_oracle_target_dir());
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "SQLite oracle failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
