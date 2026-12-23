//! Executable-oracle tests proving `r2r-record` works completely standalone
//! (zero SQL driver, zero Axum/HTTP dependency — usable from CLI, GPUI, MCP, jobs, and web).

use r2r_core::prism_util::ParsedFile;
use r2r_record::{
    emit_standalone_models_rs, expand_model_concerns, parse_concern_call, parse_model_call,
    parse_table_call, validate_models_and_serializers, SchemaSpec, SqlIr,
};
use std::path::PathBuf;
use std::process::Command;

const STANDALONE_DSL: &str = r##"
create_table :tasks, id: :uuid do |t|
  t.string :title, null: false
  t.string :status, null: false
  t.integer :priority, null: false
  t.decimal :estimate_hours, precision: 6, scale: 2, null: false
  t.decimal :actual_hours, precision: 6, scale: 2, null: false
  t.boolean :accepted, null: false
  t.timestamps
end

concern :Auditable do
  validates :status, inclusion: ["open", "in_progress", "done"]
end

model :Task, table: :tasks do
  include :Auditable
  validates :title, presence: true, length: { in: 3..80 }
  validates :priority, numericality: { greater_than_or_equal_to: 1, less_than_or_equal_to: 5 }
  validates :estimate_hours, comparison: { greater_than: 0 }
  validates :accepted, acceptance: true
  validate :check_overrun

  def check_overrun
    errors.add(:actual_hours, "exceeds estimate") if actual_hours > estimate_hours
  end
end
"##;

#[test]
fn standalone_record_compiles_and_runs_without_sql_or_axum() {
    let parsed = ParsedFile::parse("tasks.rbst", STANDALONE_DSL).expect("parses");
    let calls = parsed.top_level_calls().expect("top calls");
    let mut ir = SqlIr::empty("tasks_record".into(), "0.1.0".into(), "tasks.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" => {
                let tbl = parse_table_call("tasks.rbst", STANDALONE_DSL, call, &parsed.index).expect("table");
                ir.schema.get_or_insert_with(|| SchemaSpec::empty("tasks.rbst")).tables.push(tbl);
            }
            "concern" => ir.concerns.push(parse_concern_call("tasks.rbst", STANDALONE_DSL, call, &parsed.index).expect("concern")),
            "model" => ir.models.push(parse_model_call("tasks.rbst", STANDALONE_DSL, call, &parsed.index).expect("model")),
            other => panic!("unexpected decl {other}"),
        }
    }
    expand_model_concerns(&mut ir);
    validate_models_and_serializers("tasks.rbst", &ir).expect("valid");
    let generated = emit_standalone_models_rs(&ir);
    assert!(!generated.contains("rusqlite") && !generated.contains("sqlx") && !generated.contains("axum"));

    let dir = std::env::temp_dir().join(format!("r2r_record_standalone_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2r_record_standalone_oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", features = ["derive"] }
"##;
    let main_rs = r##"mod models;
use models::{Task, ValidationContext};

fn main() {
    let ok = Task {
        id: "550e8400-e29b-41d4-a716-446655440000".into(),
        title: "Build r2r-record".into(),
        status: "in_progress".into(),
        priority: 2,
        estimate_hours: "10.00".into(),
        actual_hours: "4.50".into(),
        accepted: true,
        created_at: "2026-12-18 00:00:00".into(),
        updated_at: "2026-12-18 00:00:00".into(),
    };
    assert!(ok.is_valid());
    assert!(ok.validate_for(ValidationContext::Create).is_ok());

    let mut bad = ok.clone();
    bad.title = "no".into();
    bad.status = "invalid".into();
    bad.priority = 9;
    bad.estimate_hours = "-1.00".into();
    bad.actual_hours = "25.00".into();
    bad.accepted = false;

    let errs = bad.validate_for(ValidationContext::Create).unwrap_err();
    assert!(errs.for_field("title").contains(&"is too short (minimum is 3 characters)"));
    assert_eq!(errs.for_field("status"), vec!["is not included in the list"]);
    assert!(errs.for_field("priority").contains(&"must be <= 5"));
    assert!(errs.for_field("estimate_hours").contains(&"must be greater than 0"));
    assert!(errs.for_field("actual_hours").contains(&"exceeds estimate"));
    assert!(errs.for_field("accepted").contains(&"must be accepted"));
    let json = errs.to_json();
    assert!(json.contains("\"errors\":{") && json.contains("\"actual_hours\":[\"exceeds estimate\"]"));
}
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/models.rs"), generated).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_record_standalone_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_record_standalone_shared"));
    let out = Command::new("cargo")
        .args(["run", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "standalone r2r-record oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
