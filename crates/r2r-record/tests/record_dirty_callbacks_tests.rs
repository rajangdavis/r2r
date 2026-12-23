//! Parser, validator, and executable-oracle tests for compile-time static-signal
//! dirty tracking and full Rails 8.1 callback lifecycle inside `r2r-record`.

use r2r_core::prism_util::ParsedFile;
use r2r_record::{
    callback_matches_event, emit_standalone_models_rs, expand_model_concerns,
    extract_dirty_signal_column, parse_concern_call, parse_model_call, parse_table_call,
    validate_models_and_serializers, CallbackEvent, CallbackKind, CallbackSpec, SchemaSpec, SqlIr,
};
use std::path::PathBuf;
use std::process::Command;

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_rec".into(), "0.1.0".into(), "test.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" => {
                let tbl = parse_table_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?;
                ir.schema.get_or_insert_with(|| SchemaSpec::empty("test.rbst")).tables.push(tbl);
            }
            "concern" => ir.concerns.push(parse_concern_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?),
            "model" => ir.models.push(parse_model_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?),
            other => return Err(format!("unexpected {other}")),
        }
    }
    expand_model_concerns(&mut ir);
    validate_models_and_serializers("test.rbst", &ir).map_err(|e| format!("{e:?}"))?;
    Ok(ir)
}

#[test]
fn all_20_rails_81_callbacks_parse_validate_and_classify() {
    let dsl = r##"
create_table :items do |t|
  t.string :title, null: false
  t.string :slug, null: false
  t.integer :priority, null: false
  t.boolean :archived, null: false
end

concern :SharedHooks do
  before_save :normalize_title, if: :title_changed?
end

model :Item, table: :items do
  include :SharedHooks
  before_validation :cb_bv, on: :create
  after_validation :cb_av, on: [:create, :update]
  before_save :normalize_title, :set_slug, if: :title_changed?, unless: :archived?
  around_save :cb_ars
  after_save :cb_as
  before_create :cb_bc
  around_create :cb_arc
  after_create :cb_ac
  before_update :cb_bu
  around_update :cb_aru
  after_update :cb_au
  before_destroy :cb_bd
  around_destroy :cb_ard
  after_destroy :cb_ad
  after_commit :cb_ac_c, on: :create
  after_commit :cb_ac_u, on: :update
  after_commit :cb_ac_cu, on: [:create, :update], if: :saved_change_to_title?
  after_create_commit :cb_acc
  after_update_commit :cb_auc
  after_save_commit :cb_asc
  after_destroy_commit :cb_adc
  after_rollback :cb_rb, on: :destroy
  before_update { self.slug = title_was if status_change }
end
"##;
    let ir = parse_ir(dsl).expect("all 20 callbacks parse and validate");
    let item = &ir.models[0];
    let all_kinds = [
        CallbackKind::BeforeValidation, CallbackKind::AfterValidation,
        CallbackKind::BeforeSave, CallbackKind::AroundSave, CallbackKind::AfterSave,
        CallbackKind::BeforeCreate, CallbackKind::AroundCreate, CallbackKind::AfterCreate,
        CallbackKind::BeforeUpdate, CallbackKind::AroundUpdate, CallbackKind::AfterUpdate,
        CallbackKind::BeforeDestroy, CallbackKind::AroundDestroy, CallbackKind::AfterDestroy,
        CallbackKind::AfterCommit, CallbackKind::AfterCreateCommit, CallbackKind::AfterUpdateCommit,
        CallbackKind::AfterSaveCommit, CallbackKind::AfterDestroyCommit, CallbackKind::AfterRollback,
    ];
    for k in all_kinds {
        assert_eq!(CallbackKind::from_dsl(k.as_dsl()), Some(k));
        assert!(item.callbacks.iter().any(|c| c.kind == k), "missing {:?}", k);
    }
    assert!(!CallbackKind::AfterCreate.is_post_commit());
    assert!(CallbackKind::AfterCreate.is_in_tx());
    assert!(CallbackKind::AfterCommit.is_post_commit());
    assert!(CallbackKind::AfterCreateCommit.is_post_commit());
    assert!(CallbackKind::AfterUpdateCommit.is_post_commit());
    assert!(CallbackKind::AfterSaveCommit.is_post_commit());
    assert!(CallbackKind::AfterDestroyCommit.is_post_commit());
    assert!(!CallbackKind::AfterRollback.is_post_commit());
    assert!(CallbackKind::AfterRollback.is_post_rollback());
    assert!(CallbackKind::AroundSave.is_around() && CallbackKind::AroundDestroy.is_around());
    assert!(CallbackKind::BeforeValidation.accepts_on() && !CallbackKind::BeforeSave.accepts_on());

    let set_slug = item.callbacks.iter().find(|c| c.target_name.as_deref() == Some("set_slug")).unwrap();
    assert_eq!(set_slug.if_cond.as_deref(), Some("title_changed?"));
    assert_eq!(set_slug.unless_cond.as_deref(), Some("archived?"));
    assert_eq!(set_slug.signal_columns, vec!["title"]);

    let blk = item.callbacks.iter().find(|c| c.body_source.is_some()).unwrap();
    assert_eq!(blk.signal_columns, vec!["status", "title"]);

    let ac_c = item.callbacks.iter().find(|c| c.target_name.as_deref() == Some("cb_ac_c")).unwrap();
    assert!(callback_matches_event(ac_c, CallbackEvent::Create));
    assert!(!callback_matches_event(ac_c, CallbackEvent::Update));
    assert!(!callback_matches_event(ac_c, CallbackEvent::Destroy));
    let asc = item.callbacks.iter().find(|c| c.kind == CallbackKind::AfterSaveCommit).unwrap();
    assert!(callback_matches_event(asc, CallbackEvent::Create));
    assert!(callback_matches_event(asc, CallbackEvent::Update));
    assert!(!callback_matches_event(asc, CallbackEvent::Destroy));

    assert_eq!(extract_dirty_signal_column("title_changed?"), Some("title"));
    assert_eq!(extract_dirty_signal_column("saved_change_to_body?"), Some("body"));
    assert_eq!(extract_dirty_signal_column("title_was"), Some("title"));
    assert_eq!(extract_dirty_signal_column("title_change"), Some("title"));
    assert_eq!(extract_dirty_signal_column("title_before_last_save"), Some("title"));
    assert_eq!(extract_dirty_signal_column("published?"), None);

    let json = serde_json::to_string(set_slug).unwrap();
    let back: CallbackSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, set_slug);
    let legacy_json = r#"{"kind":"before_create","target_name":"init","line":1}"#;
    let legacy: CallbackSpec = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.kind, CallbackKind::BeforeCreate);
    assert!(legacy.on.is_empty() && legacy.if_cond.is_none() && legacy.signal_columns.is_empty());
}

#[test]
fn negative_callback_diagnostics_rejected() {
    let cases = [
        "before_save { }",
        "before_save",
        "before_save(:a) { self.title = \"x\" }",
        "before_validation :a, on: :destroy",
        "after_validation :a, on: [:create, :destroy]",
        "before_save :a, on: :create",
        "after_commit :a, on: :upsert",
        "before_save :a, bogus: true",
        "before_save :a, if: 123",
        "before_save :a\n  before_save :a",
    ];
    for body in cases {
        let dsl = format!("create_table :t do |t|\n  t.string :title, null: false\nend\nmodel :T, table: :t do\n  {body}\nend\n");
        let err = parse_ir(&dsl).expect_err(&format!("expected E-MODEL-CALLBACK for `{body}`"));
        assert!(err.contains("E-MODEL-CALLBACK"), "expected E-MODEL-CALLBACK for `{body}`, got {err}");
    }
}

const ORACLE_DSL: &str = r##"
create_table :tasks, id: :uuid do |t|
  t.string :title, null: false
  t.string :slug, null: false
  t.string :status, null: false
  t.integer :priority, null: false
  t.string :trace, null: false
  t.string :note
end

model :Task, table: :tasks do
  validates :title, presence: true, length: { minimum: 3 }
  validates :priority, numericality: { greater_than_or_equal_to: 1, less_than_or_equal_to: 5 }

  before_validation :norm_and_trace
  after_validation { self.trace += "after_val," }
  before_save :log_before_save, :halt_if_forbidden
  before_save :update_slug, if: :title_changed?
  around_save :wrap_save
  around_save :wrap_flagged, if: :flagged?
  before_create { self.trace += "before_create," }
  around_create :wrap_create
  after_create { self.trace += "after_create," }
  before_update { self.trace += "before_update," }
  around_update :wrap_update
  after_update { self.trace += "after_update," }
  after_save { self.trace += "after_save," }
  before_destroy :halt_if_locked
  before_destroy { self.trace += "before_destroy," }
  around_destroy :wrap_destroy
  after_destroy { self.trace += "after_destroy," }
  after_create_commit { self.trace += "after_create_commit," }
  after_update_commit { self.trace += "after_update_commit," }
  after_save_commit :log_title_saved, if: :saved_change_to_title?
  after_save_commit { self.trace += "after_save_commit," }
  after_destroy_commit { self.trace += "after_destroy_commit," }
  after_commit { self.trace += "after_commit_all," }
  after_rollback { self.trace += "after_rollback," }

  def locked?
    status == "locked"
  end

  def flagged?
    status == "flagged"
  end

  def wrap_flagged
    self.status = "unflagged"
    self.trace += "ar_flag_pre,"
    yield
    self.trace += "ar_flag_post,"
  end

  def norm_and_trace
    self.title = title.strip
    self.trace += "before_val,"
  end

  def log_before_save
    self.trace += "before_save,"
  end

  def halt_if_forbidden
    throw :abort if title == "FORBIDDEN"
  end

  def update_slug
    self.slug = "slug-" + title.downcase
    self.trace += "slug_updated,"
  end

  def wrap_save
    self.trace += "ar_save_pre,"
    yield
    self.trace += "ar_save_post,"
  end

  def wrap_create
    self.trace += "ar_create_pre,"
    yield
    self.trace += "ar_create_post,"
  end

  def wrap_update
    self.trace += "ar_update_pre,"
    yield
    self.trace += "ar_update_post,"
  end

  def halt_if_locked
    throw :abort if locked?
  end

  def wrap_destroy
    self.trace += "ar_destroy_pre,"
    yield
    self.trace += "ar_destroy_post,"
  end

  def log_title_saved
    self.trace += "saved_title_signal,"
  end
end
"##;

const ORACLE_MAIN: &str = r##"mod models;
use models::{LifecycleError, Task, ValidationContext};

fn sample_task(title: &str) -> Task {
    Task {
        id: "id-1".into(),
        title: title.into(),
        slug: "slug-init".into(),
        status: "open".into(),
        priority: 2,
        trace: String::new(),
        note: None,
    }
}

fn main() {
    let mut t = sample_task("Original").track();
    assert_eq!(t.dirty_bits(), 0);
    assert!(!t.is_changed());
    assert!(t.changed_columns().is_empty());
    assert_eq!(t.title, "Original");

    t.set_title("Updated".into());
    assert_eq!(t.dirty_bits(), Task::DIRTY_TITLE);
    assert!(t.is_changed() && t.title_changed() && !t.priority_changed());
    assert!(t.any_changed(Task::DIRTY_TITLE | Task::DIRTY_PRIORITY));
    assert!(!t.any_changed(Task::DIRTY_PRIORITY));
    assert_eq!(t.title_was(), "Original");
    assert_eq!(t.title_change(), Some((&"Original".to_string(), &"Updated".to_string())));
    assert_eq!(t.changes().get("title"), Some(&("Original".to_string(), "Updated".to_string())));
    assert_eq!(t.changes_json(), "{\"title\":[\"Original\",\"Updated\"]}");

    t.set_title("Second".into());
    assert_eq!(t.title_was(), "Original");
    t.set_title("Original".into());
    assert!(!t.title_changed() && !t.is_changed() && t.dirty_bits() == 0);

    t.set_title("Draft".into());
    t.set_priority(4);
    t.set_note(Some("memo".into()));
    assert_eq!(t.changed_columns(), vec!["title", "priority", "note"]);
    t.restore_priority();
    assert_eq!(t.priority, 2);
    assert!(!t.priority_changed() && t.title_changed());
    t.restore_attributes();
    assert_eq!(t.title, "Original");
    assert_eq!(t.note, None);
    assert!(!t.is_changed());

    t.set_title("Committed".into());
    t.commit_changes();
    assert!(!t.is_changed() && t.dirty_bits() == 0);
    assert!(t.saved_change_to_title() && !t.saved_change_to_priority());
    assert!(t.any_saved_change(Task::DIRTY_TITLE) && !t.any_saved_change(Task::DIRTY_PRIORITY));
    assert_eq!(t.title_before_last_save(), Some(&"Original".to_string()));
    assert_eq!(t.saved_change_to_title_pair(), Some((&"Original".to_string(), &"Committed".to_string())));
    assert_eq!(t.previous_changes(), t.saved_changes());
    assert_eq!(t.previous_changes_json(), "{\"title\":[\"Original\",\"Committed\"]}");
    t.clear_changes_information();
    assert_eq!(t.saved_bits(), 0);

    let mut created = sample_task("  Hello  ").track_new();
    created.run_save_and_commit(ValidationContext::Create, |rec| {
        let next = format!("{}persist,", rec.trace);
        rec.set_trace(next);
        Ok(())
    }).expect("create succeeds");
    assert_eq!(created.title, "Hello");
    assert_eq!(created.slug, "slug-hello");
    assert!(created.is_persisted());
    assert_eq!(
        created.trace,
        "before_val,after_val,before_save,slug_updated,ar_save_pre,before_create,ar_create_pre,persist,ar_create_post,after_create,ar_save_post,after_save,after_create_commit,saved_title_signal,after_save_commit,after_commit_all,"
    );

    created.set_trace(String::new());
    created.commit_changes();
    created.set_title("Renamed".into());
    created.run_save_and_commit(ValidationContext::Update, |rec| {
        let next = format!("{}persist,", rec.trace);
        rec.set_trace(next);
        Ok(())
    }).expect("update with title change succeeds");
    assert_eq!(created.slug, "slug-renamed");
    assert_eq!(
        created.trace,
        "before_val,after_val,before_save,slug_updated,ar_save_pre,before_update,ar_update_pre,persist,ar_update_post,after_update,ar_save_post,after_save,after_update_commit,saved_title_signal,after_save_commit,after_commit_all,"
    );

    created.set_trace(String::new());
    created.commit_changes();
    created.set_priority(5);
    created.run_save_and_commit(ValidationContext::Update, |rec| {
        let next = format!("{}persist,", rec.trace);
        rec.set_trace(next);
        Ok(())
    }).expect("update without title change succeeds");
    assert!(!created.trace.contains("slug_updated,"));
    assert!(!created.trace.contains("saved_title_signal,"));
    assert!(created.trace.contains("before_update,") && created.trace.contains("after_update_commit,"));

    created.set_trace(String::new());
    created.commit_changes();
    created.run_destroy_and_commit(|rec| {
        let next = format!("{}destroy,", rec.trace);
        rec.set_trace(next);
        Ok(())
    }).expect("destroy succeeds");
    assert_eq!(
        created.trace,
        "before_destroy,ar_destroy_pre,destroy,ar_destroy_post,after_destroy,after_destroy_commit,after_commit_all,"
    );

    let mut halted_save = sample_task("FORBIDDEN").track();
    let mut persisted = false;
    let err = halted_save.run_save_and_commit(ValidationContext::Update, |_| { persisted = true; Ok(()) }).unwrap_err();
    assert!(err.is_halted() && !persisted);
    assert_eq!(halted_save.trace, "before_val,after_val,before_save,after_rollback,");

    let mut locked = sample_task("Keep").track();
    locked.set_status("locked".into());
    let mut destroyed = false;
    let derr = locked.run_destroy_and_commit(|_| { destroyed = true; Ok(()) }).unwrap_err();
    assert!(derr.is_halted() && !destroyed);
    assert_eq!(locked.trace, "after_rollback,");

    let mut invalid = sample_task("no").track();
    let mut persisted2 = false;
    let ierr = invalid.run_save_and_commit(ValidationContext::Create, |_| { persisted2 = true; Ok(()) }).unwrap_err();
    assert!(ierr.is_invalid() && !persisted2);
    assert!(ierr.validation_errors().unwrap().for_field("title").iter().any(|m| m.contains("too short")));
    assert_eq!(invalid.trace, "before_val,after_val,");
    assert!(!matches!(ierr, LifecycleError::Halted));

    let mut flagged = sample_task("Flagged").track_new();
    flagged.record.status = "flagged".to_string();
    let (is_create, ar_mask) = flagged.run_save_before_persist(ValidationContext::Create).expect("before_persist");
    assert!(is_create && ar_mask != 0 && flagged.status == "unflagged");
    flagged.mark_persisted();
    flagged.run_save_after_persist(is_create, ar_mask).expect("after_persist");
    assert!(flagged.trace.contains("ar_flag_pre,") && flagged.trace.contains("ar_flag_post,"), "guarded around_save must match before/after even when before flips guard: {}", flagged.trace);
}
"##;

#[test]
fn standalone_dirty_tracking_and_rails_81_callbacks_oracle() {
    let ir = parse_ir(ORACLE_DSL).expect("oracle DSL valid");
    let generated = emit_standalone_models_rs(&ir);
    assert!(!generated.contains("rusqlite") && !generated.contains("sqlx") && !generated.contains("axum"));

    let dir = std::env::temp_dir().join(format!("r2r_record_dirty_cb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2r_record_dirty_cb_oracle"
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
        "dirty+callbacks oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
