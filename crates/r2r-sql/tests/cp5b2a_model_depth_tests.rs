use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    emit_db_rs, expand_expr_sql, resolve_model_expr, resolve_model_scope,
    uses_action_text_attachable_ids, EnumValue, FilterOp, JoinClause, JoinKind, ModelQueryKind,
    ModelQuerySpec, WhereFilter,
};

const DEPTH_DSL: &str = r##"sql "cp5b2a_depth", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "cp5b2a.sqlite3"

  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string, limit: 120, null: false
    column :type, :string, limit: 64, null: false
    column :created_at, :string, limit: 32, null: false
  end

  table :users do
    column :id, :i64, primary_key: true
    column :name, :string, limit: 120, null: false
    column :status, :i64, null: false, default: 0
    column :involvement, :string, limit: 32, null: false, default: "invisible"
    column :created_at, :string, limit: 32
  end

  table :memberships do
    column :id, :i64, primary_key: true
    column :user_id, :i64, null: false
    column :room_id, :i64, null: false
    column :involvement, :string, limit: 32, null: false, default: "invisible"
    foreign_key :user_id, references: :users
    foreign_key :room_id, references: :rooms
  end

  concern :Timestamps do
    scope :recent, ->(limit) { order(id: :desc).limit(limit) }
    expr :created_after, type: :bool, args: { at: :string }, sql: "{t}.created_at > :at"
  end

  expr :mentioned_in, type: :bool, args: { body: :string }, of: :User,
    sql: "{t}.id IN (SELECT value FROM json_each(action_text_attachable_ids(:body, 'User')))"

  model :User, table: :users do
    include :Timestamps
    has_many :memberships, model: :Membership, foreign_key: :user_id
    has_many :rooms, model: :Room, foreign_key: :room_id, through: :memberships
    enum :status, %i[active deactivated banned]
    enum :involvement, %w[invisible nothing mentions everything].index_by(&:itself), prefix: :involved_in
    scope :active_bots, -> { where(status: 0) }
  end

  model :Room, table: :rooms do
    has_many :memberships, model: :Membership, foreign_key: :room_id
    scope :by_name, ->(name) { where(name: name) }
  end

  model :"Rooms::Open", inherits_from: :Room do
    scope :sorted, -> { order(id: :asc) }
  end

  model :Membership, table: :memberships do
    belongs_to :user, model: :User, foreign_key: :user_id
    belongs_to :room, model: :Room, foreign_key: :room_id
  end
end
"##;

fn depth_ir() -> r2r_sql::SqlIr {
    r2r_sql::compile("cp5b2a_depth.rbst", DEPTH_DSL).expect("depth dsl compiles")
}

fn model<'a>(ir: &'a r2r_sql::SqlIr, name: &str) -> &'a r2r_sql::ModelSpec {
    ir.models.iter().find(|m| m.name == name).expect("model present")
}

fn expr_filter(ir: &r2r_sql::SqlIr, name: &str) -> WhereFilter {
    let user = model(ir, "User");
    let expr = resolve_model_expr(ir, user, name).expect("expr resolves");
    assert_eq!(expr.ty, ScalarType::Bool);
    WhereFilter {
        column: expand_expr_sql(expr, "users"),
        op: FilterOp::Expr,
        param_name: r2r_sql::model_ext::expr_param_spec(&expr.args),
        ty: ScalarType::Bool,
        table_alias: None,
        negated: false,
    }
}

fn literal_eq(column: &str, value: &str, ty: ScalarType) -> WhereFilter {
    WhereFilter {
        column: column.to_string(),
        op: FilterOp::LiteralEq,
        param_name: value.to_string(),
        ty,
        table_alias: None,
        negated: false,
    }
}

fn depth_ir_with_queries() -> r2r_sql::SqlIr {
    let mut ir = depth_ir();
    let expr = expr_filter(&ir, "mentioned_in");
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "open_rooms".to_string(),
            model: "RoomsOpen".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![],
                joins: vec![],
                distinct: false,
                order: vec![],
                has_limit: false,
                has_offset: false,
                reverse_rows: false,
                eager_load: None,
            },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "insert_open_room".to_string(),
            model: "RoomsOpen".to_string(),
            kind: ModelQueryKind::Insert {
                columns: vec!["name".to_string(), "created_at".to_string()],
                returning_col: None,
                on_duplicate_skip: false,
            },
            line: 2,
        },
        ModelQuerySpec {
            fn_name: "become_open".to_string(),
            model: "Room".to_string(),
            kind: ModelQueryKind::Becomes {
                filters: vec![literal_eq("name", "Lobby", ScalarType::String)],
                target_type: "Rooms::Open".to_string(),
            },
            line: 3,
        },
        ModelQuerySpec {
            fn_name: "user_feed".to_string(),
            model: "User".to_string(),
            kind: ModelQueryKind::List {
                filters: vec![literal_eq("involvement", "invisible", ScalarType::String), expr],
                joins: vec![JoinClause { kind: JoinKind::Inner, assoc: "rooms".to_string() }],
                distinct: false,
                order: vec![],
                has_limit: false,
                has_offset: false,
                reverse_rows: false,
                eager_load: None,
            },
            line: 4,
        },
    ];
    r2r_sql::validate_models_and_serializers("cp5b2a_depth.rbst", &ir).expect("queries validate");
    ir
}

fn err_code(dsl: &str) -> String {
    let err = r2r_sql::compile("bad.rbst", dsl).expect_err("must fail");
    err.diagnostics[0].code.clone().unwrap_or_default()
}

#[test]
fn parses_concerns_exprs_enums_and_scopes() {
    let ir = depth_ir();
    let user = model(&ir, "User");
    assert_eq!(user.includes, vec!["Timestamps".to_string()]);
    assert!(user.exprs.is_empty());
    assert_eq!(ir.concerns.len(), 1);
    assert_eq!(ir.concerns[0].exprs[0].name, "created_after");
    assert_eq!(ir.exprs.len(), 1);
    assert_eq!(ir.exprs[0].of_model.as_deref(), Some("User"));
    assert_eq!(user.scopes[0].name, "active_bots");
    assert_eq!(user.scopes[0].params.len(), 0);
    let timestamps = &ir.concerns[0];
    assert_eq!(timestamps.scopes[0].params, vec!["limit".to_string()]);
    assert!(timestamps.scopes[0].body_source.contains("order(id: :desc)"));
    let status = &user.enums[0];
    assert_eq!(status.variants[0].value, EnumValue::Int(0));
    assert_eq!(status.variants[2].name, "banned");
    assert_eq!(status.scope_name("active"), "active");
    assert_eq!(status.negated_scope_name("active"), "not_active");
    assert_eq!(status.predicate_fn_name("banned"), "is_banned");
    let involvement = &user.enums[1];
    assert_eq!(involvement.variants[0].value, EnumValue::Str("invisible".to_string()));
    assert_eq!(involvement.scope_name("invisible"), "involved_in_invisible");
    assert_eq!(involvement.predicate_fn_name("invisible"), "is_involved_in_invisible");
}

#[test]
fn sti_child_adopts_parent_table_and_class_name() {
    let ir = depth_ir();
    let open = model(&ir, "RoomsOpen");
    assert_eq!(open.inherits_from.as_deref(), Some("Room"));
    assert_eq!(open.table, "rooms");
    assert_eq!(open.class_name.as_deref(), Some("Rooms::Open"));
    assert_eq!(open.sti_type_name(), "Rooms::Open");
    assert_eq!(open.rust_name(), "RoomsOpen");
    assert_eq!(r2r_sql::model_ext::rust_field_ident("type"), "r#type");
    assert_eq!(r2r_sql::model_ext::is_model_name("Rooms::Open"), true);
}

#[test]
fn resolves_model_and_concern_exprs_and_inherited_scopes() {
    let ir = depth_ir();
    let user = model(&ir, "User");
    assert!(resolve_model_expr(&ir, user, "created_after").is_some());
    assert!(resolve_model_expr(&ir, user, "mentioned_in").is_some());
    assert!(resolve_model_expr(&ir, user, "missing").is_none());
    let open = model(&ir, "RoomsOpen");
    assert!(resolve_model_expr(&ir, open, "mentioned_in").is_none());
    assert!(resolve_model_scope(&ir, open, "by_name").is_some());
    assert!(resolve_model_scope(&ir, open, "sorted").is_some());
    assert!(resolve_model_scope(&ir, user, "recent").is_some());
}

#[test]
fn synthesizes_sti_through_literal_and_expr_sql() {
    let ir = depth_ir_with_queries();
    let db = emit_db_rs(&ir);
    assert!(db.contains("type = 'Rooms::Open'"), "STI WHERE missing");
    assert!(db.contains("INSERT INTO rooms (name, created_at, type) VALUES (:name, :created_at, 'Rooms::Open')"), "STI INSERT missing");
    assert!(db.contains("UPDATE rooms SET type = 'Rooms::Open'"), "Becomes missing");
    assert!(db.contains("involvement = 'invisible'"), "LiteralEq missing");
    assert!(db.contains("action_text_attachable_ids(:body, 'User')"), "Expr SQL missing");
    assert!(db.contains("pub body: String,"), "Expr param field missing");
    assert!(db.contains("INNER JOIN memberships ON memberships.user_id = users.id"), "through hop 1 missing");
    assert!(db.contains("INNER JOIN rooms ON rooms.id = memberships.room_id"), "through hop 2 missing");
    assert!(db.contains("pub struct RoomsOpen {"));
    assert!(db.contains("pub struct RoomsOpenRef<'a> {"));
    assert!(db.contains("pub r#type: String,"));
    assert!(db.contains("pub fn is_a(&self, type_name: &str) -> bool {"));
    assert!(db.contains("pub fn is_active(&self) -> bool {"));
    assert!(db.contains("pub fn is_involved_in_invisible(&self) -> bool {"));
    assert!(uses_action_text_attachable_ids(&ir));
    assert!(!db.contains("unsafe "));
}

#[test]
fn rejects_invalid_sti_concern_expr_enum_and_through() {
    let cases = [
        (DEPTH_DSL.replace("inherits_from: :Room", "inherits_from: :Ghost"), "E-SQL-STI"),
        (DEPTH_DSL.replace("inherits_from: :Room", "table: :rooms, inherits_from: :Room"), "E-SQL-STI"),
        (DEPTH_DSL.replace("inherits_from: :Room do", r#"inherits_from: :"Rooms::Open" do"#), "E-SQL-STI"),
        (DEPTH_DSL.replace("include :Timestamps", "include :Ghost"), "E-SQL-CONCERN"),
        (DEPTH_DSL.replace("args: { at: :string }", "args: { wrong: :string }"), "E-SQL-EXPR"),
        (DEPTH_DSL.replace("type: :bool, args: { body", "type: :i32, args: { body"), "E-SQL-EXPR"),
        (DEPTH_DSL.replace("enum :status, %i[active deactivated banned]", "enum :status, %i[active active]"), "E-SQL-ENUM"),
        (DEPTH_DSL.replace("enum :status, %i[active deactivated banned]", "enum :missing, %i[active]"), "E-SQL-ENUM"),
        (DEPTH_DSL.replace("foreign_key: :room_id, through: :memberships", "foreign_key: :room_id, through: :ghost_join"), "E-SQL-THROUGH"),
        (DEPTH_DSL.replace("belongs_to :user, model: :User, foreign_key: :user_id", "belongs_to :user, model: :User, foreign_key: :user_id, through: :room"), "E-SQL-THROUGH"),
    ];
    for (idx, (dsl, expected)) in cases.iter().enumerate() {
        let code = err_code(dsl);
        assert_eq!(&code, expected, "case {idx} produced {code}");
    }
}

#[test]
fn duplicate_concern_exprs_fail_closed() {
    let dsl = DEPTH_DSL.replace(
        "concern :Timestamps do",
        "concern :Searchable do\n    expr :created_after, type: :bool, args: { at: :string }, sql: \"{t}.created_at > :at\"\n  end\n\n  concern :Timestamps do",
    ).replace("include :Timestamps", "include :Timestamps, :Searchable");
    assert_eq!(err_code(&dsl), "E-SQL-CONCERN");
}

#[test]
fn enum_predicates_and_sti_rows_compile_under_deny_warnings() {
    let ir = depth_ir_with_queries();
    let db = emit_db_rs(&ir);
    let main = r##"
    let room = db::Room { id: 1, name: "Lobby".to_string(), r#type: "Room".to_string(), created_at: "t".to_string() };
    assert!(room.is_a("Room"));
    assert!(!room.is_a("Rooms::Open"));
    let open = db::RoomsOpen { id: 2, name: "Open".to_string(), r#type: "Rooms::Open".to_string(), created_at: "t".to_string() };
    assert_eq!(open.r#type, "Rooms::Open");
    let user = db::User { id: 3, name: "Ada".to_string(), status: 0, involvement: "invisible".to_string(), created_at: None };
    assert!(user.is_active());
    assert!(!user.is_banned());
    assert!(user.is_involved_in_invisible());
    assert!(!user.is_involved_in_everything());
    let _ = db::RoomsOpenRef { id: 2, name: "Open", r#type: "Rooms::Open", created_at: "t" };
    "##;
    let stub = udf_rusqlite_stub();
    check_unmodified_db_with_serde_proc_macro("cp5b2a_depth", &db, "rusqlite", &stub, Some(main));
}

const FUNCTIONS_MOD: &str = r##"
pub mod functions {
    use std::ops::BitOr;
    use super::types::ValueRef;
    #[derive(Debug, Clone, Copy)]
    pub struct FunctionFlags(pub u32);
    impl FunctionFlags {
        pub const SQLITE_UTF8: Self = Self(1);
        pub const SQLITE_DETERMINISTIC: Self = Self(2);
    }
    impl BitOr for FunctionFlags {
        type Output = Self;
        fn bitor(self, rhs: Self) -> Self { Self(self.0 | rhs.0) }
    }
    pub struct Context<'a>(std::marker::PhantomData<&'a ()>);
    impl<'a> Context<'a> {
        pub fn get_raw(&self, _idx: usize) -> ValueRef<'a> { ValueRef::Text(b"") }
    }
}
"##;

const CREATE_FN: &str = r##"
    pub fn create_scalar_function<T, F>(&self, _name: &str, _n: i32, _flags: functions::FunctionFlags, _f: F) -> Result<()>
    where
        F: FnMut(&functions::Context<'_>) -> Result<T>,
    {
        Ok(())
    }
"##;

fn udf_rusqlite_stub() -> String {
    RUSQLITE_STUB
        .replacen("pub struct Connection;", &format!("{FUNCTIONS_MOD}\npub struct Connection;"), 1)
        .replacen(
            "    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>>",
            &format!("{CREATE_FN}\n    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>>"),
            1,
        )
}
