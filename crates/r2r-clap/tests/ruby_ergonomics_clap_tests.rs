use r2r_clap::{emit_files, read};
use r2r_core::types::Type;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-clap-ruby-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) -> PathBuf {
    let p = root.join(rel);
    if let Some(par) = p.parent() {
        std::fs::create_dir_all(par).expect("create parent dir");
    }
    std::fs::write(&p, content).expect("write fixture");
    p
}

fn cli_spec(decls: &str) -> String {
    format!("cli \"d\", version: \"0.1.0\" do\n{decls}\n  command :c do\n    run do\n      \"ok\"\n    end\n  end\nend\n")
}

const SHARED_DSL: &str = r##"
fragment dsl: :shared do
  struct :RoiItem do
    field :name, :string
    field :reason, :string
  end

  struct :Inventory do
    field :substrate, :string
    field :routes, :string_list
    field :items, [:RoiItem]
    field :migrations, :i64
    field :database, :"string?"
  end

  helper :skip_dir?, args: [:string], returns: :bool do |dir|
    dir.start_with?(".") || dir == "node_modules"
  end

  helper :build_inv, args: [:string], returns: :Inventory do |root|
    inv = Inventory.new(substrate: "rails")
    inv.routes << "/health"
    inv.routes << root.delete_prefix("/").delete_suffix("/")
    kept = ["seed"]
    ["a", "skip", "/b/", "stop", "c"].each do |part|
      if part == "skip"
        next
      end
      if part == "stop"
        break
      end
      kept << part.delete_prefix("/").delete_suffix("/")
    end
    picked = kept.drop(1).uniq.take(2)
    picked.each do |p|
      inv.routes << p
    end
    inv.items << RoiItem.new(name: "roi-1", reason: "baseline")
    inv.items << RoiItem.new(name: "roi-2", reason: "growth")
    inv.migrations += 1
    inv.database = "postgres"
    inv
  end

  helper :summarize, args: [:Inventory], returns: :string do |inv|
    names = inv.items.map { |it| it.name }
    "#{inv.substrate}|#{inv.routes.join(",")}|#{names.join(",")}|#{inv.migrations}|#{inv.database.unwrap_or("none")}"
  end

  helper :add_route, args: [:Inventory, :string], returns: :Inventory do |inv, route|
    inv.routes << route
    inv.items << RoiItem.new(name: route, reason: "added")
    inv
  end
end
"##;

const CLI_DSL: &str = r##"
cli "inventory", version: "0.1.0", about: "ruby ergonomics clap pilot" do
  use_dsl "dsl/shared.rbst"

  command :report do
    run do
      inv = build_inv("/api/")
      inv = add_route(inv, "/added")
      mark = skip_dir?(".git")
      "#{summarize(inv)}|#{mark}"
    end
  end
end
"##;

fn rustc_oracle(label: &str, program: &str) {
    let dir = temp_dir(label);
    let rs_path = dir.join("oracle.rs");
    std::fs::write(&rs_path, program).expect("write oracle source");
    let lib_out = dir.join("liboracle.rlib");
    let lib = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings", "-o"])
        .arg(&lib_out)
        .arg(&rs_path)
        .output()
        .expect("run rustc --crate-type lib");
    assert!(
        lib.status.success(),
        "rustc lib failed for {label}: {program:?} {}",
        String::from_utf8_lossy(&lib.stderr)
    );
    let test_bin = dir.join("oracle_test");
    let tst = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&test_bin)
        .arg(&rs_path)
        .output()
        .expect("run rustc --test");
    assert!(
        tst.status.success(),
        "rustc --test failed for {label}: {program:?} {}",
        String::from_utf8_lossy(&tst.stderr)
    );
    let run = Command::new(&test_bin).output().expect("execute oracle test binary");
    assert!(
        run.status.success(),
        "oracle test failed for {label}: {} {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn structs_and_question_helpers_emit_zero_warning_rust() {
    let root = temp_dir("emit");
    write_file(&root, "dsl/shared.rbst", SHARED_DSL);
    let cli_path = write_file(&root, "cli.rbst", CLI_DSL);
    let cli_path_str = cli_path.display().to_string();

    let ir = read(&cli_path_str, CLI_DSL).expect("read struct + question-helper CLI");
    assert_eq!(ir.structs.len(), 2);
    assert_eq!(ir.structs[0].name, "RoiItem");
    assert_eq!(ir.structs[1].name, "Inventory");
    assert_eq!(
        ir.structs[1].fields[2],
        ("items".to_string(), Type::list(Type::Struct("RoiItem".to_string())))
    );
    assert_eq!(ir.structs[1].fields[4].1, Type::opt(Type::string()));
    assert!(ir.helpers.iter().any(|h| h.name == "skip_dir?"));

    let files = emit_files(&ir);
    let main_rs = files.get("src/main.rs").expect("emit src/main.rs");
    assert!(main_rs.contains("pub struct RoiItem {"), "{main_rs}");
    assert!(main_rs.contains("pub items: Vec<RoiItem>,"), "{main_rs}");
    assert!(main_rs.contains("pub database: Option<String>,"), "{main_rs}");
    assert!(main_rs.contains("fn helper_skip_dir_q(dir: &str) -> bool {"), "{main_rs}");
    assert!(!main_rs.contains("fn helper_skip_dir?("), "{main_rs}");
    assert!(main_rs.contains("fn helper_summarize(inv: &Inventory) -> String {"), "{main_rs}");
    assert!(
        main_rs.contains("fn helper_add_route(inv: &Inventory, route: &str) -> Inventory {"),
        "{main_rs}"
    );
    assert!(main_rs.contains("let mut inv = inv.clone();"), "{main_rs}");
    assert!(main_rs.contains("let mut inv = Inventory { substrate: "), "{main_rs}");

    let struct_at = main_rs.find("pub struct RoiItem").expect("RoiItem definition");
    let start = main_rs[..struct_at]
        .rfind("#[derive(Clone, Debug, Default, PartialEq)]")
        .expect("RoiItem derive");
    let stop = main_rs.find("#[derive(Parser, Debug)]").expect("cli struct boundary");
    let program = [
        "#![allow(clippy::needless_return, unused_parens)]",
        &main_rs[start..stop],
        "pub fn exercise() -> String {",
        "    let inv = helper_build_inv(\"/api/\").unwrap();",
        "    let inv = helper_add_route(&inv, \"/added\");",
        "    format!(\"{}|{}\", helper_summarize(&inv), helper_skip_dir_q(\".git\"))",
        "}",
        "#[test]",
        "fn runs() {",
        "    assert!(helper_skip_dir_q(\"node_modules\"));",
        "    assert!(!helper_skip_dir_q(\"src\"));",
        "    assert_eq!(exercise(), \"rails|/health,api,a,b,/added|roi-1,roi-2,/added|1|postgres|true\");",
        "}",
    ]
    .join("\n");
    rustc_oracle("emit", &program);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn struct_type_resolution_forms_and_bad_names_are_rejected() {
    let ok = cli_spec(r##"
  struct :RoiItem do
    field :name, :string
  end
  struct :Ledger do
    field :head, :RoiItem
    field :rows, [:RoiItem]
    field :tail, :"RoiItem?"
    field :spare, :RoiItem_list
  end
  helper :merge, args: [:Ledger, [:RoiItem]], returns: [:RoiItem] do |led, extra|
    out = [led.head]
    out
  end
  command :use_merge do
    run do
      merge(Ledger.new, [])
      "ok"
    end
  end
"##);
    let ir = read("forms.rbst", &ok).expect("resolve struct forms");
    assert_eq!(ir.structs[1].fields[0].1, Type::Struct("RoiItem".to_string()));
    assert_eq!(
        ir.structs[1].fields[1].1,
        Type::list(Type::Struct("RoiItem".to_string()))
    );
    assert_eq!(
        ir.structs[1].fields[2].1,
        Type::opt(Type::Struct("RoiItem".to_string()))
    );
    assert_eq!(
        ir.structs[1].fields[3].1,
        Type::list(Type::Struct("RoiItem".to_string()))
    );
    let helper = ir.helpers.iter().find(|h| h.name == "merge").expect("merge helper");
    assert_eq!(helper.params[1].1, Type::list(Type::Struct("RoiItem".to_string())));
    assert_eq!(helper.returns, Type::list(Type::Struct("RoiItem".to_string())));

    let dup = cli_spec(r##"
  struct :Item do
    field :a, :string
  end
  struct :Item do
    field :b, :string
  end
"##);
    let err = read("dup.rbst", &dup).expect_err("duplicate struct must fail");
    assert!(err.to_string().contains("duplicate struct `Item`"), "{err}");

    let conflict = cli_spec(r##"
  enum :Msg do
    variant :Quit
  end
  struct :Msg do
    field :a, :string
  end
"##);
    let err = read("conflict.rbst", &conflict).expect_err("struct/enum conflict must fail");
    assert!(err.to_string().contains("conflicts with enum `Msg`"), "{err}");

    let bad_name = cli_spec(r##"
  helper :Skip?, args: [:string], returns: :bool do |s|
    s.start_with?("x")
  end
"##);
    let err = read("badname.rbst", &bad_name).expect_err("non-snake helper name must fail");
    assert!(err.to_string().contains("must be snake_case, optionally ending in"), "{err}");

    let bad_array = cli_spec(r##"
  struct :RoiItem do
    field :name, :string
  end
  helper :two, args: [[:RoiItem, :RoiItem]], returns: :bool do |a|
    true
  end
"##);
    let err = read("badarray.rbst", &bad_array).expect_err("two-element array type must fail");
    assert!(
        err.to_string().contains("array type shorthand must have exactly one element type"),
        "{err}"
    );

    let unknown = cli_spec(r##"
  helper :u, args: [:Missing], returns: :bool do |a|
    true
  end
"##);
    let err = read("unknown.rbst", &unknown).expect_err("unknown helper type must fail");
    assert!(err.to_string().contains("invalid value `:Missing`"), "{err}");
}
