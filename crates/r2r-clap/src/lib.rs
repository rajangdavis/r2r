pub mod direct_cli;
pub mod emit;
pub mod emit_modules;
pub mod flat_cli;
pub mod fragments;
pub mod lang2;
pub mod laws;
pub mod lockfile;
pub mod http_client;
pub mod reader;
pub mod reader_methods;
pub mod reflect;
pub mod schema;
pub mod sql;

pub use emit::files as emit_files;
pub use lang2::build_reflection;
pub use lockfile::emit_crate;
pub use reader::{read, read_profiled};
pub use schema::{
    ArgsStruct, ClapBodyExtension, CliIr, CommandSpec, DefaultValue, ExternSpec, FieldKind,
    FieldSpec, HelperKwSpec, HelperSpec, LawSpec, NumBound, RegexSpec, RustCrate,
};

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// CLI compiler domain (`cli "..." do ... end`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ClapDomain;

impl Domain for ClapDomain {
    fn root_keyword(&self) -> &'static str {
        "cli"
    }

    fn domain(&self) -> &'static str {
        "terminal"
    }

    fn name(&self) -> &'static str {
        "r2r-clap"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        reader::read(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = reader::read(path, source)?;
        Ok(emit::files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = reader::read_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || lang2::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = reader::read_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || lang2::build_reflection(&ir));
        let mut files = profiler.time("emit_code", || {
            let mut map = BTreeMap::new();
            map.insert("Cargo.toml".to_string(), emit::cargo_toml(&ir));
            map.insert("src/main.rs".to_string(), emit::main_rs(&ir));
            if let Some(db_rs) = sql::emit_db_rs(&ir) {
                map.insert("src/db.rs".to_string(), db_rs);
            }
            if let Some(http_client_rs) = http_client::emit_http_client_rs(&ir) {
                map.insert("src/http_client.rs".to_string(), http_client_rs);
            }
            map
        });
        if let Some(lock) = profiler.time("lockfile_pin", || lockfile::pin(&ir)) {
            files.insert("Cargo.lock".to_string(), lock);
        }
        Ok((table, files))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2r_core::DomainRegistry;
    use std::path::PathBuf;

    fn fixtures_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures")
    }

    fn read_example(name: &str) -> CliIr {
        let path = fixtures_root()
            .join("clap_dsl")
            .join("examples")
            .join(name);
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        read(&path.display().to_string(), &src)
            .unwrap_or_else(|e| panic!("failed to parse {name}: {e}"))
    }

    #[test]
    fn parses_calc_example() {
        let ir = read_example("calc.rbst");
        assert_eq!(ir.name, "calc");
        assert_eq!(ir.version, "0.1.0");
        assert_eq!(ir.args.len(), 2);
        assert_eq!(ir.helpers.len(), 3);
        assert_eq!(ir.commands.len(), 4);
        assert_eq!(ir.laws.len(), 4);

        // All 3 helpers are used in both runtime and laws and use checked arithmetic (fallible).
        for h in &ir.helpers {
            assert!(h.used_in_runtime, "helper {} should be runtime", h.name);
            assert!(h.used_in_laws, "helper {} should be used in laws", h.name);
            assert!(h.body.fallible, "helper {} uses checked arithmetic", h.name);
        }
        assert!(ir.checked_ops.contains("add:i64"));
        assert!(ir.checked_ops.contains("sub:i64"));
        assert!(ir.checked_ops.contains("mul:i64"));
        assert!(ir.checked_ops.contains("neg:i64"));
        assert!(ir.law_checked_ops.is_empty());

        // Example law has no forall and no params; property laws have params.
        let zero = ir.laws.iter().find(|l| l.name == "zero_identity").unwrap();
        assert_eq!(zero.forall, None);
        assert!(zero.params.is_empty());
        let add_comm = ir.laws.iter().find(|l| l.name == "add_commutes").unwrap();
        assert_eq!(add_comm.forall.as_deref(), Some("Pair"));
        assert_eq!(add_comm.params.len(), 2);
        assert_eq!(add_comm.cases, 256);

        // IR round-trips cleanly through serde_json.
        let json = serde_json::to_string(&ir).expect("serialize CliIr");
        let roundtrip: CliIr = serde_json::from_str(&json).expect("deserialize CliIr");
        assert_eq!(roundtrip, ir);
    }

    #[test]
    fn parses_text_example() {
        let ir = read_example("text.rbst");
        assert_eq!(ir.name, "text");
        assert_eq!(ir.args.len(), 3);
        assert_eq!(ir.helpers.len(), 3);
        assert_eq!(ir.commands.len(), 3);
        assert_eq!(ir.laws.len(), 4);

        // Two distinct arg patterns -> RE_1 and RE_2, both runtime.
        assert_eq!(ir.regexes.len(), 2);
        assert_eq!(ir.regexes[0].id, "RE_1");
        assert_eq!(ir.regexes[1].id, "RE_2");
        assert!(ir.regexes.iter().all(|r| r.runtime));

        // Optional field prefix has Type::Opt(String).
        let tag_struct = ir.args.iter().find(|a| a.name == "Tag").unwrap();
        let prefix = tag_struct.fields.iter().find(|f| f.name == "prefix").unwrap();
        assert!(prefix.optional);
        assert_eq!(prefix.ty, r2r_core::Type::opt(r2r_core::Type::string()));
        assert_eq!(prefix.pattern_regex_id.as_deref(), Some("RE_2"));

        // Ratio value has float bounds (0.0 .. 1.0).
        let ratio = ir.args.iter().find(|a| a.name == "Ratio").unwrap();
        let val = ratio.fields.iter().find(|f| f.name == "value").unwrap();
        assert_eq!(val.min, Some(NumBound::Float(0.0)));
        assert_eq!(val.max, Some(NumBound::Float(1.0)));

        // Command percent takes a subset of Ratio fields (only value, not digits).
        let percent = ir.commands.iter().find(|c| c.name == "percent").unwrap();
        assert_eq!(percent.param_names, vec!["value".to_string()]);
    }

    #[test]
    fn parses_goldcrest_example() {
        let ir = read_example("goldcrest.rbst");
        assert_eq!(ir.name, "goldcrest");
        assert_eq!(ir.args.len(), 3);
        assert_eq!(ir.helpers.len(), 10);
        assert_eq!(ir.commands.len(), 3);
        assert_eq!(ir.laws.len(), 5);

        // All 3 args structs share the identical note pattern -> deduplicated to RE_1.
        assert_eq!(ir.regexes.len(), 1);
        assert_eq!(ir.regexes[0].id, "RE_1");
        assert!(ir.regexes[0].runtime);

        // Fallibility propagates through the helper call chain:
        // interval_shift (raise) -> interval_up -> triad / seventh -> chord_notes.
        let is_fallible = |name: &str| {
            ir.helpers
                .iter()
                .find(|h| h.name == name)
                .unwrap_or_else(|| panic!("missing helper {name}"))
                .body
                .fallible
        };
        assert!(!is_fallible("parse_note"));
        assert!(!is_fallible("notes"));
        assert!(!is_fallible("intervals"));
        assert!(is_fallible("interval_shift"));
        assert!(is_fallible("interval_up"));
        assert!(is_fallible("triad"));
        assert!(is_fallible("seventh"));
        assert!(is_fallible("chord_notes"));
    }

    #[test]
    fn refuses_all_17_clap_refusal_fixtures() {
        let dir = fixtures_root().join("clap_dsl").join("test").join("refusals");
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("read refusals dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rbst"))
            .collect();
        entries.sort();
        assert_eq!(entries.len(), 17, "expected 17 refusal fixtures");

        for path in entries {
            let fname = path.file_name().unwrap().to_string_lossy().into_owned();
            let src = std::fs::read_to_string(&path).expect("read refusal file");
            let first_line = src.lines().next().expect("non-empty fixture");
            let rest = first_line
                .strip_prefix("# expect: ")
                .unwrap_or_else(|| panic!("{fname}: missing # expect: header"));
            let mut parts = rest.splitn(3, ':');
            let expected_line: usize = parts
                .next()
                .unwrap()
                .trim()
                .parse()
                .expect("expected line number");
            let _expected_col = parts.next().unwrap();
            let expected_msg = parts.next().unwrap().trim();

            let err = read(&fname, &src)
                .expect_err(&format!("{fname}: expected refusal, but parsed Ok"));
            let diag = err
                .diagnostics
                .first()
                .unwrap_or_else(|| panic!("{fname}: expected at least one diagnostic"));
            let got_line = diag.span.map(|s| s.line).unwrap_or(0);
            assert_eq!(
                got_line, expected_line,
                "{fname}: wrong line (got {got_line}, expected {expected_line}); msg={}",
                diag.message
            );

            let msg_lower = diag.message.to_lowercase();
            let key_phrase = match fname.as_str() {
                "cases_without_forall.rbst" => "cases:",
                "duplicate_command.rbst" => "duplicate command",
                "example_law_params.rbst" => "example law takes no parameters",
                "json_reserved.rbst" => "reserved for the global --json flag",
                "law_not_bool.rbst" => "true/false",
                "law_unknown_field.rbst" => "is not a field of",
                "law_unknown_struct.rbst" => "is not declared above",
                "mcp_builtin.rbst" => "is an mcp built-in",
                "min_on_string.rbst" => "numeric arguments",
                "no_commands.rbst" => "at least one",
                "no_run.rbst" => "needs exactly one",
                "optional_positional_not_last.rbst" => "last positional",
                "pattern_and_enum.rbst" => "cannot be combined",
                "run_not_string.rbst" => "string",
                "short_v.rbst" => "-v",
                "unknown_call.rbst" => "unknown dsl call",
                "unused_helper.rbst" => "never used",
                other => panic!("unexpected refusal fixture {other}"),
            };
            assert!(
                msg_lower.contains(key_phrase),
                "{fname}: diagnostic {:?} did not contain {:?} (expected {:?})",
                diag.message,
                key_phrase,
                expected_msg
            );
        }
    }

    #[test]
    fn refuses_use_bindings_with_e_unsupported() {
        let src = r#"
cli "b", version: "0.1.0" do
  use_bindings :foo
  command :hi do
    run do
      "hi"
    end
  end
end
"#;
        let err = read("b.rbst", src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-UNSUPPORTED"));
        assert!(err.diagnostics[0].message.contains("use_bindings"));
        assert!(!err.diagnostics[0].message.contains("Wave"));
    }

    #[test]
    fn registers_clap_domain_in_registry() {
        let mut reg = DomainRegistry::new();
        reg.register(Box::new(ClapDomain)).unwrap();
        let d = reg.get_by_root("cli").expect("registered cli domain");
        assert_eq!(d.name(), "r2r-clap");
        assert_eq!(d.domain(), "terminal");

        let src = "cli \"demo\", version: \"0.1.0\" do\n  command :hi do\n    run do\n      \"hi\"\n    end\n  end\nend\n";
        assert_eq!(
            DomainRegistry::detect_root(src).unwrap().as_deref(),
            Some("cli")
        );
        d.check("demo.rbst", src).unwrap();
    }

    #[test]
    fn remaps_body_regexes_without_colliding_with_arg_patterns() {
        let src = r#"
cli "re", version: "0.1.0" do
  args :Input do
    arg :s, :string, pattern: "[a-z]+"
  end
  helper :has_digit, args: %i[string], returns: :bool do |s|
    s.match?(/[0-9]+/)
  end
  command :check, args: :Input do
    run do |s|
      s.match?(/[A-Z]+/) ? "upper" : "lower"
    end
  end
  law :digit_check, forall: :Input do |s|
    !has_digit(s)
  end
end
"#;
        let ir = read("re.rbst", src).unwrap();
        assert_eq!(ir.regexes.len(), 3);
        assert_eq!(ir.regexes[0].id, "RE_1");
        assert!(ir.regexes[0].runtime);
        assert_eq!(ir.regexes[1].id, "RE_2");
        assert!(!ir.regexes[1].runtime);
        assert_eq!(ir.regexes[2].id, "RE_3");
        assert!(ir.regexes[2].runtime);

        assert!(ir.helpers[0].body.code.contains("RE_2"));
        assert!(!ir.helpers[0].body.code.contains("RE_0"));
        assert!(ir.commands[0].body.code.contains("RE_3"));
        assert!(!ir.commands[0].body.code.contains("RE_0"));
        assert!(!ir.helpers[0].used_in_runtime);
        assert!(ir.helpers[0].used_in_laws);
    }

    #[test]
    fn helper_kw_params_and_defaults() {
        let src = r##"
cli "kw", version: "0.1.0" do
  helper :wrap, args: %i[string], kw: { sep: [:string, false], tag: [:string?, false] }, returns: :string do |s, sep: "-", tag: nil|
    base = "#{s}#{sep}#{s}"
    tag.nil? ? base : "#{tag.to_s}:#{base}"
  end
  command :hi do
    run do
      wrap("a") + " " + wrap("b", sep: ":", tag: "t")
    end
  end
end
"##;
        let ir = read("kw.rbst", src).unwrap();
        assert_eq!(ir.helpers.len(), 1);
        let h = &ir.helpers[0];
        assert_eq!(h.kw.len(), 2);
        assert_eq!(h.kw[0].name, "sep");
        assert!(!h.kw[0].required);
        assert_eq!(h.kw[0].default, Some(DefaultValue::Str("-".to_string())));
        assert_eq!(h.kw[0].default_rust.as_deref(), Some("\"-\""));
        assert_eq!(h.kw[1].name, "tag");
        assert!(!h.kw[1].required);
        assert_eq!(h.kw[1].default, None);
        assert_eq!(h.kw[1].default_rust.as_deref(), Some("None"));
    }

    #[test]
    fn law_only_args_pattern_regex_is_test_only() {
        let src = r#"
cli "lawre", version: "0.1.0" do
  args :LawOnly do
    arg :code, :string, pattern: "[a-z]+"
  end
  command :hi do
    run do
      "hi"
    end
  end
  law :code_non_empty, forall: :LawOnly do |code|
    !code.empty?
  end
end
"#;
        let ir = read("lawre.rbst", src).unwrap();
        assert_eq!(ir.regexes.len(), 1);
        assert_eq!(ir.regexes[0].id, "RE_1");
        assert!(!ir.regexes[0].runtime, "law-only args pattern must not be marked runtime");

        let main = emit::main_rs(&ir);
        assert!(main.contains("#[cfg(test)]\nuse regex::Regex;"));
        assert!(main.contains("#[cfg(test)]\nuse std::sync::LazyLock;"));
        assert!(main.contains("#[cfg(test)]\nstatic RE_1:"));
    }

    #[test]
    fn remap_body_regexes_preserves_re_token_inside_string_literal() {
        let src = r#"
cli "relit", version: "0.1.0" do
  args :Input do
    arg :s, :string, pattern: "[a-z]+"
  end
  command :check, args: :Input do
    run do |s|
      s.match?(/[0-9]+/) ? "RE_0" : "other"
    end
  end
end
"#;
        let ir = read("relit.rbst", src).unwrap();
        assert_eq!(ir.regexes.len(), 2);
        assert_eq!(ir.regexes[0].id, "RE_1");
        assert_eq!(ir.regexes[1].id, "RE_2");
        let code = &ir.commands[0].body.code;
        assert!(code.contains("RE_2.is_match"), "expected remapped regex RE_2 in {code}");
        assert!(code.contains("\"RE_0\""), "string literal RE_0 must not be corrupted: {code}");
    }
}
