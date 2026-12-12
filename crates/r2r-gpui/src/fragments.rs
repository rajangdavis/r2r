use r2r_core::diagnostic::CompileError;
pub use r2r_core::fragments::{parent_dir, FragmentConfig, LoadedFile, LoadedSources, ParsedSources};
use r2r_core::prism_util::{DslCall, ParsedFile};

/// Fragment loading rules for GPUI (`ui "..." do ... end`).
pub const GPUI_FRAGMENT_CONFIG: FragmentConfig = FragmentConfig {
    root_keyword: "ui",
    label: "GPUI",
    err_code: "E-GPUI-FRAGMENT",
    cycle_code: "E-GPUI-FRAGMENT-CYCLE",
    path_code: "E-GPUI-FRAGMENT-PATH",
    allow_contained_parent_dir: true,
    distinguish_cycle: true,
    non_string_msg: "fragment path must be a string literal",
};

/// Load a root GPUI `.rbst` source string and recursively read any `require_relative` fragments.
pub fn load(root_path: &str, root_source: &str) -> Result<LoadedSources, CompileError> {
    LoadedSources::load_with_config(root_path, root_source, &GPUI_FRAGMENT_CONFIG)
}

/// Validate that a parsed fragment file is `fragment dsl: :ui do ... end` and return its DSL calls.
pub fn fragment_block_calls<'a>(parsed: &'a ParsedFile<'a>) -> Result<Vec<DslCall<'a>>, CompileError> {
    r2r_core::fragments::fragment_block_calls(parsed, &GPUI_FRAGMENT_CONFIG)
}

/// Return raw Prism call statements inside a `fragment dsl: :ui do ... end` file.
pub fn fragment_stmt_calls<'a>(
    parsed: &'a ParsedFile<'a>,
) -> Result<Vec<ruby_prism::CallNode<'a>>, CompileError> {
    r2r_core::fragments::fragment_stmt_calls(parsed, &GPUI_FRAGMENT_CONFIG)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "r2r_gpui_frag_{tag}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            if let Some(par) = p.parent() {
                std::fs::create_dir_all(par).unwrap();
            }
            std::fs::write(&p, content).unwrap();
            p
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loads_nested_fragments_and_sorted_globs() {
        let dir = TempDir::new("nested");
        dir.write("sub/b.rbst", "fragment dsl: :ui do\n  action :act_b do\n  end\nend\n");
        dir.write("sub/a.rbst", "fragment dsl: :ui do\n  action :act_a do\n  end\nend\n");
        dir.write("sub/notes.txt", "ignored");
        dir.write("frame.rbst", "fragment dsl: :ui do\n  require_relative \"sub/*\"\nend\n");
        let root_src = "ui \"demo\" do\n  require_relative \"frame\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let loaded = load(&root.to_string_lossy(), root_src).unwrap();
        assert_eq!(loaded.files.len(), 4);
        assert!(loaded.files[1].path.ends_with("frame.rbst"));
        assert!(loaded.files[2].path.ends_with("sub/a.rbst"));
        assert!(loaded.files[3].path.ends_with("sub/b.rbst"));
    }

    #[test]
    fn refuses_fragment_cycle() {
        let dir = TempDir::new("cycle");
        dir.write("a.rbst", "fragment dsl: :ui do\n  require_relative \"b\"\nend\n");
        dir.write("b.rbst", "fragment dsl: :ui do\n  require_relative \"a\"\nend\n");
        let root_src = "ui \"cyc\" do\n  require_relative \"a\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let err = load(&root.to_string_lossy(), root_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-CYCLE"));
    }

    #[test]
    fn refuses_path_traversal_and_double_star() {
        let dir = TempDir::new("path");
        let bad_up = "ui \"bad\" do\n  require_relative \"../outside\"\nend\n";
        let root = dir.write("app.rbst", bad_up);
        let err = load(&root.to_string_lossy(), bad_up).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
        let bad_glob = "ui \"bad\" do\n  require_relative \"sub/**/*.rbst\"\nend\n";
        let err2 = load(&root.to_string_lossy(), bad_glob).unwrap_err();
        assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
        dir.write("sub/deep/child.rbst", "fragment dsl: :ui do\n  require_relative \"../../../outside\"\nend\n");
        let deep_root = "ui \"bad\" do\n  require_relative \"sub/deep/child\"\nend\n";
        let err3 = load(&root.to_string_lossy(), deep_root).unwrap_err();
        assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
    }

    #[test]
    fn allows_parent_relative_within_app_root() {
        let dir = TempDir::new("parent_ok");
        dir.write("parts/shared.rbst", "fragment dsl: :ui do\n  action :ping do\n  end\nend\n");
        dir.write("parts/nested/child.rbst", "fragment dsl: :ui do\n  require_relative \"../shared\"\nend\n");
        let root_src = "ui \"ok\" do\n  require_relative \"parts/nested/child\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let loaded = load(&root.to_string_lossy(), root_src).unwrap();
        assert_eq!(loaded.files.len(), 3);
        assert!(loaded.files[2].path.ends_with("parts/shared.rbst"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_escape() {
        let outside = TempDir::new("sym_out");
        let secret = outside.write("secret.rbst", "fragment dsl: :ui do\n  action :leak do\n  end\nend\n");
        let dir = TempDir::new("sym_app");
        std::os::unix::fs::symlink(&secret, dir.0.join("escaped.rbst")).unwrap();
        let root_src = "ui \"sym\" do\n  require_relative \"escaped\"\nend\n";
        let root = dir.write("app.rbst", root_src);
        let err = load(&root.to_string_lossy(), root_src).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-GPUI-FRAGMENT-PATH"));
    }
}
