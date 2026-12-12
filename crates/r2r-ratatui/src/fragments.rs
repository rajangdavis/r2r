use r2r_core::diagnostic::CompileError;
pub use r2r_core::fragments::{FragmentConfig, LoadedFile, LoadedSources, ParsedSources};
use r2r_core::prism_util::{DslCall, ParsedFile};

/// Fragment loading rules for Ratatui (`tui "..." do ... end`).
pub const TUI_FRAGMENT_CONFIG: FragmentConfig = FragmentConfig {
    root_keyword: "tui",
    label: "tui",
    err_code: "E-TUI-FRAGMENT",
    cycle_code: "E-TUI-FRAGMENT",
    path_code: "E-TUI-FRAGMENT",
    allow_contained_parent_dir: false,
    distinguish_cycle: false,
    non_string_msg: "the path must be a string literal",
};

/// Load a root TUI `.rbst` source string and recursively read any `require_relative` fragments.
pub fn load(root_path: &str, root_source: &str) -> Result<LoadedSources, CompileError> {
    LoadedSources::load_with_config(root_path, root_source, &TUI_FRAGMENT_CONFIG)
}

/// Validate that a parsed fragment file is a single `fragment dsl: :tui do ... end` block
/// and return its top-level DSL calls.
pub fn fragment_block_calls<'a>(
    parsed: &'a ParsedFile<'a>,
) -> Result<Vec<DslCall<'a>>, CompileError> {
    r2r_core::fragments::fragment_block_calls(parsed, &TUI_FRAGMENT_CONFIG)
}
