//! Standalone, domain-agnostic internationalization (i18n) catalog parser,
//! CLDR cardinal pluralizer, and pure-Rust code generator for `r2r` dialects.

pub mod catalog;
pub mod cldr;
pub mod emit;
pub mod emit_localize;

pub use catalog::{
    extract_placeholders, is_valid_key_segment, is_valid_locale_code, is_valid_placeholder_ident,
    is_valid_translation_key, load_locales_from_dir, load_locales_from_dir_with_prefix,
    parse_locale_yaml, parse_locale_yaml_with_prefix, resolve_translation_key, sanitize_ident,
    split_template_segments, validate_catalog, LocaleCatalog, TranslationSegment,
};
pub use cldr::{emit_cldr_helpers, PluralCategory, PluralRuleFamily};
pub use emit::{
    emit_i18n_core, emit_locale_enum, emit_plural_dispatch, locale_variant_name,
    resolve_plural_template,
};
pub use emit_localize::emit_localize_helpers;
