//! Standalone executable-oracle, isolation, CLDR, localization, and negative tests for `r2r-i18n`.

use r2r_i18n::{
    emit_i18n_core, extract_placeholders, load_locales_from_dir_with_prefix, parse_locale_yaml,
    parse_locale_yaml_with_prefix, resolve_translation_key, sanitize_ident, validate_catalog,
    LocaleCatalog, PluralCategory, PluralRuleFamily,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-i18n-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn rich_catalog() -> LocaleCatalog {
    let yaml = r#"
en:
  greeting: "Hello, %{name}!"
  nav:
    home: "Home"
  items:
    zero: "No items"
    one: "1 item"
    other: "%{count} items"
  messages:
    one: "1 message for %{owner}"
    other: "%{count} messages for %{owner}"
  date:
    formats:
      default: "%Y-%m-%d"
      short: "%b %d"
      long: "%A, %B %-d, %Y"
  time:
    formats:
      default: "%Y-%m-%d %H:%M:%S"
      short: "%b %d, %H:%M"
      long: "%B %d, %Y %I:%M %p"
  number:
    format:
      delimiter: ","
      separator: "."
fr:
  greeting: "Bonjour, %{name} !"
  nav:
    home: "Accueil"
  items:
    one: "%{count} article"
    other: "%{count} articles"
  date:
    formats:
      short: "%-d %b"
      long: "%A %-d %B %Y"
    months:
      12: "décembre"
    abbr_months:
      12: "déc."
    days:
      5: "vendredi"
  number:
    format:
      delimiter: " "
      separator: ","
ru:
  items:
    one: "%{count} товар"
    few: "%{count} товара"
    many: "%{count} товаров"
    other: "%{count} товаров"
ar:
  items:
    zero: "لا توجد عناصر"
    one: "عنصر واحد"
    two: "عنصران"
    few: "%{count} عناصر"
    many: "%{count} عنصرًا"
    other: "%{count} عنصر"
ja:
  items:
    other: "%{count}件"
de:
  nav:
    home: "Startseite"
  date:
    formats:
      default: "%d.%m.%Y"
      long: "%A, %d. %B %Y"
    months:
      12: "Dezember"
    days:
      5: "Freitag"
  number:
    format:
      delimiter: "."
      separator: ","
"#;
    let locales = parse_locale_yaml("locales.yml", yaml).expect("parse rich yaml");
    LocaleCatalog {
        default_locale: "en".to_string(),
        locales,
    }
}

#[test]
fn executable_oracle_compiles_with_deny_warnings_and_verifies_runtime() {
    let catalog = rich_catalog();
    let diags = validate_catalog("locales.yml", &catalog, "E-I18N");
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");

    let emitted = emit_i18n_core(&catalog);
    let harness = r#"
fn main() {
    assert_eq!(Locale::DEFAULT, Locale::En);
    assert_eq!(Locale::from_str_opt("fr-CA"), Some(Locale::Fr));
    assert_eq!(Locale::from_str_opt("DE_de"), Some(Locale::De));
    assert_eq!(Locale::from_str_opt("unknown"), None);
    assert_eq!(Locale::from_accept_language("es;q=0.9, fr-FR;q=0.8, en;q=0.5"), Locale::Fr);
    assert_eq!(Locale::from_accept_language("xx-YY;q=0.9"), Locale::En);

    assert_eq!(t_nav_home(Locale::En), "Home");
    assert_eq!(t_nav_home(Locale::Fr), "Accueil");
    assert_eq!(t_nav_home(Locale::Ja), "Home");
    assert_eq!(fmt_t_greeting(Locale::En, "Ada"), "Hello, Ada!");
    assert_eq!(fmt_t_greeting(Locale::Fr, "Ada"), "Bonjour, Ada !");

    assert_eq!(fmt_t_items_plural(Locale::En, 0), "No items");
    assert_eq!(fmt_t_items_plural(Locale::En, 1), "1 item");
    assert_eq!(fmt_t_items_plural(Locale::En, 2), "2 items");
    assert_eq!(fmt_t_items_plural(Locale::En, -1), "1 item");

    assert_eq!(fmt_t_messages_plural(Locale::En, 0, "Ada"), "0 messages for Ada");
    assert_eq!(fmt_t_messages_plural(Locale::En, 1, "Ada"), "1 message for Ada");
    assert_eq!(fmt_t_messages_plural(Locale::En, 3, "Ada"), "3 messages for Ada");

    assert_eq!(fmt_t_items_plural(Locale::Fr, 0), "0 article");
    assert_eq!(fmt_t_items_plural(Locale::Fr, 1), "1 article");
    assert_eq!(fmt_t_items_plural(Locale::Fr, 2), "2 articles");

    assert_eq!(fmt_t_items_plural(Locale::Ru, 1), "1 товар");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 2), "2 товара");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 5), "5 товаров");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 11), "11 товаров");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 21), "21 товар");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 22), "22 товара");
    assert_eq!(fmt_t_items_plural(Locale::Ru, 25), "25 товаров");

    assert_eq!(fmt_t_items_plural(Locale::Ar, 0), "لا توجد عناصر");
    assert_eq!(fmt_t_items_plural(Locale::Ar, 1), "عنصر واحد");
    assert_eq!(fmt_t_items_plural(Locale::Ar, 2), "عنصران");
    assert_eq!(fmt_t_items_plural(Locale::Ar, 3), "3 عناصر");
    assert_eq!(fmt_t_items_plural(Locale::Ar, 11), "11 عنصرًا");
    assert_eq!(fmt_t_items_plural(Locale::Ar, 100), "100 عنصر");

    assert_eq!(fmt_t_items_plural(Locale::Ja, 0), "0件");
    assert_eq!(fmt_t_items_plural(Locale::Ja, 1), "1件");
    assert_eq!(fmt_t_items_plural(Locale::Ja, 5), "5件");

    assert_eq!(fmt_t_items_plural(Locale::De, 0), "No items");
    assert_eq!(fmt_t_items_plural(Locale::De, 1), "1 item");
    assert_eq!(fmt_t_items_plural(Locale::De, 5), "5 items");

    assert_eq!(cldr_cardinal(Locale::En, i64::MIN), PluralCategory::Other);
    assert_eq!(cldr_cardinal(Locale::Ru, i64::MIN), PluralCategory::Many);
    assert_eq!(cldr_cardinal(Locale::Ar, i64::MIN), PluralCategory::Few);
    assert_eq!(cldr_cardinal(Locale::Ja, i64::MIN), PluralCategory::Other);
    assert_eq!(fmt_t_items_plural(Locale::En, i64::MIN), "-9223372036854775808 items");

    assert_eq!(l_date(Locale::En, "2026-12-18", LocalizeFormat::Default), "2026-12-18");
    assert_eq!(l_date(Locale::En, "2026-12-18", LocalizeFormat::Short), "Dec 18");
    assert_eq!(l_date(Locale::En, "2026-12-18", LocalizeFormat::Long), "Friday, December 18, 2026");
    assert_eq!(l_date(Locale::De, "2026-12-18", LocalizeFormat::Default), "18.12.2026");
    assert_eq!(l_date(Locale::De, "2026-12-18", LocalizeFormat::Long), "Freitag, 18. Dezember 2026");
    assert_eq!(l_date(Locale::Fr, "2026-12-18", LocalizeFormat::Long), "vendredi 18 décembre 2026");
    assert_eq!(l_date(Locale::En, "not-a-date", LocalizeFormat::Short), "not-a-date");

    assert_eq!(l_time(Locale::En, "0", LocalizeFormat::Default), "1970-01-01 00:00:00");
    assert_eq!(l_time(Locale::En, "1700000000", LocalizeFormat::Default), "2023-11-14 22:13:20");
    assert_eq!(l_time(Locale::En, "2026-12-18T14:35:09Z", LocalizeFormat::Default), "2026-12-18 14:35:09");
    assert_eq!(l_time(Locale::En, "2026-12-18 14:35", LocalizeFormat::Long), "December 18, 2026 02:35 PM");
    assert_eq!(l_time(Locale::En, "bad-time", LocalizeFormat::Default), "bad-time");

    assert_eq!(l_number(Locale::En, "1234567.89", None), "1,234,567.89");
    assert_eq!(l_number(Locale::De, "1234567.89", None), "1.234.567,89");
    assert_eq!(l_number(Locale::Fr, "1234567.89", None), "1 234 567,89");
    assert_eq!(l_number(Locale::En, "-42.5", Some(2)), "-42.50");
    assert_eq!(l_number(Locale::En, "999.95", Some(1)), "1,000.0");
    assert_eq!(l_number(Locale::En, "999.9", Some(0)), "1,000");
    assert_eq!(l_number(Locale::En, "abc", None), "abc");

    assert_eq!(l_auto(Locale::En, "2026-12-18", LocalizeFormat::Short), "Dec 18");
    assert_eq!(l_auto(Locale::En, "2026-12-18T14:35:09Z", LocalizeFormat::Default), "2026-12-18 14:35:09");
    assert_eq!(l_auto(Locale::De, "1234567.89", LocalizeFormat::Default), "1.234.567,89");
    assert_eq!(l_auto(Locale::En, "plain text", LocalizeFormat::Default), "plain text");
    assert_eq!(l_date(Locale::En, "2024-02-29", LocalizeFormat::Short), "Feb 29");
    assert_eq!(l_date(Locale::En, "2025-02-29", LocalizeFormat::Short), "2025-02-29");
    assert_eq!(l_time(Locale::En, "-86400", LocalizeFormat::Default), "1969-12-31 00:00:00");
    assert_eq!(l_time(Locale::En, "2026-01-01 12:3é", LocalizeFormat::Default), "2026-01-01 12:3é");
    assert_eq!(l_time(Locale::En, "2026-01-01T12:00:00+0é1", LocalizeFormat::Default), "2026-01-01T12:00:00+0é1");
    assert_eq!(l_auto(Locale::En, "2026-01-01 12:3é", LocalizeFormat::Default), "2026-01-01 12:3é");
}
"#;

    let tmp = temp_dir("oracle");
    let src_path = tmp.join("i18n_oracle.rs");
    let bin_path = tmp.join("i18n_oracle_bin");
    fs::write(&src_path, format!("{emitted}\n{harness}\n")).expect("write oracle source");

    let compile = Command::new("rustc")
        .args(["--edition", "2021", "-D", "warnings"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("spawn rustc");
    assert!(
        compile.status.success(),
        "rustc failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new(&bin_path).output().expect("run oracle binary");
    assert!(
        run.status.success(),
        "oracle binary failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn crate_dependencies_are_strictly_domain_agnostic() {
    let manifest = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .expect("read r2r-i18n Cargo.toml");
    for forbidden in [
        "r2r-html",
        "r2r-axum",
        "r2r-sql",
        "r2r-record",
        "r2r-hyper",
        "ruby-prism",
        "axum",
        "tokio",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "r2r-i18n Cargo.toml must not depend on {forbidden}"
        );
    }
    assert!(manifest.contains("r2r-core"));
    assert!(manifest.contains("serde.workspace = true"));
}

#[test]
fn cldr_rule_families_cover_polish_czech_and_pt_br() {
    assert_eq!(PluralRuleFamily::for_locale("pt-BR"), PluralRuleFamily::French);
    assert_eq!(PluralRuleFamily::for_locale("pt_br"), PluralRuleFamily::French);
    assert_eq!(PluralRuleFamily::for_locale("pt"), PluralRuleFamily::Germanic);
    assert_eq!(PluralRuleFamily::for_locale("pl"), PluralRuleFamily::Polish);
    assert_eq!(PluralRuleFamily::for_locale("cs"), PluralRuleFamily::CzechSlovak);
    assert_eq!(PluralRuleFamily::for_locale("sk"), PluralRuleFamily::CzechSlovak);

    assert_eq!(PluralRuleFamily::Polish.eval(1), PluralCategory::One);
    assert_eq!(PluralRuleFamily::Polish.eval(2), PluralCategory::Few);
    assert_eq!(PluralRuleFamily::Polish.eval(5), PluralCategory::Many);
    assert_eq!(PluralRuleFamily::Polish.eval(12), PluralCategory::Many);
    assert_eq!(PluralRuleFamily::Polish.eval(22), PluralCategory::Few);
    assert_eq!(PluralRuleFamily::Polish.eval(21), PluralCategory::Many);

    assert_eq!(PluralRuleFamily::CzechSlovak.eval(1), PluralCategory::One);
    assert_eq!(PluralRuleFamily::CzechSlovak.eval(3), PluralCategory::Few);
    assert_eq!(PluralRuleFamily::CzechSlovak.eval(5), PluralCategory::Other);
}

#[test]
fn negative_malformed_yaml_duplicates_and_prefixes() {
    let tab_err = parse_locale_yaml_with_prefix("a.yml", "en:\n\tfoo: bar\n", "E-HTML-LOCALE")
        .expect_err("tabs must fail");
    assert!(tab_err.to_string().contains("E-HTML-LOCALE-YAML"));

    let seq_err = parse_locale_yaml("a.yml", "en:\n  items:\n    - one\n")
        .expect_err("sequences must fail");
    assert!(seq_err.to_string().contains("E-I18N-YAML"));

    let dup_err = parse_locale_yaml("a.yml", "en:\n  a: 1\n  a: 2\n")
        .expect_err("duplicate keys must fail");
    assert!(dup_err.to_string().contains("duplicate locale key"));

    let unclosed = parse_locale_yaml("a.yml", "en:\n  a: \"unterminated\n")
        .expect_err("unterminated quote must fail");
    assert!(unclosed.to_string().contains("unterminated"));

    let bad_ph = extract_placeholders("Hello %{123}").expect_err("numeric placeholder must fail");
    assert!(bad_ph.contains("invalid placeholder name"));

    let kw_ph = extract_placeholders("Hello %{match}").expect_err("Rust kw placeholder must fail");
    assert!(kw_ph.contains("invalid placeholder name"));

    let open_ph = extract_placeholders("Hello %{name").expect_err("unclosed placeholder must fail");
    assert!(open_ph.contains("unclosed"));
}

#[test]
fn negative_catalog_validation_and_dir_loading() {
    let mut locales = BTreeMap::new();
    let mut en = BTreeMap::new();
    en.insert("items.one".to_string(), "1 item".to_string());
    en.insert("items.other".to_string(), "%{count} items".to_string());
    en.insert("welcome".to_string(), "Hi %{name}".to_string());
    let mut ru = BTreeMap::new();
    ru.insert("items.few".to_string(), "%{count} %{rogue}".to_string());
    ru.insert("welcome".to_string(), "Привет %{name} %{extra}".to_string());
    locales.insert("en".to_string(), en);
    locales.insert("ru".to_string(), ru);

    let missing_def = LocaleCatalog {
        default_locale: "zz".to_string(),
        locales: locales.clone(),
    };
    let diags = validate_catalog("test.yml", &missing_def, "E-HTML-LOCALE");
    assert!(diags.iter().any(|d| d.code.as_deref() == Some("E-HTML-LOCALE-DEFAULT")));

    let bad_args = LocaleCatalog {
        default_locale: "en".to_string(),
        locales,
    };
    let diags = validate_catalog("test.yml", &bad_args, "E-I18N");
    assert!(diags.iter().any(|d| d.code.as_deref() == Some("E-I18N-ARG") && d.message.contains("%{rogue}")));
    assert!(diags.iter().any(|d| d.code.as_deref() == Some("E-I18N-ARG") && d.message.contains("%{extra}")));

    let tmp = temp_dir("dir-load");
    let loc_dir = tmp.join("locales");
    fs::create_dir_all(&loc_dir).expect("mkdir locales");
    fs::write(loc_dir.join("en.yml"), "en:\n  hello: \"Hello\"\n").expect("write en.yml");
    let err = load_locales_from_dir_with_prefix(&tmp, "../escape", None, "E-HTML-LOCALE")
        .expect_err("parent traversal must fail");
    assert!(err.to_string().contains("E-HTML-LOCALE-DIR"));

    let missing_explicit =
        load_locales_from_dir_with_prefix(&tmp, "locales", Some("fr"), "E-HTML-LOCALE")
            .expect_err("missing explicit default_locale must fail");
    assert!(missing_explicit.to_string().contains("E-HTML-LOCALE-DEFAULT"));

    let ok = load_locales_from_dir_with_prefix(&tmp, "locales", Some("en"), "E-I18N")
        .expect("valid load");
    assert_eq!(ok.default_locale, "en");
    assert_eq!(sanitize_ident("nav.home-page"), "nav_home_page");
    assert_eq!(resolve_translation_key("view", "posts/index", ".title"), "posts.index.title");
    assert_eq!(resolve_translation_key("layout", "app", ".title"), "layouts.app.title");
    assert_eq!(resolve_translation_key("partial", "card", ".cta"), "partials.card.cta");
    let _ = fs::remove_dir_all(&tmp);
}
