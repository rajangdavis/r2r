//! CLDR cardinal plural categories and rule families with zero-dependency Rust emission.

/// Standard Unicode CLDR cardinal plural categories in canonical display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl PluralCategory {
    /// All six CLDR cardinal categories in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Zero,
        Self::One,
        Self::Two,
        Self::Few,
        Self::Many,
        Self::Other,
    ];

    /// Returns the lowercase YAML key suffix for this category.
    pub const fn as_suffix(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    /// Parses a lowercase YAML key suffix into a `PluralCategory`.
    pub fn from_suffix(s: &str) -> Option<Self> {
        match s {
            "zero" => Some(Self::Zero),
            "one" => Some(Self::One),
            "two" => Some(Self::Two),
            "few" => Some(Self::Few),
            "many" => Some(Self::Many),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    /// Returns the PascalCase Rust enum variant name for generated code.
    pub const fn variant_name(self) -> &'static str {
        match self {
            Self::Zero => "Zero",
            Self::One => "One",
            Self::Two => "Two",
            Self::Few => "Few",
            Self::Many => "Many",
            Self::Other => "Other",
        }
    }
}

/// Supported CLDR integer cardinal plural rule families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PluralRuleFamily {
    Germanic,
    French,
    EastAsian,
    EastSlavic,
    Polish,
    CzechSlovak,
    Arabic,
}

impl PluralRuleFamily {
    /// Maps a BCP-47 locale tag (e.g. `"en"`, `"pt-BR"`, `"ru"`, `"ar"`) to its rule family.
    pub fn for_locale(code: &str) -> Self {
        let norm: String = code
            .trim()
            .chars()
            .map(|c| if c == '_' { '-' } else { c.to_ascii_lowercase() })
            .collect();
        if norm == "pt-br" {
            return Self::French;
        }
        let primary = norm.split('-').next().unwrap_or("");
        match primary {
            "fr" | "hi" | "fa" | "hy" => Self::French,
            "ja" | "zh" | "ko" | "vi" | "th" | "id" | "ms" | "my" | "lo" | "km" => Self::EastAsian,
            "ru" | "uk" | "sr" | "hr" | "bs" | "be" => Self::EastSlavic,
            "pl" => Self::Polish,
            "cs" | "sk" => Self::CzechSlovak,
            "ar" => Self::Arabic,
            _ => Self::Germanic,
        }
    }

    /// Evaluates the CLDR integer cardinal rule for `n`, safely handling `i64::MIN`.
    pub const fn eval(self, n: i64) -> PluralCategory {
        let u = n.unsigned_abs();
        match self {
            Self::Germanic => {
                if u == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::French => {
                if u == 0 || u == 1 {
                    PluralCategory::One
                } else {
                    PluralCategory::Other
                }
            }
            Self::EastAsian => PluralCategory::Other,
            Self::EastSlavic => {
                let m10 = u % 10;
                let m100 = u % 100;
                if m10 == 1 && m100 != 11 {
                    PluralCategory::One
                } else if m10 >= 2 && m10 <= 4 && !(m100 >= 12 && m100 <= 14) {
                    PluralCategory::Few
                } else if m10 == 0 || (m10 >= 5 && m10 <= 9) || (m100 >= 11 && m100 <= 14) {
                    PluralCategory::Many
                } else {
                    PluralCategory::Other
                }
            }
            Self::Polish => {
                let m10 = u % 10;
                let m100 = u % 100;
                if u == 1 {
                    PluralCategory::One
                } else if m10 >= 2 && m10 <= 4 && !(m100 >= 12 && m100 <= 14) {
                    PluralCategory::Few
                } else {
                    PluralCategory::Many
                }
            }
            Self::CzechSlovak => {
                if u == 1 {
                    PluralCategory::One
                } else if u >= 2 && u <= 4 {
                    PluralCategory::Few
                } else {
                    PluralCategory::Other
                }
            }
            Self::Arabic => {
                let m100 = u % 100;
                if u == 0 {
                    PluralCategory::Zero
                } else if u == 1 {
                    PluralCategory::One
                } else if u == 2 {
                    PluralCategory::Two
                } else if m100 >= 3 && m100 <= 10 {
                    PluralCategory::Few
                } else if m100 >= 11 && m100 <= 99 {
                    PluralCategory::Many
                } else {
                    PluralCategory::Other
                }
            }
        }
    }

    fn emit_arm_expr(self) -> &'static str {
        match self {
            Self::Germanic => {
                "if u == 1 { PluralCategory::One } else { PluralCategory::Other }"
            }
            Self::French => {
                "if u == 0 || u == 1 { PluralCategory::One } else { PluralCategory::Other }"
            }
            Self::EastAsian => "PluralCategory::Other",
            Self::EastSlavic => concat!(
                "{ let m10 = u % 10; let m100 = u % 100; ",
                "if m10 == 1 && m100 != 11 { PluralCategory::One } ",
                "else if m10 >= 2 && m10 <= 4 && !(m100 >= 12 && m100 <= 14) { PluralCategory::Few } ",
                "else if m10 == 0 || (m10 >= 5 && m10 <= 9) || (m100 >= 11 && m100 <= 14) { PluralCategory::Many } ",
                "else { PluralCategory::Other } }"
            ),
            Self::Polish => concat!(
                "{ let m10 = u % 10; let m100 = u % 100; ",
                "if u == 1 { PluralCategory::One } ",
                "else if m10 >= 2 && m10 <= 4 && !(m100 >= 12 && m100 <= 14) { PluralCategory::Few } ",
                "else { PluralCategory::Many } }"
            ),
            Self::CzechSlovak => {
                "if u == 1 { PluralCategory::One } else if u >= 2 && u <= 4 { PluralCategory::Few } else { PluralCategory::Other }"
            }
            Self::Arabic => concat!(
                "{ let m100 = u % 100; ",
                "if u == 0 { PluralCategory::Zero } ",
                "else if u == 1 { PluralCategory::One } ",
                "else if u == 2 { PluralCategory::Two } ",
                "else if m100 >= 3 && m100 <= 10 { PluralCategory::Few } ",
                "else if m100 >= 11 && m100 <= 99 { PluralCategory::Many } ",
                "else { PluralCategory::Other } }"
            ),
        }
    }
}

/// Emits `PluralCategory` and `pub const fn cldr_cardinal(locale: Locale, n: i64) -> PluralCategory`.
pub fn emit_cldr_helpers(variants: &[(String, &str)]) -> String {
    let mut lines = Vec::new();
    lines.push("/// CLDR cardinal plural category.".to_string());
    lines.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]".to_string());
    lines.push("#[allow(dead_code)]".to_string());
    lines.push("pub enum PluralCategory {".to_string());
    lines.push("    Zero,".to_string());
    lines.push("    One,".to_string());
    lines.push("    Two,".to_string());
    lines.push("    Few,".to_string());
    lines.push("    Many,".to_string());
    lines.push("    Other,".to_string());
    lines.push("}".to_string());
    lines.push(String::new());
    lines.push("/// Evaluates the CLDR cardinal plural category for `locale` and integer `n`.".to_string());
    lines.push("#[allow(dead_code)]".to_string());
    lines.push("pub const fn cldr_cardinal(locale: Locale, n: i64) -> PluralCategory {".to_string());
    lines.push("    let u = n.unsigned_abs();".to_string());
    lines.push("    let _ = u;".to_string());
    lines.push("    match locale {".to_string());
    for (variant, code) in variants {
        let fam = PluralRuleFamily::for_locale(code);
        let expr = fam.emit_arm_expr();
        lines.push(format!("        Locale::{variant} => {expr},"));
    }
    lines.push("    }".to_string());
    lines.push("}".to_string());
    lines.join("\n")
}
