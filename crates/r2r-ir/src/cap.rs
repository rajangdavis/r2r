//! Typed capability declarations, `EffectMask` re-export, and effect/capability diagnostics.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::types::IrType;

pub use r2r_zero::EffectMask;

pub const ERR_CAP_DUP: &str = "E-IR-CAP-DUP";
pub const ERR_CAP_UNKNOWN: &str = "E-IR-CAP-UNKNOWN";
pub const ERR_CAP_SHAPE: &str = "E-IR-CAP-SHAPE";
pub const ERR_EFFECT_ESCAPE: &str = "E-IR-EFFECT-ESCAPE";
pub const ERR_NAME_DUP: &str = "E-IR-NAME-DUP";
pub const ERR_UNBOUNDED_LOOP: &str = "E-IR-UNBOUNDED-LOOP";
pub const ERR_NONEXHAUSTIVE: &str = "E-IR-NONEXHAUSTIVE";
pub const ERR_NEWTYPE_BOUNDS: &str = "E-IR-NEWTYPE-BOUNDS";

/// Serde adapter storing [`EffectMask`] canonically as its 10-bit `u16` mask.
pub mod effect_mask_serde {
    use super::EffectMask;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(mask: &EffectMask, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u16(mask.bits())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<EffectMask, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bits = u16::deserialize(deserializer)?;
        Ok(EffectMask::from_bits_truncate(bits))
    }
}

/// Stable qualified capability identifier (e.g. `"ledger::apply_transfer"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CapabilityId(pub String);

impl CapabilityId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for CapabilityId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for CapabilityId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Static declaration of a typed host capability boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDecl {
    pub id: CapabilityId,
    pub provider: String,
    pub op: String,
    pub takes: Vec<IrType>,
    pub gives: IrType,
    #[serde(with = "effect_mask_serde")]
    pub effects: EffectMask,
    pub doc: Option<String>,
}

/// Structured IR validation error with stable diagnostic code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IrError {
    pub code: &'static str,
    pub message: String,
    pub location: String,
}

impl IrError {
    pub fn new(
        code: &'static str,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location: location.into(),
        }
    }
}

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.code, self.location, self.message)
    }
}

impl std::error::Error for IrError {}

/// Indexes module capabilities by ID and records [`ERR_CAP_DUP`] on duplicates.
pub fn index_capabilities<'a>(
    caps: &'a [CapabilityDecl],
    errors: &mut Vec<IrError>,
) -> BTreeMap<&'a str, &'a CapabilityDecl> {
    let mut index = BTreeMap::new();
    for cap in caps {
        if index.insert(cap.id.as_str(), cap).is_some() {
            errors.push(IrError::new(
                ERR_CAP_DUP,
                format!("capability `{}`", cap.id),
                format!("duplicate capability declaration `{}`", cap.id),
            ));
        }
    }
    index
}

/// Validates a `CapCall` target and argument count against the capability table.
/// Returns the capability's declared [`EffectMask`] when found.
pub fn validate_cap_call(
    cap: &CapabilityId,
    arg_count: usize,
    location: &str,
    cap_index: &BTreeMap<&str, &CapabilityDecl>,
    errors: &mut Vec<IrError>,
) -> Option<EffectMask> {
    let Some(decl) = cap_index.get(cap.as_str()) else {
        errors.push(IrError::new(
            ERR_CAP_UNKNOWN,
            location,
            format!("call to undeclared capability `{}`", cap),
        ));
        return None;
    };
    if decl.takes.len() != arg_count {
        errors.push(IrError::new(
            ERR_CAP_SHAPE,
            location,
            format!(
                "capability `{}` expects {} argument(s), got {}",
                cap,
                decl.takes.len(),
                arg_count
            ),
        ));
    }
    Some(decl.effects)
}

/// Verifies `required ⊆ declared`, emitting [`ERR_EFFECT_ESCAPE`] if any bit leaks.
pub fn check_effect_containment(
    declared: EffectMask,
    required: EffectMask,
    subject: &str,
    location: &str,
    errors: &mut Vec<IrError>,
) {
    if !required.is_subset_of(declared) {
        let leaked = EffectMask::from_bits_truncate(required.bits() & !declared.bits());
        errors.push(IrError::new(
            ERR_EFFECT_ESCAPE,
            location,
            format!(
                "{} requires effects [{}] outside declared mask [{}]",
                subject,
                format_effect_mask(leaked),
                format_effect_mask(declared)
            ),
        ));
    }
}

/// Formats an [`EffectMask`] as a deterministic human-readable label.
pub fn format_effect_mask(mask: EffectMask) -> String {
    if mask.is_pure() {
        return "PURE".to_string();
    }
    const LABELS: &[(EffectMask, &str)] = &[
        (EffectMask::FALLIBLE, "FALLIBLE"),
        (EffectMask::ASYNC, "ASYNC"),
        (EffectMask::EXTERN, "EXTERN"),
        (EffectMask::IO, "IO"),
        (EffectMask::DB_READ, "DB_READ"),
        (EffectMask::DB_WRITE, "DB_WRITE"),
        (EffectMask::NET, "NET"),
        (EffectMask::CLOCK, "CLOCK"),
        (EffectMask::ELICIT, "ELICIT"),
        (EffectMask::CRYPTO, "CRYPTO"),
    ];
    let mut parts = Vec::new();
    for (bit, label) in LABELS {
        if mask.contains(*bit) {
            parts.push(*label);
        }
    }
    parts.join(" | ")
}
