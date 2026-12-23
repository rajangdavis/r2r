//! Pure-Rust deterministic FNV-1a seeded property-law runner and dialect-neutral
//! law specification IR.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Summary witness emitted by a deterministic Tier-0 law suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawsWitness {
    pub total_laws: usize,
    pub property_laws: usize,
    pub total_cases: u64,
    pub non_vacuous: bool,
}

/// Dialect-neutral value type for property-law parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LawType {
    I32,
    I64,
    U32,
    U64,
    F64,
    Bool,
    String,
    List(Box<LawType>),
}

/// Optional domain bounds constraining generated values for a parameter.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FieldBounds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_f64: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_f64: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
}

/// Single named, typed, and bounded parameter of a `LawSpec`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawParam {
    pub name: String,
    pub ty: LawType,
    #[serde(default)]
    pub bounds: FieldBounds,
}

/// Dialect-neutral specification of a property law for code generation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LawSpec {
    pub law_name: String,
    pub fn_name: String,
    pub params: Vec<LawParam>,
    pub body_rust: String,
    pub cases: u64,
}

/// Deterministic 64-bit FNV-1a seed derived from a law name.
pub fn fnv1a64_seed(law_name: &str) -> u64 {
    r2r_zero::fnv1a_64(0xcbf2_9ce4_8422_2325, law_name.as_bytes())
}

/// Deterministic SplitMix64 PRNG seeded from a 64-bit value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn from_law_name(law_name: &str) -> Self {
        Self::new(fnv1a64_seed(law_name))
    }

    /// Advance state via SplitMix64 (never stuck at 0, deterministic across targets).
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform inclusive `u64` in `[min, max]` (swaps if `min > max`).
    pub fn gen_u64_range(&mut self, min: u64, max: u64) -> u64 {
        let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
        let span = hi.wrapping_sub(lo);
        if span == u64::MAX {
            return self.next_u64();
        }
        lo.wrapping_add(self.next_u64() % (span + 1))
    }

    /// Uniform inclusive `i64` in `[min, max]` (swaps if `min > max`).
    pub fn gen_i64_range(&mut self, min: i64, max: i64) -> i64 {
        let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
        let span = hi.abs_diff(lo);
        let offset = if span == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (span + 1)
        };
        lo.wrapping_add_unsigned(offset)
    }

    /// Uniform inclusive `i32` in `[min, max]` (swaps if `min > max`).
    pub fn gen_i32_range(&mut self, min: i32, max: i32) -> i32 {
        self.gen_i64_range(i64::from(min), i64::from(max)) as i32
    }

    /// Deterministic boolean sample.
    pub fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    /// Deterministic ASCII string with length in `[min_len, max_len]`.
    pub fn gen_ascii_string(&mut self, min_len: usize, max_len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
        let (lo, hi) = if min_len <= max_len {
            (min_len, max_len)
        } else {
            (max_len, min_len)
        };
        let len = self.gen_u64_range(lo as u64, hi as u64) as usize;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = (self.next_u64() as usize) % ALPHABET.len();
            out.push(ALPHABET[idx] as char);
        }
        out
    }
}

/// Structured counterexample or vacuity failure produced by `LawSuite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawFailure {
    pub law_name: String,
    pub seed: u64,
    pub case_index: u64,
    pub message: String,
}

impl fmt::Display for LawFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "law `{}` failed at case {} (seed 0x{:016x}): {}",
            self.law_name, self.case_index, self.seed, self.message
        )
    }
}

impl std::error::Error for LawFailure {}

/// Deterministic, fail-closed Tier-0 law runner.
#[derive(Debug, Clone, Default)]
pub struct LawSuite {
    total_laws: usize,
    property_laws: usize,
    total_cases: u64,
}

impl LawSuite {
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute a single deterministic example law.
    pub fn check_example(
        &mut self,
        name: &str,
        f: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), LawFailure> {
        let seed = fnv1a64_seed(name);
        f().map_err(|message| LawFailure {
            law_name: name.to_string(),
            seed,
            case_index: 0,
            message,
        })?;
        self.total_laws += 1;
        self.total_cases = self.total_cases.saturating_add(1);
        Ok(())
    }

    /// Execute a deterministic seeded property law for `cases` iterations.
    /// Fails closed if `cases == 0` (vacuous property rejection).
    pub fn check_property(
        &mut self,
        name: &str,
        cases: u64,
        mut f: impl FnMut(&mut SeededRng) -> Result<(), String>,
    ) -> Result<(), LawFailure> {
        let seed = fnv1a64_seed(name);
        if cases == 0 {
            return Err(LawFailure {
                law_name: name.to_string(),
                seed,
                case_index: 0,
                message: "vacuous property law rejected: cases must be > 0".to_string(),
            });
        }
        let mut rng = SeededRng::new(seed);
        for case_index in 0..cases {
            if let Err(message) = f(&mut rng) {
                return Err(LawFailure {
                    law_name: name.to_string(),
                    seed,
                    case_index,
                    message,
                });
            }
        }
        self.total_laws += 1;
        self.property_laws += 1;
        self.total_cases = self.total_cases.saturating_add(cases);
        Ok(())
    }

    /// Snapshot the current non-vacuity witness.
    pub fn witness(&self) -> LawsWitness {
        LawsWitness {
            total_laws: self.total_laws,
            property_laws: self.property_laws,
            total_cases: self.total_cases,
            non_vacuous: self.property_laws > 0 && self.total_cases > 0,
        }
    }

    /// Consume the suite and return its final `LawsWitness`.
    pub fn finish(self) -> LawsWitness {
        self.witness()
    }
}
