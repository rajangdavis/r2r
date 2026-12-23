#![forbid(unsafe_code)]

use r2r_core::r2r_laws::{sha256_hex, KaniRunStatus};
use r2r_ir::{
    eval_module_states, eval_single_law, law_digest, EvalConfig, IrLaw, IrModule, LawResult,
    ModuleLawReport,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const LAW_CACHE_SCHEMA_VERSION: u32 = 1;
const KANI_CACHE_SCHEMA_VERSION: u32 = 1;

pub struct CachedLawReport {
    pub report: ModuleLawReport,
    pub cache_hits: usize,
    pub cache_misses: usize,
}

#[derive(Serialize, Deserialize)]
struct LawCacheEntry {
    schema_version: u32,
    digest: String,
    result: LawResult,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KaniCacheEntry {
    pub schema_version: u32,
    pub key: String,
    pub emitted_source_sha256: String,
    pub harness_name: String,
    pub kani_version: String,
    pub status: String,
    pub note: String,
}

pub fn cache_root_for_file(file: &Path) -> PathBuf {
    file.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(".r2r-cache")
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create cache dir `{}`: {e}", parent.display()))?;
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("entry.json");
    let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let res = fs::write(&tmp, bytes).and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write cache entry `{}`: {e}", path.display()));
    }
    Ok(())
}

fn load_law_cache_entry(path: &Path, digest: &str, law_name: &str) -> Option<LawResult> {
    let raw = fs::read_to_string(path).ok()?;
    let entry: LawCacheEntry = serde_json::from_str(&raw).ok()?;
    if entry.schema_version != LAW_CACHE_SCHEMA_VERSION
        || entry.digest != digest
        || entry.result.name != law_name
    {
        return None;
    }
    Some(entry.result)
}

fn store_law_cache_entry(path: &Path, digest: &str, result: &LawResult) -> Result<(), String> {
    let entry = LawCacheEntry {
        schema_version: LAW_CACHE_SCHEMA_VERSION,
        digest: digest.to_string(),
        result: result.clone(),
    };
    let json = serde_json::to_vec(&entry)
        .map_err(|e| format!("failed to serialize law cache entry: {e}"))?;
    atomic_write(path, &json)
}

pub fn eval_module_laws_cached(
    file: &Path,
    module: &IrModule,
    seed: u64,
    cases_override: Option<u32>,
    config: &EvalConfig,
    no_cache: bool,
) -> CachedLawReport {
    let t0 = Instant::now();
    let states_checked = eval_module_states(module, config);
    let laws_dir = cache_root_for_file(file).join("laws");

    let mut slots: Vec<Option<LawResult>> = vec![None; module.laws.len()];
    let mut misses: Vec<(usize, &IrLaw, u64, String)> = Vec::new();
    let mut cache_hits = 0usize;

    for (idx, law) in module.laws.iter().enumerate() {
        let law_seed = seed.wrapping_add(idx as u64);
        let cases = cases_override.unwrap_or(law.cases);
        let digest = law_digest(module, law, law_seed, cases, config.fuel);
        if !no_cache {
            let path = laws_dir.join(format!("{digest}.json"));
            if let Some(hit) = load_law_cache_entry(&path, &digest, &law.name) {
                slots[idx] = Some(hit);
                cache_hits += 1;
                continue;
            }
        }
        misses.push((idx, law, law_seed, digest));
    }

    let cache_misses = misses.len();
    if !misses.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(misses.len())
            .max(1);
        let next_idx = AtomicUsize::new(0);
        let results = Mutex::new(Vec::with_capacity(misses.len()));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                    if pos >= misses.len() {
                        break;
                    }
                    let (law_idx, law, law_seed, ref digest) = misses[pos];
                    let res = eval_single_law(module, law, law_seed, cases_override, config);
                    if !no_cache {
                        let path = laws_dir.join(format!("{digest}.json"));
                        let _ = store_law_cache_entry(&path, digest, &res);
                    }
                    if let Ok(mut guard) = results.lock() {
                        guard.push((law_idx, res));
                    }
                });
            }
        });
        if let Ok(mut guard) = results.into_inner() {
            for (law_idx, res) in guard.drain(..) {
                slots[law_idx] = Some(res);
            }
        }
    }

    let laws: Vec<LawResult> = slots
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            s.unwrap_or_else(|| {
                eval_single_law(
                    module,
                    &module.laws[i],
                    seed.wrapping_add(i as u64),
                    cases_override,
                    config,
                )
            })
        })
        .collect();
    let total_cases: u64 = laws.iter().map(|l| u64::from(l.cases_tested)).sum();
    let passed = states_checked.iter().all(|s| s.passed) && laws.iter().all(|l| l.passed);
    let report = ModuleLawReport {
        module_name: module.name.clone(),
        seed,
        total_cases,
        passed,
        states_checked,
        laws,
        elapsed_us: t0.elapsed().as_micros() as u64,
    };
    CachedLawReport {
        report,
        cache_hits,
        cache_misses,
    }
}

pub fn kani_harness_cache_key(
    emitted_source_sha256: &str,
    harness_name: &str,
    kani_version: &str,
) -> String {
    let mut payload = String::with_capacity(
        20 + emitted_source_sha256.len() + harness_name.len() + kani_version.len(),
    );
    payload.push_str("R2R-KANI-CACHE-V1\0");
    payload.push_str(emitted_source_sha256);
    payload.push('\0');
    payload.push_str(harness_name);
    payload.push('\0');
    payload.push_str(kani_version);
    sha256_hex(payload.as_bytes())
}

pub fn load_kani_cache_entry(
    cache_root: &Path,
    key: &str,
    emitted_source_sha256: &str,
    harness_name: &str,
    kani_version: &str,
) -> Option<KaniCacheEntry> {
    let path = cache_root.join("kani").join(format!("{key}.json"));
    let raw = fs::read_to_string(path).ok()?;
    let entry: KaniCacheEntry = serde_json::from_str(&raw).ok()?;
    if entry.schema_version != KANI_CACHE_SCHEMA_VERSION
        || entry.key != key
        || entry.emitted_source_sha256 != emitted_source_sha256
        || entry.harness_name != harness_name
        || entry.kani_version != kani_version
        || entry.status != KaniRunStatus::Proved.as_str()
    {
        return None;
    }
    Some(entry)
}

pub fn store_kani_cache_entry(
    cache_root: &Path,
    key: &str,
    emitted_source_sha256: &str,
    harness_name: &str,
    kani_version: &str,
    status: KaniRunStatus,
    note: &str,
) {
    if status != KaniRunStatus::Proved {
        return;
    }
    let path = cache_root.join("kani").join(format!("{key}.json"));
    let entry = KaniCacheEntry {
        schema_version: KANI_CACHE_SCHEMA_VERSION,
        key: key.to_string(),
        emitted_source_sha256: emitted_source_sha256.to_string(),
        harness_name: harness_name.to_string(),
        kani_version: kani_version.to_string(),
        status: status.as_str().to_string(),
        note: note.to_string(),
    };
    if let Ok(json) = serde_json::to_vec(&entry) {
        let _ = atomic_write(&path, &json);
    }
}
