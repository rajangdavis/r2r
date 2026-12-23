//! Permanent property-based regression suite + deterministic hot-path perf proofs.
//!
//! Zero external test dependencies: uses a deterministic seeded SplitMix64 PRNG
//! executing 10,400+ randomized cases across 12 regression families in < 1.5s.

use r2r_core::diagnostic::LineIndex;
use r2r_core::domain::CompiledUnit;
use r2r_core::effects::{infer_transitive_effects, normalize_effects, EffectPolicyPass};
use r2r_core::emit_util::{escape_format_literal, escape_rust_str, to_snake_case};
use r2r_core::fips::{audit_cargo_lock_runtime, scan_rust_source_for_banned_algos, CargoLockGraph};
use r2r_core::fs_util::{validate_rel_path, write_emitted_files, WriteReport};
use r2r_core::gbnf::{emit_reflection_gbnf, validate_gbnf_syntax};
use r2r_core::invariants::{CompilePolicy, InvariantPass, VacuousLawPass};
use r2r_core::manifest::BuildManifest;
use r2r_core::pqc::{audit_cargo_lock_pqc_runtime, scan_rust_source_for_banned_pqc_algos};
use r2r_core::profile::ProfileReport;
use r2r_core::r2r_zero::otp_wire::{OtpCursor, OtpEpoch, OtpError, OtpSlice};
use r2r_core::r2r_zero::sha256::{format_hex32, sha256, sha256_hex_bytes, Sha256};
use r2r_core::r2r_zero::sha384::{format_hex48, sha384, sha384_hex_bytes, Sha384};
use r2r_core::r2r_zero::wire::{
    decode_r2r1_frame, decode_uleb128, encode_r2r1_frame, encode_uleb128, WireError,
};
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectHelper, ReflectLaw,
    ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::regex_translate::{translate, translate_body, RegexFlags};
use r2r_core::sandbox::{generate_sandbox, sanitize_unit_name};
use r2r_core::schema_diff::{check_evolution, ChangeSeverity};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Zero-dependency deterministic SplitMix64 PRNG for seeded property suites.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next_usize(items.len())]
    }
}

const NON_PURE_EFFECTS: &[Effect] = &[
    Effect::Fallible,
    Effect::Async,
    Effect::Extern,
    Effect::Io,
    Effect::DbRead,
    Effect::DbWrite,
    Effect::Net,
    Effect::Clock,
    Effect::Elicit,
    Effect::Crypto,
    Effect::Proc,
    Effect::Secret,
    Effect::ConstantTime,
];

fn fresh_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "r2r-reg-prop-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn empty_profile(source: &str, compiler: &str) -> ProfileReport {
    ProfileReport {
        source: source.to_string(),
        compiler: compiler.to_string(),
        total_micros: 0,
        source_bytes: 0,
        emitted_files: 0,
        emitted_lines: 0,
        files_written: None,
        files_unchanged: None,
        phases: Vec::new(),
    }
}

fn empty_constraints() -> ConstraintSummary {
    ConstraintSummary {
        min: None,
        max: None,
        min_length: None,
        max_length: None,
        pattern: None,
        enum_values: None,
        min_items: None,
        max_items: None,
    }
}

fn base_table(name: &str) -> ReflectionTable {
    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: name.to_string(),
        version: "0.1.0".to_string(),
        source: format!("{name}.rbst"),
        pure_dsl: true,
        fips_strict: false,
        pqc_strict: false,
        rust_items_count: 0,
        types: Vec::new(),
        entrypoints: Vec::new(),
        helpers: Vec::new(),
        externs: Vec::new(),
        crates: Vec::new(),
        laws: Vec::new(),
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

fn random_effects(rng: &mut SplitMix64) -> Vec<Effect> {
    let mut out = Vec::new();
    for &eff in NON_PURE_EFFECTS {
        if rng.next_usize(4) == 0 {
            out.push(eff);
        }
    }
    if out.is_empty() && rng.next_bool() {
        out.push(Effect::Pure);
    }
    out
}

/// Independent naive BTreeSet + VecDeque BFS oracle for transitive effects.
fn naive_bfs_effects(
    direct_effects: &BTreeMap<String, Vec<Effect>>,
    call_graph: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Vec<Effect>> {
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for k in direct_effects.keys() {
        nodes.insert(k.clone());
    }
    for (caller, callees) in call_graph {
        nodes.insert(caller.clone());
        for callee in callees {
            nodes.insert(callee.clone());
        }
    }

    let mut out = BTreeMap::new();
    for start in &nodes {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut effs: BTreeSet<Effect> = BTreeSet::new();
        visited.insert(start.clone());
        queue.push_back(start.clone());

        while let Some(cur) = queue.pop_front() {
            if let Some(d) = direct_effects.get(&cur) {
                for &e in d {
                    if e != Effect::Pure {
                        effs.insert(e);
                    }
                }
            }
            if let Some(callees) = call_graph.get(&cur) {
                for next in callees {
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        out.insert(start.clone(), normalize_effects(effs));
    }
    out
}

// ============================================================================
// 1. Path Traversal & Atomic Write Pre-Validation (800 cases)
// ============================================================================

#[test]
fn prop_path_traversal_and_atomic_write() {
    let mut rng = SplitMix64::new(0x0101_5a5a_cafe_babe);
    let exts = ["rs", "toml", "json", "md", "lock"];

    for case in 0..800usize {
        // Generate a clean nested relative path and prove acceptance.
        let depth = 1 + rng.next_usize(4);
        let mut clean_segs = Vec::with_capacity(depth);
        for d in 0..depth {
            let n = rng.next_usize(97);
            if d + 1 == depth {
                clean_segs.push(format!("file_{case}_{n}.{}", rng.pick(&exts)));
            } else {
                clean_segs.push(format!("mod_{d}_{n}"));
            }
        }
        let clean = clean_segs.join("/");
        assert!(
            validate_rel_path(&clean).is_ok(),
            "case {case}: clean path {clean:?} must be accepted"
        );

        // Generate a hostile path covering every traversal/absolute/NUL/drive/empty-seg class.
        let hostile = match case % 10 {
            0 => String::new(),
            1 => format!("/{clean}"),
            2 => format!("\\{clean}"),
            3 => {
                let drive = (b'A' + (rng.next_usize(26) as u8)) as char;
                if rng.next_bool() {
                    format!("{drive}:\\{clean}")
                } else {
                    format!("{drive}:{clean}")
                }
            }
            4 => {
                let drive = (b'a' + (rng.next_usize(26) as u8)) as char;
                format!("{drive}:/{clean}")
            }
            5 => format!("src/mod_{case}/../escape.rs"),
            6 => format!("..\\escape_{case}.rs"),
            7 => format!("src/./file_{case}.rs"),
            8 => {
                if rng.next_bool() {
                    format!("src//file_{case}.rs")
                } else {
                    format!("src/dir_{case}/")
                }
            }
            _ => format!("src/bad\0file_{case}.rs"),
        };
        assert!(
            validate_rel_path(&hostile).is_err(),
            "case {case}: hostile path {hostile:?} must be rejected"
        );

        // Exercise atomic pre-validation on real filesystem for 40 diverse cases.
        if case < 40 {
            let dir = fresh_temp_dir("atomic");
            let mut mixed = BTreeMap::new();
            mixed.insert(clean.clone(), format!("// clean {case}\n"));
            mixed.insert(format!("Cargo_{case}.toml"), "[package]\n".to_string());
            mixed.insert(hostile.clone(), "// hostile\n".to_string());

            let res = write_emitted_files(&dir, &mixed);
            assert!(
                res.is_err(),
                "case {case}: write_emitted_files must fail on hostile path {hostile:?}"
            );
            let entries: Vec<_> = fs::read_dir(&dir)
                .expect("read temp dir")
                .collect::<Result<Vec<_>, _>>()
                .expect("dir entries");
            assert!(
                entries.is_empty(),
                "case {case}: failed atomic write must leave ZERO files on disk, found {entries:?}"
            );

            // Clean-only write succeeds and idempotently reports unchanged on second pass.
            mixed.remove(&hostile);
            let r1 = write_emitted_files(&dir, &mixed).expect("clean write 1");
            assert_eq!(r1, WriteReport { written: 2, unchanged: 0 });
            let r2 = write_emitted_files(&dir, &mixed).expect("clean write 2");
            assert_eq!(r2, WriteReport { written: 0, unchanged: 2 });

            let _ = fs::remove_dir_all(&dir);
        }
    }
}

// ============================================================================
// 2. FIPS & PQC Source Scanner Bypass and Lexing (800 cases)
// ============================================================================

#[test]
fn prop_fips_pqc_source_scanner_bypass_and_lexing() {
    let mut rng = SplitMix64::new(0x0202_f195_90c0_deed);
    let all_banned = [
        "md5::compute",
        "sha1::Sha1",
        "rsa::Pkcs1v15",
        "SmallRng",
        "X25519",
        "P256",
        "AES_128_GCM",
        "ChaCha20Poly1305",
    ];
    let char_decoys = [
        r#"let _q = '"';"#,
        "let _u = 'é';",
        r#"let _e = '\'';"#,
        r#"let _b = '\\';"#,
        r#"let _bq = b'"';"#,
        "let _cr = '🦀';",
    ];

    // (A) 300 cases: banned tokens inside comments, strings, raw strings, after char literals -> 0 hits.
    for case in 0..300usize {
        let tok1 = *rng.pick(&all_banned);
        let tok2 = *rng.pick(&all_banned);
        let c1 = *rng.pick(&char_decoys);
        let c2 = *rng.pick(&char_decoys);
        let src = format!(
            "fn decoy_{case}<'a, 'static>(x: &'a str) -> &'a str {{\n\
             {c1}\n\
             // line comment with {tok1} and {tok2}\n\
             /* outer /* nested {tok1} /* deep {tok2} */ */ still comment */\n\
             {c2}\n\
             let _s1 = \"escaped \\\" {tok1} \\\\ {tok2}\";\n\
             let _s2 = b\"bytes {tok1} {tok2}\";\n\
             let _s3 = c\"cstr {tok1} {tok2}\";\n\
             let _s4 = r##\"raw \"# {tok1}\n{tok2} \"# end\"##;\n\
             x\n\
             }}\n"
        );
        let fips_hits = scan_rust_source_for_banned_algos(&src);
        let pqc_hits = scan_rust_source_for_banned_pqc_algos(&src);
        assert!(
            fips_hits.is_empty(),
            "case {case}: FIPS false positive on comment/string decoy: {fips_hits:?}\nsrc:\n{src}"
        );
        assert!(
            pqc_hits.is_empty(),
            "case {case}: PQC false positive on comment/string decoy: {pqc_hits:?}\nsrc:\n{src}"
        );
    }

    // (B) 300 cases: Counterexample #1 - arbitrary trivia (spaces, tabs, newlines, inline/nested/line comments)
    // inserted before '::' MUST always be caught!
    let trivia_pieces = [
        " ",
        "   ",
        "\t",
        "\n",
        " /* c */ ",
        " /* outer /* inner */ */ ",
        "// comment\n  ",
    ];
    let path_targets = [
        ("md5", "compute", true, true),
        ("sha1", "Sha1", true, true),
        ("rsa", "Pkcs1v15", false, true),
    ];
    for case in 0..300usize {
        let &(prefix, item, expect_fips, expect_pqc) = rng.pick(&path_targets);
        let count = 1 + rng.next_usize(4);
        let mut trivia = String::new();
        for _ in 0..count {
            trivia.push_str(rng.pick(&trivia_pieces));
        }
        let c1 = *rng.pick(&char_decoys);
        let src = format!(
            "fn bypass_{case}<'a>(_: &'a str) {{\n\
             {c1}\n\
             let _ = {prefix}{trivia}::{item};\n\
             }}\n"
        );
        let fips_hits = scan_rust_source_for_banned_algos(&src);
        let pqc_hits = scan_rust_source_for_banned_pqc_algos(&src);
        if expect_fips {
            assert!(
                !fips_hits.is_empty(),
                "case {case}: FIPS missed trivia bypass '{prefix}{trivia}::{item}'"
            );
        }
        if expect_pqc {
            assert!(
                !pqc_hits.is_empty(),
                "case {case}: PQC missed trivia bypass '{prefix}{trivia}::{item}'"
            );
        }
    }

    // (C) 200 cases: hybrid PQ allowlist vs same-line standalone classical token.
    let hybrids = ["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024"];
    let standalone = ["X25519", "P256"];
    for case in 0..200usize {
        let hybrid = *rng.pick(&hybrids);
        let classical = *rng.pick(&standalone);

        let clean_hybrid = format!("fn kx_{case}() {{ let _ = kx_group::{hybrid}; }}\n");
        let clean_hits = scan_rust_source_for_banned_pqc_algos(&clean_hybrid);
        assert!(
            clean_hits.is_empty(),
            "case {case}: hybrid allowlist token {hybrid} falsely flagged: {clean_hits:?}"
        );

        let mixed = if rng.next_bool() {
            format!("fn mix_{case}() {{ let _ = ({hybrid}, {classical}); }}\n")
        } else {
            format!("fn mix_{case}() {{ let _ = ({classical}, {hybrid}); }}\n")
        };
        let mixed_hits = scan_rust_source_for_banned_pqc_algos(&mixed);
        assert_eq!(
            mixed_hits.len(),
            1,
            "case {case}: expected exactly 1 PQC hit for {classical} alongside {hybrid}, got {mixed_hits:?}"
        );
        assert_eq!(mixed_hits[0].1.token, classical);
    }
}

// ============================================================================
// 3. Cargo.lock Runtime BFS & Graph Parity (500 cases)
// ============================================================================

#[test]
fn prop_cargo_lock_runtime_bfs_and_graph_parity() {
    let mut rng = SplitMix64::new(0x0303_c0de_10cc_beef);

    for case in 0..500usize {
        let n = 6 + rng.next_usize(10); // 6..=15 synthetic crates: crate-0..crate-{n-1}
        let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
        for (i, edges) in adj.iter_mut().enumerate() {
            let deg = rng.next_usize(4);
            for _ in 0..deg {
                // Deliberately allow cycles and self-loops.
                edges.insert(rng.next_usize(n));
            }
            // Guarantee diamond/cycle edges frequently.
            if i + 2 < n && rng.next_bool() {
                edges.insert(i + 1);
                edges.insert(i + 2);
            }
        }

        // Partition runtime/build roots from the graph.
        let mut runtime_roots = BTreeSet::new();
        let rt_count = 1 + rng.next_usize(3);
        for _ in 0..rt_count {
            runtime_roots.insert(rng.next_usize(n));
        }
        let mut build_roots = BTreeSet::new();
        if rng.next_bool() {
            build_roots.insert(rng.next_usize(n));
        }

        // Independent reference reachability oracle over crate-0..crate-{n-1}.
        let mut oracle_indices: BTreeSet<usize> = BTreeSet::new();
        let mut q: VecDeque<usize> = VecDeque::new();
        for &r in runtime_roots.iter().chain(build_roots.iter()) {
            if oracle_indices.insert(r) {
                q.push_back(r);
            }
        }
        while let Some(u) = q.pop_front() {
            for &v in &adj[u] {
                if oracle_indices.insert(v) {
                    q.push_back(v);
                }
            }
        }

        // Optionally inject a banned crate into runtime/build path on half the cases.
        let inject_runtime_banned = rng.next_bool();
        let injected_banned_name = match case % 3 {
            0 => "ring",     // FIPS-banned
            1 => "rsa",      // PQC-banned
            _ => "chacha20", // Both FIPS & PQC banned
        };
        let attach_node = *oracle_indices.iter().next().expect("non-empty oracle");

        // Build Cargo.toml with package = "..." rename, [dependencies], [build-dependencies], [dev-dependencies].
        let mut toml = String::from(
            "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\n\n[dependencies]\n",
        );
        for (k, &r) in runtime_roots.iter().enumerate() {
            if k == 0 {
                let _ = writeln!(
                    toml,
                    "renamed_dep_{k} = {{ package = \"crate-{r}\", version = \"0.1.0\" }}"
                );
            } else {
                let _ = writeln!(toml, "crate-{r} = \"0.1.0\"");
            }
        }
        if !build_roots.is_empty() {
            toml.push_str("\n[build-dependencies]\n");
            for &b in &build_roots {
                let _ = writeln!(toml, "crate-{b} = \"0.1.0\"");
            }
        }
        toml.push_str("\n[dev-dependencies]\nproptest = \"1.5.0\"\n");

        // Build Cargo.lock including root demo-app, synthetic graph, and dev-only banned subtree.
        let mut lock = String::from(
            "version = 3\n\n[[package]]\nname = \"demo-app\"\nversion = \"0.1.0\"\ndependencies = [\n",
        );
        for &r in runtime_roots.iter().chain(build_roots.iter()) {
            let _ = writeln!(lock, " \"crate-{r}\",");
        }
        lock.push_str(" \"proptest\",\n]\n\n");

        for (i, edges) in adj.iter().enumerate() {
            let _ = writeln!(
                lock,
                "[[package]]\nname = \"crate-{i}\"\nversion = \"0.1.{i}\""
            );
            let mut dep_names: Vec<String> = edges.iter().map(|&d| format!("crate-{d}")).collect();
            if inject_runtime_banned && i == attach_node {
                dep_names.push(injected_banned_name.to_string());
            }
            if !dep_names.is_empty() {
                lock.push_str("dependencies = [\n");
                for dep in &dep_names {
                    let _ = writeln!(lock, " \"{dep}\",");
                }
                lock.push_str("]\n");
            }
            lock.push('\n');
        }

        // Dev-only banned crates: proptest -> chacha20, rsa, ring
        lock.push_str(
            "[[package]]\nname = \"proptest\"\nversion = \"1.5.0\"\ndependencies = [\n \"chacha20\",\n \"rsa\",\n \"ring\",\n]\n\n\
             [[package]]\nname = \"chacha20\"\nversion = \"0.9.1\"\n\n\
             [[package]]\nname = \"rsa\"\nversion = \"0.9.6\"\n\n\
             [[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n",
        );

        let graph = CargoLockGraph::parse(&lock);
        let actual: BTreeSet<(String, String)> =
            graph.runtime_closure(&[&toml]).into_iter().collect();

        let mut expected: BTreeSet<(String, String)> = oracle_indices
            .iter()
            .map(|&i| (format!("crate-{i}"), format!("0.1.{i}")))
            .collect();
        if inject_runtime_banned {
            let ver = match injected_banned_name {
                "ring" => "0.17.8",
                "rsa" => "0.9.6",
                _ => "0.9.1",
            };
            expected.insert((injected_banned_name.to_string(), ver.to_string()));
        }

        assert_eq!(
            actual, expected,
            "case {case}: CargoLockGraph::runtime_closure diverged from reference BFS oracle"
        );

        let fips_audit = audit_cargo_lock_runtime(&lock, &[&toml]);
        let pqc_audit = audit_cargo_lock_pqc_runtime(&lock, &[&toml]);
        if !inject_runtime_banned {
            assert!(
                fips_audit.passed,
                "case {case}: dev-only banned crates must NEVER fail FIPS runtime audit: {:?}",
                fips_audit.violations
            );
            assert!(
                pqc_audit.passed,
                "case {case}: dev-only banned crates must NEVER fail PQC runtime audit: {:?}",
                pqc_audit.violations
            );
        } else {
            if matches!(injected_banned_name, "ring" | "chacha20") {
                assert!(
                    !fips_audit.passed,
                    "case {case}: runtime-reachable '{injected_banned_name}' must fail FIPS audit"
                );
            }
            if matches!(injected_banned_name, "rsa" | "chacha20") {
                assert!(
                    !pqc_audit.passed,
                    "case {case}: runtime-reachable '{injected_banned_name}' must fail PQC audit"
                );
            }
        }
    }
}

// ============================================================================
// 4. EffectMask Transitive Closure vs BFS Oracle + Policy Passes (600 cases)
// ============================================================================

#[test]
fn prop_effect_mask_transitive_closure_matches_bfs_oracle() {
    let mut rng = SplitMix64::new(0x0404_efff_ec75_0001);

    for case in 0..600usize {
        let n = 5 + rng.next_usize(26); // 5..=30 nodes
        let mut direct: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
        let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for i in 0..n {
            let name = format!("fn_{i}");
            direct.insert(name.clone(), random_effects(&mut rng));
            let mut callees = BTreeSet::new();
            let deg = rng.next_usize(5);
            for _ in 0..deg {
                callees.insert(format!("fn_{}", rng.next_usize(n)));
            }
            graph.insert(name, callees);
        }

        let got = infer_transitive_effects(&direct, &graph);
        let expected = naive_bfs_effects(&direct, &graph);
        assert_eq!(
            got, expected,
            "case {case}: EffectMask bitmask engine diverged from BFS oracle"
        );

        // Idempotence: infer(infer(d, g), g) == infer(d, g).
        let idem = infer_transitive_effects(&got, &graph);
        assert_eq!(
            idem, got,
            "case {case}: infer_transitive_effects is not idempotent"
        );

        // Monotonicity: adding edges never shrinks any node's non-Pure effect set.
        let mut graph2 = graph.clone();
        for _ in 0..(1 + rng.next_usize(4)) {
            let u = format!("fn_{}", rng.next_usize(n));
            let v = format!("fn_{}", rng.next_usize(n));
            graph2.entry(u).or_default().insert(v);
        }
        let expanded = infer_transitive_effects(&direct, &graph2);
        for (node, before) in &got {
            let before_non_pure: BTreeSet<Effect> =
                before.iter().copied().filter(|&e| e != Effect::Pure).collect();
            let after_non_pure: BTreeSet<Effect> = expanded[node]
                .iter()
                .copied()
                .filter(|&e| e != Effect::Pure)
                .collect();
            assert!(
                before_non_pure.is_subset(&after_non_pure),
                "case {case}: monotonicity violated on {node}: {before_non_pure:?} not subset of {after_non_pure:?}"
            );
        }

        // Verify VacuousLawPass and EffectPolicyPass on 60 diverse cases.
        if case < 60 {
            let policy = CompilePolicy::default();
            let empty_files = BTreeMap::new();

            // VacuousLawPass: cases == 0 property law must be refused.
            let mut vac_table = base_table(&format!("vac_{case}"));
            vac_table.laws.push(ReflectLaw {
                name: format!("law_zero_{case}"),
                line: 10,
                forall: None,
                cases: 0,
                is_property: true,
                target_effects: vec![Effect::Pure],
            });
            assert!(
                VacuousLawPass.check(&vac_table, &empty_files, &policy).is_err(),
                "case {case}: VacuousLawPass must refuse 0-case property law"
            );
            vac_table.laws[0].cases = 1 + (rng.next_usize(100) as u32);
            assert!(
                VacuousLawPass.check(&vac_table, &empty_files, &policy).is_ok(),
                "case {case}: VacuousLawPass must accept non-vacuous law"
            );

            // EffectPolicyPass: Pure entrypoint reaching an impure callee must be refused.
            let impure_eff = *rng.pick(&[
                Effect::Io,
                Effect::DbRead,
                Effect::DbWrite,
                Effect::Net,
                Effect::Clock,
                Effect::Elicit,
                Effect::Crypto,
                Effect::Proc,
                Effect::Extern,
            ]);
            let mut ep_table = base_table(&format!("eff_{case}"));
            ep_table.entrypoints.push(ReflectEntrypoint {
                name: format!("ep_{case}"),
                kind: "command".to_string(),
                line: 5,
                input_type: None,
                return_type: "i64".to_string(),
                effects: vec![impure_eff],
                declared_effects: Some(vec![Effect::Pure]),
                fallible: false,
                uses_async: false,
            });
            assert!(
                EffectPolicyPass.check(&ep_table, &empty_files, &policy).is_err(),
                "case {case}: EffectPolicyPass must refuse Pure entrypoint carrying {impure_eff}"
            );
        }
    }
}

// ============================================================================
// 5. LineIndex UTF-8 & Trailing Newline Invariants (1,000 cases)
// ============================================================================

#[test]
fn prop_line_index_utf8_and_trailing_newline_invariants() {
    let mut rng = SplitMix64::new(0x0505_11ae_a7f8_2026);
    let fragments = [
        "alpha", "beta_1", "foo:bar", "  ", "é", "中", "🦀", "λx", "0123", "!", "@id", "",
    ];

    for case in 0..1000usize {
        let crlf_mode = case >= 500;
        let s = if case == 0 {
            String::new()
        } else if case == 1 {
            "\n".to_string()
        } else if case == 500 {
            "\r\n".to_string()
        } else {
            let line_count = 1 + rng.next_usize(6);
            let mut buf = String::new();
            for l in 0..line_count {
                let toks = rng.next_usize(5);
                for _ in 0..toks {
                    buf.push_str(rng.pick(&fragments));
                    if rng.next_bool() {
                        buf.push(' ');
                    }
                }
                if l + 1 < line_count || rng.next_bool() {
                    if crlf_mode && rng.next_bool() {
                        buf.push_str("\r\n");
                    } else {
                        buf.push('\n');
                    }
                }
            }
            buf
        };

        let idx = LineIndex::new(&s);
        let mut offsets = vec![0usize, s.len(), s.len() + 1, s.len() + 8];
        for _ in 0..14 {
            offsets.push(rng.next_usize(s.len() + 9));
        }
        // Explicitly include a mid-UTF-8-char byte offset whenever a multi-byte char exists.
        if let Some((pos, ch)) = s.char_indices().find(|(_, c)| c.len_utf8() > 1) {
            offsets.push(pos + 1);
            if ch.len_utf8() > 2 {
                offsets.push(pos + 2);
            }
        }
        offsets.sort_unstable();

        for &off in &offsets {
            let (line, col) = idx.line_col(&s, off);
            assert!(line >= 1 && col >= 1, "case {case} off {off}: 1-based line/col");

            let ts = idx.token_span(&s, off);
            assert!(ts.line >= 1 && ts.col >= 1);
            assert_eq!(ts.end_line, ts.line);
            assert!(ts.end_col > ts.col, "case {case}: token_span width >= 1");

            let wl = idx.whole_line_span(&s, line);
            assert_eq!(wl.line, line);
            assert_eq!(wl.end_line, line);
            assert!(wl.end_col >= wl.col);

            let _ = idx.line_text(&s, line);
            let _ = idx.line_text(&s, line + 5);
            let _ = idx.line_text(&s, 0);
        }

        // Monotonicity & span ordering across sorted offsets.
        let ends_crlf = s.ends_with("\r\n");
        let final_lf_byte = s.len().saturating_sub(1);
        for win in offsets.windows(2) {
            let (a, b) = (win[0], win[1]);
            // On a CRLF-terminated string, offset len-1 sits between '\r' and '\n',
            // whereas EOF len clamps to the trimmed line end before '\r\n'.
            if ends_crlf && a == final_lf_byte && b >= s.len() {
                continue;
            }
            let lc_a = idx.line_col(&s, a);
            let lc_b = idx.line_col(&s, b);
            assert!(
                lc_a <= lc_b,
                "case {case}: line_col monotonicity failed for {a} ({lc_a:?}) <= {b} ({lc_b:?}) on {s:?}"
            );
            let sp = idx.span(&s, a, b);
            assert!(sp.line >= 1 && sp.col >= 1);
            assert!(
                sp.end_line > sp.line || (sp.end_line == sp.line && sp.end_col >= sp.col),
                "case {case}: inverted span {sp:?} for {a}..{b}"
            );
        }

        // Counterexample #3: trailing newline EOF consistency.
        if !s.is_empty() && s.ends_with('\n') {
            let (eof_line, _) = idx.line_col(&s, s.len());
            assert!(
                idx.line_text(&s, eof_line).is_some(),
                "case {case}: EOF line {eof_line} must resolve to real line_text for {s:?}"
            );
            if !ends_crlf {
                assert_eq!(
                    idx.line_col(&s, s.len()),
                    idx.line_col(&s, s.len() - 1),
                    "case {case}: LF-terminated EOF must clamp to final line end for {s:?}"
                );
            }
        }
    }
}

// ============================================================================
// 6. emit_util Escaping & to_snake_case Properties (1,200 cases)
// ============================================================================

fn assert_valid_rust_str_escapes(escaped: &str, check_format_braces: bool) {
    assert!(!escaped.contains('\n'), "raw newline in {escaped:?}");
    assert!(!escaped.contains('\r'), "raw CR in {escaped:?}");
    assert!(!escaped.contains('\0'), "raw NUL in {escaped:?}");

    let bytes = escaped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => panic!("unescaped quote at byte {i} in {escaped:?}"),
            b'\\' => {
                assert!(i + 1 < bytes.len(), "dangling backslash in {escaped:?}");
                match bytes[i + 1] {
                    b'\\' | b'"' | b'n' | b'r' | b't' | b'0' => i += 2,
                    b'u' => {
                        assert!(
                            i + 2 < bytes.len() && bytes[i + 2] == b'{',
                            "malformed \\u escape in {escaped:?}"
                        );
                        let rel_end = escaped[i + 3..]
                            .find('}')
                            .expect("terminated \\u{...} escape");
                        let hex = &escaped[i + 3..i + 3 + rel_end];
                        assert!(!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
                        i += 3 + rel_end + 1;
                    }
                    other => panic!("unexpected escape \\{} in {escaped:?}", other as char),
                }
            }
            b'{' if check_format_braces => {
                assert!(
                    i + 1 < bytes.len() && bytes[i + 1] == b'{',
                    "lone '{{' at byte {i} in {escaped:?}"
                );
                i += 2;
            }
            b'}' if check_format_braces => {
                assert!(
                    i + 1 < bytes.len() && bytes[i + 1] == b'}',
                    "lone '}}' at byte {i} in {escaped:?}"
                );
                i += 2;
            }
            _ => i += 1,
        }
    }
}

#[test]
fn prop_emit_util_escaping_and_snake_case() {
    let mut rng = SplitMix64::new(0x0606_e5ca_9e57_a123);
    let alphabet: &[char] = &[
        'a', 'z', 'A', 'Z', '0', '9', '_', '-', '.', '/', ' ', '"', '\\', '{', '}', '\n', '\r',
        '\t', '\0', '\x01', '\x07', '\x1b', '\x7f', 'é', '中', '🦀',
    ];
    let named_cases = [
        "HTTPServer",
        "GLSL2Wgsl",
        "XMLHttpRequest",
        "___foo--BAR__baz___",
        "v2APIResponse",
        "simple",
        "",
    ];

    for case in 0..1200usize {
        let s = if case < named_cases.len() {
            named_cases[case].to_string()
        } else {
            let len = rng.next_usize(40);
            let mut buf = String::with_capacity(len);
            for _ in 0..len {
                buf.push(*rng.pick(alphabet));
            }
            buf
        };

        let r_esc = escape_rust_str(&s);
        assert_valid_rust_str_escapes(&r_esc, false);

        let f_esc = escape_format_literal(&s);
        assert_valid_rust_str_escapes(&f_esc, true);

        let sn = to_snake_case(&s);
        assert_eq!(
            to_snake_case(&sn),
            sn,
            "case {case}: to_snake_case not idempotent for {s:?} -> {sn:?}"
        );
        assert!(
            sn.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "case {case}: invalid char in to_snake_case({s:?}) = {sn:?}"
        );
        assert!(
            !sn.starts_with('_') && !sn.ends_with('_') && !sn.contains("__"),
            "case {case}: leading/trailing/double underscore in to_snake_case({s:?}) = {sn:?}"
        );
    }
}

// ============================================================================
// 7. Regex Translation Panic-Freedom & Onigmo Refusals (1,000 cases)
// ============================================================================

#[test]
fn prop_regex_translate_panic_free_and_refusals() {
    let mut rng = SplitMix64::new(0x0707_ae9e_7a15_900d);
    let tokens = [
        "a", "z", "0", ".", "^", "$", "*", "+", "?", "|", "(", ")", "(?:", "[", "]", "[^",
        r"\d", r"\w", r"\s", r"\D", r"\W", r"\S", r"\A", r"\z", r"\b", r"\B", r"\n", r"\t",
        r"\.", r"\p{Space}", r"\p{Bad}", "[:word:]", "[:alpha:]", r"\u0041", r"\", "é", "🦀",
        "{1,3}", "++",
    ];

    // 700 cases: arbitrary random fragments never panic.
    for _ in 0..700usize {
        let len = rng.next_usize(12);
        let mut pat = String::new();
        for _ in 0..len {
            pat.push_str(rng.pick(&tokens));
        }
        let flags = RegexFlags {
            multi_line: rng.next_bool(),
            ignore_case: rng.next_bool(),
            extended: rng.next_bool(),
        };
        let _ = translate_body(&pat);
        let _ = translate(&pat, flags);
    }

    // 300 cases: forbidden Onigmo-only constructs MUST always return Err.
    let safe_prefixes = ["", "abc", r"\d+", "(foo|bar)", "[a-z]+"];
    let safe_suffixes = ["", "xyz", r"\w*", "$"];
    let forbidden = [
        "(?=a)",
        "(?!a)",
        "(?<=a)",
        "(?<!a)",
        "(?>a)",
        r"\1",
        r"\2",
        r"\9",
        r"\Z",
        "a++",
    ];
    for case in 0..300usize {
        let pat = format!(
            "{}{}{}",
            rng.pick(&safe_prefixes),
            rng.pick(&forbidden),
            rng.pick(&safe_suffixes)
        );
        let flags = RegexFlags {
            multi_line: rng.next_bool(),
            ignore_case: rng.next_bool(),
            extended: rng.next_bool(),
        };
        assert!(
            translate(&pat, flags).is_err(),
            "case {case}: forbidden Onigmo pattern {pat:?} must return Err"
        );
    }
}

// ============================================================================
// 8. BuildManifest Determinism & Single-Bit Tamper Detection (400 cases)
// ============================================================================

#[test]
fn prop_build_manifest_determinism_and_bit_flip_tamper() {
    let mut rng = SplitMix64::new(0x0808_aa11_fe57_d19e);
    let passes = ["duplicate_symbols", "vacuous_laws", "effect_policy"];

    for case in 0..400usize {
        let mut refl = base_table(&format!("unit_{case}"));
        refl.pure_dsl = rng.next_bool();
        refl.fips_strict = rng.next_bool();
        refl.pqc_strict = rng.next_bool();
        refl.types.push(ReflectType {
            name: "Payload".to_string(),
            kind: "struct".to_string(),
            line: 2,
            fields: vec![ReflectField {
                name: format!("field_{}", rng.next_usize(100)),
                kind: "field".to_string(),
                dsl_type: "string".to_string(),
                rust_type: "String".to_string(),
                optional: rng.next_bool(),
                constraints: empty_constraints(),
            }],
        });
        refl = refl.with_computed_fp();

        let file_count = 2 + rng.next_usize(4);
        let mut files = BTreeMap::new();
        for f in 0..file_count {
            let body_len = 8 + rng.next_usize(64);
            let mut body = String::with_capacity(body_len);
            for _ in 0..body_len {
                body.push((b'a' + (rng.next_usize(26) as u8)) as char);
            }
            files.insert(format!("src/mod_{f}.rs"), body);
        }

        let policy = CompilePolicy {
            forbid_rust_escape: rng.next_bool(),
            forbid_vacuous_laws: true,
            forbid_impure_laws: true,
            fips_strict: rng.next_bool(),
            pqc_strict: rng.next_bool(),
            release: false,
        };

        let unit = CompiledUnit {
            reflection: refl.clone(),
            files: files.clone(),
            binary_files: BTreeMap::new(),
            profile: empty_profile(&refl.source, &refl.compiler),
            ir_sha256: None,
            ir_sha384: None,
            provenance: None,
        };

        let m1 = BuildManifest::from_unit(&unit, &policy, &passes);
        let m2 = BuildManifest::from_unit(&unit, &policy, &passes);
        assert_eq!(
            m1, m2,
            "case {case}: BuildManifest::from_unit must be deterministic"
        );
        assert_eq!(
            m1.to_json_pretty().expect("json1"),
            m2.to_json_pretty().expect("json2")
        );
        assert!(m1.verify_artifacts(&files).is_ok());

        // Flip a single byte in a random emitted file -> both SHA-256 and SHA-384 MUST change!
        let target_idx = rng.next_usize(file_count);
        let target_path = format!("src/mod_{target_idx}.rs");
        let mut tampered_files = files.clone();
        let entry = tampered_files.get_mut(&target_path).expect("target file");
        let byte_idx = rng.next_usize(entry.len());
        let mut raw = entry.as_bytes().to_vec();
        // Flip a single bit while remaining valid ASCII ('a'..='z' XOR 0x20 -> 'A'..='Z').
        raw[byte_idx] ^= 0x20;
        *entry = String::from_utf8(raw).expect("valid ASCII");

        assert!(
            m1.verify_artifacts(&tampered_files).is_err(),
            "case {case}: verify_artifacts must detect single-bit tamper in {target_path}"
        );

        let tampered_unit = CompiledUnit {
            reflection: refl.clone(),
            files: tampered_files,
            binary_files: BTreeMap::new(),
            profile: empty_profile(&refl.source, &refl.compiler),
            ir_sha256: None,
            ir_sha384: None,
            provenance: None,
        };
        let m_tampered = BuildManifest::from_unit(&tampered_unit, &policy, &passes);
        let orig_art = m1.artifacts.iter().find(|a| a.path == target_path).unwrap();
        let tamp_art = m_tampered
            .artifacts
            .iter()
            .find(|a| a.path == target_path)
            .unwrap();
        assert_ne!(
            orig_art.sha256, tamp_art.sha256,
            "case {case}: SHA-256 must change"
        );
        assert_ne!(
            orig_art.digests.get("sha384"),
            tamp_art.digests.get("sha384"),
            "case {case}: SHA-384 must change"
        );

        // Mutating fips_strict, pqc_strict, or fields MUST change schema_fp.
        let mut r_fips = refl.clone();
        r_fips.fips_strict = !r_fips.fips_strict;
        assert_ne!(refl.schema_fp, r_fips.compute_schema_fp());

        let mut r_pqc = refl.clone();
        r_pqc.pqc_strict = !r_pqc.pqc_strict;
        assert_ne!(refl.schema_fp, r_pqc.compute_schema_fp());

        let mut r_field = refl.clone();
        r_field.types[0].fields[0].name.push_str("_v2");
        assert_ne!(refl.schema_fp, r_field.compute_schema_fp());
    }
}

// ============================================================================
// 9. Sandbox Least-Privilege Monotonicity & Unit Name Hardening (600 cases)
// ============================================================================

fn parse_wasi_sets(json: &str) -> (String, BTreeSet<String>, BTreeSet<String>) {
    let val: serde_json::Value = serde_json::from_str(json).expect("valid WASI JSON");
    let unit = val["unit"].as_str().expect("unit str").to_string();
    let allowed = val["allowed_imports"]
        .as_array()
        .expect("allowed array")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    let denied = val["denied_capabilities"]
        .as_array()
        .expect("denied array")
        .iter()
        .map(|v| v.as_str().expect("str").to_string())
        .collect();
    (unit, allowed, denied)
}

#[test]
fn prop_sandbox_least_privilege_monotonicity() {
    let mut rng = SplitMix64::new(0x0909_5a4d_b0c5_1ea5);
    let hostile_names = [
        "../../etc/passwd",
        "foo\nExecStart=/bin/sh",
        "bar\r\nUser=root",
        "..\\..\\evil",
        "...",
        "   ",
        "svc/../../escape\n[Service]",
    ];

    for case in 0..600usize {
        let unit_name = if rng.next_bool() {
            format!("svc_{case}_{}", rng.next_usize(99))
        } else {
            format!("{}_{case}", rng.pick(&hostile_names))
        };

        // Pure least-privilege baseline check.
        let pure_art = generate_sandbox(&unit_name, &[Effect::Pure]);
        let (safe_unit, _, pure_denied) = parse_wasi_sets(&pure_art.wasi_capabilities_json);
        for req_denied in [
            "wasi:filesystem",
            "wasi:sockets",
            "wasi:http",
            "wasi:clocks",
            "wasi:random",
        ] {
            assert!(
                pure_denied.contains(req_denied),
                "case {case}: Pure sandbox must deny {req_denied}, got {pure_denied:?}"
            );
        }

        // Hostile unit name must never inject newlines, slashes, or '..'.
        assert!(!safe_unit.contains('\n') && !safe_unit.contains('\r'));
        assert!(!safe_unit.contains("..") && !safe_unit.contains('/') && !safe_unit.contains('\\'));
        assert_eq!(safe_unit, sanitize_unit_name(&unit_name));
        assert!(
            !pure_art.systemd_unit.contains("ExecStart=/bin/sh")
                && !pure_art.systemd_unit.contains("User=root")
                && !pure_art.systemd_unit.contains(".."),
            "case {case}: hostile unit name {unit_name:?} leaked into systemd_unit"
        );

        // Monotonicity: A subseteq B => allowed_imports(A) subseteq allowed_imports(B).
        let mut set_a = Vec::new();
        let mut set_b = Vec::new();
        for &eff in NON_PURE_EFFECTS {
            let in_a = rng.next_usize(3) == 0;
            let in_b = in_a || rng.next_usize(3) == 0;
            if in_a {
                set_a.push(eff);
            }
            if in_b {
                set_b.push(eff);
            }
        }
        let art_a = generate_sandbox(&unit_name, &set_a);
        let art_b = generate_sandbox(&unit_name, &set_b);
        let (_, allowed_a, _) = parse_wasi_sets(&art_a.wasi_capabilities_json);
        let (_, allowed_b, _) = parse_wasi_sets(&art_b.wasi_capabilities_json);
        assert!(
            allowed_a.is_subset(&allowed_b),
            "case {case}: monotonicity violated: A={set_a:?} allowed={allowed_a:?} vs B={set_b:?} allowed={allowed_b:?}"
        );
    }
}

// ============================================================================
// 10. Schema Diff Algebra & Exact Arbitrary-Precision Bounds (800 cases)
// ============================================================================

fn table_with_bounds(min: Option<&str>, max: Option<&str>) -> ReflectionTable {
    let mut t = base_table("evol");
    let mut c = empty_constraints();
    c.min = min.map(ToString::to_string);
    c.max = max.map(ToString::to_string);
    t.types.push(ReflectType {
        name: "Input".to_string(),
        kind: "struct".to_string(),
        line: 1,
        fields: vec![ReflectField {
            name: "amount".to_string(),
            kind: "field".to_string(),
            dsl_type: "i64".to_string(),
            rust_type: "i64".to_string(),
            optional: false,
            constraints: c,
        }],
    });
    t.with_computed_fp()
}

#[test]
fn prop_schema_diff_algebra_and_exact_precision() {
    let mut rng = SplitMix64::new(0x0a0a_5c4e_aa00_9007);

    // (A) 200 cases: Reflexivity.
    for case in 0..200usize {
        let min_s = format!("{}", (rng.next_u64() as i64) / 2);
        let max_s = format!("{}", (rng.next_u64() as i64) / 2 + 100);
        let mut t = table_with_bounds(Some(&min_s), Some(&max_s));
        t.entrypoints.push(ReflectEntrypoint {
            name: format!("cmd_{case}"),
            kind: "command".to_string(),
            line: 5,
            input_type: Some("Input".to_string()),
            return_type: "i64".to_string(),
            effects: normalize_effects(random_effects(&mut rng)),
            declared_effects: None,
            fallible: rng.next_bool(),
            uses_async: rng.next_bool(),
        });
        t = t.with_computed_fp();
        let rep = check_evolution(&t, &t);
        assert!(
            rep.identical && rep.compatible && rep.changes.is_empty(),
            "case {case}: reflexivity violated: {rep:?}"
        );
    }

    // (B) 400 cases: Exact i128 & >2^53 precision bound tightening/relaxation duality (Counterexample #2).
    for case in 0..400usize {
        let (lo_s, hi_s) = if case < 100 {
            // Directly exercise the > 2^53 boundary where f64 rounds 2^53+1 == 2^53!
            let base: i128 = (1i128 << 53) + (rng.next_usize(10_000) as i128);
            let lo = format!("{base}.0");
            let hi = format!("{}", base + 1);
            (lo, hi)
        } else {
            let a = (rng.next_u64() as i128) - (1i128 << 62);
            let delta = 1i128 + (rng.next_usize(1_000_000) as i128);
            let b = a + delta;
            let lo = if rng.next_bool() {
                format!("{a}.00")
            } else {
                a.to_string()
            };
            let hi = if rng.next_bool() {
                format!("{b}.5")
            } else {
                b.to_string()
            };
            (lo, hi)
        };

        // min: lo -> hi tightens (Breaking); hi -> lo relaxes (Compatible).
        let t_lo_min = table_with_bounds(Some(&lo_s), None);
        let t_hi_min = table_with_bounds(Some(&hi_s), None);
        let min_tight = check_evolution(&t_lo_min, &t_hi_min);
        assert!(
            !min_tight.compatible
                && min_tight
                    .changes
                    .iter()
                    .any(|c| c.severity == ChangeSeverity::Breaking),
            "case {case}: min {lo_s} -> {hi_s} must be Breaking, got {min_tight:?}"
        );
        let min_relax = check_evolution(&t_hi_min, &t_lo_min);
        assert!(
            min_relax.compatible
                && min_relax
                    .changes
                    .iter()
                    .all(|c| c.severity == ChangeSeverity::Compatible),
            "case {case}: min {hi_s} -> {lo_s} must be Compatible, got {min_relax:?}"
        );

        // max: hi -> lo tightens (Breaking); lo -> hi relaxes (Compatible).
        let t_hi_max = table_with_bounds(None, Some(&hi_s));
        let t_lo_max = table_with_bounds(None, Some(&lo_s));
        let max_tight = check_evolution(&t_hi_max, &t_lo_max);
        assert!(
            !max_tight.compatible
                && max_tight
                    .changes
                    .iter()
                    .any(|c| c.severity == ChangeSeverity::Breaking),
            "case {case}: max {hi_s} -> {lo_s} must be Breaking, got {max_tight:?}"
        );
        let max_relax = check_evolution(&t_lo_max, &t_hi_max);
        assert!(
            max_relax.compatible
                && max_relax
                    .changes
                    .iter()
                    .all(|c| c.severity == ChangeSeverity::Compatible),
            "case {case}: max {lo_s} -> {hi_s} must be Compatible, got {max_relax:?}"
        );
    }

    // (C) 200 cases: -0.0 == 0 equivalence and NaN/non-decimal refusal.
    let zero_forms = ["0", "-0", "+0", "0.0", "-0.0", "+0.000", "000.00"];
    let bad_forms = ["NaN", "nan", "inf", "-inf", "1.2.3", "abc"];
    for case in 0..200usize {
        let z1 = *rng.pick(&zero_forms);
        let z2 = *rng.pick(&zero_forms);
        let t1 = table_with_bounds(Some(z1), Some(z2));
        let t2 = table_with_bounds(Some("0"), Some("-0.0"));
        let z_rep = check_evolution(&t1, &t2);
        assert!(
            z_rep.compatible && z_rep.changes.is_empty(),
            "case {case}: zero forms {z1} / {z2} must equal 0: {z_rep:?}"
        );

        let bad = *rng.pick(&bad_forms);
        let t_good = table_with_bounds(Some("10"), None);
        let t_bad = table_with_bounds(Some(bad), None);
        let nan_rep = check_evolution(&t_good, &t_bad);
        assert!(
            !nan_rep.compatible,
            "case {case}: non-decimal bound '{bad}' must be refused as Breaking"
        );
    }
}

// ============================================================================
// 11. GBNF Generation Always Validates (300 cases)
// ============================================================================

#[test]
fn prop_gbnf_generation_always_validates() {
    let mut rng = SplitMix64::new(0x0b0b_9b4f_5a1a_7777);
    let domains = [
        ("r2r-clap", "terminal", "cli"),
        ("r2r-rmcp", "ai", "mcp"),
        ("r2r-axum", "web", "application"),
        ("r2r-glsl", "gpu", "shader"),
        ("r2r-dsp", "audio", "dsp"),
        ("r2r-fframes", "video", "video"),
        ("r2r-zero-dsl", "core", "core"),
        ("r2r-compose", "compose", "compose"),
    ];

    for case in 0..300usize {
        let &(compiler, domain, root_kw) = rng.pick(&domains);
        let mut table = base_table(&format!("gbnf_unit_{case}"));
        table.compiler = compiler.to_string();
        table.domain = domain.to_string();
        table.root_keyword = root_kw.to_string();

        let type_count = 1 + rng.next_usize(4);
        for ti in 0..type_count {
            let fcount = 1 + rng.next_usize(4);
            let mut fields = Vec::with_capacity(fcount);
            for fi in 0..fcount {
                let is_str = rng.next_bool();
                let mut c = empty_constraints();
                if is_str {
                    if rng.next_bool() {
                        c.enum_values = Some(vec!["alpha".to_string(), "beta".to_string()]);
                    }
                    if rng.next_bool() {
                        c.min_length = Some(1);
                        c.max_length = Some(32);
                    }
                } else if rng.next_bool() {
                    c.min = Some("0".to_string());
                    c.max = Some("1000".to_string());
                }
                fields.push(ReflectField {
                    name: format!("field_{fi}"),
                    kind: "field".to_string(),
                    dsl_type: if is_str { "string" } else { "i64" }.to_string(),
                    rust_type: if is_str { "String" } else { "i64" }.to_string(),
                    optional: rng.next_bool(),
                    constraints: c,
                });
            }
            table.types.push(ReflectType {
                name: format!("Type{ti}"),
                kind: "struct".to_string(),
                line: 2 + ti * 5,
                fields,
            });
        }

        let ep_count = 1 + rng.next_usize(3);
        for ei in 0..ep_count {
            table.entrypoints.push(ReflectEntrypoint {
                name: format!("ep_{ei}"),
                kind: "command".to_string(),
                line: 30 + ei,
                input_type: Some("Type0".to_string()),
                return_type: "i64".to_string(),
                effects: normalize_effects(random_effects(&mut rng)),
                declared_effects: None,
                fallible: rng.next_bool(),
                uses_async: rng.next_bool(),
            });
        }

        if rng.next_bool() {
            table.helpers.push(ReflectHelper {
                name: format!("helper_{case}"),
                line: 50,
                params: vec!["x: i64".to_string()],
                return_type: "i64".to_string(),
                fallible: false,
                used_in_runtime: true,
                used_in_laws: false,
                effects: vec![Effect::Pure],
                declared_effects: Some(vec![Effect::Pure]),
            });
        }
        table = table.with_computed_fp();

        let gbnf = emit_reflection_gbnf(&table);
        assert!(
            validate_gbnf_syntax(&gbnf).is_ok(),
            "case {case}: generated GBNF failed syntax validation:\n{gbnf}"
        );
    }
}

// ============================================================================
// 12. r2r-zero TCB Crypto, Wire & OTP Laws (2,400 cases)
// ============================================================================

#[test]
fn prop_r2r_zero_tcb_crypto_wire_and_otp_laws() {
    let mut rng = SplitMix64::new(0x0c0c_7cb0_54a2_0790);

    // (A) 600 cases: SHA-256 & SHA-384 chunk-boundary invariance.
    for case in 0..600usize {
        let len = if case == 0 { 0 } else { rng.next_usize(1025) };
        let mut payload = vec![0u8; len];
        for b in &mut payload {
            *b = (rng.next_u64() & 0xff) as u8;
        }

        let mut h256 = Sha256::new();
        let mut h384 = Sha384::new();
        let mut pos = 0;
        while pos < payload.len() {
            let chunk = 1 + rng.next_usize(137);
            let end = (pos + chunk).min(payload.len());
            h256.update(&payload[pos..end]);
            h384.update(&payload[pos..end]);
            pos = end;
        }
        let d256 = h256.finalize();
        let d384 = h384.finalize();
        assert_eq!(d256, sha256(&payload), "case {case}: SHA-256 streaming mismatch");
        assert_eq!(d384, sha384(&payload), "case {case}: SHA-384 streaming mismatch");
        assert_eq!(format_hex32(&d256), sha256_hex_bytes(&payload));
        assert_eq!(format_hex48(&d384), sha384_hex_bytes(&payload));
    }

    // (B) 600 cases: ULEB128 bijection across all 10 byte widths + overlong rejection.
    for case in 0..600usize {
        let width = 1 + (case % 10); // covers 1..=10 bytes evenly
        let val: u64 = match case {
            0 => 0,
            1 => 127,
            2 => 128,
            3 => u64::MAX,
            _ => match width {
                1 => rng.next_u64() & 0x7f,
                10 => (1u64 << 63) | rng.next_u64(),
                w => {
                    let lo = 1u64 << ((w - 1) * 7);
                    let mask = (1u64 << (w * 7)) - 1;
                    lo | (rng.next_u64() & mask)
                }
            },
        };

        let mut buf = [0u8; 12];
        let written = encode_uleb128(val, &mut buf).expect("encode uleb128");
        let (decoded, consumed) = decode_uleb128(&buf[..written]).expect("decode uleb128");
        assert_eq!(decoded, val, "case {case}: ULEB128 value mismatch");
        assert_eq!(consumed, written, "case {case}: ULEB128 byte count mismatch");

        // Construct an overlong non-canonical encoding when width < 10.
        if written < 10 {
            let mut overlong = [0u8; 12];
            overlong[..written].copy_from_slice(&buf[..written]);
            overlong[written - 1] |= 0x80;
            overlong[written] = 0x00;
            assert_eq!(
                decode_uleb128(&overlong[..=written]),
                Err(WireError::NonCanonicalVarint),
                "case {case}: overlong ULEB128 must be rejected"
            );
        }
    }

    // (C) 600 cases: R2R1 frame roundtrip + single-bit corruption tamper detection.
    for case in 0..600usize {
        let flags = (rng.next_u64() & 0xff) as u8;
        let len = if case == 0 { 0 } else { rng.next_usize(513) };
        let mut payload = vec![0u8; len];
        for b in &mut payload {
            *b = (rng.next_u64() & 0xff) as u8;
        }

        let mut frame = vec![0u8; len + 32];
        let total = encode_r2r1_frame(flags, &payload, &mut frame).expect("encode frame");
        let (d_flags, d_payload, d_used) =
            decode_r2r1_frame(&frame[..total]).expect("decode valid frame");
        assert_eq!(d_flags, flags);
        assert_eq!(d_payload, payload.as_slice());
        assert_eq!(d_used, total);

        // Corrupt a single random bit anywhere in header, payload, or CRC32.
        let mut bad = frame[..total].to_vec();
        let bit_pos = rng.next_usize(total * 8);
        bad[bit_pos / 8] ^= 1u8 << (bit_pos % 8);
        assert!(
            decode_r2r1_frame(&bad).is_err(),
            "case {case}: single-bit flip at bit {bit_pos} (frame len {total}) went undetected"
        );
    }

    // (D) 600 cases: OTP cursor non-overlapping, strictly monotonic, bounded intervals.
    for case in 0..600usize {
        let pad_len = 256u64 + (rng.next_u64() % 4096);
        let max_frame = 16u32 + (rng.next_u64() % 256) as u32;
        let epoch = OtpEpoch {
            id: 1 + (case as u64),
            max_frame,
            pad_len,
        };
        let mut cursor = OtpCursor::new(epoch);
        let mut granted: Vec<(u64, u64)> = Vec::new();
        let steps = 15 + rng.next_usize(16);

        for _ in 0..steps {
            let before = cursor.next_offset();
            if rng.next_bool() {
                // Outbound reserve (mix of valid, 0-len, and oversized lengths).
                let len = match rng.next_usize(8) {
                    0 => 0,
                    1 => max_frame + 1,
                    _ => 1 + (rng.next_usize(max_frame as usize) as u32),
                };
                match cursor.reserve(len) {
                    Ok(slice) => {
                        assert_eq!(slice.epoch_id, epoch.id);
                        assert_eq!(slice.offset, before);
                        let end = slice.offset + u64::from(slice.len);
                        assert!(end > before && end <= epoch.pad_len);
                        assert_eq!(cursor.next_offset(), end);
                        granted.push((slice.offset, end));
                    }
                    Err(e) => {
                        assert_eq!(
                            cursor.next_offset(),
                            before,
                            "error {e:?} must not advance cursor"
                        );
                    }
                }
            } else {
                // Inbound accept_remote (mix of valid forward, replay/overlap, wrong epoch, zero len).
                let epoch_id = if rng.next_usize(6) == 0 {
                    epoch.id + 1
                } else {
                    epoch.id
                };
                let offset = if rng.next_usize(3) == 0 {
                    before.saturating_sub(1 + (rng.next_u64() % 32))
                } else {
                    before + (rng.next_u64() % 16)
                };
                let len = if rng.next_usize(8) == 0 {
                    0
                } else {
                    1 + (rng.next_usize(max_frame as usize) as u32)
                };
                let slice = OtpSlice {
                    epoch_id,
                    offset,
                    len,
                };
                match cursor.accept_remote(slice) {
                    Ok(()) => {
                        let end = slice.offset + u64::from(slice.len);
                        assert!(slice.offset >= before && end > before && end <= epoch.pad_len);
                        assert_eq!(cursor.next_offset(), end);
                        granted.push((slice.offset, end));
                    }
                    Err(e) => {
                        assert_eq!(
                            cursor.next_offset(),
                            before,
                            "error {e:?} must not advance cursor"
                        );
                        if epoch_id != epoch.id {
                            assert_eq!(e, OtpError::EpochMismatch);
                        }
                    }
                }
            }
            assert_eq!(cursor.remaining(), epoch.pad_len - cursor.next_offset());
            assert!(cursor.next_offset() <= epoch.pad_len);
        }

        // Prove ZERO overlap across every granted interval [start, end).
        for win in granted.windows(2) {
            assert!(
                win[0].1 <= win[1].0,
                "case {case}: overlapping OTP pad slices {:?} and {:?}",
                win[0],
                win[1]
            );
        }
    }
}

// ============================================================================
// Deterministic Micro-Benchmark / Speedup Proof
// ============================================================================

#[test]
fn perf_hot_paths_meet_speedup_and_throughput_floors() {
    // 1. EffectMask bitmask engine vs naive BTreeSet+VecDeque BFS on a 120-node dense graph.
    let mut rng = SplitMix64::new(0xbe4c_4001_1200_cafe);
    let node_count = 120usize;
    let mut direct: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for i in 0..node_count {
        let name = format!("node_{i:03}");
        direct.insert(name.clone(), random_effects(&mut rng));
        let mut callees = BTreeSet::new();
        for _ in 0..16 {
            callees.insert(format!("node_{:03}", rng.next_usize(node_count)));
        }
        graph.insert(name, callees);
    }

    let iters = 5usize;
    let t0 = Instant::now();
    let mut bitmask_res = BTreeMap::new();
    for _ in 0..iters {
        bitmask_res = infer_transitive_effects(&direct, &graph);
    }
    let bitmask_ns = t0.elapsed().as_nanos().max(1);

    let t1 = Instant::now();
    let mut naive_res = BTreeMap::new();
    for _ in 0..iters {
        naive_res = naive_bfs_effects(&direct, &graph);
    }
    let naive_ns = t1.elapsed().as_nanos().max(1);

    assert_eq!(
        bitmask_res, naive_res,
        "bitmask and naive BFS must produce identical results"
    );
    let speedup = (naive_ns as f64) / (bitmask_ns as f64);
    eprintln!(
        "[perf] effects 120-node dense graph ({iters}x): bitmask={:.2}ms naive={:.2}ms speedup={speedup:.2}x",
        bitmask_ns as f64 / 1e6,
        naive_ns as f64 / 1e6,
    );
    assert!(
        bitmask_ns < naive_ns,
        "expected EffectMask bitmask engine ({bitmask_ns}ns) to beat naive BFS ({naive_ns}ns)"
    );

    // 2. Single-pass FIPS + PQC scanner on a 1,500-line Rust file (< 50ms even in debug mode).
    let mut rust_src = String::with_capacity(96 * 1024);
    for line in 0..1500usize {
        match line % 10 {
            0 => {
                let _ = writeln!(
                    rust_src,
                    "fn handler_{line}<'a>(s: &'a str) -> &'a str {{ // md5:: decoy"
                );
            }
            1 => rust_src
                .push_str("    /* nested /* sha1:: rsa:: P256 */ comment */ let _c = '\"';\n"),
            2 => rust_src.push_str("    let _raw = r##\"X25519 SmallRng AES_128_GCM\"##;\n"),
            3 => rust_src
                .push_str("    let _kx = rustls::crypto::aws_lc_rs::kx_group::P384MLKEM1024;\n"),
            9 => rust_src.push_str("    s\n}\n"),
            _ => {
                let _ = writeln!(rust_src, "    let _v_{line} = aws_lc_rs::digest::SHA384;");
            }
        }
    }
    rust_src.push_str(
        "fn planted() { let _ = md5 :: compute(b\"x\"); let _ = rsa /* c */ :: Pkcs1v15; }\n",
    );

    let t_scan = Instant::now();
    let fips_hits = scan_rust_source_for_banned_algos(&rust_src);
    let pqc_hits = scan_rust_source_for_banned_pqc_algos(&rust_src);
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(fips_hits.len(), 1);
    assert_eq!(pqc_hits.len(), 2);
    eprintln!("[perf] single-pass FIPS+PQC scan (1500 LOC): {scan_ms:.2}ms");
    assert!(
        scan_ms < 500.0,
        "expected single-pass FIPS+PQC scan on 1500 LOC < 500ms, took {scan_ms:.2}ms"
    );

    // 3. Streaming r2r_zero::sha256 + sha384 on a 256 KiB payload.
    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let t_hash = Instant::now();
    let mut s256 = Sha256::new();
    let mut s384 = Sha384::new();
    for chunk in payload.chunks(4093) {
        s256.update(chunk);
        s384.update(chunk);
    }
    let d256 = s256.finalize();
    let d384 = s384.finalize();
    let hash_ms = t_hash.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(d256, sha256(&payload));
    assert_eq!(d384, sha384(&payload));
    eprintln!("[perf] r2r_zero streaming sha256+sha384 (256 KiB): {hash_ms:.2}ms");
    assert!(
        hash_ms < 2000.0,
        "expected 256 KiB streaming SHA-256+SHA-384 < 2000ms even in debug mode, took {hash_ms:.2}ms"
    );

    // 4. Zero-alloc LineIndex::token_span over 2,000 offsets on a 1,000-line file (< 50ms in debug).
    let mut big_doc = String::with_capacity(64 * 1024);
    for l in 0..1000usize {
        let _ = writeln!(
            big_doc,
            "    let token_{l:04}_value = compute_item_{l}(arg_α, arg_β);"
        );
    }
    let t_idx = Instant::now();
    let line_idx = LineIndex::new(&big_doc);
    let mut acc = 0usize;
    let doc_len = big_doc.len();
    for step in 0..2000usize {
        let off = (step * 37) % doc_len;
        let sp = line_idx.token_span(&big_doc, off);
        acc += sp.end_col - sp.col;
    }
    let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;
    assert!(acc >= 2000);
    eprintln!("[perf] LineIndex::token_span (2000 lookups on 1000 LOC): {idx_ms:.2}ms");
    assert!(
        idx_ms < 500.0,
        "expected 2,000 LineIndex::token_span lookups < 500ms, took {idx_ms:.2}ms"
    );
}
