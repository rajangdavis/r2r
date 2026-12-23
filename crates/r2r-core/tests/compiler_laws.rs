use r2r_core::body::{BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::{CompiledUnit, NoopExtension};
use r2r_core::effects::{infer_transitive_effects, normalize_effects};
use r2r_core::gbnf::{emit_reflection_gbnf, validate_gbnf_syntax};
use r2r_core::invariants::CompilePolicy;
use r2r_core::manifest::BuildManifest;
use r2r_core::profile::Profiler;
use r2r_core::reflect::{
    ConstraintSummary, Effect, ReflectEntrypoint, ReflectField, ReflectHelper, ReflectLaw,
    ReflectType, ReflectionTable, REFLECTION_SCHEMA_VERSION,
};
use r2r_core::schema_diff::check_evolution;
use r2r_core::type_defs::{emit_newtype_rust, NewtypeSpec};
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::process::Command;

/// Zero-dependency deterministic SplitMix64 PRNG for seeded compiler meta-laws.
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
}

const ALL_EFFECTS: &[Effect] = &[
    Effect::Pure,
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

fn synth_table(rng: &mut SplitMix64, idx: usize) -> ReflectionTable {
    let field_count = 1 + rng.next_usize(4);
    let mut fields = Vec::with_capacity(field_count);
    for f in 0..field_count {
        let is_str = rng.next_bool();
        fields.push(ReflectField {
            name: format!("f_{f}"),
            kind: "field".to_string(),
            dsl_type: if is_str { "string" } else { "i64" }.to_string(),
            rust_type: if is_str { "String" } else { "i64" }.to_string(),
            optional: rng.next_bool(),
            constraints: ConstraintSummary {
                min: if !is_str && rng.next_bool() { Some("0".to_string()) } else { None },
                max_length: if is_str && rng.next_bool() { Some(32 + rng.next_usize(64)) } else { None },
                ..ConstraintSummary::default()
            },
        });
    }
    let ep_eff_count = 1 + rng.next_usize(3);
    let mut ep_effects = Vec::new();
    for _ in 0..ep_eff_count {
        ep_effects.push(ALL_EFFECTS[rng.next_usize(ALL_EFFECTS.len())]);
    }
    let ep_effects = normalize_effects(ep_effects);

    ReflectionTable {
        schema_version: REFLECTION_SCHEMA_VERSION,
        compiler: "r2r-clap".to_string(),
        domain: "terminal".to_string(),
        root_keyword: "cli".to_string(),
        unit_name: format!("unit_{idx}"),
        version: format!("0.{}.0", idx % 10),
        source: format!("unit_{idx}.rbst"),
        pure_dsl: rng.next_bool(),
        fips_strict: rng.next_bool(),
        pqc_strict: rng.next_bool(),
        rust_items_count: 0,
        types: vec![ReflectType {
            name: format!("Payload{idx}"),
            kind: "struct".to_string(),
            line: 3,
            fields,
        }],
        entrypoints: vec![
            ReflectEntrypoint {
                name: format!("run_{idx}"),
                kind: "command".to_string(),
                line: 10,
                input_type: Some(format!("Payload{idx}")),
                return_type: "i64".to_string(),
                effects: ep_effects,
                declared_effects: None,
                fallible: rng.next_bool(),
                uses_async: false,
            },
            ReflectEntrypoint {
                name: format!("pure_ep_{idx}"),
                kind: "command".to_string(),
                line: 18,
                input_type: None,
                return_type: "i64".to_string(),
                effects: vec![Effect::Pure],
                declared_effects: Some(vec![Effect::Pure]),
                fallible: false,
                uses_async: false,
            },
        ],
        helpers: vec![ReflectHelper {
            name: format!("helper_{idx}"),
            line: 25,
            params: vec!["x: i64".to_string()],
            return_type: "i64".to_string(),
            fallible: false,
            used_in_runtime: true,
            used_in_laws: true,
            effects: vec![Effect::Pure],
            declared_effects: None,
        }],
        externs: Vec::new(),
        crates: Vec::new(),
        laws: vec![ReflectLaw {
            name: format!("law_{idx}"),
            line: 35,
            forall: Some(format!("Payload{idx}")),
            cases: 32,
            is_property: true,
            target_effects: vec![Effect::Pure],
        }],
        resource_budget: None,
        schema_fp: String::new(),
    }
    .with_computed_fp()
}

struct TempFileGuard(Vec<PathBuf>);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn compile_and_run_rustc_test(tag: &str, src: &str) {
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let rs_path = dir.join(format!("r2r_law_{tag}_{pid}.rs"));
    let bin_path = dir.join(format!("r2r_law_{tag}_{pid}_bin"));
    let _guard = TempFileGuard(vec![rs_path.clone(), bin_path.clone()]);

    std::fs::write(&rs_path, src).expect("write generated rustc test source");

    let build = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc --test -D warnings");

    let build_stderr = String::from_utf8_lossy(&build.stderr);
    assert!(
        build.status.success() && build_stderr.is_empty(),
        "rustc --test -D warnings failed for `{tag}` (status={}):\n{build_stderr}\n--- source ---\n{src}",
        build.status
    );

    let run = Command::new(&bin_path)
        .output()
        .expect("execute compiled rustc test binary");
    let run_stdout = String::from_utf8_lossy(&run.stdout);
    let run_stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && run_stdout.contains("test result: ok."),
        "compiled test binary `{tag}` failed (status={}):\nstdout:\n{run_stdout}\nstderr:\n{run_stderr}",
        run.status
    );
}

/// Meta-Law 1: ReflectionTable fingerprint, BuildManifest, receipt, and GBNF export
/// are byte-for-byte deterministic, and any single-byte artifact tamper breaks verification.
#[test]
fn law_reflection_and_manifest_determinism() {
    let mut rng = SplitMix64::new(0x5232_524c_4157_0001);
    let policy = CompilePolicy::default();
    let passes = &["duplicate_symbols", "vacuous_laws", "effect_policy"];

    for idx in 0..32 {
        let table = synth_table(&mut rng, idx);
        let fp1 = table.compute_schema_fp();
        let fp2 = table.compute_schema_fp();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1, table.schema_fp);

        let mut files = BTreeMap::new();
        let payload_val = rng.next_u64();
        files.insert("Cargo.toml".to_string(), format!("[package]\nname = \"unit_{idx}\"\n"));
        files.insert("src/main.rs".to_string(), format!("fn main() {{ let _ = {payload_val}u64; }}\n"));

        let unit = CompiledUnit {
            reflection: table.clone(),
            files: files.clone(),
            binary_files: BTreeMap::new(),
            profile: Profiler::new(&table.source, 64).finish("r2r-clap", files.len(), 1),
            ir_sha256: None,
            ir_sha384: None,
            provenance: None,
        };

        let m1 = BuildManifest::from_unit(&unit, &policy, passes);
        let m2 = BuildManifest::from_unit(&unit, &policy, passes);
        assert_eq!(m1, m2);
        assert_eq!(m1.to_json_pretty().unwrap(), m2.to_json_pretty().unwrap());
        assert_eq!(m1.format_receipt(), m2.format_receipt());
        assert!(m1.verify_artifacts(&files).is_ok());

        let g1 = emit_reflection_gbnf(&table);
        let g2 = emit_reflection_gbnf(&table);
        assert_eq!(g1, g2);
        validate_gbnf_syntax(&g1).expect("seeded reflection GBNF must validate");

        // Mutating a single byte of any artifact must cause verify_artifacts to fail.
        let mut tampered = files.clone();
        let main_rs = tampered.get_mut("src/main.rs").unwrap();
        let mut bytes = main_rs.as_bytes().to_vec();
        let pos = rng.next_usize(bytes.len());
        bytes[pos] = if bytes[pos] == b'X' { b'Y' } else { b'X' };
        *main_rs = String::from_utf8(bytes).unwrap();
        assert!(
            m1.verify_artifacts(&tampered).is_err(),
            "tampering byte {pos} in case {idx} must fail verify_artifacts"
        );
    }
}

fn wrap_body_fn(sig: &str, ret: &str, body: &LoweredBody) -> String {
    if body.fallible {
        format!("fn {sig} -> Result<{ret}, String> {{\n    Ok({})\n}}\n", body.code)
    } else if body.code.starts_with('{') && body.code.ends_with('}') {
        format!("fn {sig} -> {ret} {}\n", body.code)
    } else {
        format!("fn {sig} -> {ret} {{\n    {}\n}}\n", body.code)
    }
}

fn compile_body(src: &str, params: Vec<(&str, Type)>, expected: Type) -> LoweredBody {
    let cfg = BodyConfig::new("law_iter.rbst", src, &NoopExtension)
        .with_params(params.into_iter().map(|(n, t)| (n.to_string(), t)).collect())
        .with_expected_return(expected);
    BodyCompiler::compile_source(cfg)
        .unwrap_or_else(|e| panic!("body compile failed for `{src}`: {e}"))
}

/// Meta-Law 2: Fused iterator pipelines lowered by `BodyCompiler` compile warning-free
/// under `rustc --edition 2021 --test -D warnings` and agree identically with eager
/// reference implementations over 64 seeded input vectors.
#[test]
fn law_fused_iterator_translation_validation_under_rustc() {
    let p1 = compile_body(
        "xs.select { |x| x > 0 }.map { |x| x * 3 }.reduce(0) { |acc, x| acc + x }",
        vec![("xs", Type::list(Type::i64()))],
        Type::i64(),
    );
    let p2 = compile_body(
        "xs.reject { |x| x < 0 }.count { |x| x <= 50 }",
        vec![("xs", Type::list(Type::i64()))],
        Type::i64(),
    );
    let p3 = compile_body(
        "(0...n).select { |i| i > 1 }.map { |i| i * 2 }.to_a",
        vec![("n", Type::i64())],
        Type::list(Type::i64()),
    );
    let p4 = compile_body(
        "xs.map { |x| x + 1 }.select { |x| x > 0 }.reduce(0) { |acc, x| acc + x }",
        vec![("xs", Type::list(Type::i64()))],
        Type::i64(),
    );

    let mut src = String::new();
    src.push_str("#![allow(unused_parens)]\n");
    src.push_str("fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n");
    src.push_str("fn checked_mul_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_mul(b).ok_or_else(|| \"overflow\".to_string()) }\n\n");
    src.push_str(&wrap_body_fn("compiled_p1(xs: Vec<i64>)", "i64", &p1));
    src.push_str(&wrap_body_fn("compiled_p2(xs: Vec<i64>)", "i64", &p2));
    src.push_str(&wrap_body_fn("compiled_p3(n: i64)", "Vec<i64>", &p3));
    src.push_str(&wrap_body_fn("compiled_p4(xs: Vec<i64>)", "i64", &p4));

    src.push_str(r#"
fn ref_p1(xs: &[i64]) -> i64 {
    let s1: Vec<i64> = xs.iter().copied().filter(|&x| x > 0).collect();
    let s2: Vec<i64> = s1.iter().copied().map(|x| x * 3).collect();
    let mut acc = 0i64;
    for x in s2 { acc += x; }
    acc
}

fn ref_p2(xs: &[i64]) -> i64 {
    let s1: Vec<i64> = xs.iter().copied().filter(|&x| !(x < 0)).collect();
    s1.iter().copied().filter(|&x| x <= 50).count() as i64
}

fn ref_p3(n: i64) -> Vec<i64> {
    let mut raw = Vec::new();
    let mut i = 0i64;
    while i < n { raw.push(i); i += 1; }
    let s1: Vec<i64> = raw.into_iter().filter(|&v| v > 1).collect();
    s1.into_iter().map(|v| v * 2).collect()
}

fn ref_p4(xs: &[i64]) -> i64 {
    let s1: Vec<i64> = xs.iter().copied().map(|x| x + 1).collect();
    let s2: Vec<i64> = s1.into_iter().filter(|&x| x > 0).collect();
    s2.into_iter().sum()
}

#[test]
fn equivalence_over_64_seeded_vectors() {
    let mut state: u64 = 0x5232_524c_4157_0002;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for case in 0..64 {
        let len = (next_u64() as usize) % 24;
        let mut xs = Vec::with_capacity(len);
        for _ in 0..len {
            let raw = (next_u64() % 201) as i64 - 100;
            xs.push(raw);
        }
        assert_eq!(compiled_p1(xs.clone()).unwrap(), ref_p1(&xs), "p1 mismatch at case {case}");
        assert_eq!(compiled_p2(xs.clone()), ref_p2(&xs), "p2 mismatch at case {case}");
        let n = (next_u64() % 20) as i64 - 2;
        assert_eq!(compiled_p3(n).unwrap(), ref_p3(n), "p3 mismatch at case {case} (n={n})");
        assert_eq!(compiled_p4(xs.clone()).unwrap(), ref_p4(&xs), "p4 mismatch at case {case}");
    }
}
"#);

    compile_and_run_rustc_test("fused_iter", &src);
}

/// Meta-Law 3: Refined scalar newtypes generated by `emit_newtype_rust` compile warning-free
/// under `rustc --edition 2021 --test -D warnings`, exhibit `NonZero*` niche packing for
/// `Option<T>`, reject out-of-range values, and roundtrip cleanly across seeded inputs.
#[test]
fn law_refined_newtype_niche_and_roundtrip_under_rustc() {
    let specs = [
        NewtypeSpec::new("PosI64", ScalarType::I64).with_min_i64(1).with_max_i64(1_000_000),
        NewtypeSpec::new("NegI32", ScalarType::I32).with_min_i64(-500).with_max_i64(-1),
        NewtypeSpec::new("SignedSpan", ScalarType::I64).with_min_i64(-100).with_max_i64(100),
        NewtypeSpec::new("Tag", ScalarType::String).with_non_empty(true).with_min_length(2).with_max_length(16),
    ];

    let mut src = String::new();
    for spec in &specs {
        src.push_str(&emit_newtype_rust(spec));
        src.push_str("\n\n");
    }

    src.push_str(r#"
#[test]
fn verify_niche_sizes_and_seeded_roundtrips() {
    assert_eq!(std::mem::size_of::<Option<PosI64>>(), 8);
    assert_eq!(std::mem::size_of::<Option<NegI32>>(), 4);
    assert!(PosI64::new(0).is_err());
    assert!(NegI32::new(0).is_err());
    assert_eq!(SignedSpan::new(0).unwrap().get(), 0);
    assert_eq!(SignedSpan::new(0).unwrap().into_inner(), 0);
    assert!(Tag::new(String::new()).is_err());
    assert!(Tag::new("a".to_string()).is_err());

    let mut state: u64 = 0x5232_524c_4157_0003;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    for _ in 0..64 {
        let v_pos = (next_u64() % 1_000_000) as i64 + 1;
        let p = PosI64::try_from(v_pos).unwrap();
        assert_eq!(p.get(), v_pos);
        assert_eq!(p.into_inner(), v_pos);
        assert_eq!(format!("{p}"), v_pos.to_string());
        let bad_pos = -((next_u64() % 10_000) as i64);
        assert!(PosI64::new(bad_pos).is_err());
        assert!(PosI64::new(1_000_001 + (next_u64() % 500) as i64).is_err());

        let v_neg = -((next_u64() % 500) as i32 + 1);
        let n = NegI32::try_from(v_neg).unwrap();
        assert_eq!(n.get(), v_neg);
        assert_eq!(n.into_inner(), v_neg);
        assert_eq!(format!("{n}"), v_neg.to_string());
        assert!(NegI32::new((next_u64() % 100) as i32).is_err());
        assert!(NegI32::new(-501 - (next_u64() % 100) as i32).is_err());

        let v_span = (next_u64() % 201) as i64 - 100;
        let s = SignedSpan::try_from(v_span).unwrap();
        assert_eq!(s.get(), v_span);
        assert_eq!(format!("{s}"), v_span.to_string());
        assert!(SignedSpan::new(101 + (next_u64() % 100) as i64).is_err());

        let len = 2 + (next_u64() as usize % 15);
        let raw: String = (0..len).map(|i| (b'a' + (i as u8 % 26)) as char).collect();
        let t = Tag::try_from(raw.clone()).unwrap();
        assert_eq!(t.get(), raw);
        assert_eq!(t.as_str(), raw.as_str());
        assert_eq!(format!("{t}"), raw);
        assert_eq!(t.into_inner(), raw);
        let too_long = "x".repeat(17 + (next_u64() as usize % 10));
        assert!(Tag::new(too_long).is_err());
    }
}
"#);

    compile_and_run_rustc_test("refined_newtype", &src);
}

fn reachable_nodes(start: &str, graph: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut q = VecDeque::new();
    seen.insert(start.to_string());
    q.push_back(start.to_string());
    while let Some(cur) = q.pop_front() {
        if let Some(nexts) = graph.get(&cur) {
            for nxt in nexts {
                if seen.insert(nxt.clone()) {
                    q.push_back(nxt.clone());
                }
            }
        }
    }
    seen
}

/// Meta-Law 4: Transitive effect closure terminates on cyclic graphs with self-loops,
/// is sound with respect to reachability, and is monotone under edge addition.
#[test]
fn law_transitive_effect_closure_terminates_and_is_monotone() {
    let mut rng = SplitMix64::new(0x5232_524c_4157_0004);

    for case in 0..40 {
        let n = 3 + rng.next_usize(8);
        let names: Vec<String> = (0..n).map(|i| format!("fn_{i}")).collect();
        let mut direct: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
        let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for name in &names {
            let eff_cnt = rng.next_usize(3);
            let mut effs = Vec::new();
            for _ in 0..eff_cnt {
                effs.push(ALL_EFFECTS[rng.next_usize(ALL_EFFECTS.len())]);
            }
            direct.insert(name.clone(), effs);
            graph.insert(name.clone(), BTreeSet::new());
        }

        // Deliberately inject a self-loop and a multi-node cycle plus random edges.
        graph.get_mut(&names[0]).unwrap().insert(names[0].clone());
        graph.get_mut(&names[0]).unwrap().insert(names[1].clone());
        graph.get_mut(&names[1]).unwrap().insert(names[2].clone());
        graph.get_mut(&names[2]).unwrap().insert(names[0].clone());
        let extra_edges = rng.next_usize(n * 2);
        for _ in 0..extra_edges {
            let u = &names[rng.next_usize(n)];
            let v = &names[rng.next_usize(n)];
            graph.get_mut(u).unwrap().insert(v.clone());
        }

        let before = infer_transitive_effects(&direct, &graph);
        assert_eq!(before.len(), n);

        for caller in &names {
            let inferred_set: BTreeSet<Effect> = before[caller].iter().copied().collect();
            for callee in reachable_nodes(caller, &graph) {
                for &eff in &direct[&callee] {
                    if eff != Effect::Pure {
                        assert!(
                            inferred_set.contains(&eff),
                            "case {case}: caller `{caller}` missing reachable effect `{eff}` from `{callee}`"
                        );
                    }
                }
            }
        }

        // Monotonicity: adding any edge never removes a non-Pure effect from any node.
        let u = names[rng.next_usize(n)].clone();
        let v = names[rng.next_usize(n)].clone();
        let mut graph2 = graph.clone();
        graph2.get_mut(&u).unwrap().insert(v);
        let after = infer_transitive_effects(&direct, &graph2);
        for node in &names {
            let before_non_pure: BTreeSet<Effect> = before[node]
                .iter()
                .copied()
                .filter(|e| *e != Effect::Pure)
                .collect();
            let after_non_pure: BTreeSet<Effect> = after[node]
                .iter()
                .copied()
                .filter(|e| *e != Effect::Pure)
                .collect();
            assert!(
                before_non_pure.is_subset(&after_non_pure),
                "case {case}: monotonicity violated on `{node}`: before={before_non_pure:?}, after={after_non_pure:?}"
            );
        }
    }
}

/// Meta-Law 5: Schema evolution compatibility obeys monotonicity invariants across
/// 32 seeded base ReflectionTables.
#[test]
fn law_schema_evolution_monotonicity() {
    let mut rng = SplitMix64::new(0x5232_524c_4157_0005);

    for idx in 0..32 {
        let base = synth_table(&mut rng, idx);

        // (a) Adding a fresh optional field ALWAYS yields compatible == true.
        let mut add_opt = base.clone();
        add_opt.types[0].fields.push(ReflectField {
            name: "fresh_optional_field".to_string(),
            kind: "field".to_string(),
            dsl_type: "string".to_string(),
            rust_type: "String".to_string(),
            optional: true,
            constraints: ConstraintSummary::default(),
        });
        let r_opt = check_evolution(&base, &add_opt);
        assert!(r_opt.compatible, "case {idx}: adding optional field must be compatible");
        assert!(!r_opt.identical);

        // (b) Adding a fresh required field ALWAYS yields compatible == false.
        let mut add_req = base.clone();
        add_req.types[0].fields.push(ReflectField {
            name: "fresh_required_field".to_string(),
            kind: "field".to_string(),
            dsl_type: "i64".to_string(),
            rust_type: "i64".to_string(),
            optional: false,
            constraints: ConstraintSummary::default(),
        });
        let r_req = check_evolution(&base, &add_req);
        assert!(!r_req.compatible, "case {idx}: adding required field must be breaking");
        assert!(r_req.changes.iter().any(|c| c.code == "EV-FIELD-ADDED-REQUIRED"));

        // (c) Removing an existing field ALWAYS yields compatible == false.
        let mut rem_field = base.clone();
        rem_field.types[0].fields.remove(0);
        let r_rem = check_evolution(&base, &rem_field);
        assert!(!r_rem.compatible, "case {idx}: removing field must be breaking");
        assert!(r_rem.changes.iter().any(|c| c.code == "EV-FIELD-REMOVED"));

        // (d) Adding Effect::Net to a pure entrypoint ALWAYS yields compatible == false + EV-EFFECT-WIDENED.
        let mut widen_net = base.clone();
        widen_net.entrypoints[1].effects = vec![Effect::Net];
        let r_net = check_evolution(&base, &widen_net);
        assert!(!r_net.compatible, "case {idx}: widening pure entrypoint with Net must be breaking");
        assert!(r_net.changes.iter().any(|c| c.code == "EV-EFFECT-WIDENED"));
    }
}
