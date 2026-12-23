# r2r-ir

Typed, effect-annotated, deterministic narrow-waist core IR and shared Tier-1 Rust emitter for `r2r`.

## Architecture

- **`types`**: Closed, finite `IrType` system (scalars, fixed arrays, vectors, maps, `Option`, `Result`, newtypes with min/max bounds, `#[repr(C)]` structs, and tagged enums) plus explicit `ArithMode` (`Checked`, `Saturating`, `Wrapping`).
- **`cap`**: Typed capability boundaries (`CapabilityId`, `CapabilityDecl`) carrying `r2r_zero::EffectMask` and closed-world effect-escape diagnostics (`E-IR-CAP-DUP`, `E-IR-CAP-UNKNOWN`, `E-IR-CAP-SHAPE`, `E-IR-EFFECT-ESCAPE`).
- **`expr`**: Structured expressions, statements, bounded `ForBounded` loops, and exhaustive `Match` arms.
- **`module`**: Whole-module container (`IrModule`) and `validate_module` checking name uniqueness, loop bounds, capability shapes, enum match exhaustiveness, and transitive effect soundness via `r2r_zero::propagate_masks`.
- **`opt`**: Single-pass optimization (`optimize_module`) performing exact `ArithMode`-preserving constant folding, dead-branch/post-return statement pruning, and unreachable private function elimination.
- **`hash`**: Order-invariant canonical binary encoding (`canonical_encode`), `R2R1` framing (`canonical_r2r1_frame`), and SHA-256 / SHA-384 receipts (`ir_digest`) built directly on `r2r-zero`.
- **`emit_rust`**: Shared Tier-1 Rust emitter (`emit_rust_module`) producing `#![forbid(unsafe_code)]`, `-D warnings`-clean Rust with `CapHost` trait dispatch and `#[cfg(test)] mod laws`.

## Design Invariants

- `#![forbid(unsafe_code)]` across the entire crate.
- Minimal dependency surface: only `r2r-zero` and `serde`.
- Deterministic canonical hashing independent of top-level declaration ordering.

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`). Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
