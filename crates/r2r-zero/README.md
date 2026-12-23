# r2r-zero

Zero-dependency, `#![no_std]`, no-alloc, `#![forbid(unsafe_code)]` trusted computing base (TCB) for `r2r`.

## Design Invariants

- **Zero dependencies:** `[dependencies]` is empty; no `std`, no `alloc`, no `libc`, and no `unsafe`.
- **Single-sitting auditability:** Compact, flat modules designed to be audited line-by-line in one sitting.
- **Verified core primitives:**
  - `sha256` & `sha384`: Streaming FIPS 180-4 SHA-256 and SHA-384 over fixed stack buffers (zero-copy direct block compression for full input blocks).
  - `wire`: IEEE 802.3 CRC-32, streaming forward/reverse FNV-1a-64, canonical ULEB128 varints (rejecting overlong and overflowing encodings), and bounded `R2R1` framing.
  - `otp_wire`: Key-epoch and strictly monotonic, non-overlapping pad-offset cursor preventing one-time pad byte reuse.
  - `effects`: Compact 10-bit `EffectMask` lattice and zero-allocation fixed-point transitive call-graph effect propagation.
  - `proofs`: Kani symbolic verification harnesses (`#[cfg(kani)]`) and exhaustive finite-domain unit proofs (`#[cfg(test)]`).

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).

Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
