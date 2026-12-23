# r2r-zero-dsl

Zero-Core (`.rbst`, `core` root keyword) compiler domain on `r2r-core` targeting standalone, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-`libc`, zero-`alloc` Rust crates with `#[cfg(kani)]` symbolic proof harnesses and deterministic property tests.

## Features

- **Strict zero-alloc, zero-dep core output:** Emits standalone Rust crates with an empty `[dependencies]` section, `#![no_std]`, `#![forbid(unsafe_code)]`, `overflow-checks = true`, `lto = true`, and `panic = "abort"`.
- **Fail-closed `E-ZERO-*` compile-time invariants:** Refuses heap-allocating types (`E-ZERO-NO-ALLOC`), floating-point types (`E-ZERO-NO-FLOAT`), raw Rust or external crate escapes (`E-ZERO-NO-RUST`), impure effects (`E-ZERO-NO-EFFECT`), duplicate declarations (`E-ZERO-DUP-DECL`), unknown state references (`E-ZERO-UNKNOWN-STATE`), invalid bounds/defaults (`E-ZERO-BAD-BOUNDS`), vacuous laws (`E-ZERO-VACUOUS-LAW`), empty core units (`E-ZERO-EMPTY-CORE`), and unsafe body constructs (`E-ZERO-BODY`).
- **Symbolic & deterministic verification:** Emits `#[cfg(kani)] mod kani_proofs` harnesses proving invariant preservation for every `step` and every `law`, plus zero-dependency SplitMix64 deterministic property tests in `tests/laws.rs`.

## Quick Example

```ruby
core "ledger_core", version: "0.1.0" do
  set :profile, :no_std_core
  const :MAX_BALANCE, :u64, 1_000_000

  state :Account do
    field :balance, :u64, default: 0, min: 0, max: 1_000_000
    field :seq, :u64, default: 0
    invariant :bounded_balance do |s|
      s.balance <= MAX_BALANCE
    end
  end

  step :credit, state: :Account, returns: :u64 do
    param :amount, :u64, min: 1, max: 100_000
    body do |state, amount|
      next_bal = state.balance.saturating_add(amount)
      state.balance = next_bal
      state.seq = state.seq.saturating_add(1)
      state.balance
    end
  end

  law :credit_monotonic, cases: 64 do
    forall :amount, :u64, min: 1, max: 1000
    body do |amount|
      acc = Account.new
      before = acc.balance
      after = acc.credit(amount)
      after >= before
    end
  end
end
```

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).

Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
