# r2r-compose

Native Rust composition domain (`compose :name do ... end`) on `r2r-core` for assembling multi-part `r2r` applications into a single statically checked Rust binary crate.

## Features

- **Declarative multi-part wiring:** Compose domain files (`mcp`, `cli`, `ui`, `tui`, `web`, `temporal`, `shader`, `video`, `audio`, `zero_core`), external operation contracts, and external programs (`over: :lsp`).
- **Typed in-process capability boundaries (`K14`, `over: :direct`):** Zero-MCP-hop delegation with static cycle detection (`E-COMPOSE-DIRECT-CYCLE`), input/output shape conservation (`E-CAP-SHAPE`), and effect-monotone ceilings (`E-CAP-EFFECT`) using `r2r_zero::EffectMask`.
- **Deterministic conservation layer (`boundary.lock`):** Timestamp-free SHA-256 / SHA-384 lockfile pinning every boundary's operations, shapes, and effect masks so breaking drift fails closed (`E-COMPOSE-BOUNDARY-DRIFT`) while preserving interior part evolution.
- **Cycle-free `PartProvider` seam:** Plugs cleanly into CLI orchestration without creating crate cycles, with `ComposeDomain::standalone()` ready for direct checking and emission.

## Quick Example

```ruby
compose :calc_app do
  shape :Pair do
    field :a, :i64
    field :b, :i64
  end

  part :math, dsl: :zero_core
  part :cli, dsl: :cli

  output :binary do
    entry :cli
    connect :cli, to: :math, over: :direct do
      operation :add, takes: :Pair, gives: :i64, effects: [:pure]
    end
  end
end
```

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).

Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
