# r2r

**Ruby\* (`.rbst`) to standalone, `--locked` Rust binaries.**

`r2r` is a pure native Rust, Prism-parsed compiler toolchain and dialect kernel that compiles focused Ruby\* DSL files (`.rbst`) into self-contained, warning-free Rust crates and native binaries — with **zero Ruby at compile time or runtime**.

## Why `r2r`?

- **For Ruby engineers:** You keep Ruby's declarative clarity and joy while unlocking the full Rust ecosystem (web, MCP, desktop GPUI/NSH, TUI, CLI, GPU shaders, audio/DSP, video, `#![no_std]`, and multi-part `compose`) — getting Rust's speed, static invariants, and single-binary deployment with zero VM/GC tax.
- **For Rust engineers:** You get a high-leverage declarative front-end with whole-program checks, generated `law` tests, and clean `compose` contracts — emitting plain, readable, `--locked` Rust that you can extend with real Rust `bindings` (or inspect/tune directly) whenever you want, without proc-macro soup or any Ruby runtime sneaking into the binary.
- **Zero compromise on either side:** Ruby isn't dragged into lifetime/trait-solver boilerplate, and Rust isn't saddled with dynamic dispatch or runtime reflection. Each language stays true to itself, meeting cleanly at the compile boundary.

## Repository Layout

```text
r2r/
├── Cargo.toml               # 25-crate pure native Rust workspace
├── Cargo.lock               # Locked workspace dependencies
├── crates/
│   ├── r2r-core/            # Shared Prism parser, typed body compiler, invariants & LSP core
│   ├── r2r-ir/              # Shared compiler IR & typed body representations
│   ├── r2r-cli/             # Native `r2r` CLI & zero-Ruby `r2r-repo` tooling (`repo_tools.rbst`)
│   ├── r2r-axum/            # Web applications & HTTP services (Axum)
│   ├── r2r-hyper/           # Low-level HTTP/1 & HTTP/2 server primitives
│   ├── r2r-tower/           # Composable middleware & service layers
│   ├── r2r-record/          # Domain-agnostic data records, typed schemas, models, concerns & validations
│   ├── r2r-sql/             # Typed SQL adapters, migrations & query codegen
│   ├── r2r-html/            # Compiled HTML/CSS/asset templates & design tokens
│   ├── r2r-jobs/            # Background job queues, schedules & workers
│   ├── r2r-rmcp/            # Model Context Protocol (MCP) servers
│   ├── r2r-clap/            # Native command-line interfaces
│   ├── r2r-ratatui/         # Terminal user interfaces (TUIs)
│   ├── r2r-glsl/            # Shaders (GLSL ES 300 / WGSL / SkSL)
│   ├── r2r-gpui/            # GPU-accelerated desktop UIs
│   ├── r2r-nsh/             # Native scene & window host integration
│   ├── r2r-audio/           # Real-time audio graphs & streams
│   ├── r2r-dsp/             # Deterministic digital signal processing
│   ├── r2r-slm/             # Small language model inference & quantization
│   ├── r2r-midir/           # MIDI I/O & musical controller routing
│   ├── r2r-fframes/         # Programmatic video & motion-graphics rendering
│   ├── r2r-zero/            # `#![no_std]` zero-allocation runtime primitives
│   ├── r2r-zero-dsl/        # `#![no_std]` state machines & verified core DSL
│   ├── r2r-jiff/            # Timezones, business calendars & temporal calculations
│   ├── r2r-i18n/            # Domain-agnostic i18n catalogs, CLDR pluralization & localization
│   └── r2r-compose/         # Multi-dialect composition & typed cross-boundary contracts
├── packaging/               # Homebrew Formula & AUR PKGBUILD templates
├── Dockerfile               # Zero-Ruby native Rust toolchain image
└── Dockerfile.fips          # Opt-in D10 FIPS 140-3 + CNSA 2.0 policy-auditing distroless image
```

## Canonical Domains & Crates

The workspace ships **25 pure native Rust crates** across **8 canonical domains** plus the shared kernel and CLI:

| Domain | Crates | Focus |
| --- | --- | --- |
| `web` | `r2r-axum`, `r2r-hyper`, `r2r-tower`, `r2r-record`, `r2r-sql`, `r2r-html`, `r2r-jobs` | Web apps, HTTP services, middleware, SQL, HTML templates & background jobs |
| `ai` | `r2r-rmcp`, `r2r-slm` | Model Context Protocol (MCP) servers, tools & small language model inference |
| `terminal` | `r2r-clap`, `r2r-ratatui` | Native CLIs & terminal user interfaces (TUIs) |
| `gpu` | `r2r-glsl`, `r2r-gpui`, `r2r-nsh` | Shaders (GLSL / WGSL / SkSL), GPU desktop UIs & native host surfaces |
| `audio` | `r2r-audio`, `r2r-dsp`, `r2r-midir` | Real-time audio graphs, DSP kernels & MIDI routing |
| `video` | `r2r-fframes` | Programmatic video timelines & shader-backed scenes |
| `core` | `r2r-zero`, `r2r-zero-dsl`, `r2r-jiff`, `r2r-i18n` | `#![no_std]` verified kernels, state machines, temporal calendars & i18n |
| `compose` | `r2r-compose` | Multi-dialect composition & typed cross-service contracts |
| *(kernel & CLI)* | `r2r-core`, `r2r-ir`, `r2r-cli` | Shared Prism front-end, compiler IR, law checks, LSP & CLI binary |

## Quickstart

Build the native `r2r` compiler binary directly with Cargo (no Ruby installation required):

```bash
# Build the native Rust compiler binary
cargo build --release --locked -p r2r-cli --bin r2r

# Verify Rust toolchain and compiler readiness
./target/release/r2r doctor

# List all canonical domains, compiler crates, and root keywords
./target/release/r2r packs

# Scaffold a starter .rbst file and type-check without compiling
./target/release/r2r new cli hello
./target/release/r2r check hello.rbst

# Emit and compile a standalone --locked Rust release binary
./target/release/r2r build --release hello.rbst

# Start the stdio language server for editor integration
./target/release/r2r lsp

# Verify static FIPS 140-3 & Post-Quantum (CNSA 2.0) policy, KAT, and lockfile audit
./target/release/r2r doctor --fips --pqc

# Pin emitted crates against a vetted Cargo.lock (fails closed on unresolved direct deps or missing checksums)
R2R_LOCK=./Cargo.lock ./target/release/r2r build --release hello.rbst
```

## Container Quickstart

Use the zero-Ruby pre-warmed `ghcr.io/rajangdavis/r2r:latest` toolchain image (native `r2r` binary + Rust 1.100.0 + `cargo-auditable`):

```bash
docker run --rm ghcr.io/rajangdavis/r2r:latest doctor
```

For regulated environments, build or run the opt-in D10 FIPS 140-3 + CNSA 2.0 policy-auditing distroless image (`Dockerfile.fips` — enforces `R2R_FIPS=strict`, `R2R_PQC=strict`, static KATs, and lockfile audits; CMVP `aws-lc-fips-sys` runtime linking is opt-in):

```bash
docker build -f Dockerfile.fips -t ghcr.io/rajangdavis/r2r:fips .
docker run --rm ghcr.io/rajangdavis/r2r:fips doctor --fips --pqc
```

Multi-stage Docker build (emit a standalone crate, compile with `--locked`, ship distroless):

```dockerfile
FROM ghcr.io/rajangdavis/r2r:latest AS emit
WORKDIR /src
COPY . .
RUN r2r build app.rbst -o /crate --emit-only

FROM rust:1.100.0-bookworm AS build
RUN cargo install cargo-auditable --locked
WORKDIR /crate
COPY --from=emit /crate .
ENV RUSTFLAGS="-Dwarnings"
RUN cargo auditable build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
COPY --from=build /crate/target/release/app /app/app
ENTRYPOINT ["/app/app"]
```

## License

MIT + NO CLAUDE / NO OPENAI License (MITNCO-1.0) (`LicenseRef-MITNCO-1.0`).

Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no license restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).

See [LICENSE](LICENSE) for the full license text.
