# syntax=docker/dockerfile:1
# Pre-warmed native Rust toolchain image for ghcr.io/rajangdavis/r2r.
# Ships the native Rust `r2r` compiler binary + Rust 1.100.0 + cargo-auditable (zero Ruby).

FROM rust:1.100.0-bookworm AS native-build
RUN cargo install cargo-auditable --locked
WORKDIR /src/r2r
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
ENV CARGO_TARGET_DIR=/target \
    RUSTFLAGS="-Dwarnings"
RUN cargo auditable build --release --locked -p r2r-cli --bin r2r

FROM rust:1.100.0-bookworm AS runtime

LABEL org.opencontainers.image.source="https://github.com/rajangdavis/r2r" \
      org.opencontainers.image.licenses="LicenseRef-MITNCO-1.0" \
      org.opencontainers.image.title="r2r" \
      org.opencontainers.image.description="r2r Ruby* (.rbst) to Rust compiler toolchain"

COPY --from=native-build /usr/local/cargo/bin/cargo-auditable /usr/local/cargo/bin/cargo-auditable
COPY --from=native-build /target/release/r2r /usr/local/bin/r2r
COPY LICENSE README.md /opt/r2r/

RUN chmod +x /usr/local/bin/r2r && r2r doctor

WORKDIR /work
ENTRYPOINT ["r2r"]
CMD ["doctor"]
