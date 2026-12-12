RUNNER_SIBLINGS = ../r2rkernel_org

CARGO_TARGET_DIR ?= $(CURDIR)/target
export CARGO_TARGET_DIR
RUSTFLAGS ?= -Dwarnings
export RUSTFLAGS

.PHONY: test test-fast check check-fast assemble-check loc-check scrub-check image image-fips rust-check rust-test rust-test-pkg rust-test-fast rust-test-anneal-live rust-build

test-fast:
	cargo test -p r2r-cli --locked --test repo_hygiene_tests --test packaging_tests

check-fast: test-fast

check: test-fast

test: check

assemble-check:
	cargo run --quiet --locked -p r2r-cli --bin r2r-repo -- assemble-check

loc-check:
	cargo run --quiet --locked -p r2r-cli --bin r2r-repo -- check-loc

scrub-check:
	cargo run --quiet --locked -p r2r-cli --bin r2r-repo -- check-scrub

image:
	docker build -t ghcr.io/rajangdavis/r2r:latest .

image-fips:
	docker build -f Dockerfile.fips -t ghcr.io/rajangdavis/r2r:fips .

rust-check:
	cargo check --workspace --locked

rust-test:
	cargo test --workspace --locked

rust-test-pkg:
	cargo test -p $(PKG) --locked $(if $(TEST),--test $(TEST))

rust-test-%:
	cargo test -p $* --locked $(if $(TEST),--test $(TEST))

rust-test-fast:
	R2R_SKIP_LIVE_ANNEAL=1 cargo test --workspace --locked

rust-test-fast-%:
	R2R_SKIP_LIVE_ANNEAL=1 cargo test -p $* --locked $(if $(TEST),--test $(TEST))

rust-test-anneal-live:
	cargo test -p r2r-laws --test anneal_v2_tests --locked
	cargo test -p r2r-core --test laws_domain_tests --locked
	cargo test -p r2r-dsp --test dsp_laws_anneal_tests --locked
	cargo test -p r2r-zero-dsl --test anneal_zero_tests --locked
	cargo test -p r2r-slm --test anneal_slm_tests --locked
	cargo test -p r2r-cli --test anneal_cli_tests --locked

rust-build:
	cargo build --workspace --locked
