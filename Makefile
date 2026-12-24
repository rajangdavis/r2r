RUNNER_SIBLINGS = ../r2rkernel_org

CARGO_TARGET_DIR ?= $(CURDIR)/target
export CARGO_TARGET_DIR
RUSTFLAGS ?= -Dwarnings
export RUSTFLAGS

R2R_FEATURES ?= full

.PHONY: test test-fast check check-fast assemble-check loc-check scrub-check ct-verify alive2-zero image image-fips rust-check rust-check-web rust-gates-fast rust-test rust-test-laws rust-test-pkg rust-test-axum-unit rust-test-clap-cli-selfhost rust-test-fast rust-build rust-build-web rust-build-cli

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

rust-check-web:
	cargo check -p r2r-cli --no-default-features --features web --locked

rust-gates-fast: loc-check scrub-check assemble-check rust-check-web rust-check

rust-test-laws:
	cargo test -p r2r-laws --locked

rust-test:
	cargo test --workspace --locked

rust-test-pkg:
	cargo test -p $(PKG) --locked $(if $(TEST),--test $(TEST))

rust-test-%:
	cargo test -p $* --locked $(if $(TEST),--test $(TEST))

rust-test-lib-%:
	cargo test -p $* --lib --locked $(if $(TEST),$(TEST))

rust-test-axum-unit:
	cargo test --lib -p r2r-axum --locked $(if $(TEST),$(TEST))

rust-test-clap-cli-selfhost:
	cargo test -p r2r-clap -p r2r-cli --locked --test integration --test repo_hygiene_tests

rust-test-record-password:
	cargo test -p r2r-record --locked --test integration -- password_guardrail_record_tests

rust-test-sql-password:
	cargo test -p r2r-sql --locked --test integration -- password_guardrail_sql_tests

rust-test-axum-password:
	cargo test -p r2r-axum --locked --test integration -- password_guardrail_tests

rust-test-axum-secret:
	cargo test -p r2r-axum --locked --test integration -- ct4_secret_types_tests ct4c_secret_sinks_tests digests_axum_tests password_guardrail_tests

rust-test-fast:
	R2R_SKIP_LIVE_ANNEAL=1 cargo test --workspace --locked

rust-test-fast-%:
	R2R_SKIP_LIVE_ANNEAL=1 cargo test -p $* --locked $(if $(TEST),--test $(TEST))

rust-build:
	cargo build --workspace --locked

rust-build-web:
	cargo build --profile fast-release -p r2r-cli --no-default-features --features web --bin r2r --locked

rust-build-cli:
	cargo build --profile fast-release -p r2r-cli --no-default-features --features $(R2R_FEATURES) --bin r2r --locked

ct-verify:
	R2R_REQUIRE_OBJDUMP=1 cargo test -p r2r-laws --locked --test ct_verify_tests
	R2R_REQUIRE_OBJDUMP=1 cargo test -p r2r-zero-dsl --locked --test integration ct3_binary_verify_tests
	R2R_REQUIRE_OBJDUMP=1 cargo test -p r2r-axum --locked --test integration ct3_binary_verify_tests
	R2R_REQUIRE_OBJDUMP=1 cargo test -p r2r-laws --test ct_verify_binary_alive2_tests --locked

alive2-zero:
	@command -v alive-tv >/dev/null 2>&1 || { echo "missing alive-tv" >&2; exit 1; }
	@command -v opt >/dev/null 2>&1 || { echo "missing opt" >&2; exit 1; }
	@command -v llvm-dis >/dev/null 2>&1 || { echo "missing llvm-dis" >&2; exit 1; }
	@mkdir -p target/alive2
	rustc --crate-type=lib --edition=2021 -C opt-level=0 --emit=llvm-bc crates/r2r-zero/src/lib.rs -o target/alive2/r2r_zero_o0.bc
	llvm-dis target/alive2/r2r_zero_o0.bc -o target/alive2/r2r_zero_o0.ll
	opt -passes='default<O3>' -S target/alive2/r2r_zero_o0.ll -o target/alive2/r2r_zero_o3.ll
	alive-tv --smt-to=20000 --disable-undef-input target/alive2/r2r_zero_o0.ll target/alive2/r2r_zero_o3.ll > target/alive2/r2r_zero_alive2.log 2>&1 || { cat target/alive2/r2r_zero_alive2.log >&2; exit 1; }
	@cat target/alive2/r2r_zero_alive2.log
	@grep -Eq '^[[:space:]]*[1-9][0-9]*[[:space:]]+correct transformation' target/alive2/r2r_zero_alive2.log || { echo "alive2-zero failed: 0 correct transformations" >&2; exit 1; }
	@if grep -Eq 'Transformation seems to be incorrect!|^ERROR:|^[[:space:]]*[1-9][0-9]*[[:space:]]+(incorrect|failed-to-prove|Alive2 error)' target/alive2/r2r_zero_alive2.log; then echo "alive2-zero failed: non-zero incorrect/failed-to-prove/error" >&2; exit 1; fi
