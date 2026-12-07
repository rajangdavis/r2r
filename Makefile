RUNNER_SIBLINGS = ../r2rkernel_org

CARGO_TARGET_DIR ?= $(CURDIR)/target
export CARGO_TARGET_DIR
RUSTFLAGS ?= -Dwarnings
export RUSTFLAGS

.PHONY: test test-fast check check-fast assemble-check loc-check image image-fips rust-check rust-test rust-test-pkg rust-build

test-fast:
	ruby -Itest -e 'Dir.glob("test/test_*.rb").sort.each { |f| require "./#{f}" }'

check-fast: test-fast

check: test-fast

test: check

assemble-check:
	ruby bin/assemble_monorepo --check

loc-check:
	ruby bin/check_loc

image:
	docker build -t ghcr.io/rajangdavis/r2r:latest .

image-fips:
	docker build -f Dockerfile.fips -t ghcr.io/rajangdavis/r2r:fips .

rust-check:
	cargo check --workspace --locked

rust-test:
	cargo test --workspace --locked

rust-test-pkg:
	cargo test -p $(PKG) --locked

rust-test-%:
	cargo test -p $* --locked

rust-build:
	cargo build --workspace --locked
