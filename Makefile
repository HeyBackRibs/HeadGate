.PHONY: headgatectl-fmt headgatectl-lint headgatectl-test headgatectl-build headgatectl-build-dev headgatectl-parity headgatectl-check test test-js test-guard test-all bench demo-preflight demo-review
MANIFEST := tools/headgatectl/Cargo.toml
BIN := tools/headgatectl/target/release/headgatectl
DEV_BIN := tools/headgatectl/target/debug/headgatectl
HEADGATECTL_BIN ?= $(DEV_BIN)
headgatectl-fmt:
	cargo fmt --manifest-path $(MANIFEST) -- --check
headgatectl-lint:
	cargo clippy --manifest-path $(MANIFEST) --all-targets -- -D warnings
headgatectl-test:
	cargo test --manifest-path $(MANIFEST)
headgatectl-build:
	cargo build --release --manifest-path $(MANIFEST)
headgatectl-build-dev:
	cargo build --manifest-path $(MANIFEST)
headgatectl-parity test-guard demo-preflight demo-review: headgatectl-build-dev
bench: headgatectl-build
headgatectl-parity:; @$(HEADGATECTL_BIN) parity --fixtures .github/headgate/tests/golden/fixtures
headgatectl-check: headgatectl-fmt headgatectl-lint headgatectl-test headgatectl-build-dev headgatectl-parity
test-js:; @node --test .github/headgate/scripts/*.test.js scripts/*.test.js
test-guard:; @$(HEADGATECTL_BIN) check-runtime-deps --root .
test: headgatectl-test test-js test-guard
test-all: headgatectl-check test-js test-guard
bench:; @node scripts/bench.js
demo-preflight:; @$(HEADGATECTL_BIN) preflight --path tools/headgatectl/src/main.rs
demo-review:; @$(HEADGATECTL_BIN) review --sample --dry-run
