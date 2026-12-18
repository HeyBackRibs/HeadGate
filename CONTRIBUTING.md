# Contributing to HeadGate

- **Prerequisites:** Rust toolchain (`cargo`, `clippy`, `rustfmt`), Node.js 22+, `bash`, `jq`, and `yq` (zero npm runtime dependencies; `tools/headgatectl` uses `serde_json` only — 11 lockfile packages).
- **Verify Locally:** Run `make headgatectl-build && make test-all` and validate YAML with `for f in .github/workflows/*.yml .github/actions/*/action.yml templates/workflows/*.yml .headgate.yml; do yq . "$f" >/dev/null; done`.
- **Architecture Boundaries:** Enforce base-branch config/classifier isolation (`prepare.rs`), add Go preflight rules in `preflight.rs` with unit + fixture coverage, extend providers in `run-fast-review.js`, and never alter golden fixture semantics without parity updates.
