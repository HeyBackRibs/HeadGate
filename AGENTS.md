# HeadGate

- `tools/headgatectl/` is the Rust policy and gate CLI. Keep base-branch policy isolated and fail closed on invalid gate or ledger state.
- `.github/headgate/scripts/` runs Node reviews. `.github/workflows/` and `.github/actions/` wire CI. Preserve golden fixtures and runtime dependency checks.
- Use `./scripts/verify.sh` once per iteration (HEAD + untracked). Add `--dry-run` to preview or `--base origin/main` for committed changes. JS-only edits run `make test-js`.
- Before a PR run `./scripts/verify.sh --full` (uses debug build; add `--release` to build/verify release). Run individual Cargo or Node commands only to diagnose the first failing log.
- Claude runs `rustfmt` only on the edited Rust file and checks relevant changes once on Stop.
