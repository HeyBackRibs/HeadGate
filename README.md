<div align="center">
<p><img src="assets/social-preview.png" alt="HeadGate — AI code review and risk-based merge checks" width="100%" /></p>
<p><strong>Fail-closed AI PR risk gate and multi-provider code review control plane in Rust &amp; zero-dep Node.js.</strong></p>

[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE) [![headgatectl v2 Rust 2021](https://img.shields.io/badge/headgatectl-v2_Rust_2021-orange.svg)](tools/headgatectl) [![Node 22+ Zero Deps](https://img.shields.io/badge/Node-22%2B_Zero_Deps-10B981.svg)](.github/headgate/scripts/run-fast-review.js) [![LLM Providers](https://img.shields.io/badge/LLM-Anthropic_Claude_%7C_xAI_Grok_%7C_OpenAI-6366F1.svg)](docs/grok-and-providers.md) [![Release](https://img.shields.io/badge/Release-v1.0.0-38BDF8.svg)](https://github.com/HeyBackRibs/headgate/releases/tag/v1.0.0)

<p><a href="#architecture">Architecture</a> · <a href="#performance--codebase-footprint">Performance</a> · <a href="#quickstart">Quickstart</a> · <a href="#risk-policy-matrix">Risk Tiers</a> · <a href="#fail-closed-security-model">Security Model</a> · <a href="#templates--documentation">Docs</a></p>
</div>

HeadGate enforces deterministic Rust policy evaluation, parallel 21-rule Go preflight analysis, inline diff review comments, and cross-round finding reconciliation across GitHub Actions — routing LLM reviews across **Anthropic Claude**, **xAI Grok** (`/v1/responses`, `store: false`), and **OpenAI-compatible** endpoints.

## Architecture

![HeadGate Architecture](assets/headgate-architecture.svg)

## Performance & Codebase Footprint

Benchmarked on 2-core 2.30 GHz Linux (10-run median, `make bench`). Clean release build (`serde_json` only, 11 lockfile packages, `opt-level = 2`, `strip = true`): **`19.47s`** wall (`19.44s` cargo), **`1.3M`** stripped binary.

| Benchmark / Metric | Pre-Rust Baseline (v0 JS/Shell) | v1 (`main`) | v2 Release `headgatectl` | Speedup / Delta |
| :--- | :---: | :---: | :---: | :---: |
| Local dry-run review (`review --sample --dry-run`) | `844.70 ms` | `3.34 ms` | **`4.22 ms`** (`4.00–4.93 ms`) | **200.2x vs v0** |
| Runtime dependency audit (`check-runtime-deps`) | `1,018.20 ms` | `3.61 ms` | **`3.95 ms`** (`3.65–5.06 ms`) | **257.8x vs v0** |
| Behavioral fixture parity (`parity --fixtures`) | `194.90 ms` | `3.84 ms` | **`4.23 ms`** (`4.04–5.13 ms`) | **46.1x vs v0** |
| Single-file preflight (`preflight --path .../main.rs`) | `77.30 ms` | `3.17 ms` | **`4.05 ms`** (`0.00 ms` inner) | **19.1x vs v0** |
| 500-file Go preflight (clean ~90k LOC) | — | `16.00 ms` (`11.50 ms` inner) | **`11.11 ms`** (`6.00 ms` inner) | **30.6% faster vs v1** |
| 500-file Go preflight (func-heavy ~92.5k LOC) | — | `20.63 ms` (`16.00 ms` inner) | **`16.03 ms`** (`11.00 ms` inner) | **22.3% faster vs v1** |
| Tracked codebase (text, excl. `Cargo.lock` & `.png`) | `32,954` lines / `161` files | `11,654` lines | **`5,825` lines** (`97` files) | **50.0% vs v1 · 82.3% vs v0** |

## Quickstart

```bash
make headgatectl-build && make test-all                                       # Build release CLI and run Rust + Node + guard suites
make bench                                                                    # Run 10-iteration reproducible benchmark suite
node scripts/headgate-local-review.js --sample --dry-run --json               # Zero-key dry-run demo (<10 ms review engine)
ANTHROPIC_API_KEY=... node scripts/headgate-local-review.js --provider anthropic  # Live review via Anthropic Claude
XAI_API_KEY=... node scripts/headgate-local-review.js --provider xai              # Live review via xAI Grok (store: false)
```

## Risk Policy Matrix

| Tier | Scope & Triggers | Gate Decision | Automation |
| :---: | :--- | :--- | :--- |
| **`R0`** | Docs, comments, non-runtime tests, low blast radius | `auto-approve` + `auto-merge` (`squash`) | Merged after checks pass |
| **`R1`** | Bounded application changes without sensitive paths | `auto-approve` | Approved pending CI checks |
| **`R2`** | Multi-file business logic, API/DB or frontend state | `auto-approve` with full strict review | Approved only with zero P0/P1 findings |
| **`R3`** | Governance (`.github/**`, `.headgate.yml`, `CODEOWNERS`, `go.mod`) & high-risk diffs | `human-review` required | Automation cannot override human blocks |

## Fail-Closed Security Model

| Control | Implementation | Guarantee |
| :--- | :--- | :--- |
| Base-branch policy & context isolation | [`prepare.rs`](tools/headgatectl/src/prepare.rs) | Loads `.headgate.yml` & classifiers from PR base ref; builds prior registry & 6 context artifacts |
| Non-downgrade gate & thread reconciliation | [`gate.rs`](tools/headgatectl/src/gate.rs) | Rejects missing/malformed inputs; human `CHANGES_REQUESTED` always wins; resolves bot threads |
| `gh` guard, inline review & single-step finalize | [`review_ops.rs`](tools/headgatectl/src/review_ops.rs) | Exit 65 on R3 `APPROVE` / bad ledger; inline diff pinning with HTTP 422 summary fallback |
| Base64 findings ledger & verdict invariants | [`ledger.rs`](tools/headgatectl/src/ledger.rs) | Tamper-resistant base64 ledger, non-visible masking, current-head blocker veto |
| Policy, budget, parity & supply-chain guard | [`policy.rs`](tools/headgatectl/src/policy.rs) | `R0–R3` classifier, `serde_json` budget plan, 10-fixture parity, `RUNTIME_FILES` audit |
| Parallel 21-rule Go preflight scanner | [`preflight.rs`](tools/headgatectl/src/preflight.rs) | Single-pass 256-byte LUT, `Cow` slices, 64KB buffer, blank/`//` skip, zero external crates |

## Review Rounds, Maintainer Decisions & Multi-Provider Routing

Round 1 covers the full PR; rounds 2–3 check prior blockers plus the delta since the last reviewed commit. Only `critical`/`high` findings block (`medium` advice from `R1+`, `low` from `R2+`). After 3 rounds, ordinary reviews stop for maintainer judgment (`review_mode=audit` runs an explicit full audit). Standalone maintainer comments take effect on the next review after role/history/unchanged-file checks: `/headgate accept <ID> "<reason>"`, `/headgate by-design <ID> "<reason>"`, `/headgate false-positive <ID> "<reason>"`, `/headgate follow-up <ID> "<reason>"`.

- **Precedence:** CLI `--provider` > `HEADGATE_PROVIDER` > base `.headgate.yml` `provider` > first configured key (`anthropic`, `xai`, `openai-compatible`). All 3 share one `PROVS` table in [`run-fast-review.js`](.github/headgate/scripts/run-fast-review.js) (`claude-sonnet-4-6`/`claude-opus-4-6` `/v1/messages`, `grok-4.3`/`grok-4.7` `/v1/responses` `store: false`, `gpt-5.4` `/v1/chat/completions`).

## `headgatectl` CLI & 21 Go Preflight Rules

- **15 active subcommands (9 Rust files):** `prepare`, `budget-plan`, `gate apply`, `preflight`, `build-context`, `evaluate-gate`, `reconcile`, `check-runtime-deps`, `parity`, `gh-guard`, `submit-review`, `submit-preflight`, `prepare-git-refs`, `review`, `finalize`.
- **Prebuilt binaries & inlined telemetry:** [`headgate-runtime`](.github/actions/headgate-runtime/action.yml) downloads SHA256-verified static Linux musl tarballs (`x86_64`/`aarch64`, cargo fallback). [`review.yml`](.github/workflows/review.yml) inlines Datadog telemetry; [`feedback.yml`](.github/workflows/feedback.yml) runs as 1 job; [`weekly-report.js`](.github/headgate/scripts/weekly-report.js) uses 8-way async concurrency.

<details><summary>21 Go Preflight Rules (Security · Reliability &amp; Concurrency · HTTP &amp; Maintainability)</summary>

| Category | Exact Rule IDs |
| :--- | :--- |
| **Security (7)** | `SEC-SECRET-001`, `SEC-SQL-001`, `SEC-REDIRECT-001`, `SEC-XSS-001`, `GOSEC-HTTP-001`, `GOSEC-FILE-001`, `GOSEC-CORS-001` |
| **Reliability & Concurrency (8)** | `GO-CTX-001`, `GO-ERR-001`, `GO-RESOURCE-001`, `GO-RESOURCE-002`, `GO-PANIC-001`, `GO-GOROUTINE-001`, `GO-RACE-001`, `GO-GLOBAL-001` |
| **HTTP, Retries & Maintainability (6)** | `GO-HTTP-001`, `GO-HTTP-002`, `GO-RETRY-001`, `GO-FUNC-001`, `GO-DEPRECATED-001`, `GO-TYPED-001` |
</details>

## Testing, Templates & Documentation

`make test-all` runs `fmt`, `clippy -D warnings`, Rust tests (`20/20`: 8 unit + 7 CLI + 5 golden), release build, golden parity (`10` fixtures), zero-dep Node.js tests (`15/15`), and `RUNTIME_FILES` supply-chain guard. Replay/fixtures: `bash .github/headgate/tests/golden/run-fixtures.sh && bash .github/headgate/tests/parity/run-parity.sh`. Templates in [`templates/workflows/`](templates/workflows): [`headgate.yml`](templates/workflows/headgate.yml), [`headgate-human-gate.yml`](templates/workflows/headgate-human-gate.yml), [`headgate-feedback.yml`](templates/workflows/headgate-feedback.yml), [`headgate-gate-replay.yml`](templates/workflows/headgate-gate-replay.yml) (plus [`weekly-report.yml`](.github/workflows/weekly-report.yml)). Docs: [Architecture](docs/architecture-and-design-decisions.md) · [Providers](docs/grok-and-providers.md) · [Runtime](docs/headgatectl-runtime.md) · [Reusable Workflows](docs/reusable-workflows.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT](LICENSE).
