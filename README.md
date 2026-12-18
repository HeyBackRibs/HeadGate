<div align="center">

<p><img src="assets/social-preview.png" alt="HeadGate — AI code review and risk-based merge checks" width="100%" /></p>

<p><strong>Fail-closed AI PR risk gate and multi-provider code review control plane in Rust &amp; zero-dep Node.js.</strong></p>

[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](LICENSE) [![headgatectl Rust 2021](https://img.shields.io/badge/headgatectl-Rust_2021-orange.svg)](tools/headgatectl) [![Node 22+ Zero Deps](https://img.shields.io/badge/Node-22%2B_Zero_Deps-10B981.svg)](.github/headgate/scripts/run-fast-review.js) [![LLM Providers](https://img.shields.io/badge/LLM-Anthropic_Claude_%7C_xAI_Grok_%7C_OpenAI-6366F1.svg)](docs/grok-and-providers.md) [![Release v1.0.0](https://img.shields.io/badge/Release-v1.0.0-38BDF8.svg)](https://github.com/HeyBackRibs/headgate/releases/tag/v1.0.0)

<p><a href="#architecture">Architecture</a> · <a href="#performance--codebase-footprint">Performance</a> · <a href="#quickstart">Quickstart</a> · <a href="#risk-policy-matrix">Risk Tiers</a> · <a href="#fail-closed-security-model">Security Model</a> · <a href="#templates--documentation">Docs</a></p>

</div>

---

HeadGate enforces deterministic Rust policy evaluation, parallel 21-rule Go preflight analysis, and cross-round finding reconciliation across GitHub Actions — routing LLM reviews cleanly across **Anthropic Claude**, **xAI Grok** (`/v1/responses`, `store: false`), and **OpenAI-compatible** endpoints.

## Architecture

![HeadGate Architecture](assets/headgate-architecture.svg)

## Performance & Codebase Footprint

Benchmarked on 2-core 2.30 GHz Linux (10-run median) against the pre-consolidation v0 JS/Shell baseline (`32,954` LOC across `161` files excl. `Cargo.lock`):

| Benchmark / Metric | Pre-Rust Baseline (v0 JS/Shell) | Release `headgatectl` | Speedup / Delta |
| :--- | :---: | :---: | :---: |
| Local dry-run review (`headgatectl review --sample --dry-run`) | `844.70 ms` | **`3.34 ms`** (`make demo-review`: `9.75 ms`) | **252.9x faster** |
| Runtime dependency audit (`headgatectl check-runtime-deps --root .`) | `1,018.20 ms` | **`3.61 ms`** (`make test-guard`: `9.49 ms`) | **282.0x faster** |
| Behavioral fixture parity (`headgatectl parity --fixtures ...`) | `194.90 ms` | **`3.84 ms`** (`run-fixtures.sh`: `14.00 ms`) | **50.8x faster** |
| Single-file preflight (`headgatectl preflight --path .../main.rs`) | `77.30 ms` | **`3.17 ms`** (`make demo-preflight`: `9.87 ms`) | **24.4x faster** |
| 500-file Go preflight (~90.5k LOC clean / ~92.5k LOC func-heavy) | — | **`16.00 ms`** (`11.50 ms` inner) / **`20.63 ms`** (`16.00 ms` inner) | Single-pass bitflags |
| Tracked codebase size (text, excl. `Cargo.lock`) | `32,954` lines / `161` files | **`10,600` lines** (`111` text files) | **67.8% smaller** |

## Quickstart

```bash
make headgatectl-build && make test-all                                       # Build release CLI & run 34 Rust + 8 Node tests
make bench                                                                    # Run 10-iteration reproducible benchmark suite
node scripts/headgate-local-review.js --sample --dry-run --json               # Zero-key dry-run demo (<10 ms review engine)
ANTHROPIC_API_KEY=... node scripts/headgate-local-review.js --provider anthropic  # Live review via Anthropic Claude
XAI_API_KEY=... node scripts/headgate-local-review.js --provider xai              # Live review via xAI Grok (store: false)
```

## Risk Policy Matrix

Deterministic `R0–R3` risk classification ensures automation accelerates safe changes while high-impact edits always gate on human judgment:

| Tier | Scope & Triggers | Gate Decision | Automation |
| :---: | :--- | :--- | :--- |
| **`R0`** | Docs, comments, non-runtime tests, low blast radius | `auto-approve` + `auto-merge` (`squash`) | Merged after checks pass |
| **`R1`** | Bounded application changes without sensitive paths | `auto-approve` | Approved pending CI checks |
| **`R2`** | Multi-file business logic, API/DB or frontend state | `auto-approve` with full strict review | Approved only with zero P0/P1 findings |
| **`R3`** | Governance paths (`.github/**`, `.headgate.yml`, `CODEOWNERS`, `go.mod`) & high-risk diffs | `human-review` required | Automation cannot override human blocks |

## Fail-Closed Security Model

| Control | Implementation | Guarantee |
| :--- | :--- | :--- |
| Base-branch policy isolation | [`prepare.rs`](tools/headgatectl/src/prepare.rs) | Loads `.headgate.yml` and classifiers strictly from PR base ref |
| Non-downgrade gate engine | [`evaluate_gate.rs`](tools/headgatectl/src/evaluate_gate.rs), [`workflow.rs`](tools/headgatectl/src/workflow.rs) | Rejects missing/malformed inputs; human `CHANGES_REQUESTED` always wins |
| `gh` CLI wrapper & token scope | [`review_ops.rs`](tools/headgatectl/src/review_ops.rs) | Blocks unsafe flags/overrides; forbids `secrets.ACCESS_TOKEN` |
| Base64 ledger & cross-round memory | [`ledger.rs`](tools/headgatectl/src/ledger.rs), [`finding_registry.rs`](tools/headgatectl/src/finding_registry.rs) | Tamper-resistant finding state + GraphQL thread reconciliation |
| Zero-retention degraded runner | [`.github/headgate/scripts/run-fast-review.js`](.github/headgate/scripts/run-fast-review.js) | Fails closed (`REQUEST_CHANGES`) on API/parse failure; xAI `store: false` |
| Runtime dependency audit | [`runtime_deps.rs`](tools/headgatectl/src/runtime_deps.rs) | Enforces `RUNTIME_FILES` closure across workflows and actions |

## Multi-Provider Routing

Resolution precedence: CLI `--provider` > `HEADGATE_PROVIDER` > base `.headgate.yml` `provider` > `xai`. See [docs/grok-and-providers.md](docs/grok-and-providers.md).

- **`anthropic`:** `claude-sonnet-4-6` / `claude-opus-4-6` via `ANTHROPIC_API_KEY` (`/v1/messages`).
- **`xai`:** `grok-4.3` / `grok-4.7` via `XAI_API_KEY` (`/v1/responses` with `store: false` zero-retention).
- **`openai-compatible`:** `gpt-5.4` (overridable via `HEADGATE_MODEL`) at `HEADGATE_OPENAI_BASE_URL` / `OPENAI_BASE_URL` (`/v1/chat/completions`).

## `headgatectl` CLI & 21 Go Preflight Rules

- **Commands:** `prepare`, `budget-plan`, `gate apply`, `preflight`, `build-context`, `evaluate-gate`, `cleanup-stale-reviews`, `reconcile`, `check-runtime-deps`, `parity`, `gh-guard`, `submit-review`, `submit-preflight`, `ensure-review`, `ledger`, `recover-review`, `record-security-pass`, `prepare-git-refs`, `test-wiring`, `review`.
- **Prebuilt binaries & parallel Go preflight** ([`headgate-runtime`](.github/actions/headgate-runtime/action.yml), [`preflight_rules.rs`](tools/headgatectl/src/preflight_rules.rs)): fetches SHA256-verified static Linux musl binaries (`x86_64` / `aarch64`, with `cargo build` fallback) and runs 21 Go rules before LLM calls.

<details>
<summary>21 Go Preflight Rules (Security, Reliability, Concurrency, HTTP & Maintainability)</summary>

| Category | Exact Rule IDs |
| :--- | :--- |
| **Security (7)** | `SEC-SECRET-001`, `SEC-SQL-001`, `SEC-REDIRECT-001`, `SEC-XSS-001`, `GOSEC-HTTP-001`, `GOSEC-FILE-001`, `GOSEC-CORS-001` |
| **Reliability & Concurrency (8)** | `GO-CTX-001`, `GO-ERR-001`, `GO-RESOURCE-001`, `GO-RESOURCE-002`, `GO-PANIC-001`, `GO-GOROUTINE-001`, `GO-RACE-001`, `GO-GLOBAL-001` |
| **HTTP, Retries & Maintainability (6)** | `GO-HTTP-001`, `GO-HTTP-002`, `GO-RETRY-001`, `GO-FUNC-001`, `GO-DEPRECATED-001`, `GO-TYPED-001` |

</details>

## Testing & Verification

| Suite | Command | Coverage |
| :--- | :--- | :--- |
| Rust Control Plane | `make headgatectl-check` | Format (`fmt`), `clippy -D warnings`, **34 Rust tests** (`22` unit + `7` CLI + `5` golden over `20` fixtures), release build |
| Node.js Runner & CLI | `make test-js` | **8 zero-dependency Node tests** (`run-fast-review.test.js`, `weekly-report.test.js`, `headgate-local-review.test.js`) |
| Supply-Chain & Replay | `make test-guard && bash .github/headgate/tests/golden/run-fixtures.sh` | `RUNTIME_FILES` audit + golden fixture parity runner |

## Templates & Documentation

Reusable workflow callers live under [`templates/workflows/`](templates/workflows): [`headgate.yml`](templates/workflows/headgate.yml), [`headgate-human-gate.yml`](templates/workflows/headgate-human-gate.yml), [`headgate-feedback.yml`](templates/workflows/headgate-feedback.yml), and [`headgate-gate-replay.yml`](templates/workflows/headgate-gate-replay.yml) (plus optional [`weekly-report.yml`](.github/workflows/weekly-report.yml)).
See [Architecture](docs/architecture-and-design-decisions.md) · [Providers](docs/grok-and-providers.md) · [Runtime](docs/headgatectl-runtime.md) · [Reusable Workflows](docs/reusable-workflows.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md). Licensed under [MIT](LICENSE).
