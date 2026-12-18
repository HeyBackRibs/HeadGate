# Architecture & Design Decisions

HeadGate v2 consolidates its deterministic control plane into **9 Rust files** (`main`, `lib`, `util`, `policy`, `preflight`, `ledger`, `gate`, `prepare`, `review_ops`) with a single direct crate (`serde_json`, 11 lockfile packages) and zero-dependency Node.js 22+ LLM runners.
- **Base-branch isolation:** `prepare.rs` loads `.headgate.yml` and risk classifiers strictly from the PR base ref and emits all 6 context artifacts consumed by `headgate-review-setup`.
- **Single-step finalize & telemetry:** `headgatectl finalize` validates the base64 findings ledger, reconciles GraphQL threads, runs the non-downgrade gate, and cleans stale mirrors in one invocation; Datadog telemetry is inlined in `review.yml` (no separate telemetry action).
- **Parity & supply-chain closure:** `policy.rs` merges golden parity verification and the `RUNTIME_FILES` dependency guard; `gate.rs` merges reconciliation so human `CHANGES_REQUESTED` always wins and stale bot mirrors cannot downgrade approvals.
