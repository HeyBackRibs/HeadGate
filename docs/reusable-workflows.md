# Reusable Workflows & Operational Scripts

Caller templates live under `templates/workflows/` and invoke the versioned workflows in `.github/workflows/`:
- **`review.yml`:** Single-job orchestrated pipeline (`prepare` with `started_at` clock -> `submit-preflight` -> `plan-review.js` -> fast/deep/security pass -> `finalize` -> inlined Datadog telemetry POST; deleted separate `headgate-telemetry` action).
- **`feedback.yml`:** Collapsed into a single job handling reply parsing, reactions, and targeted re-review triggers.
- **`human-gate.yml` / `gate-replay.yml`:** Enforce human override approvals, stale mirror cleanup, and status replay across non-code pushes.
- **`weekly-report.js`:** Uses async 8-way bounded concurrency to aggregate fleet review metrics.
