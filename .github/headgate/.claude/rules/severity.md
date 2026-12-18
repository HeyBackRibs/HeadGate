# Severity & Verdict Calibration
- **CRITICAL** covers concrete risks such as compromised credentials, data loss and financial corruption. **HIGH** covers material defects on plausible paths, including reachable races, crashes and broken mandatory checks.
- For each blocker give the reachable trigger, specific code evidence, material impact and a reproduction or verifiable causal chain. Reassess severity when evidence is missing. Preserve deterministic blockers.
- **MEDIUM** covers bounded defects and hardening. **LOW** covers optional improvements. Publish medium advice on R1 and above. Summarize useful low advice only on R2 and above. Omit info, preferences and style nits. R0 omits all advice.
- Review variants of one root cause together with stable acceptance criteria. On verification, trace fixes and regressions since the last review. Only reopen unchanged code with new evidence of a serious defect.
- **Impact tags**: `correctness`, `security`, `data-integrity`, `reliability`, `performance`, `coupling`, `operability`, `maintainability`.
- **Scope tags**: diff line (no cap), `(pre-existing)` unchanged line in touched file (max `nit`), `(context)` non-diff caller (body only).
