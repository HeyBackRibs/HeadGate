---
globs: ["**/auth/**", "**/payment/**", "**/billing/**", "**/payout/**", "**/middleware/auth*", "**/transfer/**", "**/transaction/**"]
---
# Security Review Checklist
Evaluate exploitable issues only: `SEC-001` injection, `SEC-002` hardcoded secrets (`Non-committable guidance:`, `withheld`), `SEC-003` auth bypass, `SEC-004` XSS/HTML, `SEC-005` plaintext passwords, `SEC-006` disabled TLS verify, `SEC-007` missing `tenant_id`/`org_id` scoping before guards, plus idempotency, double-spend locks, amount/currency/overflow checks, server timestamps, audit logs. Prefix inline findings with `issue (blocking): [CVE/OWASP]: ...` + `Attack scenario:` + `Fix:`.
