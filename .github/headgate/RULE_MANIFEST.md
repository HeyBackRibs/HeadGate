# HeadGate Rule Manifest
| Area / IDs | Contract | Canonical Source |
|---|---|---|
| Role & sequence | Direct peer reviewer; context -> impact-chain -> 1 guarded review | `.github/headgate/CLAUDE.md`, `impact-chain.md` |
| Governance policy | `.github/**`, `.headgate.yml`, `CODEOWNERS`, `go.mod` default to R3 under the shared classifier | `.github/headgate/CLAUDE.md`, `classify.rs` |
| Submission & ledger | `headgatectl submit-review` or `gh api --input -` + base64 ledger | `review-protocol.md`, `prompts/common.md` |
| Verdict & calibration | Severity + tier matrix; feedback nudge; reconciliation | `review-protocol.md`, `severity.md`, `voice-and-tone.md` |
| Budget & lenses | Turn N-3 stop rule; Behavior/Sibling parity; Test wiring | `budget-management.md`, `prompts/{standard,deep}.md` |
| `SEC-001..007`, `COR-001..005`, `DAT-001..003`, `BIZ-001..003`, `FIN-001..004`, `ARC-001..003` | Immutable Layer 1 security, correctness, data, financial, DDD rules | `constitution.md`, `go-review.md`, `security-review.md` |
| `TST-001..003`, `PAT-001..004`, `FRN-001..004`, `STY-001..004` | Layer 2/3 testing, Go, frontend, and style rules | `constitution.md`, `go-review.md`, `frontend-review.md` |
