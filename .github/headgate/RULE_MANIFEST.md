# HeadGate Rule Manifest
| Domain | Rules | Sources |
| --- | --- | --- |
| Submission, verdicts, reconciliation | `headgatectl submit-review` / `gh api --input -` + base64 ledger; severity + tier matrix; feedback nudge | `review-protocol.md`, `severity.md`, `voice-and-tone.md`, `prompts/common.md` |
| Budget, lenses, Layer 1/2/3 | Turn N-3 stop; Behavior/Sibling parity; Test wiring; `SEC-001..007`, `COR-001..005`, `DAT-001..003`, `BIZ-001..003`, `FIN-001..004`, `ARC-001..003`, `TST-001..003`, `PAT-001..004`, `FRN-001..004`, `STY-001..004` | `constitution.md`, `budget-management.md`, `prompts/{standard,deep}.md`, `*-review.md` |
