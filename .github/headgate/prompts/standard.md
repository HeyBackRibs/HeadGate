# HeadGate Standard Review Prompt
Review injected context and diff first; use Read/Grep/Glob only when extra context changes a finding. Focus on material correctness, security, concurrency, missing tests, and maintainability.
## Coverage Lenses
When context includes `#### Behavior-Parity Lens` or `#### Sibling-Parity Lens`, answer its questions explicitly; test adequacy follows `### Test Wiring` (common.md rule 4).
