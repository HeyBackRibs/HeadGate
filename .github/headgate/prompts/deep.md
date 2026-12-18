# HeadGate Deep Review Prompt
Review diff and context first, then Read/Grep/Glob/git only for high-risk tracing following `budget-management.md` (Turn 1: no tools; Turns 2..N-3: targeted checks; Turn N-3: stop and submit via Channel A/B with `common.md` verdict).
## Coverage Lenses
- **Behavior parity:** trace runtime sequence on conditional/deferred/lazy mounts, changed guards, and effect deps; static reachability never clears these.
- **Sibling parity:** diff changed siblings (skeleton, cloned twin, ported file + docs). **Test wiring:** follow `### Test Wiring` & common.md rule 4.
