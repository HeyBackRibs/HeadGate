# HeadGate Deep Review Prompt
Review the diff and context first, then use Read/Grep/Glob/git only for high-risk caller/deletion/security/test tracing. Follow `budget-management.md`. Turn 1 uses no tools. Use Turns 2..N-3 for targeted checks. At Turn N-3 stop investigating and submit through Channel A or B with the verdict from `common.md`.

## Coverage Lenses
- **Behavior parity:** trace runtime sequence on conditional/deferred/lazy mounts, changed guards, and effect deps (unmount in-flight state, pre-deferral interaction, stale effect state); static reachability never clears these.
- **Sibling parity:** diff changed siblings (skeleton/loading variant, cloned twin, ported file + docs).
- **Test wiring:** follow `### Test Wiring` and common.md rule 6. Missing coverage alone is advisory.
