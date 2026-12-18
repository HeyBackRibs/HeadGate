---
globs: ["**/*.ts", "**/*.tsx", "**/*.jsx", "**/*.js"]
---
# Frontend Review Checklist
Grep consumers on exported component/hook/prop/route/flag/`testid`/GraphQL changes; check loading/error/empty/unauthorized states, SSR/CSR hydration, cache updates, double-submit. Enforce `FRN-001..004` (design system, Tailwind tokens, Server Components default, no `console.log`, no mirrored/derived state copies or index keys on reorderable lists), `BIZ-002`, `SEC-002..004`; skip linter noise. On UX-changing passing frontend PRs add: `> Note: This review covers code correctness, security, and patterns. UX behavior should be validated by a human reviewer or QA.`
