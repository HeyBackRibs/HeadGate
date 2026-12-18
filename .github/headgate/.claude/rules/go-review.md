---
globs: ["**/*.go"]
---
# Go Review Checklist
Map impact radius from changed signatures -> targeted caller grep -> tests; skip gofmt/lint noise. Enforce Financial/Domain (`BIZ-001..003`, `FIN-001..004`, `SEC-007`, `SEC-003`), Architecture/Errors (`ARC-001..003`, `DAT-003`, `PAT-001..003`, `COR-001`), Resources/SQL/Tests (`COR-002..004`, `PAT-004`, `SEC-001`, `rows.Err()`, nullable sort, `TST-001..003`).
