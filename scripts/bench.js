#!/usr/bin/env node
'use strict';
const { execFileSync } = require('node:child_process'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const ROOT = path.resolve(__dirname, '..'), BIN = process.env.HEADGATECTL_BIN || path.join(ROOT, 'tools/headgatectl/target/release/headgatectl');
const args = process.argv.slice(2), asJson = args.includes('--json'), rIdx = args.indexOf('--runs'), RUNS = Math.max(1, rIdx >= 0 ? Number(args[rIdx + 1]) || 10 : 10);
const med = a => { const s = [...a].sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; }, rnd = n => Math.round(n * 100) / 100;
function bench(label, cmdArgs, inner = false) {
  execFileSync(BIN, cmdArgs, { cwd: ROOT, stdio: 'pipe' }); const wall = [], inn = [];
  for (let i = 0; i < RUNS; i++) {
    const t0 = process.hrtime.bigint(), out = execFileSync(BIN, cmdArgs, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); wall.push(Number(process.hrtime.bigint() - t0) / 1e6);
    if (inner) try { const d = JSON.parse(out), v = d.elapsedMs ?? d.elapsed_ms ?? d.durationMs ?? d.duration_ms; if (typeof v === 'number') inn.push(v); } catch {}
  }
  const row = { label, medianMs: rnd(med(wall)), minMs: rnd(Math.min(...wall)), maxMs: rnd(Math.max(...wall)) }; return inner && inn.length ? { ...row, internalMedianMs: rnd(med(inn)) } : row;
}
function makeCorpus(dir, heavy) {
  fs.mkdirSync(dir, { recursive: true });
  const body = (heavy ? 'package handler\nimport (\n\t"context"\n\t"fmt"\n)\n' + Array.from({ length: 29 }, (_, i) => `func Helper${i}(ctx context.Context, x int) (int, error) {\n\tif ctx.Err() != nil {\n\t\treturn 0, fmt.Errorf("err: %w", ctx.Err())\n\t}\n\treturn x + ${i}, nil\n}`).join('\n') : 'package service\nimport (\n\t"context"\n\t"errors"\n)\nvar ErrNotFound = errors.New("not found")\ntype Record struct { ID, Tenant string }\n\n' + Array.from({ length: 170 }, (_, i) => `// FieldDoc${i}: neutral metadata line preserving ~180 LOC per Go file`).join('\n')) + '\n';
  const list = path.join(dir, 'paths.txt'); fs.writeFileSync(list, Array.from({ length: 500 }, (_, i) => { const p = path.join(dir, `file_${String(i).padStart(3, '0')}.go`); fs.writeFileSync(p, body); return p; }).join('\n') + '\n'); return list;
}
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hg-bench-'));
try {
  const results = [
    bench('headgatectl review --sample --dry-run', ['review', '--sample', '--dry-run']), bench('headgatectl check-runtime-deps --root .', ['check-runtime-deps', '--root', '.']),
    bench('headgatectl parity --fixtures ...', ['parity', '--fixtures', '.github/headgate/tests/golden/fixtures']), bench('headgatectl preflight --path .../main.rs', ['preflight', '--path', 'tools/headgatectl/src/main.rs'], true),
    bench('500-file Go preflight (clean ~90k LOC)', ['preflight', '--paths-file', makeCorpus(path.join(tmp, 'clean'), false)], true), bench('500-file Go preflight (func-heavy ~92.5k LOC)', ['preflight', '--paths-file', makeCorpus(path.join(tmp, 'heavy'), true)], true),
  ];
  if (asJson) console.log(JSON.stringify(results, null, 2));
  else console.log('| Benchmark | Median | Min | Max | Inner |\n| :--- | :---: | :---: | :---: | :---: |\n' + results.map(r => `| ${r.label} | ${r.medianMs.toFixed(2)} ms | ${r.minMs.toFixed(2)} ms | ${r.maxMs.toFixed(2)} ms | ${r.internalMedianMs !== undefined ? r.internalMedianMs.toFixed(2) + ' ms' : '—'} |`).join('\n'));
} finally { fs.rmSync(tmp, { recursive: true, force: true }); }
