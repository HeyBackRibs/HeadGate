#!/usr/bin/env node
'use strict';
const test = require('node:test'), assert = require('node:assert/strict'), path = require('node:path'), { execFileSync } = require('node:child_process');
const { runLocalReview } = require('./headgate-local-review'), REPO_ROOT = path.resolve(__dirname, '..');
test('CLI --sample --dry-run runs Rust preflight and xAI budget-plan offline', () => {
  const r = JSON.parse(execFileSync('node', ['scripts/headgate-local-review.js', '--sample', '--dry-run', '--json'], { cwd: REPO_ROOT, encoding: 'utf8' }));
  assert.ok(r.mode === 'dry-run' && r.provider === 'xai' && r.model === 'grok-4.3' && r.riskTier === 'R3' && r.budgetPlan.provider === 'xai');
  const ids = new Set((r.preflight.findings || []).map(f => f.rule_id));
  for (const id of ['GO-HTTP-001', 'GOSEC-HTTP-001', 'SEC-SQL-001']) assert.ok(ids.has(id), `expected ${id}`);
});
test('runLocalReview live mode with xAI calls Responses API (store=false) and validates ledger', async () => {
  let calledUrl = '', sentBody = null;
  const r = await runLocalReview({ sample: true, provider: 'xai', apiKey: 'xai-test-key', env: { XAI_API_KEY: 'xai-test-key' },
    fetchImpl: async (url, init) => { calledUrl = url; sentBody = JSON.parse(init.body); return { ok: true, status: 200, headers: { get: () => null },
      text: async () => JSON.stringify({ id: 'resp_local_demo', status: 'completed', output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text',
        text: '## Verdict: REQUEST_CHANGES\n\n## Finding GROK-001\n- Path: web/CheckoutBadge.tsx\n- Line: 4\n- Severity: high\n- Category: security\n- Evidence: Renders raw labelHtml via dangerouslySetInnerHTML.\n- Consequence: Stored or reflected XSS.\n- Fix: Sanitize with DOMPurify before rendering.' }] }] }) }; } });
  assert.ok(calledUrl === 'https://api.x.ai/v1/responses' && sentBody.store === false && sentBody.model === 'grok-4.3');
  assert.ok(r.mode === 'live' && r.review.event === 'REQUEST_CHANGES' && r.review.ledger.findings[0].id === 'GROK-001' && r.review.ledger.findings[0].location.path === 'web/CheckoutBadge.tsx');
});
