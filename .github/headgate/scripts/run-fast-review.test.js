#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  resolveProvider, resolveApiKey, callProvider, callXai, callOpenAICompatible, parseFastReviewMarkdown, buildPrompt, run,
} = require('./run-fast-review');

const ROOT = path.resolve(__dirname, '../../..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const expected = { repository: 'example-org/payments-service', prNumber: 77, headSha: 'deadbeef1234' };
const cleanMd = '## Verdict: APPROVE\n\n## Findings\n\nNo findings.';
const findingMd = '## Verdict: REQUEST_CHANGES\n\n## Finding GROK-001\n- Path: internal/client.go\n- Line: 18\n- Severity: high\n- Category: reliability\n- Evidence: Uses &http.Client{} without a timeout.\n- Consequence: Slow upstream sockets exhaust worker goroutines.\n- Fix: Configure Timeout: 10 * time.Second on http.Client.';
const noSleep = async () => {};
const extractLedger = (body) => {
  const m = body.match(/<!-- headgate-findings-ledger:base64:([A-Za-z0-9+/=]+) -->/);
  return m ? JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')) : null;
};

test('resolveProvider and resolveApiKey enforce provider order and fail closed', () => {
  assert.equal(resolveProvider({ provider: 'xAI' }, {}), 'xai');
  assert.equal(resolveProvider({}, { HEADGATE_PROVIDER: 'openai-compatible' }), 'openai-compatible');
  assert.equal(resolveProvider({ model: 'grok-4.7' }, {}), 'xai');
  assert.equal(resolveProvider({}, { HEADGATE_MODEL: 'claude-sonnet-4-6' }), 'anthropic');
  assert.equal(resolveProvider({}, { XAI_API_KEY: 'x' }), 'xai');
  assert.equal(resolveProvider({}, { OPENAI_API_KEY: 'o' }), 'openai-compatible');
  assert.throws(() => resolveProvider({ provider: 'bogus' }, {}), /Unsupported provider/);
  assert.equal(resolveApiKey('xai', {}, { HEADGATE_XAI_API_KEY: 'k' }), 'k');
  assert.throws(() => resolveApiKey('xai', {}, {}), /XAI_API_KEY/);
  assert.throws(() => resolveApiKey('openai-compatible', {}, {}), /OPENAI_API_KEY/);
});

test('callXai defaults to store=false, fails closed on truncation, and degrades after 429 retries', async () => {
  let sent = null;
  const text = await callXai({
    apiKey: 'k', model: 'grok-4.7', prompt: 'Diff', env: {},
    fetchImpl: async (url, init) => {
      sent = { url, hdr: init.headers.Authorization, body: JSON.parse(init.body) };
      return { ok: true, status: 200, headers: { get: () => null }, text: async () => JSON.stringify({ status: 'completed', output: [{ content: [{ type: 'output_text', text: cleanMd }] }] }) };
    },
  });
  assert.equal(sent.url, 'https://api.x.ai/v1/responses');
  assert.equal(sent.body.store, false);
  assert.match(text, /## Verdict: APPROVE/);

  await assert.rejects(
    () => callXai({ apiKey: 'k', model: 'grok-4.3', prompt: 'p', sleep: noSleep, env: {}, fetchImpl: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } }) }) }),
    (err) => err.availability !== true && /truncated/i.test(err.message),
  );

  let calls = 0; let submitted = null;
  const deg = await run({
    provider: 'xai', expected, context: 'diff', env: { XAI_API_KEY: 'k', RISK_TIER: 'R2' }, sleep: noSleep,
    fetchImpl: async () => { calls += 1; return { ok: false, status: 429, headers: { get: () => null }, text: async () => 'limit' }; },
    submitReview: (_r, _p, payload) => { submitted = payload; },
  });
  assert.equal(calls, 4);
  assert.equal(deg.event, 'REQUEST_CHANGES');
  assert.deepEqual(extractLedger(submitted.body).findings, []);
});

test('callOpenAICompatible, range lines, and run() validate ledgers', async () => {
  let urlSeen = '';
  await callOpenAICompatible({
    apiKey: 'k', model: 'qwen', prompt: 'R', baseUrl: 'https://llm.internal.example/v1/',
    fetchImpl: async (u) => { urlSeen = u; return { ok: true, status: 200, text: async () => JSON.stringify({ choices: [{ finish_reason: 'stop', message: { content: cleanMd } }] }) }; },
  });
  assert.equal(urlSeen, 'https://llm.internal.example/v1/chat/completions');
  await assert.rejects(
    () => callProvider({ provider: 'openai-compatible', apiKey: 'k', model: 'm', prompt: 'p', sleep: noSleep, fetchImpl: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ choices: [{ finish_reason: 'length' }] }) }) }),
    (err) => err.availability !== true && /finish_reason=length/.test(err.message),
  );

  const rangeMd = findingMd.replace('- Line: 18', '- Line: 42-48');
  const parsedRange = parseFastReviewMarkdown(rangeMd, expected, 'R2');
  assert.deepEqual(parsedRange.ledger.findings[0].location, { path: 'internal/client.go', start_line: 42, end_line: 48 });
  assert.throws(() => parseFastReviewMarkdown(findingMd.replace('- Line: 18', '- Line: 48-42'), expected, 'R2'), /invalid line/);
  assert.match(buildPrompt({ expected, context: 'L1 +x', riskTier: 'R1' }), /prefixed with L<num>/);

  let sub = null;
  const payload = await run({
    expected, context: 'diff', env: { HEADGATE_PROVIDER: 'xai', HEADGATE_MODEL: 'grok-4.3', XAI_API_KEY: 'k', RISK_TIER: 'R2' },
    fetchImpl: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ status: 'completed', output_text: findingMd }) }),
    submitReview: (_r, _p, p) => { sub = p; },
  });
  assert.equal(payload.event, 'REQUEST_CHANGES');
  assert.equal(parseFastReviewMarkdown(findingMd, expected, 'R2').ledger.findings[0].id, 'GROK-001');
  assert.equal(extractLedger(sub.body).findings.length, 1);
});

test('coverage lenses and org conventions prompt surfaces remain wired', () => {
  const common = read('.github/headgate/prompts/common.md');
  assert.match(common, /static reachability is not\s+sufficient/);
  assert.match(common, /Never assert test adequacy/);
  assert.match(read('.github/headgate/prompts/standard.md'), /Coverage Lenses/);
  const deep = read('.github/headgate/prompts/deep.md');
  for (const term of [/Behavior parity/, /Sibling parity/, /Test wiring/]) assert.match(deep, term);
  assert.match(read('.github/headgate/.claude/rules/impact-chain.md'), /lifecycle restructures/);
  const fast = read('.github/headgate/scripts/run-fast-review.js');
  assert.match(fast, /Behavior-Parity or Sibling-Parity lens sections/);
  assert.match(fast, /Never assert test adequacy/);
  const proto = read('.github/headgate/.claude/rules/review-protocol.md');
  assert.match(proto, /## Org Conventions \(every round, every route\)/);
  assert.match(proto, /additional_rules/);
});
