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

test('callXai defaults to store=false, fails closed on truncation, and submits no review after 429 retries', async () => {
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
  await assert.rejects(run({
    provider: 'xai', expected, context: 'diff', env: { XAI_API_KEY: 'k', RISK_TIER: 'R2' }, sleep: noSleep,
    fetchImpl: async () => { calls += 1; return { ok: false, status: 429, headers: { get: () => null }, text: async () => 'limit' }; },
    submitReview: (_r, _p, payload) => { submitted = payload; },
  }), (err) => err.availability === true);
  assert.equal(calls, 4);
  assert.equal(submitted, null);
});

test('advice follows the same tier policy in visible findings, the ledger and the verdict', () => {
  const section = findingMd.slice(findingMd.indexOf('## Finding'));
  const advice = ['medium', 'low', 'info'].map((severity) =>
    section.replace('GROK-001', severity).replace('Severity: high', 'Severity: ' + severity));
  const reconciliation = '## Prior Findings Reconciliation\n\nRetain prior decisions.';
  const md = ['## Verdict: REQUEST_CHANGES', ...advice, reconciliation].join('\n\n');
  for (const [tier, ids, event] of [
    ['R0', [], 'APPROVE'], ['R1', ['medium'], 'APPROVE'], ['R2', ['medium', 'low'], 'APPROVE'],
    ['R3', ['medium', 'low'], 'COMMENT'], ['unclassified', ['medium', 'low'], 'COMMENT'],
  ]) {
    const parsed = parseFastReviewMarkdown(md, expected, tier);
    assert.equal(parsed.event, event);
    assert.deepEqual([...parsed.body.matchAll(/^## Finding (\w+)/gm)].map((m) => m[1]), ids);
    assert.deepEqual(extractLedger(parsed.body).findings.map((f) => f.id), ids);
    assert.ok(parsed.body.includes(reconciliation));
    assert.ok(parsed.body.startsWith(event === 'APPROVE' ? '## Verdict: Ship It' : '## Verdict: Human Review Required'));
  }
});

test('mixed severity preserves the high impact of FAST-003 beside advisory parser edge cases', () => {
  const blocker = findingMd.replace('GROK-001', 'FAST-003').replace('internal/client.go', 'src/parser.js')
    .replace('Uses &http.Client{} without a timeout.', 'One resolution matches two distinct records.')
    .replace('Slow upstream sockets exhaust worker goroutines.', 'The unresolved blocker closes automatically.')
    .replace('Configure Timeout: 10 * time.Second on http.Client.', 'Require one exact reference per claim.');
  const advisory = blocker.slice(blocker.indexOf('## Finding')).replace('FAST-003', 'FAST-002')
    .replace('Severity: high', 'Severity: medium').replace('One resolution matches two distinct records.', 'Paths differ only in leading spaces.');
  for (const tier of ['R0', 'R1', 'R2', 'R3', 'unclassified']) {
    for (const severity of ['critical', 'high']) {
      const md = blocker.replace('REQUEST_CHANGES', 'APPROVE').replace('Severity: high', 'Severity: ' + severity);
      const parsed = parseFastReviewMarkdown(md + '\n\n' + advisory, expected, tier);
      assert.equal(parsed.event, 'REQUEST_CHANGES');
      assert.match(parsed.body, /^## Verdict: Needs Work/);
      assert.equal(parsed.ledger.findings[0].severity, severity);
    }
  }
});

test('advisories are validated before filtering and cannot overwrite a blocking severity', () => {
  for (const md of [
    cleanMd.replace('APPROVE', 'REQUEST_CHANGES'),
    findingMd.replace('Severity: high', 'Severity: info').replace('Line: 18', 'Line: NaN'),
    findingMd.replace('Severity: high', 'Severity: high\n- Severity: low'),
    findingMd.replace('Severity: high', 'Severity: unknown'),
    findingMd.replace('Finding GROK-001', 'Finding GROK-001 malformed'),
    findingMd.replace('Severity: high', 'Severity: medium') + '\n# Finding INVALID\n- Severity: high',
  ]) assert.throws(() => parseFastReviewMarkdown(md, expected, 'R0'));
});

test('filtering advice preserves standalone reconciliation and explicit confidence is independent of severity', () => {
  const block = '```json-reconciliation\n{"entries":[]}\n```';
  const md = findingMd.replace('Severity: high', 'Severity: low') + '\n\n' + block;
  assert.ok(parseFastReviewMarkdown(md, expected, 'R1').body.includes(block));
  const lowConfidence = findingMd.replace('Severity: high', 'Severity: high\n- Confidence: low');
  const parsed = parseFastReviewMarkdown(lowConfidence, expected, 'R2');
  assert.equal(parsed.event, 'REQUEST_CHANGES');
  assert.equal(parsed.ledger.findings[0].confidence, 'low');
});

test('review prompt uses trusted governance policy and requires material evidence when reopening', () => {
  const prompt = buildPrompt({ expected, context: 'Trusted policy: database changes require R2 and manual merge.', riskTier: 'R2' });
  for (const term of [/trusted .*policy/i, /trigger/i, /code evidence/i, /material impact/i, /reproduction/i,
    /causal chain/i, /same root cause/i, /acceptance criteria/i, /new evidence/i]) assert.match(prompt, term);
  assert.match(prompt, /database changes require R2 and manual merge/);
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
