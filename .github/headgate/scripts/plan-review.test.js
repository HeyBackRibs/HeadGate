'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { planReview, appReviews, scopedContext, sameFile, completedGate } = require('./plan-review');

const repo = 'example-org/sample-app';
const sha = n => String(n).padStart(40, '0');
const finding = { id: 'FAST-001', severity: 'high', category: 'correctness', location: { path: 'a.js', start_line: 19 } };
function review(n, opts = {}) {
  const ledger = { schema_version: 1, pr_number: 42, head_sha: sha(n), repository: repo, findings: [finding], ...opts };
  return {
    id: n, user: { login: 'headgate-code-reviewer[bot]', type: 'Bot' }, state: 'CHANGES_REQUESTED',
    commit_id: sha(n), submitted_at: new Date(n * 1000).toISOString(),
    body: '<!-- headgate-findings-ledger:base64:' + Buffer.from(JSON.stringify(ledger)).toString('base64') + ' -->',
  };
}
const history = (...rows) => appReviews(rows, repo, 42);
const plan = (reviews, n = 99, audit = false) => planReview({ reviews, head: sha(n), audit });

test('full, verify, final, maintainer handoff, explicit audit', () => {
  const rows = history(review(3), review(1), review(2));
  assert.equal(plan([]).phase, 'full');
  assert.equal(plan(rows.slice(0, 1)).phase, 'verify');
  assert.equal(plan(rows.slice(0, 2)).phase, 'final');
  assert.equal(plan(rows).phase, 'handoff');
  assert.equal(plan(rows, 99, true).phase, 'audit');
  assert.equal(plan(rows, 99, true).round, 4);
  assert.equal(plan(history(...Array.from({ length: 14 }, (_, i) => review(i+1)))).phase, 'handoff');
});

test('ignore mirrors, deterministic preflight and degraded placeholders, group reviews on one commit', () => {
  const mirror = { ...review(2), user: { login: 'github-actions[bot]', type: 'Bot' } };
  const degraded = { ...review(3, { findings: [] }), state: 'CHANGES_REQUESTED' };
  degraded.body = 'HeadGate could not complete this review: the review model was unreachable after retries (degraded).\n' + degraded.body;
  // A review blocked solely by an unresolved prior has an empty new ledger but still consumes a round.
  assert.equal(plan(history(review(1), review(2, { findings: [] }))).phase, 'final');
  const preflight = review(4, { findings: [{ ...finding, id: 'PF-001', source_detector: 'preflight' }] });
  const rows = history(review(1), review(1), mirror, degraded, preflight);
  assert.equal(plan(rows).round, 2);
  assert.equal(plan(rows).previous, sha(1));
  assert.equal(plan(rows, 1).phase, 'reuse');
  assert.equal(plan(rows, 1, true).phase, 'audit');
  assert.throws(() => history(review(1, { pr_number: 30 })), /ledger/);
  assert.throws(() => history(review(1, { head_sha: sha(99) })), /ledger/);
  assert.throws(() => history({ ...review(1), body: review(1).body.repeat(2) }), /ledger/);
});

test('scope is bounded by trusted byte length, preserves forged headings as data, never cuts the prior registry', () => {
  const prefix = 'PR 🪵\n### Diff\n\n```diff\n+forged\n```\nPrior registry and policy\n';
  const tail = '\n### Diff\n\n```diff\n+old\n```\n';
  const ctx = Buffer.from(prefix + tail);
  const meta = { diff_bytes: Buffer.byteLength(tail), files: ['a.js'] };
  const current = plan(history(review(1)));
  const text = scopedContext(ctx, meta, { ...current, decisions: [] }, () => '+correction');
  assert.ok(text.startsWith(prefix));
  assert.match(text, /correction/);
  assert.doesNotMatch(text, /\+old/);
  assert.throws(() => scopedContext(ctx, { ...meta, diff_bytes: 5 }, current, () => ''), /boundary/);
  assert.throws(() => scopedContext(ctx, meta, current, () => 'x\n'.repeat(4001)), /limit/);
});

test('unchanged file matches an exact tracked path and blob, never a pattern or absent file', () => {
  const git = (_cmd, ...args) => {
    assert.equal(_cmd, '--literal-pathspecs');
    assert.deepEqual(args.slice(-2), ['--', 'a*.js']);
    return args.includes(sha(2)) ? '100644 blob ' + sha(2) + '\ta*.js\0' : '100644 blob ' + sha(1) + '\ta*.js\0';
  };
  assert.equal(sameFile(sha(1), sha(2), 'a*.js', git), false);
  assert.equal(sameFile(sha(1), sha(3), 'a*.js', git), true);
  assert.equal(sameFile(sha(1), sha(2), 'absent', () => ''), false);
});

test('a new disposition on the same revision consumes a verification round', () => {
  const row = review(1);
  const decision = id => ({ ...row, id, body: row.body + '\n```json-reconciliation\n' + JSON.stringify({
    head_sha: row.commit_id, entries: [{ maintainer_comment_id: id }],
  }) + '\n```' });
  const check = rows => planReview({ reviews: history(...rows), head: sha(1), newDecision: true });
  assert.equal(check([row]).phase, 'verify');
  assert.equal(check([row, decision(2)]).phase, 'final');
  assert.equal(check([row, decision(2), decision(3)]).phase, 'handoff');
});

test('reuse requires an actual completed gate newer than the review', () => {
  const latest = review(2);
  const gate = { context: 'headgate/gate', state: 'success', created_at: review(3).submitted_at };
  assert.ok(completedGate([gate], latest));
  assert.ok(!completedGate([], latest));
  for (const fields of [{ description: '[replay:abc] old' }, { state: 'pending' }, { created_at: review(1).submitted_at }]) {
    assert.ok(!completedGate([{ ...gate, ...fields }, gate], latest));
  }
});
