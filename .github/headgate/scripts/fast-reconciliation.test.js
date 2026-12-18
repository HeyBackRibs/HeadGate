'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { fastReconciliation } = require('./fast-reconciliation');
const { parseFastReviewMarkdown, run } = require('./run-fast-review');

const expected = { repository: 'example-org/sample-app', prNumber: 42, headSha: 'a'.repeat(40) };
const entry = { ids: ['FAST-003'], path: 'src/parser.js', line: 22, active: true, severity: 'high' };
const clean = '## Verdict: APPROVE\n\n## Findings\n\nNo findings.';
const claims = (...rows) => '\n\n## Reconciliation\n' + rows.map(row => JSON.stringify(row)).join('\n');
const resolved = ['FAST-003', 'RESOLVED', 'Each claim now matches exactly one ref.'];
const parse = (suffix = '') => parseFastReviewMarkdown(clean + suffix, expected, 'R2');
function reconciliation(result) {
  const block = [...result.body.matchAll(/```json-reconciliation\n(.+)\n```/g)];
  assert.equal(block.length, 1);
  assert.equal(result.body.match(/headgate-findings-ledger:/g).length, 1);
  return JSON.parse(block[0][1]);
}
function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'headgate-fast-recon-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (name, data) => fs.writeFileSync(path.join(dir, name + '.json'), JSON.stringify(data));
  const prepare = ({ entries = [entry], plan = {}, prior = {}, registry = {} } = {}) => {
    write('review_plan', {
      repository: expected.repository, head_sha: expected.headSha, pr_number: expected.prNumber,
      phase: 'verify', round: 2, decisions: [], ...plan,
    });
    write('prior_headgate_context', { prior_review_context: {
      owner: 'example-org', repo: 'sample-app', number: expected.prNumber, head_sha: expected.headSha,
      reconciliation_failed: false, findings: [], ...prior,
    } });
    write('headgate_finding_registry', {
      schema_version: 1, status: 'ok', head_sha: expected.headSha, truncated: false,
      unreadable: [], unreadable_overflow: 0, counts: { entries: entries.length, unreadable: 0 },
      entries, ...registry,
    });
    return fastReconciliation({ HEADGATE_CONTEXT_DIR: dir }, expected);
  };
  prepare.dir = dir;
  return prepare;
}

test('run submits a single guarded review with the trusted scoped reconciliation', async t => {
  const prepare = setup(t);
  prepare();
  let submitted;
  await run({
    provider: 'xai', expected, context: 'diff',
    env: { HEADGATE_CONTEXT_DIR: prepare.dir, RISK_TIER: 'R2', XAI_API_KEY: 'test' },
    fetchImpl: async (_url, init) => {
      assert.match(JSON.parse(init.body).input[1].content, /FAST-003/);
      return { ok: true, text: async () => JSON.stringify({ output_text: clean + claims(resolved) }) };
    },
    submitReview: (_repo, _pr, payload) => { assert.equal(submitted, undefined); submitted = payload; },
  });
  assert.equal(submitted.event, 'APPROVE');
  assert.equal(reconciliation(submitted).entries[0].status, 'RESOLVED');
});

test('empty registry emits one scoped block, unresolved blockers require positive evidence', t => {
  const prepare = setup(t);
  assert.deepEqual(reconciliation(prepare({ entries: [] }).apply(parse())), {
    pr: 42, head_sha: expected.headSha, reconciliation_failed: false, entries: [],
  });
  for (const severity of ['high', 'critical', 'unknown']) {
    const rec = prepare({ entries: [{ ...entry, severity }] });
    assert.match(rec.prompt, /FAST-003/);
    const open = rec.apply(parse());
    assert.equal(open.event, 'REQUEST_CHANGES');
    assert.match(open.body, /^## Verdict: Needs Work/);
    assert.equal(reconciliation(open).entries[0].blocks_automation, true);
  }
  const done = prepare().apply(parse(claims(resolved)));
  assert.equal(done.event, 'APPROVE');
  assert.deepEqual(reconciliation(done).entries[0], {
    prior_finding_ref: 'FAST-003', status: 'RESOLVED', blocks_automation: false, automation_eligible: false, thread_id: null,
  });
  assert.match(done.body, /Each claim now matches/);
});

test('advice remains nonblocking, unresolved threads are independent and never auto-close', t => {
  const prepare = setup(t);
  const entries = [{ ...entry, severity: 'medium' }];
  const open = prepare({ entries }).apply(parse(claims(['FAST-003', 'STILL OPEN', 'Optional variant remains.'])));
  assert.equal(open.event, 'APPROVE');
  assert.equal(reconciliation(open).entries[0].blocks_automation, false);
  const thread = { source: 'thread', thread_id: 'PRRT_1', is_resolved: false, summary: 'Pending' };
  const rec = prepare({ entries, prior: { findings: [thread] } });
  assert.equal(rec.apply(parse()).event, 'REQUEST_CHANGES');
  const checked = rec.apply(parse(claims(['thread:PRRT_1', 'RESOLVED', 'Bounds check added at line 17.'])));
  assert.equal(checked.event, 'APPROVE');
  assert.ok(reconciliation(checked).entries.every(e => !e.automation_eligible && e.thread_id === null));
});

test('stale, ambiguous and malformed data cannot clear a blocker', t => {
  const prepare = setup(t);
  assert.throws(() => fastReconciliation({}, expected));
  for (const bad of [
    { plan: { head_sha: 'other' } }, { prior: { reconciliation_failed: true } },
    { prior: { number: 30 } }, { registry: { truncated: true } }, { registry: { counts: { entries: 2 } } },
    { entries: [entry, { ...entry, active: false }] }, { entries: [{ ...entry, ids: [] }] },
  ]) assert.throws(() => prepare(bad));
  const rec = prepare();
  for (const suffix of [
    claims(resolved, resolved), claims(['FAST-004', 'RESOLVED', 'Fixed']), claims(['FAST-003', 'RESOLVED', '']),
    claims(['FAST-003', 'RESOLVED', 'STILL OPEN']), claims(['FAST-003', 'BY_DESIGN', 'No authorization']),
    claims(['FAST-003', 'RESOLVED', '```json-reconciliation']).replaceAll('`', '\\u0060'),
    claims(resolved) + '\nMore text', '\n```\n' + claims(resolved) + '\n```',
    '\n```json-reconciliation\n{}\n```', claims(resolved) + claims(resolved),
  ]) assert.throws(() => rec.apply(parse(suffix)), suffix);
});

test('reused IDs need distinct path, line and round labels and cannot inherit a disposition', t => {
  const prepare = setup(t);
  const first = { ...entry, path: 'a.js', line: 10, first_seen_round: 1 };
  const second = { ...entry, path: 'b.js', line: 11, first_seen_round: 2 };
  const decision = { id: 'FAST-003', path: 'a.js', line: 10, status: 'BY_DESIGN', comment_id: 105 };
  const rec = prepare({ entries: [first, second], plan: { decisions: [decision] } });
  const a = ['FAST-003 (a.js:10, r1)', 'RESOLVED', 'First site corrected.'];
  const b = ['FAST-003 (b.js:11, r2)', 'RESOLVED', 'Second site corrected.'];
  assert.ok(rec.prompt.includes(a[0]) && rec.prompt.includes(b[0]));
  assert.throws(() => rec.apply(parse(claims(resolved))), /ambiguous/);
  assert.throws(() => prepare({ entries: [first, first] }), /Ambiguous/);
  const one = rec.apply(parse(claims(a)));
  assert.equal(one.event, 'REQUEST_CHANGES');
  assert.deepEqual(reconciliation(one).entries.map(e => [e.prior_finding_ref, e.blocks_automation]), [[a[0], false], [b[0], true]]);
  assert.equal(rec.apply(parse(claims(a, b))).event, 'APPROVE');
  const group = prepare({ entries: [{ ...first, ids: ['FAST-003', 'FAST-009'] }] });
  assert.throws(() => group.apply(parse(claims(resolved))), /ambiguous/);
  assert.equal(group.apply(parse(claims(['FAST-003, FAST-009', 'RESOLVED', 'Both fixed.']))).event, 'APPROVE');
});

test('only the current authenticated decision applies and new high findings still block', t => {
  const prepare = setup(t);
  const decision = { id: 'FAST-003', path: entry.path, line: entry.line, status: 'BY_DESIGN', comment_id: 105 };
  const rec = prepare({ plan: { decisions: [decision] } });
  const result = rec.apply(parse());
  assert.equal(result.event, 'APPROVE');
  assert.deepEqual(reconciliation(result).entries[0], {
    prior_finding_ref: 'FAST-003', status: 'SUPERSEDED', blocks_automation: false,
    automation_eligible: false, thread_id: null, maintainer_comment_id: 105,
  });
  assert.match(result.body, /BY_DESIGN/);
  assert.equal(prepare({ plan: { decisions: [{ ...decision, line: 99 }] } }).apply(parse()).event, 'REQUEST_CHANGES');
  const newHigh = parseFastReviewMarkdown('## Verdict: REQUEST_CHANGES\n\n## Finding FAST-004\n- Path: app.py\n- Line: 7\n- Severity: high\n- Category: correctness\n- Evidence: Missing lock\n- Consequence: Concurrent writes race\n- Fix: Serialize writes', expected, 'R2');
  assert.equal(rec.apply(newHigh).event, 'REQUEST_CHANGES');
});
