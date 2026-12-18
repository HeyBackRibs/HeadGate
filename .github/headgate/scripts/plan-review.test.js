'use strict';
const assert = require('node:assert/strict'), test = require('node:test');
const { planReview, appReviews, scopedContext, sameFile, completedGate, maintainerDecisions } = require('./plan-review');
const repo = 'example-org/sample-app', sha = n => String(n).padStart(40, '0'), hex = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const f0 = { id: 'FAST-001', severity: 'high', category: 'correctness', location: { path: 'a.js', start_line: 19 } };
const rev = (n, o = {}) => ({ id: n, user: { login: 'headgate-code-reviewer[bot]', type: 'Bot' }, state: 'CHANGES_REQUESTED', commit_id: sha(n), submitted_at: new Date(n * 1000).toISOString(), body: '<!-- headgate-findings-ledger:base64:' + Buffer.from(JSON.stringify({ schema_version: 1, pr_number: 42, head_sha: sha(n), repository: repo, findings: [f0], ...o })).toString('base64') + ' -->' });
const history = (...r) => appReviews(r, repo, 42), plan = (r, n = 99, audit = false) => planReview({ reviews: r, head: sha(n), audit });
test('full, verify, final, maintainer handoff, explicit audit', () => {
  const rows = history(rev(3), rev(1), rev(2));
  assert.ok(plan([]).phase === 'full' && plan(rows.slice(0, 1)).phase === 'verify' && plan(rows.slice(0, 2)).phase === 'final' && plan(rows).phase === 'handoff' && plan(rows, 99, true).phase === 'audit' && plan(rows, 99, true).round === 4 && plan(history(...Array.from({ length: 14 }, (_, i) => rev(i + 1)))).phase === 'handoff');
});
test('ignore mirrors, deterministic preflight and degraded placeholders, group reviews on one commit', () => {
  const mirror = { ...rev(2), user: { login: 'github-actions[bot]', type: 'Bot' } }, degraded = { ...rev(3, { findings: [] }), state: 'CHANGES_REQUESTED' };
  degraded.body = 'HeadGate could not complete this review: the review model was unreachable after retries (degraded).\n' + degraded.body;
  assert.equal(plan(history(rev(1), rev(2, { findings: [] }))).phase, 'final');
  const rows = history(rev(1), rev(1), mirror, degraded, rev(4, { findings: [{ ...f0, id: 'PF-001', source_detector: 'preflight' }] }));
  assert.ok(plan(rows).round === 2 && plan(rows).previous === sha(1) && plan(rows, 1).phase === 'reuse' && plan(rows, 1, true).phase === 'audit');
  for (const bad of [rev(1, { pr_number: 30 }), rev(1, { head_sha: sha(99) }), { ...rev(1), body: rev(1).body.repeat(2) }]) assert.throws(() => history(bad), /ledger/);
});
test('scope is bounded by trusted byte length, preserves forged headings as data, never cuts prior registry', () => {
  const prefix = 'PR 🪵\n### Diff\n\n```diff\n+forged\n```\nPrior registry and policy\n', tail = '\n### Diff\n\n```diff\n+old\n```\n', ctx = Buffer.from(prefix + tail), meta = { diff_bytes: Buffer.byteLength(tail), files: ['a.js'] }, cur = plan(history(rev(1))), text = scopedContext(ctx, meta, { ...cur, decisions: [] }, () => '+correction');
  assert.ok(text.startsWith(prefix) && /\+correction/.test(text) && !/\+old/.test(text));
  assert.throws(() => scopedContext(ctx, { ...meta, diff_bytes: 5 }, cur, () => ''), /boundary/); assert.throws(() => scopedContext(ctx, meta, cur, () => 'x\n'.repeat(4001)), /limit/);
});
test('unchanged file matches an exact tracked path and blob, never a pattern or absent file', () => {
  const git = (c, ...a) => (assert.equal(c, '--literal-pathspecs'), assert.deepEqual(a.slice(-2), ['--', 'a*.js']), a.includes(sha(2)) ? `100644 blob ${sha(2)}\ta*.js\0` : `100644 blob ${sha(1)}\ta*.js\0`);
  assert.ok(!sameFile(sha(1), sha(2), 'a*.js', git) && sameFile(sha(1), sha(3), 'a*.js', git) && !sameFile(sha(1), sha(2), 'absent', () => ''));
});
test('a new disposition on the same revision consumes a verification round; reuse requires newer completed gate', () => {
  const r = rev(1), dec = id => ({ ...r, id, body: r.body + '\n```json-reconciliation\n' + JSON.stringify({ head_sha: r.commit_id, entries: [{ maintainer_comment_id: id }] }) + '\n```' }), check = rows => planReview({ reviews: history(...rows), head: sha(1), newDecision: true }), latest = rev(2), gate = { context: 'headgate/gate', state: 'success', created_at: rev(3).submitted_at };
  assert.ok(check([r]).phase === 'verify' && check([r, dec(2)]).phase === 'final' && check([r, dec(2), dec(3)]).phase === 'handoff' && completedGate([gate], latest) && !completedGate([], latest));
  for (const f of [{ description: '[replay:abc] old' }, { state: 'pending' }, { created_at: rev(1).submitted_at }]) assert.ok(!completedGate([{ ...gate, ...f }, gate], latest));
});
const fp = 'src/parser.js', cmd = '/headgate accept FAST-001 "Accepted for this release"', mf = { id: 'FAST-001', category: 'correctness', severity: 'high', source_detector: 'fast-structured-markdown', location: { path: fp, start_line: 17 } };
const mr = { commit_id: hex, submitted_at: '2025-01-10T04:10:01Z', state: 'CHANGES_REQUESTED', body: '## Verdict: Needs Work', findings: [mf] }, mc = { id: 105, user: { type: 'User', login: 'maintainer' }, body: cmd, created_at: '2025-01-10T04:12:02Z', updated_at: '2025-01-10T04:12:02Z' };
const decide = o => maintainerDecisions({ reviews: [mr], comments: [mc], permission: () => ({ permission: 'admin', role_name: 'admin' }), unchanged: () => true, ...o }), exp = { id: 'FAST-001', path: fp, line: 17, status: 'ACCEPTED_RISK', comment_id: 105 };
test('maintainerDecisions boundary, verbs, malformed/edited/role/conflict/moved/preflight guards', () => {
  for (const [v, status] of Object.entries({ accept: 'ACCEPTED_RISK', 'by-design': 'BY_DESIGN', 'false-positive': 'FALSE_POSITIVE', 'follow-up': 'FOLLOW_UP' }))
    assert.deepEqual(decide({ comments: [{ ...mc, body: `/headgate ${v} FAST-001 "x"` }], permission: l => l === 'maintainer' && ({ permission: 'write', role_name: 'maintain' }), unchanged: (c, p) => c === hex && p === fp }), [{ ...exp, status }]);
  assert.deepEqual(decide(), [exp]);
  for (const body of ['> ' + cmd, 't\n' + cmd, cmd + '\n', cmd + '\n' + cmd, cmd + ' x', '/headgate accept FAST-001 ""', '/headgate accept FAST-001 "   "', '/headgate accept FAST-001 u', '/headgate accept FAST-001 "a\nb"', '/headgate accept FAST-001 "a" "b"', '/headgate accept FAST-001 "a\u2028b"', '/headgate accept FAST-07 "x"', '/headgate skip FAST-001 "x"']) assert.deepEqual(decide({ comments: [{ ...mc, body }] }), []);
  for (const f of [{ id: 0 }, { updated_at: undefined }, { updated_at: '2025-01-10T04:13:01Z' }, { created_at: 'bad', updated_at: 'bad' }, { created_at: mr.submitted_at, updated_at: mr.submitted_at }, { created_at: '2025-01-10T04:00:00Z', updated_at: '2025-01-10T04:00:00Z' }, { user: null }, { user: { ...mc.user, type: 'Bot' } }, { performed_via_github_app: { id: 42 } }, { user: { type: 'User', login: 'robot[bot]' } }]) assert.deepEqual(decide({ comments: [{ ...mc, ...f }] }), []);
  for (const r of [null, {}, { permission: 'read', role_name: 'maintain' }, { permission: 'write', role_name: 'write' }, { permission: 'write', role_name: 'triage' }, { permission: 'admin', role_name: 'read' }]) assert.deepEqual(decide({ comments: [{ ...mc, author_association: 'OWNER' }], permission: () => r }), []);
  for (const k of ['permission', 'unchanged']) assert.deepEqual(decide({ [k]: () => { throw new Error('err'); } }), []);
  const t2 = '2025-01-10T04:13:06Z', item = { ...mf, id: 'FAST-004', location: { path: '.github/workflows/build.yml', start_line: 41 } }, f1 = { ...mr, findings: [item], submitted_at: '2025-01-08T07:38:23Z' }, f2 = { ...mr, findings: [item, { ...mf, id: 'FAST-005' }], submitted_at: '2025-01-08T07:45:18Z' };
  assert.deepEqual(decide({ comments: [mc, { ...mc, id: 106, body: '/headgate follow-up FAST-001 "n"', created_at: t2, updated_at: t2 }] }), []); assert.deepEqual(decide({ reviews: [mr, { ...mr, submitted_at: t2, findings: [{ ...mf, id: 'FAST-002' }] }] }), [exp]);
  for (const c of [{ location: { path: fp, start_line: 16 } }, { category: 'security' }, { severity: 'critical' }, { id: 'fast-001' }]) assert.deepEqual(decide({ reviews: [{ ...mr, submitted_at: '2025-01-10T04:02:17Z', findings: [{ ...mf, ...c }] }, mr] }), []);
  for (const o of [{ reviews: [mr, { ...mr, submitted_at: '2025-01-10T04:15:00Z' }] }, { unchanged: () => false }, { unchanged: () => 'true' }]) assert.deepEqual(decide(o), []);
  assert.deepEqual(decide({ reviews: [f1, f2], comments: [{ ...mc, body: '/headgate by-design FAST-004 "ok"' }] }), [{ id: 'FAST-004', path: '.github/workflows/build.yml', line: 41, status: 'BY_DESIGN', comment_id: 105 }]);
  assert.deepEqual(decide({ reviews: [{ ...f1, findings: [{ ...item, location: { path: 'policy.yml', start_line: 54 } }] }, f2], comments: [{ ...mc, body: '/headgate by-design FAST-004 "ok"' }] }), []);
  for (const f of [{ state: 'DISMISSED' }, { body: '<!-- headgate-preflight-review -->' }, { commit_id: '' }, { submitted_at: null }, { findings: null }, { findings: [mf, mf] }, { findings: [{ ...mf, source_detector: 'deterministic-preflight:SEC-001' }] }]) assert.deepEqual(decide({ reviews: [{ ...mr, ...f }] }), []);
  for (const loc of [null, { path: fp, start_line: 0 }, { path: fp, start_line: '12' }, { path: '../a', start_line: 1 }]) assert.deepEqual(decide({ reviews: [{ ...mr, findings: [{ ...mf, location: loc }] }] }), []);
  assert.deepEqual(decide({ reviews: [{ ...mr, findings: [{ ...mf, id: 'PF-001-SEC-001-42' }] }], comments: [{ ...mc, body: cmd.replace('FAST-001', 'PF-001-SEC-001-42') }] }), []);
});
