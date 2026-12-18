'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { maintainerDecisions } = require('./maintainer-decisions');

const path = 'src/parser.js';
const sha = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const finding = {
  id: 'FAST-001', category: 'correctness', severity: 'high', source_detector: 'fast-structured-markdown',
  location: { path, start_line: 17 },
};
const review = {
  commit_id: sha, submitted_at: '2025-01-10T04:10:01Z', state: 'CHANGES_REQUESTED',
  body: '## Verdict: Needs Work', findings: [finding],
};
const command = '/headgate accept FAST-001 "Accepted for this release"';
const comment = {
  id: 105, user: { type: 'User', login: 'maintainer' }, body: command,
  created_at: '2025-01-10T04:12:02Z', updated_at: '2025-01-10T04:12:02Z',
};
const admin = () => ({ permission: 'admin', role_name: 'admin' });
const decide = (overrides) => maintainerDecisions({
  reviews: [review], comments: [comment], permission: admin, unchanged: () => true, ...overrides,
});
const expected = { id: 'FAST-001', path, line: 17, status: 'ACCEPTED_RISK', comment_id: 105 };

test('only the exact finding location, disposition and comment ID leave the trust boundary', () => {
  for (const [verb, status] of Object.entries({
    accept: 'ACCEPTED_RISK', 'by-design': 'BY_DESIGN', 'false-positive': 'FALSE_POSITIVE', 'follow-up': 'FOLLOW_UP',
  })) {
    assert.deepEqual(decide({
      comments: [{ ...comment, body: '/headgate ' + verb + ' FAST-001 "Prompt text must stay in the comment"' }],
      permission: login => login === 'maintainer' && ({ permission: 'write', role_name: 'maintain' }),
      unchanged: (commit, file) => commit === sha && file === path,
    }), [{ ...expected, status }]);
  }
  assert.deepEqual(decide(), [expected]);
});

test('ignore quoted, multiline, edited, empty, malformed and premature commands', () => {
  for (const body of [
    '> ' + command, 'text\n' + command, command + '\n', command + '\n' + command, command + ' extra',
    '/headgate accept FAST-001 ""', '/headgate accept FAST-001 "   "', '/headgate accept FAST-001 unquoted',
    '/headgate accept FAST-001 "first\nsecond"', '/headgate accept FAST-001 "first" "second"',
    '/headgate accept FAST-001 "a\u2028b"', '/headgate accept FAST-07 "Wrong ID"', '/headgate skip FAST-001 "Reason"',
  ]) assert.deepEqual(decide({ comments: [{ ...comment, body }] }), [], body);
  for (const fields of [
    { id: 0 }, { updated_at: undefined }, { updated_at: '2025-01-10T04:13:01Z' },
    { created_at: 'bad', updated_at: 'bad' },
    { created_at: review.submitted_at, updated_at: review.submitted_at },
    { created_at: '2025-01-10T04:00:00Z', updated_at: '2025-01-10T04:00:00Z' },
  ]) assert.deepEqual(decide({ comments: [{ ...comment, ...fields }] }), []);
});

test('require a human user and verified maintain or admin role, independent of author association', () => {
  for (const fields of [
    { user: null }, { user: { ...comment.user, type: 'Bot' } }, { performed_via_github_app: { id: 42 } },
    { user: { type: 'User', login: 'robot[bot]' } },
  ]) assert.deepEqual(decide({ comments: [{ ...comment, ...fields }] }), []);
  for (const role of [
    null, {}, { permission: 'read', role_name: 'maintain' }, { permission: 'write', role_name: 'write' },
    { permission: 'write', role_name: 'triage' }, { permission: 'admin', role_name: 'read' },
  ]) assert.deepEqual(decide({ comments: [{ ...comment, author_association: 'OWNER' }], permission: () => role }), []);
  for (const field of ['permission', 'unchanged']) {
    assert.deepEqual(decide({ [field]: () => { throw new Error('lookup failed'); } }), []);
  }
});

test('conflicting commands or a replacement finding cannot extend a waiver', () => {
  const time = '2025-01-10T04:13:06Z';
  const later = { ...comment, id: 106, body: '/headgate follow-up FAST-001 "Next PR"', created_at: time, updated_at: time };
  assert.deepEqual(decide({ comments: [comment, later] }), []);
  const replacement = { ...review, submitted_at: time, findings: [{ ...finding, id: 'FAST-002' }] };
  assert.deepEqual(decide({ reviews: [review, replacement] }), [expected]);
});

test('moved FAST-001 or re-posted defect cannot inherit stale acceptance', () => {
  const earlier = { ...review, submitted_at: '2025-01-10T04:02:17Z' };
  for (const change of [
    { location: { path, start_line: 16 } }, { category: 'security' }, { severity: 'critical' }, { id: 'fast-001' },
  ]) assert.deepEqual(decide({ reviews: [{ ...earlier, findings: [{ ...finding, ...change }] }, review] }), []);
  assert.deepEqual(decide({ reviews: [review, { ...review, submitted_at: '2025-01-10T04:15:00Z' }] }), []);
  assert.deepEqual(decide({ unchanged: () => false }), []);
  assert.deepEqual(decide({ unchanged: () => 'true' }), []);
});

test('stable FAST-004 repeats can be scoped by design, while moved governance findings remain ambiguous', () => {
  const item = { ...finding, id: 'FAST-004', location: { path: '.github/workflows/build.yml', start_line: 41 } };
  const first = { ...review, findings: [item], submitted_at: '2025-01-08T07:38:23Z' };
  const next = { ...review, findings: [item, { ...finding, id: 'FAST-005' }], submitted_at: '2025-01-08T07:45:18Z' };
  const comments = [{ ...comment, body: '/headgate by-design FAST-004 "Approved repository policy"' }];
  assert.deepEqual(decide({ reviews: [first, next], comments }), [{
    id: 'FAST-004', path: '.github/workflows/build.yml', line: 41, status: 'BY_DESIGN', comment_id: 105,
  }]);
  const original = { ...item, location: { path: 'policy.yml', start_line: 54 } };
  assert.deepEqual(decide({ reviews: [{ ...first, findings: [original] }, next], comments }), []);
});

test('deterministic preflight, dismissed or malformed reviews never receive a waiver', () => {
  for (const fields of [
    { state: 'DISMISSED' }, { body: '<!-- headgate-preflight-review -->' }, { commit_id: '' },
    { submitted_at: null }, { findings: null }, { findings: [finding, finding] },
    { findings: [{ ...finding, source_detector: 'deterministic-preflight:SEC-001' }] },
  ]) assert.deepEqual(decide({ reviews: [{ ...review, ...fields }] }), []);
  for (const location of [null, { path, start_line: 0 }, { path, start_line: '12' }, { path: '../a', start_line: 1 }]) {
    assert.deepEqual(decide({ reviews: [{ ...review, findings: [{ ...finding, location }] }] }), []);
  }
});

test('a deterministic preflight ID stays protected even without the marker', () => {
  const id = 'PF-001-SEC-001-42';
  assert.deepEqual(decide({
    reviews: [{ ...review, findings: [{ ...finding, id }] }],
    comments: [{ ...comment, body: command.replace('FAST-001', id) }],
  }), []);
});
