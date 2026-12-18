#!/usr/bin/env node
'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const { fleetStats, overlap, renderReport } = require('./weekly-report');
const act = (repo, number, state) => ({ repo, number, state, url: `https://x/${repo}/${number}`, sha: 'abc', at: '2026-06-11T00:00:00Z' });
test('fleetStats computes PRs, block rate, and min-2-PR gated repos', () => {
  const s = fleetStats([act('a', 1, 'APPROVED'), act('a', 1, 'CHANGES_REQUESTED'), act('a', 2, 'APPROVED'), act('b', 3, 'CHANGES_REQUESTED'), act('a', 4, 'COMMENTED')]);
  assert.ok(s.prs === 4 && s.actions === 5 && s.blockedPrs === 2 && s.blockRate === 0.5);
  assert.deepEqual(s.gated.map(g => g.repo), ['a']);
  assert.deepEqual([s.gated[0].blocked, s.gated[0].prs], [1, 3]);
});
test('overlap flags blocking divergence and renderReport builds all sections', () => {
  const cross = overlap([act('a', 1, 'CHANGES_REQUESTED'), act('a', 2, 'APPROVED'), act('a', 3, 'COMMENTED')], [act('a', 1, 'CHANGES_REQUESTED'), act('a', 2, 'CHANGES_REQUESTED'), act('a', 3, 'APPROVED')]);
  assert.ok(cross.both === 3 && cross.matrix['CHANGES_REQUESTED / CHANGES_REQUESTED'] === 1);
  assert.deepEqual(cross.divergent.map(d => d.key), ['a#2']);
  const report = renderReport({ org: 'o', sinceDate: '2026-06-04', headgate: fleetStats([act('a', 1, 'APPROVED'), act('a', 2, 'CHANGES_REQUESTED')]),
    claude: fleetStats([act('a', 1, 'APPROVED')]), coderabbitPrs: 0, runs: { total: 10, conclusions: { success: 6, skipped: 4 } },
    budget: { tiers: { standard: 2 }, models: { 'claude-sonnet-4-6': 2 }, cost: 0.44, covered: 2, heads: 2 }, cross: overlap([act('a', 1, 'APPROVED')], [act('a', 1, 'APPROVED')]) });
  for (const sec of ['## HeadGate fleet', '## Cost & routing', '## Top gated repos', '## claude[bot] fleet', '## Cross-tool overlap', '## CodeRabbit']) assert.ok(report.includes(sec), sec);
  assert.ok(/50\.0% block rate/.test(report) && /\$0\.44 estimated cost/.test(report));
});
