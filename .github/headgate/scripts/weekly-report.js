#!/usr/bin/env node
'use strict';
const { promisify } = require('node:util'), execFile = promisify(require('node:child_process').execFile);
const BOTS = { hg: 'headgate-code-reviewer[bot]', claude: 'claude[bot]', cr: 'coderabbitai[bot]' }, BUDGET = /HeadGate budget: mode=(\S+) complexity=(\S+) model=(\S+) turns=(\d+) cost=([\d.]+)/;
const gh = args => execFile('gh', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).then(r => r.stdout), ghJson = p => gh(['api', p]).then(JSON.parse), pct = n => `${(n * 100).toFixed(1)}%`;
async function mapPool(xs, lim, fn) { const out = Array(xs.length); let i = 0; await Promise.all(Array.from({ length: Math.min(lim, xs.length) }, async () => { while (i < xs.length) { const k = i++; out[k] = await fn(xs[k]); } })); return out; }
async function searchPrs(org, q, since) {
  const out = []; for (let p = 1; p <= 10; p++) { const d = await ghJson(`search/issues?q=${encodeURIComponent(`org:${org} is:pr ${q} updated:>=${since}`)}&per_page=100&page=${p}`); for (const i of d.items || []) out.push({ repo: i.repository_url.split('/').pop(), number: i.number, url: i.html_url }); if ((d.items?.length || 0) < 100) break; } return out;
}
const reviewsInWindow = async (org, prs, bot, sinceIso) => (await mapPool(prs, 8, async pr => (await ghJson(`repos/${org}/${pr.repo}/pulls/${pr.number}/reviews?per_page=100`)).filter(r => r.user?.login === bot && (r.submitted_at || '') >= sinceIso).map(r => ({ repo: pr.repo, number: pr.number, url: pr.url, state: r.state, sha: r.commit_id, at: r.submitted_at })))).flat();
function fleetStats(actions) {
  const states = {}, prs = new Set(), blocked = new Set(), byRepo = {}, byRepoBlk = {};
  for (const a of actions) { states[a.state] = (states[a.state] || 0) + 1; const k = `${a.repo}#${a.number}`; prs.add(k); (byRepo[a.repo] ||= new Set()).add(k); if (a.state === 'CHANGES_REQUESTED') { blocked.add(k); (byRepoBlk[a.repo] ||= new Set()).add(k); } }
  const active = Object.entries(byRepo).map(([repo, s]) => ({ repo, prs: s.size })).sort((a, b) => b.prs - a.prs);
  const gated = active.map(e => ({ repo: e.repo, prs: e.prs, blocked: (byRepoBlk[e.repo] || new Set()).size })).filter(e => e.prs >= 2 && e.blocked > 0).map(e => ({ ...e, rate: e.blocked / e.prs })).sort((a, b) => b.rate - a.rate);
  return { actions: actions.length, states, prs: prs.size, blockedPrs: blocked.size, blockRate: prs.size ? blocked.size / prs.size : 0, active, gated };
}
function overlap(hg, cl) {
  const worst = s => ['CHANGES_REQUESTED', 'COMMENTED', 'APPROVED', 'DISMISSED'].find(k => s.includes(k)) || null;
  const grp = xs => xs.reduce((m, a) => ((m.get(`${a.repo}#${a.number}`)?.states || (m.set(`${a.repo}#${a.number}`, { states: [], url: a.url }), m.get(`${a.repo}#${a.number}`).states)).push(a.state), m), new Map());
  const hm = grp(hg), cm = grp(cl), both = [...hm.keys()].filter(k => cm.has(k)), matrix = {}, divergent = [];
  for (const k of both) { const [s, c] = [worst(hm.get(k).states), worst(cm.get(k).states)]; matrix[`${s} / ${c}`] = (matrix[`${s} / ${c}`] || 0) + 1; if ((s === 'CHANGES_REQUESTED') !== (c === 'CHANGES_REQUESTED')) divergent.push({ key: k, headgate: s, claude: c, url: hm.get(k).url }); }
  return { both: both.length, matrix, divergent };
}
function renderReport({ sinceDate, headgate: h, claude: c, coderabbitPrs, runs, budget, cross }) {
  const fmt = (o, sep = ', ', sfx = '') => Object.entries(o).map(([k, v]) => `${v}${sfx} ${k}`).join(sep) || 'none';
  const ls = [`# HeadGate Weekly Report — since ${sinceDate}`, '', '## HeadGate fleet', `- **${h.prs} PRs reviewed, ${h.actions} review actions**`, `- ${h.states.APPROVED || 0} approved, ${h.states.CHANGES_REQUESTED || 0} changes requested, ${h.states.COMMENTED || 0} commented${h.states.DISMISSED ? `, ${h.states.DISMISSED} dismissed` : ''}`, `- **${pct(h.blockRate)} block rate** (${h.blockedPrs}/${h.prs} PRs)`, `- Most active: ${h.active.slice(0, 5).map(e => `${e.repo} (${e.prs})`).join(', ') || 'none'}`, '', '## Cost & routing', `- ${runs.total} workflow runs — ${fmt(runs.conclusions)}`, `- Tiers (${budget.covered}/${budget.heads} reviewed heads with budget data): ${fmt(budget.tiers)}`, `- Models: ${fmt(budget.models, ', ', '×')}`, `- **~$${budget.cost.toFixed(2)} estimated cost**${budget.covered ? ` (~$${(budget.cost / budget.covered).toFixed(2)}/review)` : ''}`, '', '## Top gated repos (min 2 PRs)', ...(h.gated.length ? h.gated.slice(0, 6).map(e => `- ${e.repo}: **${pct(e.rate)}** (${e.blocked}/${e.prs})`) : ['- none this week']), '', '## claude[bot] fleet', `- ${c.prs} PRs, ${c.actions} actions, ${pct(c.blockRate)} block rate`, `- Most active: ${c.active.slice(0, 5).map(e => `${e.repo} (${e.prs})`).join(', ') || 'none'}`, '', '## Cross-tool overlap', `- ${cross.both} PRs reviewed by both`];
  if (cross.both > 0) { ls.push('', '| HeadGate / claude[bot] | PRs |', '| --- | --- |', ...Object.entries(cross.matrix).sort((a, b) => b[1] - a[1]).map(([k, v]) => `| ${k} | ${v} |`)); if (cross.divergent.length) ls.push('', `**Blocking-verdict divergence (${cross.divergent.length}):**`, ...cross.divergent.slice(0, 15).map(d => `- [${d.key}](${d.url}) — headgate ${d.headgate}, claude ${d.claude}`)); }
  return [...ls, '', '## CodeRabbit', `- Formal PR reviews: ${coderabbitPrs}`, '', '---', '_Deterministic report (gh API + budget annotations)._'].join('\n');
}
async function run(env = process.env) {
  const org = env.REPORT_ORG || (env.GITHUB_REPOSITORY ? env.GITHUB_REPOSITORY.split('/')[0] : ''); if (!org) throw new Error('REPORT_ORG (or GITHUB_REPOSITORY) is required');
  const sinceDate = new Date(Date.now() - Number(env.REPORT_DAYS || 7) * 86400_000).toISOString().slice(0, 10), sinceIso = `${sinceDate}T00:00:00Z`;
  const [hgPrs, clPrs, crPrs, rawRepos] = await Promise.all([searchPrs(org, 'reviewed-by:app/headgate-code-reviewer', sinceDate), searchPrs(org, 'reviewed-by:app/claude', sinceDate), searchPrs(org, 'reviewed-by:app/coderabbitai', sinceDate), gh(['repo', 'list', org, '--limit', '400', '--json', 'name,isArchived'])]);
  const [hgActs, clActs, crActs] = await Promise.all([reviewsInWindow(org, hgPrs, BOTS.hg, sinceIso), reviewsInWindow(org, clPrs, BOTS.claude, sinceIso), reviewsInWindow(org, crPrs, BOTS.cr, sinceIso)]);
  const consumers = (await mapPool(JSON.parse(rawRepos).filter(r => !r.isArchived).map(r => r.name), 8, async repo => { try { const w = ((await ghJson(`repos/${org}/${repo}/actions/workflows?per_page=100`)).workflows || []).find(x => x.name === 'HeadGate' || x.path.endsWith('/headgate.yml')); return w ? { repo, id: w.id } : null; } catch { return null; } })).filter(Boolean);
  const runs = { total: 0, conclusions: {} }, heads = new Map(hgActs.filter(a => a.sha).map(a => [`${a.repo}@${a.sha}`, a])), budget = { tiers: {}, models: {}, cost: 0, covered: 0, heads: heads.size };
  await mapPool(consumers, 8, async ({ repo, id }) => { for (let p = 1; p <= 10; p++) { const xs = (await ghJson(`repos/${org}/${repo}/actions/workflows/${id}/runs?per_page=100&page=${p}&created=${encodeURIComponent(`>=${sinceDate}`)}`)).workflow_runs || []; for (const r of xs) { runs.total++; const c = r.conclusion || r.status || 'unknown'; runs.conclusions[c] = (runs.conclusions[c] || 0) + 1; } if (xs.length < 100) break; } });
  await mapPool([...heads.values()], 8, async a => { try { const cr = ((await ghJson(`repos/${org}/${a.repo}/commits/${a.sha}/check-runs?per_page=50`)).check_runs || []).find(r => r.name === 'HeadGate' || r.name.endsWith('/ HeadGate')); if (!cr) return; for (const ann of await ghJson(`repos/${org}/${a.repo}/check-runs/${cr.id}/annotations?per_page=100`)) { const m = BUDGET.exec(ann.message || ''); if (m) { budget.tiers[m[2]] = (budget.tiers[m[2]] || 0) + 1; budget.models[m[3]] = (budget.models[m[3]] || 0) + 1; budget.cost += Number(m[5]); budget.covered++; break; } } } catch {} });
  return renderReport({ sinceDate, headgate: fleetStats(hgActs), claude: fleetStats(clActs), coderabbitPrs: new Set(crActs.map(a => `${a.repo}#${a.number}`)).size, runs, budget, cross: overlap(hgActs, clActs) });
}
if (require.main === module) run().then(s => process.stdout.write(`${s}\n`), e => { console.error(e); process.exit(1); });
module.exports = { fleetStats, overlap, renderReport, run };
