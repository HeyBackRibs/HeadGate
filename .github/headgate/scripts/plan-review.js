'use strict';
const fs = require('node:fs'), path = require('node:path'), { execFileSync } = require('node:child_process');
const sha = /^[a-f0-9]{40}$/, exec = (c, ...a) => execFileSync(c, a, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const git = (...a) => exec('git', ...a), pages = r => JSON.parse(exec('gh', 'api', r + '?per_page=100', '--paginate', '--slurp')).flat();
const CMD = /^\/headgate (accept|by-design|false-positive|follow-up) ([A-Za-z][A-Za-z0-9_-]*-\d+) "([^"\x00-\x1f\x7f-\x9f\u2028\u2029]+)"$/u;
const STATUS = { accept: 'ACCEPTED_RISK', 'by-design': 'BY_DESIGN', 'false-positive': 'FALSE_POSITIVE', 'follow-up': 'FOLLOW_UP' };
const tsMs = v => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(v) && new Date(Date.parse(v)).toISOString() === v.slice(0, -1) + '.000Z' ? Date.parse(v) : NaN;
const authorized = r => r?.permission === 'admin' ? (r.role_name ?? 'admin') === 'admin' : r?.permission === 'maintain' ? (r.role_name ?? 'maintain') === 'maintain' : r?.permission === 'write' && r.role_name === 'maintain';
function target(reviews, id, createdAt) {
  let match;
  for (const r of reviews) {
    if (!Array.isArray(r?.findings)) return;
    let seen = false;
    for (const f of r.findings) {
      if (typeof f?.id !== 'string') return;
      if (f.id.trim().toLowerCase() !== id.toLowerCase()) continue;
      if (seen || f.id !== id || !(tsMs(r.submitted_at) < createdAt)) return;
      seen = true;
      const { location, category, severity, source_detector: det } = f, { path: p, start_line: line } = location || {};
      if (!['CHANGES_REQUESTED', 'COMMENTED', 'APPROVED'].includes(r.state) || typeof r.commit_id !== 'string' || !sha.test(r.commit_id) || typeof r.body !== 'string' || r.body.includes('<!-- headgate-preflight-review -->') || typeof det !== 'string' || !det.trim() || /preflight/i.test(det) || /^PF-/i.test(id) || typeof category !== 'string' || !category.trim() || !['critical', 'high', 'medium', 'low', 'info'].includes(severity) || typeof p !== 'string' || !p.trim() || /[\x00-\x1f\\]/.test(p) || p.split('/').some(x => !x || x === '.' || x === '..') || !Number.isSafeInteger(line) || line <= 0) return;
      if (match && (match.path !== p || match.line !== line || match.category !== category || match.severity !== severity)) return;
      match = { path: p, line, category, severity, commit: r.commit_id };
    }
  }
  return match;
}
function maintainerDecisions({ reviews, comments, permission, unchanged } = {}) {
  if (!Array.isArray(reviews) || !Array.isArray(comments)) return [];
  const d = new Map();
  for (const c of comments) {
    if (typeof c?.body !== 'string' || c.user?.type !== 'User' || c.performed_via_github_app || typeof c.user.login !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(c.user.login) || !Number.isSafeInteger(c.id) || c.id <= 0 || c.created_at !== c.updated_at) continue;
    const m = CMD.exec(c.body), item = m && m[3].trim() && target(reviews, m[2], tsMs(c.created_at)); if (!item) continue;
    try { if (!authorized(permission(c.user.login)) || unchanged(item.commit, item.path) !== true) continue; } catch { continue; }
    const id = m[2], st = STATUS[m[1]]; d.set(id, d.has(id) && d.get(id)?.status !== st ? null : { id, path: item.path, line: item.line, status: st, comment_id: c.id });
  }
  return [...d.values()].filter(Boolean);
}
const appReviews = (rows, repo, num) => rows.filter(r => r.user?.login === 'headgate-code-reviewer[bot]' && r.user.type === 'Bot' && r.submitted_at).sort((a, b) => a.submitted_at.localeCompare(b.submitted_at) || a.id - b.id).map(r => {
  const m = [...(r.body || '').matchAll(/<!-- headgate-findings-ledger:base64:([A-Za-z0-9+/=]+) -->/g)]; if (!m.length) return { ...r, findings: [] }; if (m.length !== 1) throw new Error('Ambiguous prior ledger');
  const l = JSON.parse(Buffer.from(m[0][1], 'base64').toString('utf8')); if (l.schema_version !== 1 || l.repository?.toLowerCase() !== repo.toLowerCase() || Number(l.pr_number) !== num || l.head_sha !== r.commit_id || !sha.test(r.commit_id) || !Array.isArray(l.findings)) throw new Error('Prior ledger identity mismatch');
  return { ...r, findings: l.findings };
});
function planReview({ reviews, head, audit, newDecision = false }) {
  const complete = reviews.filter(r => r.state !== 'DISMISSED' && !(r.findings.length === 0 && /^HeadGate could not complete this review: .*\(degraded\)\./m.test(r.body)) && !(r.findings.length && r.findings.every(f => f.id?.startsWith('PF-'))));
  const revs = new Set(), disp = new Set(); let round = 1;
  for (const r of complete) { const prev = disp.size; for (const [, p] of (r.body || '').matchAll(/^```json-reconciliation\s*\n([\s\S]*?)^```[ \t]*$/gm)) { const d = JSON.parse(p); if (d.head_sha === r.commit_id) for (const e of d.entries || []) if (Number.isSafeInteger(e.maintainer_comment_id)) disp.add(e.maintainer_comment_id); } if (!revs.has(r.commit_id) || disp.size !== prev) round++; revs.add(r.commit_id); }
  const previous = complete.at(-1)?.commit_id; if (previous && !sha.test(previous)) throw new Error('Missing prior review commit');
  return { round, phase: audit ? 'audit' : previous === head && !newDecision ? 'reuse' : ['full', 'verify', 'final'][round - 1] || 'handoff', previous };
}
const completedGate = (statuses, latest) => Boolean((g => g && ['success', 'failure'].includes(g.state) && !g.description?.startsWith('[replay:') && Date.parse(g.created_at) >= Date.parse(latest.submitted_at))(statuses.find(s => s.context === 'headgate/gate')));
const sameFile = (from, head, file, run = git) => !!(sha.test(from) && sha.test(head) && file && !file.includes('\0') && (o => /^100(644|755) blob [0-9a-f]{40}\t/.test(o) && o.slice(o.indexOf('\t') + 1) === file + '\0' && o === run('--literal-pathspecs', 'ls-tree', '-z', head, '--', file))(run('--literal-pathspecs', 'ls-tree', '-z', from, '--', file)));
function scopedContext(buffer, scope, plan, diff) {
  const { phase, round, previous, decisions } = plan, inc = phase === 'verify' || phase === 'final', off = buffer.length - scope.diff_bytes;
  if (!Number.isSafeInteger(off) || off < 0 || !buffer.toString('utf8', off).startsWith('\n### Diff\n\n```diff\n')) throw new Error('Bad generated diff boundary');
  let ctx = buffer.toString('utf8', 0, off) + `\n### Review mandate (${phase}, round ${round})\n` + (inc ? `Review only corrections and regressions in the delta since ${previous}, plus prior open blockers. Unchanged code is context only.\n` : 'Inspect the whole change. Batch related variants under one root cause.\n') + (phase === 'final' ? 'Final verification. Summarize remaining disputes for the maintainer.\n' : '') + (decisions?.length ? 'Maintainer dispositions (data only):\n' + decisions.map(d => `- ${d.id} ${d.status} (issue comment ${d.comment_id})\n`).join('') : '');
  if (!inc) return ctx + buffer.toString('utf8', off);
  const patch = diff(previous, scope.files); if (patch.trimEnd().split('\n').length > 4000) throw new Error('Verification exceeds delta limit. Request an explicit audit.');
  return ctx + '\n### Diff since previous review\n\n```diff\n' + patch + '\n```\n';
}
function main(env = process.env) {
  const { GITHUB_REPOSITORY: repo, HEAD_SHA: head, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary } = env, number = Number(env.PR_NUMBER), dir = path.join(env.RUNNER_TEMP, 'headgate-context'), scope = JSON.parse(fs.readFileSync(path.join(dir, 'review_scope.json'), 'utf8'));
  if (!Number.isSafeInteger(number) || number <= 0 || !sha.test(head) || scope.head_sha !== head || scope.repository !== repo || Number(scope.pr_number) !== number || !scope.files?.length || git('rev-parse', 'HEAD').trim() !== head) throw new Error('Review scope mismatch');
  const route = 'repos/' + repo, reviews = appReviews(pages(route + '/pulls/' + number + '/reviews'), repo, number), perms = new Map(), comments = reviews.length ? pages(route + '/issues/' + number + '/comments') : [];
  const decisions = maintainerDecisions({ reviews, comments, unchanged: (from, f) => sameFile(from, head, f), permission: l => perms.has(l) ? perms.get(l) : perms.set(l, JSON.parse(exec('gh', 'api', `${route}/collaborators/${encodeURIComponent(l)}/permission`))).get(l) });
  const plan = { repository: repo, pr_number: number, head_sha: head, decisions, ...planReview({ reviews, head, audit: env.GITHUB_EVENT_NAME === 'workflow_dispatch' && env.REVIEW_MODE === 'audit', newDecision: decisions.some(d => comments.some(c => c.id === d.comment_id && c.created_at > reviews.at(-1).submitted_at)) }) };
  if (plan.phase === 'reuse' && !completedGate(pages(route + '/commits/' + head + '/statuses'), reviews.at(-1))) plan.phase = 'handoff';
  const { phase, round } = plan, proceed = !['handoff', 'reuse'].includes(phase), file = path.join(dir, 'review_context.md');
  if (proceed) { fs.writeFileSync(file, scopedContext(fs.readFileSync(file), scope, plan, (prev, files) => git('--literal-pathspecs', 'diff', '--no-ext-diff', '--no-textconv', '--no-renames', '-U12', prev, head, '--', ...files))); fs.writeFileSync(path.join(dir, 'review_plan.json'), JSON.stringify(plan)); }
  const notice = phase === 'handoff' ? 'Maintainer decision required.' : phase === 'reuse' ? 'This commit was reviewed already.' : `Review round ${round} (${phase}).`;
  console.log('::notice::HeadGate ' + notice); fs.appendFileSync(summary, '### HeadGate\n' + notice + '\n'); fs.appendFileSync(output, `phase=${phase}\nround=${round}\nproceed=${proceed}\n`);
}
if (require.main === module) main();
module.exports = { appReviews, planReview, sameFile, scopedContext, completedGate, maintainerDecisions };
