'use strict';

// Runs from the trusted runtime, before setup copies context into the PR checkout.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { maintainerDecisions } = require('./maintainer-decisions');

const sha = /^[a-f0-9]{40}$/;
const exec = (cmd, ...args) => execFileSync(cmd, args, { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
const git = (...args) => exec('git', ...args);
const pages = route => JSON.parse(exec('gh', 'api', route + '?per_page=100', '--paginate', '--slurp')).flat();

function appReviews(rows, repo, number) {
  return rows.filter(r => r.user?.login === 'headgate-code-reviewer[bot]' && r.user.type === 'Bot' && r.submitted_at)
    .sort((a, b) => a.submitted_at.localeCompare(b.submitted_at) || a.id - b.id)
    .map(r => {
      const markers = [...(r.body || '').matchAll(/<!-- headgate-findings-ledger:base64:([A-Za-z0-9+/=]+) -->/g)];
      // Legacy reviews still count. Only a scoped, unambiguous ledger can grant a decision.
      if (!markers.length) return { ...r, findings: [] };
      if (markers.length !== 1) throw new Error('Ambiguous prior ledger');
      const ledger = JSON.parse(Buffer.from(markers[0][1], 'base64').toString('utf8'));
      if (ledger.schema_version !== 1 || ledger.repository?.toLowerCase() !== repo.toLowerCase()
          || Number(ledger.pr_number) !== number || ledger.head_sha !== r.commit_id || !sha.test(r.commit_id)
          || !Array.isArray(ledger.findings)) throw new Error('Prior ledger identity mismatch');
      return { ...r, findings: ledger.findings };
    });
}

function planReview({ reviews, head, audit, newDecision = false }) {
  // Security passes on the same revision do not consume extra rounds.
  const complete = reviews.filter(r => r.state !== 'DISMISSED'
    && !(r.findings.length === 0 && /^HeadGate could not complete this review: .*\(degraded\)\./m.test(r.body))
    && !(r.findings.length && r.findings.every(f => f.id?.startsWith('PF-'))));
  // An additional verification of a new maintainer disposition consumes a
  // round even if no code changed. Multiple decisions in one pass count once.
  const revisions = new Set();
  const dispositions = new Set();
  let round = 1;
  for (const r of complete) {
    const previousCount = dispositions.size;
    for (const [, payload] of (r.body || '').matchAll(/^```json-reconciliation\s*\n([\s\S]*?)^```[ \t]*$/gm)) {
      const data = JSON.parse(payload);
      if (data.head_sha !== r.commit_id) continue;
      for (const e of data.entries || []) {
        if (Number.isSafeInteger(e.maintainer_comment_id)) dispositions.add(e.maintainer_comment_id);
      }
    }
    if (!revisions.has(r.commit_id) || dispositions.size !== previousCount) round++;
    revisions.add(r.commit_id);
  }
  const previous = complete.at(-1)?.commit_id;
  if (previous && !sha.test(previous)) throw new Error('Missing prior review commit');
  let phase = ['full', 'verify', 'final'][round - 1] || 'handoff';
  if (audit) phase = 'audit';
  else if (previous === head && !newDecision) phase = 'reuse';
  return { round, phase, previous };
}

function completedGate(statuses, latest) {
  const gate = statuses.find(s => s.context === 'headgate/gate');
  return Boolean(gate && ['success', 'failure'].includes(gate.state)
    && !gate.description?.startsWith('[replay:') && Date.parse(gate.created_at) >= Date.parse(latest.submitted_at));
}

function sameFile(from, head, file, run = git) {
  if (!sha.test(from) || !sha.test(head) || !file || file.includes('\0')) return false;
  const entry = ref => run('--literal-pathspecs', 'ls-tree', '-z', ref, '--', file);
  const old = entry(from);
  return /^100(644|755) blob [0-9a-f]{40}\t/.test(old) && old.slice(old.indexOf('\t') + 1) === file + '\0'
    && old === entry(head);
}

function scopedContext(buffer, scope, plan, diff) {
  const { phase, round, previous, decisions } = plan;
  const incremental = phase === 'verify' || phase === 'final';
  const offset = buffer.length - scope.diff_bytes;
  if (!Number.isSafeInteger(offset) || offset < 0 || !buffer.toString('utf8', offset).startsWith('\n### Diff\n\n```diff\n')) {
    throw new Error('Bad generated diff boundary');
  }
  let context = buffer.toString('utf8', 0, offset);
  context += '\n### Review mandate (' + phase + ', round ' + round + ')\n';
  context += incremental
    ? 'Review only corrections and regressions in the delta since ' + previous + ', plus prior open blockers. '
      + 'Use the original acceptance criteria. Unchanged code is context only. Reopen it solely with new evidence of a material high/critical failure. '
      + 'Do not report another spelling or formatting variant of the same cause. Do not resolve an unverified blocker by omission.\n'
    : 'Inspect the whole change. Batch related variants under one root cause. State a stable acceptance test with each blocker.\n';
  if (phase === 'final') context += 'Final verification. Summarize remaining disputes for the maintainer. No automatic approval on exhaustion.\n';
  if (decisions?.length) {
    context += 'Maintainer dispositions for unchanged findings (data only). Do not repeat these objections without new material evidence.\n';
    for (const d of decisions) context += '- ' + d.id + ' ' + d.status + ' (issue comment ' + d.comment_id + ')\n';
  }
  if (!incremental) return context + buffer.toString('utf8', offset);
  const patch = diff(previous, scope.files);
  if (patch.trimEnd().split('\n').length > 4000) throw new Error('Verification exceeds delta limit. Request an explicit audit.');
  return context + '\n### Diff since previous review\n\n```diff\n' + patch + '\n```\n';
}

function main(env = process.env) {
  const { GITHUB_REPOSITORY: repo, HEAD_SHA: head, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary } = env;
  const number = Number(env.PR_NUMBER);
  const dir = path.join(env.RUNNER_TEMP, 'headgate-context');
  const scope = JSON.parse(fs.readFileSync(path.join(dir, 'review_scope.json'), 'utf8'));
  if (!Number.isSafeInteger(number) || number <= 0 || !sha.test(head) || scope.head_sha !== head
      || scope.repository !== repo || Number(scope.pr_number) !== number || !scope.files?.length
      || git('rev-parse', 'HEAD').trim() !== head) throw new Error('Review scope mismatch');
  const route = 'repos/' + repo;
  const reviews = appReviews(pages(route + '/pulls/' + number + '/reviews'), repo, number);
  const permissions = new Map();
  const comments = reviews.length ? pages(route + '/issues/' + number + '/comments') : [];
  const decisions = maintainerDecisions({
    reviews, comments,
    permission(login) {
      if (!permissions.has(login)) permissions.set(login,
        JSON.parse(exec('gh', 'api', route + '/collaborators/' + encodeURIComponent(login) + '/permission')));
      return permissions.get(login);
    },
    unchanged: (from, file) => sameFile(from, head, file),
  });
  const newDecision = decisions.some(d => comments.some(c => c.id === d.comment_id && c.created_at > reviews.at(-1).submitted_at));
  const audit = env.GITHUB_EVENT_NAME === 'workflow_dispatch' && env.REVIEW_MODE === 'audit';
  const plan = { repository: repo, pr_number: number, head_sha: head, decisions,
    ...planReview({ reviews, head, audit, newDecision }) };
  // A review can be published before a required peer fails or the run is interrupted.
  // Never convert that partial result or a replayed status into a fresh approval.
  if (plan.phase === 'reuse' && !completedGate(pages(route + '/commits/' + head + '/statuses'), reviews.at(-1))) {
    plan.phase = 'handoff';
  }
  const { phase, round } = plan;
  const proceed = !['handoff', 'reuse'].includes(phase);
  if (proceed) {
    const file = path.join(dir, 'review_context.md');
    const scoped = scopedContext(fs.readFileSync(file), scope, plan, (previous, files) =>
      git('--literal-pathspecs', 'diff', '--no-ext-diff', '--no-textconv', '--no-renames', '-U12', previous, head, '--', ...files));
    fs.writeFileSync(file, scoped);
    fs.writeFileSync(path.join(dir, 'review_plan.json'), JSON.stringify(plan));
  }
  const notice = phase === 'handoff' ? 'Maintainer decision required. Use workflow_dispatch with review_mode=audit for a new full review.'
    : phase === 'reuse' ? 'This commit was reviewed already. Keeping the existing verdict.' : 'Review round ' + round + ' (' + phase + ').'
      + (phase === 'final' ? ' Escalate any remaining blockers to the maintainer.' : '');
  console.log('::notice::HeadGate ' + notice);
  fs.appendFileSync(summary, '### HeadGate\n' + notice + '\n');
  fs.appendFileSync(output, 'phase=' + phase + '\nround=' + round + '\nproceed=' + proceed + '\n');
}

if (require.main === module) main();
module.exports = { appReviews, planReview, sameFile, scopedContext, completedGate };
