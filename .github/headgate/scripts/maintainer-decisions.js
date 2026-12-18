'use strict';

const STATUS = {
  accept: 'ACCEPTED_RISK',
  'by-design': 'BY_DESIGN',
  'false-positive': 'FALSE_POSITIVE',
  'follow-up': 'FOLLOW_UP',
};
const COMMAND = /^\/headgate (accept|by-design|false-positive|follow-up) ([A-Za-z][A-Za-z0-9_-]*-\d+) "([^"\x00-\x1f\x7f-\x9f\u2028\u2029]+)"$/u;

function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)) return NaN;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value.slice(0, -1) + '.000Z' ? time : NaN;
}

function authorized(role) {
  if (role?.permission === 'admin') return (role.role_name ?? 'admin') === 'admin';
  if (role?.permission === 'maintain') return (role.role_name ?? 'maintain') === 'maintain';
  // GitHub reports the built-in maintain role as legacy permission "write".
  return role?.permission === 'write' && role.role_name === 'maintain';
}

// Reviews are already authenticated and their ledgers bound to this PR and commit.
// Check the entire history, including reviews posted after a candidate command.
function target(reviews, id, createdAt) {
  let match;
  for (const review of reviews) {
    if (!Array.isArray(review?.findings)) return;
    let seen = false;
    for (const finding of review.findings) {
      if (typeof finding?.id !== 'string') return;
      if (finding.id.trim().toLowerCase() !== id.toLowerCase()) continue;
      if (seen || finding.id !== id || !(timestamp(review.submitted_at) < createdAt)) return;
      seen = true;
      if (!['CHANGES_REQUESTED', 'COMMENTED', 'APPROVED'].includes(review.state) ||
          typeof review.commit_id !== 'string' || !/^[0-9a-f]{40}$/.test(review.commit_id) ||
          typeof review.body !== 'string' || review.body.includes('<!-- headgate-preflight-review -->')) return;
      const { location, category, severity, source_detector: detector } = finding;
      if (typeof detector !== 'string' || !detector.trim() || /preflight/i.test(detector) || /^PF-/i.test(id) ||
          typeof category !== 'string' || !category.trim() || !['critical', 'high', 'medium', 'low', 'info'].includes(severity)) return;
      const { path, start_line: line } = location || {};
      if (typeof path !== 'string' || !path.trim() || /[\x00-\x1f\\]/.test(path) ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          !Number.isSafeInteger(line) || line <= 0) return;
      if (match && (match.path !== path || match.line !== line || match.category !== category || match.severity !== severity)) return;
      match = { path, line, category, severity, commit: review.commit_id };
    }
  }
  return match;
}

function maintainerDecisions({ reviews, comments, permission, unchanged } = {}) {
  if (!Array.isArray(reviews) || !Array.isArray(comments)) return [];
  const decisions = new Map();
  for (const c of comments) {
    if (typeof c?.body !== 'string' || c.user?.type !== 'User' || c.performed_via_github_app ||
        typeof c.user.login !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(c.user.login) ||
        !Number.isSafeInteger(c.id) || c.id <= 0 || c.created_at !== c.updated_at) continue;
    const parsed = COMMAND.exec(c.body);
    if (!parsed || !parsed[3].trim()) continue;
    const [, verb, id] = parsed;
    const item = target(reviews, id, timestamp(c.created_at));
    if (!item) continue;
    const { path, line, commit } = item;
    try {
      if (!authorized(permission(c.user.login)) || unchanged(commit, path) !== true) continue;
    } catch {
      // Permission or file identity could not be verified. Keep the finding open.
      continue;
    }
    const status = STATUS[verb];
    const conflict = decisions.has(id) && decisions.get(id)?.status !== status;
    decisions.set(id, conflict ? null : { id, path, line, status, comment_id: c.id });
  }
  return [...decisions.values()].filter(Boolean);
}

module.exports = { maintainerDecisions };
