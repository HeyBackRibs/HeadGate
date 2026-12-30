#!/usr/bin/env node
'use strict';
const fs = require('node:fs'), path = require('node:path'), { execFileSync } = require('node:child_process');
const { buildPrompt, callProvider, parseFastReviewMarkdown, resolveApiKey } = require('../.github/headgate/scripts/run-fast-review');
const ROOT = path.resolve(__dirname, '..'), MANIFEST = path.join(ROOT, 'tools/headgatectl/Cargo.toml'), BIN_REL = path.join(ROOT, 'tools/headgatectl/target/release/headgatectl'), BIN_DBG = path.join(ROOT, 'tools/headgatectl/target/debug/headgatectl');
function parseArgs(argv) {
  const o = { sample: false, staged: false, dryRun: false, json: false, help: false, diffRange: '', files: [], provider: '', model: '', riskTier: '' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--sample') o.sample = true; else if (a === '--staged') o.staged = true; else if (a === '--dry-run') o.dryRun = true; else if (a === '--json') o.json = true; else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '--diff-range') o.diffRange = argv[++i] || ''; else if (a === '--provider') o.provider = argv[++i] || ''; else if (a === '--model') o.model = argv[++i] || ''; else if (a === '--risk-tier') o.riskTier = argv[++i] || '';
    else if (a === '--files') o.files = String(argv[++i] || '').split(',').map(s => s.trim()).filter(Boolean); else throw new Error(`Unknown option: ${a} (run with --help for usage)`);
  }
  return o;
}
const resolveCtlBin = () => process.env.HEADGATECTL_BIN || [BIN_DBG, BIN_REL].filter(p => fs.existsSync(p)).sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs)[0] || null;
const runCtl = (args, cwd = ROOT) => { const b = resolveCtlBin(); return execFileSync(b || 'cargo', b ? args : ['run', '--quiet', '--manifest-path', MANIFEST, '--', ...args], { cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }); };
const hasKey = (p, e) => p === 'xai' ? !!(e.XAI_API_KEY || e.HEADGATE_XAI_API_KEY) : p === 'openai-compatible' ? !!(e.OPENAI_API_KEY || e.HEADGATE_OPENAI_API_KEY || e.HEADGATE_API_KEY) : !!(e.ANTHROPIC_API_KEY || e.HEADGATE_ANTHROPIC_API_KEY);
async function runLocalReview(opts = {}) {
  const env = opts.env || process.env, cwd = opts.cwd || ROOT, ctl = ['review', '--dry-run', '--json'];
  for (const [k, fl] of [['sample', '--sample'], ['provider', '--provider'], ['model', '--model'], ['riskTier', '--risk-tier']]) if (opts[k]) ctl.push(...(k === 'sample' ? [fl] : [fl, opts[k]]));
  let gitDiff = '', files = opts.files ? [...opts.files] : [];
  if (!opts.sample && !files.length) {
    const base = opts.staged ? ['diff', '--cached'] : opts.diffRange ? ['diff', opts.diffRange] : ['diff', 'HEAD'];
    files = execFileSync('git', [...base, '--name-only'], { cwd, encoding: 'utf8' }).split('\n').map(s => s.trim()).filter(Boolean);
    gitDiff = files.length ? execFileSync('git', base, { cwd, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }) : '';
    if (!files.length) return { mode: 'skipped', provider: opts.provider || 'xai', model: 'none', riskTier: opts.riskTier || 'R1', files: [], preflight: { status: 'no_files', findings: [] }, budgetPlan: JSON.parse(runCtl(['budget-plan', '--provider', opts.provider || 'xai', '--mode', 'gate', '--risk-tier', opts.riskTier || 'R1', '--review-files', '0', '--diff-lines', '0'], cwd)), reason: 'No changed files found to review.' };
  }
  for (const f of files) ctl.push('--file', f);
  const dry = JSON.parse(runCtl(ctl, cwd)), expected = { repository: opts.repository || 'local/preview', prNumber: Number(opts.prNumber || 1), headSha: opts.headSha || 'local-head' };
  const context = `### Changed Files\n${dry.files.map(f => `- ${f}`).join('\n')}\n\n### Budget Plan\n- Provider: ${dry.provider} (${dry.model})\n- Route: ${dry.budgetPlan.review_route} (${dry.budgetPlan.complexity})\n\n### Deterministic Preflight Findings\n${(dry.preflight.findings || []).map(f => `- [${f.rule_id}] (${f.severity}) ${f.path}:${f.line} — ${f.message}`).join('\n') || '- None'}\n\n### Diff\n\`\`\`diff\n${gitDiff || dry.diff || ''}\n\`\`\``;
  const prompt = buildPrompt({ expected, context, riskTier: dry.riskTier });
  if (opts.dryRun || (opts.sample && !opts.apiKey && !hasKey(dry.provider, env) && !opts.fetchImpl)) return { mode: 'dry-run', provider: dry.provider, model: dry.model, riskTier: dry.riskTier, files: dry.files, preflight: dry.preflight, budgetPlan: dry.budgetPlan, promptPreview: prompt.slice(0, 1200) };
  const parsed = parseFastReviewMarkdown(await callProvider({ provider: dry.provider, apiKey: resolveApiKey(dry.provider, opts, env), model: dry.model, prompt, fetchImpl: opts.fetchImpl || fetch, sleep: opts.sleep, baseUrl: opts.baseUrl, store: opts.store, env }), expected, dry.riskTier);
  return { mode: 'live', provider: dry.provider, model: dry.model, riskTier: dry.riskTier, files: dry.files, preflight: dry.preflight, budgetPlan: dry.budgetPlan, review: { event: parsed.event, ledger: parsed.ledger, markdown: parsed.body } };
}
const formatHumanReport = r => [`HeadGate Local Review (${r.mode.toUpperCase()})`, `Provider: ${r.provider} | Model: ${r.model} | Risk Tier: ${r.riskTier}`, `Route: ${r.budgetPlan.review_route} (${r.budgetPlan.complexity}) | Est. Cost: $${r.budgetPlan.estimated_cost_usd}`, '', `Deterministic Preflight (${(r.preflight.findings || []).length} finding(s)):`, ...(r.preflight.findings || []).map(f => `  - [${f.rule_id}] ${f.severity.toUpperCase()} ${f.path}:${f.line} — ${f.message}`), '', ...(r.mode === 'dry-run' ? ['Model Review: skipped (dry-run / offline preview).'] : r.mode === 'skipped' ? [r.reason] : [`Model Verdict: ${r.review.event} | Ledger Findings: ${r.review.ledger.findings.length}`, JSON.stringify(r.review.ledger, null, 2)])].join('\n');
async function main() { const opts = parseArgs(process.argv.slice(2)); if (opts.help) return process.stdout.write('Usage: node scripts/headgate-local-review.js [--sample|--staged|--diff-range A..B|--files p1,p2] [--provider P] [--model M] [--risk-tier R] [--dry-run] [--json]\n'); const res = await runLocalReview(opts); process.stdout.write(opts.json ? `${JSON.stringify(res, null, 2)}\n` : `${formatHumanReport(res)}\n`); }
if (require.main === module) main().catch(e => { console.error(`Error: ${e.message}`); process.exit(1); });
module.exports = { parseArgs, runLocalReview, formatHumanReport };
