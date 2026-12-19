'use strict';

if (process.env.CI || process.env.GITHUB_ACTIONS || process.env.HEADGATE_RUNTIME) process.exit(0);

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const cwd = path.resolve(__dirname, '../..');
let event;
try {
  event = JSON.parse(fs.readFileSync(0, 'utf8'));
} catch {
  process.exit(0);
}
if (!event || typeof event !== 'object') process.exit(0);

if (event.hook_event_name === 'Stop') {
  if (event.stop_hook_active === true) process.exit(0);
  const status = spawnSync('git', ['status', '--porcelain=v1', '-z', '--no-renames', '-uall'],
    { cwd, encoding: 'utf8' });
  if (status.status === 0 && !status.stdout.split('\0').some(entry => {
    const file = entry.slice(3);
    return file && (!file.endsWith('.md') || file.startsWith('tools/headgatectl/')
      || file.startsWith('.github/headgate/') || file.startsWith('.claude/'));
  })) process.exit(0);

  const result = spawnSync('./scripts/verify.sh', ['--changed'], { cwd, stdio: ['ignore', 'ignore', 'inherit'] });
  if (result.error) console.error(result.error.message);
  process.exit(result.status === 0 ? 0 : 2);
}

const file = event.tool_input?.file_path;
if (event.hook_event_name !== 'PostToolUse' || !['Edit', 'Write'].includes(event.tool_name)
    || typeof file !== 'string' || !path.isAbsolute(file) || !fs.existsSync(file)) process.exit(0);
const real = fs.realpathSync(file);
if (!real.startsWith(cwd + path.sep) || !fs.statSync(real).isFile()) process.exit(0);
if (/^tools\/headgatectl\/(src|tests)\/.*\.rs$/.test(path.relative(cwd, real))) {
  const src = fs.readFileSync(real, 'utf8');
  const fmt = spawnSync('rustfmt', ['--emit', 'stdout', '--config-path', path.join(cwd, 'tools/headgatectl')],
    { cwd, input: src, encoding: 'utf8', timeout: 1000 });
  if (fmt.status === 0 && typeof fmt.stdout === 'string' && fmt.stdout !== src && fs.readFileSync(real, 'utf8') === src) {
    fs.writeFileSync(real, fmt.stdout);
  }
}
