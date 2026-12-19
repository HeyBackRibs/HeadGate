'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

function fixture(t) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'verify test-'));
  const cwd = path.join(tmp, 'repo');
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const env = { ...process.env, TMPDIR: tmp, PATH: tmp + ':' + process.env.PATH };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[key];
  function write(name, content = '') {
    const file = path.join(cwd, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content, { mode: 0o755 });
    return file;
  }
  function copy(name) {
    write(name, fs.readFileSync(path.join(__dirname, '..', name)));
  }
  const git = (...args) => execFileSync('git', [
    '-c', 'user.name=Test', '-c', 'user.email=test@example.org',
    '-c', 'commit.gpgSign=false', '-c', 'core.hooksPath=/dev/null', ...args,
  ], { cwd, env });
  copy('scripts/verify.sh');
  git('init', '-q');
  git('add', '.');
  git('commit', '-qm', 'base');
  const run = (...args) => spawnSync('./scripts/verify.sh', args, { cwd, env, encoding: 'utf8' });
  return { cwd, env, git, run, write, copy };
}

test('clean tree, docs, staged and untracked changes, committed base', t => {
  const { run, git, write } = fixture(t);
  assert.equal(run().stdout, 'PASS (no changes)\n');
  write('README.md');
  assert.match(run('--dry-run').stdout.trim(), /docs-only/);
  write('scripts/tool.js');
  git('add', '.');
  assert.match(run('--dry-run').stdout.trim(), /test-js$/);
  git('commit', '-qm', 'change');
  write('tools/headgatectl/src/main.rs');
  const plan = run('--base', 'HEAD~1', '--dry-run');
  assert.equal(plan.status, 0, plan.stderr);
  assert.match(plan.stdout, /headgatectl-parity test-js test-guard/);
  assert.doesNotMatch(run('--dry-run').stdout.trim(), /test-js/);
  assert.notEqual(run('--base', 'bad-ref').status, 0);
});

test('full plan, compact success and first failure with bounded tail and complete log', t => {
  const { run, write, cwd } = fixture(t);
  const command = write('../make', '#!/bin/sh\necho noisy\n');
  write('scripts/a.js');
  const plan = run('--full', '--dry-run');
  assert.match(plan.stdout, /headgatectl-fmt headgatectl-lint headgatectl-test headgatectl-build headgatectl-parity test-js test-guard/);
  const ok = run();
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^PASS \[1\/1\].*\n$/);
  assert.doesNotMatch(ok.stdout, /noisy/);
  fs.writeFileSync(command, `#!/bin/sh
echo called >> calls
echo first-line
i=0
while [ "$i" -lt 80 ]; do echo "error $i" >&2; i=$((i+1)); done
exit 17
`);
  const failure = run('--full');
  assert.equal(failure.status, 17);
  assert.equal(fs.readFileSync(path.join(cwd, 'calls'), 'utf8'), 'called\n');
  assert.match(failure.stderr, /FAIL headgatectl-fmt/);
  assert.match(failure.stderr, /error 79/);
  assert.doesNotMatch(failure.stderr, /first-line/);
  assert.ok(failure.stderr.trim().split('\n').length <= 42);
  const log = failure.stderr.match(/log: (.*)/)[1];
  assert.match(fs.readFileSync(log, 'utf8'), /first-line/);
});

function hooks(t) {
  const { cwd, env, write, copy, git } = fixture(t);
  copy('.claude/settings.json');
  copy('.claude/hooks/verify.cjs');
  const settings = JSON.parse(fs.readFileSync(path.join(cwd, '.claude/settings.json')));
  write('scripts/verify.sh', '#!/bin/sh\necho "$@" >&2\nexit 9\n');
  git('add', '.');
  git('commit', '-qm', 'hooks');
  function invoke(event, input) {
    const { command } = settings.hooks[event][0].hooks[0];
    return spawnSync('/bin/sh', ['-c', command], {
      cwd, env: { ...env, CLAUDE_PROJECT_DIR: cwd }, encoding: 'utf8',
      input: JSON.stringify({ hook_event_name: event, ...input }),
    });
  }
  return { invoke, write, cwd };
}

test('Stop ignores clean trees and retries, surfaces a failure once', t => {
  const { invoke, write } = hooks(t);
  const stop = active => invoke('Stop', { stop_hook_active: active });
  assert.equal(stop(false).status, 0);
  write('README.md');
  assert.equal(stop(false).status, 0);
  write('scripts/tool.js');
  assert.equal(stop(true).status, 0);
  const failure = stop(false);
  assert.equal(failure.status, 2);
  assert.match(failure.stderr, /--changed/);
});

test('PostToolUse limits formatting to relevant project files', t => {
  const { invoke, write, cwd } = hooks(t);
  const edit = file => invoke('PostToolUse', { tool_name: 'Edit', tool_input: { file_path: file } });
  const marker = path.join(cwd, 'formatted');
  write('../cargo', '#!/bin/sh\necho "$@" > formatted\n');
  edit(write('doc.md'));
  edit(write('../outside.rs'));
  assert.ok(!fs.existsSync(marker));
  const result = edit(write('tools/headgatectl/src/main.rs'));
  assert.equal(result.status, 0, result.stderr);
  assert.match(fs.readFileSync(marker, 'utf8'), /fmt --manifest-path tools\/headgatectl\/Cargo.toml/);
});

test('invalid arguments cannot start a build', t => {
  const { run } = fixture(t);
  for (const args of [['--changed', '--full'], ['--full', '--changed'], ['--base'], ['--base', '--full'], ['--bad']]) {
    const result = run(...args);
    assert.equal(result.status, 2, args.join(' '));
    assert.match(result.stderr, /Usage:/);
  }
});

test('golden parity and mixed JS paths', t => {
  const { run, write } = fixture(t);
  write('.github/headgate/tests/golden/fixtures/example.json');
  const plan = run('--dry-run');
  assert.match(plan.stdout, /headgatectl-parity test-guard/);
  assert.doesNotMatch(plan.stdout, /test-js/);
  write('.github/headgate/scripts/helper.js');
  assert.match(run('--dry-run').stdout, /headgatectl-parity test-js test-guard/);
});
