'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { after, before, describe, test } = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const SETTINGS = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude/settings.json'), 'utf8'));

function spawnAsync(cmd, args, { cwd, env, input } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', reject);
    child.on('close', status => {
      resolve({ status, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') });
    });
    if (input !== undefined) child.stdin.write(input);
    child.stdin.end();
  });
}

function cleanEnv(tmp) {
  const env = { ...process.env, TMPDIR: tmp, PATH: tmp + ':' + process.env.PATH };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[key];
  return env;
}

function writeFile(cwd, name, content = '') {
  const file = path.join(cwd, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, { mode: 0o755 });
  return file;
}

function gitIn(cwd, env, ...args) {
  return execFileSync('git', [
    '-c', 'user.name=Test', '-c', 'user.email=test@example.org',
    '-c', 'commit.gpgSign=false', '-c', 'core.hooksPath=/dev/null', ...args,
  ], { cwd, env });
}

describe('verify.sh and Claude hooks', { concurrency: true }, () => {
  let tplRoot;
  let baseTpl;
  let hooksTpl;

  before(() => {
    tplRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'verify tpl-'));
    baseTpl = path.join(tplRoot, 'base');
    hooksTpl = path.join(tplRoot, 'hooks');
    const env = cleanEnv(tplRoot);

    writeFile(baseTpl, 'scripts/verify.sh', fs.readFileSync(path.join(ROOT, 'scripts/verify.sh')));
    gitIn(baseTpl, env, 'init', '-q');
    gitIn(baseTpl, env, 'add', '.');
    gitIn(baseTpl, env, 'commit', '-qm', 'base');

    fs.cpSync(baseTpl, hooksTpl, { recursive: true, preserveTimestamps: true });
    for (const rel of ['.claude/settings.json', '.claude/hooks/verify.cjs']) {
      writeFile(hooksTpl, rel, fs.readFileSync(path.join(ROOT, rel)));
    }
    writeFile(hooksTpl, 'scripts/verify.sh', '#!/bin/sh\necho "$@" >&2\nexit 9\n');
    gitIn(hooksTpl, env, 'add', '.');
    gitIn(hooksTpl, env, 'commit', '-qm', 'hooks');
  });

  after(() => fs.rmSync(tplRoot, { recursive: true, force: true }));

  function fixture(t, tpl = baseTpl) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'verify test-'));
    const cwd = path.join(tmp, 'repo');
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    fs.cpSync(tpl, cwd, { recursive: true, preserveTimestamps: true });
    const env = cleanEnv(tmp);
    const write = (name, content = '') => writeFile(cwd, name, content);
    const git = (...args) => gitIn(cwd, env, ...args);
    const run = (...args) => spawnAsync('./scripts/verify.sh', args, { cwd, env });
    return { cwd, env, git, run, write };
  }

  function hooks(t) {
    const ctx = fixture(t, hooksTpl);
    for (const key of ['CI', 'GITHUB_ACTIONS', 'HEADGATE_RUNTIME']) delete ctx.env[key];
    function invoke(event, input, extraEnv = {}) {
      const { command } = SETTINGS.hooks[event][0].hooks[0];
      return spawnAsync('/bin/sh', ['-c', command], {
        cwd: ctx.cwd,
        env: { ...ctx.env, ...extraEnv, CLAUDE_PROJECT_DIR: ctx.cwd },
        input: typeof input === 'string' ? input : JSON.stringify({ hook_event_name: event, ...input }),
      });
    }
    return { invoke, write: ctx.write, cwd: ctx.cwd };
  }

  test('clean tree, docs, staged and untracked changes, committed base', async t => {
    const { run, git, write } = fixture(t);
    assert.equal((await run()).stdout, 'PASS (no changes)\n');
    write('README.md');
    assert.match((await run('--dry-run')).stdout.trim(), /docs-only/);
    write('scripts/tool.js');
    git('add', '.');
    assert.match((await run('--dry-run')).stdout.trim(), /test-js$/);
    git('commit', '-qm', 'change');
    write('tools/headgatectl/src/main.rs');
    const [plan, headPlan, relPlan, bad] = await Promise.all([
      run('--base', 'HEAD~1', '--dry-run'),
      run('--dry-run'),
      run('--release', '--dry-run'),
      run('--base', 'bad-ref'),
    ]);
    assert.equal(plan.status, 0, plan.stderr);
    assert.match(plan.stdout, /headgatectl-parity test-js test-guard/);
    assert.match(headPlan.stdout, /headgatectl-build-dev headgatectl-parity test-js test-guard/);
    assert.match(relPlan.stdout, /headgatectl-build headgatectl-parity test-js test-guard/);
    assert.notEqual(bad.status, 0);
  });

  test('full plan, compact success and first failure with bounded tail and complete log', async t => {
    const { run, write, cwd, env } = fixture(t);
    const command = write('../make', '#!/bin/sh\necho noisy\n');
    write('scripts/a.js');
    const [plan, relPlan, ok] = await Promise.all([
      run('--full', '--dry-run'),
      run('--full', '--release', '--dry-run'),
      run(),
    ]);
    assert.match(plan.stdout, /headgatectl-fmt headgatectl-lint headgatectl-test headgatectl-build-dev headgatectl-parity test-js test-guard/);
    assert.match(relPlan.stdout, /headgatectl-fmt headgatectl-lint headgatectl-test headgatectl-build headgatectl-parity test-js test-guard/);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /^PASS \[1\/1\].*\n$/);
    assert.doesNotMatch(ok.stdout, /noisy/);
    assert.deepEqual(fs.readdirSync(env.TMPDIR).filter(n => n.startsWith('headgate-verify.')), []);
    fs.writeFileSync(command, `#!/bin/sh
echo called >> calls
echo first-line
i=0
while [ "$i" -lt 80 ]; do echo "error $i" >&2; i=$((i+1)); done
exit 17
`);
    const failure = await run('--full');
    assert.equal(failure.status, 17);
    assert.equal(fs.readFileSync(path.join(cwd, 'calls'), 'utf8'), 'called\n');
    assert.match(failure.stderr, /FAIL headgatectl-fmt/);
    assert.match(failure.stderr, /error 79/);
    assert.doesNotMatch(failure.stderr, /first-line/);
    assert.ok(failure.stderr.trim().split('\n').length <= 42);
    const log = failure.stderr.match(/log: (.*)/)[1];
    assert.match(fs.readFileSync(log, 'utf8'), /first-line/);
  });

  test('Stop ignores clean trees and retries, surfaces a failure once', async t => {
    const { invoke, write } = hooks(t);
    const stop = active => invoke('Stop', { stop_hook_active: active });
    assert.equal((await stop(false)).status, 0);
    write('README.md');
    assert.equal((await stop(false)).status, 0);
    for (const name of ['.github/headgate/prompts/common.md', '.github/headgate/.claude/rules/review.md', '.claude/local.md']) {
      const file = write(name);
      assert.equal((await stop()).status, 2, name);
      fs.unlinkSync(file);
    }
    write('scripts/tool.js');
    const [retry, failure] = await Promise.all([stop(true), stop(false)]);
    assert.equal(retry.status, 0);
    assert.equal(failure.status, 2);
    assert.match(failure.stderr, /--changed/);
  });

  test('hooks ignore invalid stdin and CI sessions', async t => {
    const { invoke, write } = hooks(t);
    write('setup.json');
    const stdinChecks = Promise.all(['', '{bad', 'null', '42'].map(async input => {
      const result = await invoke('Stop', input);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stderr, '');
    }));
    const envChecks = Promise.all(['CI', 'GITHUB_ACTIONS', 'HEADGATE_RUNTIME'].map(async key => {
      assert.equal((await invoke('Stop', { stop_hook_active: false }, { [key]: '1' })).status, 0, key);
    }));
    await Promise.all([stdinChecks, envChecks]);
  });

  test('PostToolUse formats only the edited Rust file with the crate config', async t => {
    const { invoke, write } = hooks(t);
    const edit = file => invoke('PostToolUse', { tool_name: 'Edit', tool_input: { file_path: file } });
    write('tools/headgatectl/rustfmt.toml', 'edition = "2021"\n');
    write('tools/headgatectl/Cargo.toml', '[package]\nname="sample"\nversion="0.1.0"\nedition="2021"\n');
    const dirty = 'pub fn untouched( ) { }';
    const sibling = write('tools/headgatectl/src/other.rs', dirty);
    const outside = write('../outside.rs', dirty);
    const doc = write('doc.md', dirty);
    const file = write('tools/headgatectl/src/lib.rs', 'mod other;\npub async fn hello( ) { }');
    const [, , result] = await Promise.all([edit(outside), edit(doc), edit(file)]);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.readFileSync(file, 'utf8'), 'mod other;\npub async fn hello() {}\n');
    for (const other of [sibling, outside, doc]) assert.equal(fs.readFileSync(other, 'utf8'), dirty);
    write('../rustfmt', '#!/bin/sh\necho partial\nexit 1\n');
    await edit(sibling);
    assert.equal(fs.readFileSync(sibling, 'utf8'), dirty);
  });

  test('invalid arguments cannot start a build', async t => {
    const { run } = fixture(t);
    await Promise.all(
      [['--changed', '--full'], ['--full', '--changed'], ['--base'], ['--base', '--full'], ['--base', '--release'], ['--bad']].map(async args => {
        const result = await run(...args);
        assert.equal(result.status, 2, args.join(' '));
        assert.match(result.stderr, /Usage:/);
      }),
    );
  });

  test('prompts and review rules select JS only', async t => {
    const { run, write } = fixture(t);
    for (const name of ['.github/headgate/prompts/common.md', '.github/headgate/.claude/rules/example.md']) {
      const file = write(name);
      assert.equal((await run('--dry-run')).stdout.trim(), 'PLAN: test-js');
      fs.unlinkSync(file);
    }
  });

  test('golden parity and mixed JS paths', async t => {
    const { run, write } = fixture(t);
    write('.github/headgate/tests/golden/fixtures/example.json');
    assert.match((await run('--dry-run')).stdout, /headgatectl-parity test-js test-guard/);
    write('.github/headgate/scripts/helper.js');
    assert.match((await run('--dry-run')).stdout, /headgatectl-parity test-js test-guard/);
  });
});
