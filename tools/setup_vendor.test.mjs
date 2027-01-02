// Pass 47: setup_vendor.sh blessed trees forge would not compile as
// pinned — skip-worktree/assume-unchanged bits hid on-disk edits from
// the tracked-diff check, untracked files and uninitialized
// submodules passed, inherited GIT_* env redirected the checks, and
// a real submodule checkout (.git as a file) was refused outright.
// Each case builds a throwaway repo and runs the real script with
// only its PIN line rewritten to the fixture commit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, renameSync, rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const script = readFileSync(new URL('./setup_vendor.sh', import.meta.url), 'utf8');

function git(cwd, ...args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

function fixture({ submodule = false } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'pq-setup-vendor-'));
  const vendor = join(root, 'vendor-verity');
  mkdirSync(join(root, 'tools'));
  mkdirSync(join(vendor, 'src'), { recursive: true });
  git(vendor, 'init', '-q');
  git(vendor, 'config', 'user.email', 't@t');
  git(vendor, 'config', 'user.name', 't');
  if (submodule) {
    const sub = join(root, 'subsrc');
    mkdirSync(sub);
    git(sub, 'init', '-q');
    git(sub, 'config', 'user.email', 't@t');
    git(sub, 'config', 'user.name', 't');
    writeFileSync(join(sub, 'S.sol'), 'contract S{}\n');
    git(sub, 'add', '-A');
    git(sub, 'commit', '-qm', 's');
    // Fixture setup only; the script under test never allows file://.
    git(vendor, '-c', 'protocol.file.allow=always',
      'submodule', 'add', '-q', sub, 'lib/sub');
  }
  writeFileSync(join(vendor, 'src', 'A.sol'), 'contract A{}\n');
  git(vendor, 'add', '-A');
  git(vendor, 'commit', '-qm', 'init');
  const pin = git(vendor, 'rev-parse', 'HEAD');
  writeFileSync(join(root, 'tools', 'setup_vendor.sh'),
    script.replace(/^PIN=.*$/m, `PIN=${pin}`));
  return { root, vendor };
}

function run(root, env = {}) {
  return spawnSync('bash', ['tools/setup_vendor.sh'],
    { cwd: root, encoding: 'utf8', env: { ...process.env, ...env } });
}

test('pass 47: clean tree and .git-file (submodule) tree are blessed', () => {
  const { root, vendor } = fixture();
  try {
    assert.equal(run(root).status, 0);
    // `git clone --recurse-submodules` leaves .git as a gitdir file.
    renameSync(join(vendor, '.git'), join(root, 'gitdir_real'));
    writeFileSync(join(vendor, '.git'), `gitdir: ${join(root, 'gitdir_real')}\n`);
    assert.equal(run(root).status, 0);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('pass 47: skip-worktree / assume-unchanged edits are refused', () => {
  const { root, vendor } = fixture();
  try {
    for (const bit of ['--skip-worktree', '--assume-unchanged']) {
      git(vendor, 'update-index', bit, 'src/A.sol');
      writeFileSync(join(vendor, 'src', 'A.sol'), 'contract EVIL{}\n');
      const r = run(root);
      assert.equal(r.status, 1, bit);
      assert.match(r.stderr, /skip-worktree\/assume-unchanged/);
      git(vendor, 'update-index', bit.replace('--', '--no-'), 'src/A.sol');
      git(vendor, 'checkout', '--', 'src/A.sol');
    }
    assert.equal(run(root).status, 0);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('pass 47: untracked files and inherited GIT_DIR do not slip through', () => {
  const { root, vendor } = fixture();
  try {
    writeFileSync(join(vendor, 'src', 'Evil.sol'), 'contract Evil{}\n');
    assert.equal(run(root).status, 1);
    rmSync(join(vendor, 'src', 'Evil.sol'));
    // GIT_DIR pointing elsewhere must be ignored, not followed.
    const r = run(root, { GIT_DIR: join(root, 'nonexistent'), GIT_WORK_TREE: root });
    assert.equal(r.status, 0, r.stderr);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('pass 47: uninitialized or dirty submodule is refused', () => {
  const { root, vendor } = fixture({ submodule: true });
  try {
    assert.equal(run(root).status, 0);
    git(vendor, 'submodule', 'deinit', '-q', 'lib/sub');
    assert.equal(run(root).status, 1);
    git(vendor, '-c', 'protocol.file.allow=always',
      'submodule', 'update', '-q', '--init', 'lib/sub');
    writeFileSync(join(vendor, 'lib', 'sub', 'S.sol'), 'contract EVIL{}\n');
    assert.equal(run(root).status, 1);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
