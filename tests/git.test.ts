import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { git, initGitRepo, makeTempDir, makeConfig, rmDir, writeWorkspaceFiles } from './helpers.ts';
import { GitService } from '../src/git/git.ts';
import { WorkspaceGuard } from '../src/security/paths.ts';
import { classifyPath, redactSensitiveText } from '../src/security/sensitive.ts';
import type { AuthContext } from '../src/permissions/permissions.ts';

const auth: AuthContext = { mode: 'read-only', scopes: ['read'], tokenId: 'test' };
test('Git only returns authorized regular files and redacted changes', async t => {
  const root = makeTempDir('git-fixture');
  t.after(() => rmDir(root));
  initGitRepo(root, { 'src/a.ts': 'const password = "synthetic-old";\nold\n', 'src/.env': 'private\n',
    'src/package.json': '{}', 'other/a.ts': 'outside', 'src/b.ts': 'before' });
  writeWorkspaceFiles(root, { 'src/a.ts': 'const password = "synthetic-new";\nnew\n', 'src/.env': 'hidden',
    'src/package.json': 'config', 'other/a.ts': 'unrelated', 'src/b.ts': 'after' });
  fs.linkSync(root + '/src/b.ts', root + '/src/link');
  fs.symlinkSync('../other/a.ts', root + '/src/symlink');
  const service = new GitService(new WorkspaceGuard(makeConfig(root, { allowedDirectories: 'src' })));
  assert.equal((await service.branchInfo(auth)).branch, 'main');
  assert.deepEqual((await service.status(auth)).entries.map(e => e.path), ['src/a.ts']);
  assert.deepEqual((await service.changedSince(auth, {})).files.map(e => e.path), ['src/a.ts']);
  for (const path of ['src', 'src/.env', 'src/b.ts', 'src/symlink', 'other/a.ts', 'src/package.json']) {
    await assert.rejects(service.diff(auth, { path }));
    await assert.rejects(service.fileHistory(auth, { path }));
  }
  assert.equal((await service.diff(auth, { path: 'src/*' })).diff, '');
  for (const staged of [false, true]) {
    if (staged) git(root, ['add', '-A']);
    const d = await service.diff(auth, { staged });
    assert.deepEqual(d.files, ['src/a.ts']);
    assert.match(d.diff, /\+new/);
    assert.doesNotMatch(d.diff, /synthetic|hidden|unrelated|config/);
  }
  assert.equal((await service.changedFiles(auth, { stagedOnly: true })).count, 1);
  const history = await service.fileHistory(auth, { path: 'src/a.ts' });
  assert.equal(history.entries.length, 1);
  assert.doesNotMatch(JSON.stringify(history), /initial commit|Test/);
  git(root, ['config', 'filter.fixture.clean', 'disabled']);
  await assert.rejects(service.status(auth), /Unsupported repository/);
});

test('nested restrictions and credential redaction', () => {
  for (const p of ['src/.env/example.txt', 'src/backup/a.ts', 'src/payment-proofs/test.png', 'src/node_modules/a.ts'])
    assert.equal(classifyPath(p).kind, 'sensitive');
  for (const p of ['src/scripts/hello.js', 'src/.github/task.yml', 'src/.gitmodules'])
    assert.equal(classifyPath(p).kind, 'restricted');
  const fixture = 'wsmcp_' + 'A'.repeat(43);
  assert.doesNotMatch(redactSensitiveText('const token = "' + fixture + '"; const password = "dummy";').text, /dummy|AAAA/);
});
