import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { WorkspaceGuard } from '../src/security/paths.ts';
import { BackupManager } from '../src/recovery/backups.ts';
import { readFileBounded, readFileFull, writeExistingFileAtomic } from '../src/filesystem/fsops.ts';
import { makeConfig, makeTempDir, rmDir } from './helpers.ts';

test('restart recovers partially published writes without losing UTF-8 BOM', async t => {
  const root = makeTempDir('journal');
  const state = makeTempDir('journal-state');
  t.after(() => { rmDir(root); rmDir(state); });
  const config = makeConfig(root, { backupDir: state, tokenFile: state + '/tokens.json' });
  const guard = new WorkspaceGuard(config);
  const backups = new BackupManager(config, guard);
  await backups.init();
  const original = '\uFEFFbefore\r\n';
  fs.writeFileSync(root + '/file.txt', original);
  const current = await readFileFull(guard, 'file.txt', 1024);
  assert.equal(current.content, original);
  const next = 'after\r\n';
  const afterHash = crypto.createHash('sha256').update(next).digest('hex');
  const op = await backups.createOperation('write_file', [{
    rel: 'file.txt', existed: true, content: current.content, afterHash
  }]);
  await backups.markApplying(op.id);
  await writeExistingFileAtomic(guard, 'file.txt', next, { expectedHash: current.sha256 });
  const restarted = new BackupManager(config, guard);
  assert.equal((await restarted.init()).interrupted[0]?.id, op.id);
  await restarted.restore(op.id, { confirm: true });
  assert.equal(fs.readFileSync(root + '/file.txt', 'utf8'), original);
});

test('short read redacts before truncation, refusing to expose partial credentials', async t => {
  const root = makeTempDir('partial');
  t.after(() => rmDir(root));
  const guard = new WorkspaceGuard(makeConfig(root));
  fs.writeFileSync(root + '/note.txt', 'ghp_' + 'X'.repeat(36));
  const read = await readFileBounded(guard, 'note.txt', { maxBytes: 10, maxReadFileBytes: 100 });
  assert.equal(read.content.includes('XXX'), false);
  assert.equal(read.redactions, 1);
});
