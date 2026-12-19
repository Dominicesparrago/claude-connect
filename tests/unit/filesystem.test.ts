import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { WorkspaceGuard } from '../../src/security/paths.ts';
import {
  getFileInfo,
  getFileHash,
  listDirectoryEntries,
  readFileBounded,
  readFileFull,
  readLines,
  writeExistingFileAtomic,
  writeNewFileAtomic,
  createDirectorySafe
} from '../../src/filesystem/fsops.ts';
import { loadIgnoreMatcher } from '../../src/filesystem/ignore.ts';
import { searchFiles, searchText, validateSearchRegex } from '../../src/filesystem/search.ts';
import { BackupManager } from '../../src/recovery/backups.ts';
import { AppError } from '../../src/utilities/errors.ts';
import { makeConfig, makeTempDir, rmDir, writeWorkspaceFiles } from '../helpers.ts';

function setup(overrides?: Record<string, string>) {
  const root = makeTempDir('fs-ws');
  const state = makeTempDir('fs-state');
  writeWorkspaceFiles(root, {
    'README.md': 'hello world\nsecond line\n',
    'src/app.ts': 'export const answer = 42;\n// TODO: improve\n',
    'src/other.ts': 'export function helper() { return 1; }\n',
    'docs/guide.md': 'guide text\n',
    '.env': 'API_KEY=supersecretvalue123456\n',
    'package.json': '{"name":"demo"}\n',
    '.gitignore': 'ignored.txt\n'
  });
  const config = makeConfig(root, {
    mode: 'edit',
    tokenFile: path.join(state, 'tokens.json'),
    backupDir: path.join(state, 'backups'),
    ...(overrides ? { overrides } : {})
  });
  const guard = new WorkspaceGuard(config);
  return { root, state, config, guard };
}

test('read tools bound output, detect binary, redact secrets, and compute hashes', async () => {
  const ctx = setup();
  try {
    const read = await readFileBounded(ctx.guard, 'README.md', { maxBytes: 5, maxReadFileBytes: 1024 });
    assert.equal(read.content, 'hello');
    assert.equal(read.truncated, true);
    assert.equal(read.bytesRead, 5);
    assert.equal(read.sha256, crypto.createHash('sha256').update('hello world\nsecond line\n').digest('hex'));

    const lines = await readLines(ctx.guard, 'README.md', { startLine: 2, maxBytes: 1024, maxReadFileBytes: 1024 });
    assert.equal(lines.content, 'second line');
    assert.equal(lines.totalLines, 2);
    assert.equal(lines.startLine, 2);
    assert.equal(lines.endLine, 2);

    await assert.rejects(() => readLines(ctx.guard, 'docs/guide.md', { startLine: 5, maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');

    // Secret content is redacted on read.
    fs.writeFileSync(path.join(ctx.root, 'notes.txt'), 'github=ghp_' + 'A'.repeat(36) + '\n');
    const secretRead = await readFileBounded(ctx.guard, 'notes.txt', { maxBytes: 1024, maxReadFileBytes: 1024 });
    assert.equal(secretRead.redactions >= 1, true);
    assert.ok(!secretRead.content.includes('ghp_AAAA'));
    assert.ok(secretRead.content.includes('[REDACTED:github_token]'));

    // Binary and invalid UTF-8 are rejected.
    fs.writeFileSync(path.join(ctx.root, 'bin.dat'), Buffer.from([0, 1, 2, 3, 0, 4]));
    await assert.rejects(() => readFileBounded(ctx.guard, 'bin.dat', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'BINARY_FILE');
    fs.writeFileSync(path.join(ctx.root, 'bad.txt'), Buffer.from([0xc3, 0x28, 0xff, 0xfe]));
    await assert.rejects(() => readFileBounded(ctx.guard, 'bad.txt', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'BINARY_FILE');

    const info = await getFileInfo(ctx.guard, 'README.md', 1024);
    assert.equal(info.lineCount, 2);
    assert.equal(info.isBinary, false);
    assert.equal(info.newlineStyle, 'lf');
    const hash = await getFileHash(ctx.guard, 'README.md');
    assert.equal(hash.sha256, read.sha256);
    await assert.rejects(() => readFileBounded(ctx.guard, 'missing.txt', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'NOT_FOUND');
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('path guard rejects traversal, absolute paths, symlinks, hardlinks, and disallowed dirs', async () => {
  const ctx = setup({ WORKSPACE_MCP_ALLOWED_DIRECTORIES: 'src,docs' });
  try {
    assert.throws(() => ctx.guard.resolveExisting('../outside.txt'), (e: unknown) => e instanceof AppError && e.code === 'PATH_OUTSIDE_WORKSPACE');
    assert.throws(() => ctx.guard.resolveExisting('/etc/passwd'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_PATH');
    assert.throws(() => ctx.guard.resolveExisting('src\\app.ts'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_PATH');
    assert.throws(() => ctx.guard.resolveExisting('src/a\0b.ts'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_PATH');
    assert.throws(() => ctx.guard.resolveExisting('README.md'), (e: unknown) => e instanceof AppError && e.code === 'PATH_NOT_ALLOWED');
    assert.equal(ctx.guard.resolveExisting('src/app.ts').rel, 'src/app.ts');
    assert.equal(ctx.guard.resolveContainer('.').rel, '.');

    fs.symlinkSync(path.join(ctx.root, 'docs/guide.md'), path.join(ctx.root, 'src/link.md'));
    await assert.rejects(() => readFileBounded(ctx.guard, 'src/link.md', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'SYMLINK_BLOCKED');
    fs.symlinkSync(path.join(ctx.root, 'docs'), path.join(ctx.root, 'src/linkdir'));
    await assert.rejects(() => readFileBounded(ctx.guard, 'src/linkdir/guide.md', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'SYMLINK_BLOCKED');

    fs.linkSync(path.join(ctx.root, 'docs/guide.md'), path.join(ctx.root, 'docs/hard.md'));
    await assert.rejects(() => readFileBounded(ctx.guard, 'docs/hard.md', { maxBytes: 1024, maxReadFileBytes: 1024 }), (e: unknown) => e instanceof AppError && e.code === 'HARDLINK_BLOCKED');

    // Writing through a symlinked parent is blocked.
    await assert.rejects(
      () => writeNewFileAtomic(ctx.guard, 'src/linkdir/new.txt', 'x', { createParents: false }),
      (e: unknown) => e instanceof AppError && (e.code === 'SYMLINK_BLOCKED' || e.code === 'PATH_NOT_ALLOWED')
    );
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('atomic writes preserve permissions/newlines and enforce stale hash rejection', async () => {
  const ctx = setup();
  try {
    const target = path.join(ctx.root, 'src/crlf.txt');
    fs.writeFileSync(target, 'one\r\ntwo\r\n', { mode: 0o640 });
    fs.chmodSync(target, 0o640);
    const before = await readFileFull(ctx.guard, 'src/crlf.txt', 1024);
    assert.equal(before.newlineStyle, 'crlf');

    await assert.rejects(
      () => writeExistingFileAtomic(ctx.guard, 'src/crlf.txt', 'new\n', { expectedHash: '0'.repeat(64), preserveNewline: true, maxReadFileBytes: 1024 }),
      (e: unknown) => e instanceof AppError && e.code === 'HASH_MISMATCH'
    );

    const result = await writeExistingFileAtomic(ctx.guard, 'src/crlf.txt', 'ONE\nTWO\n', {
      expectedHash: before.sha256,
      preserveNewline: true,
      maxReadFileBytes: 1024
    });
    assert.equal(result.sha256Before, before.sha256);
    assert.equal(result.newlineStyle, 'crlf');
    assert.equal(result.mode, '640');
    const onDisk = fs.readFileSync(target, 'utf8');
    assert.equal(onDisk, 'ONE\r\nTWO\r\n');
    assert.equal(fs.statSync(target).mode & 0o777, 0o640);

    await assert.rejects(
      () => writeNewFileAtomic(ctx.guard, 'src/crlf.txt', 'overwrite', { createParents: false }),
      (e: unknown) => e instanceof AppError && e.code === 'ALREADY_EXISTS'
    );
    const created = await writeNewFileAtomic(ctx.guard, 'new-dir/new.txt', 'fresh\n', { createParents: true, mode: 0o600 });
    assert.equal(created.created, true);
    assert.equal(fs.statSync(path.join(ctx.root, 'new-dir/new.txt')).mode & 0o777, 0o600);

    const dir = await createDirectorySafe(ctx.guard, 'deep/nested/dir', { recursive: true });
    assert.equal(dir.created, true);
    await assert.rejects(() => createDirectorySafe(ctx.guard, 'deep/nested/dir', { recursive: true }), (e: unknown) => e instanceof AppError && e.code === 'ALREADY_EXISTS');
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('directory listing skips symlinks and walk/search respects permissions and redacts', async () => {
  const ctx = setup();
  try {
    fs.symlinkSync(path.join(ctx.root, 'README.md'), path.join(ctx.root, 'link.md'));
    const listing = await listDirectoryEntries(ctx.guard, '.');
    assert.equal(listing.skippedSymlinks, 1);
    assert.equal(listing.entries.some((e) => e.name === 'link.md'), false);
    assert.equal(listing.entries.some((e) => e.name === 'README.md'), true);

    const authNoConfig = { tokenId: 't', scopes: ['read' as const], mode: 'edit' as const };
    const authConfig = { tokenId: 't', scopes: ['read' as const, 'config' as const], mode: 'edit' as const };
    const ignoreMatcher = loadIgnoreMatcher(ctx.config.workspaceRoot);
    const baseCtx = { guard: ctx.guard, ignoreMatcher, maxSearchFiles: 2000, searchTimeoutMs: 5000 };

    const filesNoConfig = await searchFiles({ ...baseCtx, auth: authNoConfig }, { pattern: '*' });
    const pathsNoConfig = filesNoConfig.results.map((r) => r.path);
    assert.ok(pathsNoConfig.includes('README.md'));
    assert.ok(!pathsNoConfig.includes('.env'));
    assert.ok(!pathsNoConfig.includes('package.json'));

    const filesConfig = await searchFiles({ ...baseCtx, auth: authConfig }, { pattern: 'package.json' });
    assert.deepEqual(filesConfig.results.map((r) => r.path), ['package.json']);

    const filesIgnored = await searchFiles({ ...baseCtx, auth: authNoConfig }, { pattern: 'ignored.txt' });
    assert.equal(filesIgnored.results.length, 0);

    fs.writeFileSync(path.join(ctx.root, 'src/secret-note.txt'), 'prefix ghp_' + 'B'.repeat(36) + ' suffix\n');
    const text = await searchText({ ...baseCtx, auth: authNoConfig }, { query: 'prefix', maxResults: 10, contextLines: 1 });
    assert.equal(text.results.length, 1);
    assert.ok(text.results[0]!.preview.includes('[REDACTED:github_token]'));
    assert.ok(text.redactions >= 1);
    assert.ok(!text.results[0]!.preview.includes('B'.repeat(36)));

    const secretQuery = await searchText({ ...baseCtx, auth: authNoConfig }, { query: 'supersecretvalue123456' });
    assert.equal(secretQuery.results.length, 0);

    const regexResult = await searchText({ ...baseCtx, auth: authNoConfig }, { query: 'export\\s+(const|function)\\s+\\w+', regex: true });
    assert.equal(regexResult.results.length, 2);
    assert.throws(() => validateSearchRegex('(a+)+$'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    assert.throws(() => validateSearchRegex('(?=a)'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    assert.throws(() => validateSearchRegex('(a)\\1'), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    await assert.rejects(
      () => searchText({ ...baseCtx, auth: authNoConfig }, { query: 'x', path: '.env' }),
      (e: unknown) => e instanceof AppError && e.code === 'SENSITIVE_PATH'
    );
    await assert.rejects(
      () => searchText({ ...baseCtx, auth: authNoConfig }, { query: 'x', path: 'package.json' }),
      (e: unknown) => e instanceof AppError && e.code === 'RESTRICTED_PATH'
    );
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('recovery snapshots restore, detect conflicts, verify integrity, and prune', async () => {
  const ctx = setup({ WORKSPACE_MCP_BACKUP_MAX_COUNT: '2', WORKSPACE_MCP_BACKUP_MAX_BYTES: '1048576' });
  try {
    const backups = new BackupManager(ctx.config, ctx.guard);
    await backups.init();
    const original = await readFileFull(ctx.guard, 'README.md', 1024);
    const record = await backups.createOperation('replace_text', [{
      rel: 'README.md',
      existed: true,
      content: Buffer.from(original.content, 'utf8'),
      mode: original.mode
    }]);
    assert.equal(record.status, 'prepared');
    await backups.markApplying(record.id);
    const changed = await writeExistingFileAtomic(ctx.guard, 'README.md', 'changed\n', {
      expectedHash: original.sha256,
      preserveNewline: false,
      maxReadFileBytes: 1024
    });
    await backups.markApplied(record.id, { 'README.md': changed.sha256After });

    // Newer edit creates a conflict for default restore.
    const newer = await writeExistingFileAtomic(ctx.guard, 'README.md', 'newer\n', {
      expectedHash: changed.sha256After,
      preserveNewline: false,
      maxReadFileBytes: 1024
    });
    await assert.rejects(
      () => backups.restore(record.id, { confirm: true }),
      (e: unknown) => e instanceof AppError && e.code === 'RECOVERY_CONFLICT'
    );
    await assert.rejects(() => backups.restore(record.id, { confirm: false }), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    const forced = await backups.restore(record.id, { confirm: true, force: true });
    assert.equal(forced.status, 'restored');
    assert.equal(fs.readFileSync(path.join(ctx.root, 'README.md'), 'utf8'), original.content);
    assert.notEqual(newer.sha256After, original.sha256);

    // Created-file operation removes file on restore.
    const createdRec = await backups.createOperation('create_file', [{ rel: 'created.txt', existed: false, mode: 0o644 }]);
    await backups.markApplying(createdRec.id);
    const created = await writeNewFileAtomic(ctx.guard, 'created.txt', 'new file\n', { createParents: false });
    await backups.markApplied(createdRec.id, { 'created.txt': created.sha256After });
    const removed = await backups.restore(createdRec.id, { confirm: true });
    assert.equal(removed.restored[0]!.action, 'removed');
    assert.equal(fs.existsSync(path.join(ctx.root, 'created.txt')), false);

    // Snapshot integrity is checked.
    const tamperRec = await backups.createOperation('write_file', [{ rel: 'docs/guide.md', existed: true, content: Buffer.from('guide text\n'), mode: 0o644 }]);
    const snapPath = path.join(ctx.config.backupDir, crypto.createHash('sha256').update(ctx.config.workspaceRoot).digest('hex'), 'operations', tamperRec.id, 'snap-0.bin');
    fs.writeFileSync(snapPath, 'tampered\n');
    const guide = await readFileFull(ctx.guard, 'docs/guide.md', 1024);
    const guideChanged = await writeExistingFileAtomic(ctx.guard, 'docs/guide.md', 'changed guide\n', {
      expectedHash: guide.sha256,
      preserveNewline: false,
      maxReadFileBytes: 1024
    });
    await backups.markApplied(tamperRec.id, { 'docs/guide.md': guideChanged.sha256After });
    await assert.rejects(() => backups.restore(tamperRec.id, { confirm: true }), /snapshot hash mismatch/);

    // Prepared operations become interrupted on next init.
    const interruptedRec = await backups.createOperation('write_file', [{ rel: 'docs/guide.md', existed: true, content: Buffer.from('x'), mode: 0o644 }]);
    const backups2 = new BackupManager(ctx.config, ctx.guard);
    const { interrupted } = await backups2.init();
    assert.ok(interrupted.some((r) => r.id === interruptedRec.id));
    assert.equal((await backups2.listRecords()).find((r) => r.id === interruptedRec.id)?.status, 'interrupted');

    // Retention keeps at most maxCount records.
    for (let i = 0; i < 3; i++) {
      const r = await backups.createOperation('write_file', [{ rel: 'docs/guide.md', existed: true, content: Buffer.from('x'), mode: 0o644 }]);
      await backups.markApplied(r.id, {});
    }
    assert.ok((await backups.listRecords()).length <= 2);
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});
