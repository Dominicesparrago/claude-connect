import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { matchGlob, globToRegExp, hasGlobMeta } from '../../src/utilities/glob.ts';
import { createUnifiedDiff } from '../../src/utilities/diff.ts';
import { applyFilePatch, parseUnifiedPatch } from '../../src/utilities/patch.ts';
import { truncateUtf8, clampInt, byteLength } from '../../src/utilities/bytes.ts';
import { classifyPath, redactSensitiveText, containsHighConfidenceSecret } from '../../src/security/sensitive.ts';
import { capabilitiesFor, hasCapability, requireCapability, assertPathPermitted } from '../../src/permissions/permissions.ts';
import type { AuthContext } from '../../src/permissions/permissions.ts';
import { loadConfig, validateConfig, isPathInside } from '../../src/config.ts';
import { AppError, toPublicError } from '../../src/utilities/errors.ts';
import { makeTempDir, rmDir, writeWorkspaceFiles } from '../helpers.ts';

test('glob matching supports *, **, ?, braces and classes', () => {
  assert.equal(matchGlob('**/*.ts', 'src/a.ts'), true);
  assert.equal(matchGlob('**/*.ts', 'a.ts'), true);
  assert.equal(matchGlob('src/*.ts', 'src/nested/a.ts'), false);
  assert.equal(matchGlob('*.{js,ts}', 'x.ts'), true);
  assert.equal(matchGlob('*.{js,ts}', 'x.py'), false);
  assert.equal(matchGlob('file?.txt', 'file1.txt'), true);
  assert.equal(matchGlob('file[0-9].txt', 'file5.txt'), true);
  assert.equal(matchGlob('README.md', 'readme.md', false), true);
  assert.equal(hasGlobMeta('README.md'), false);
  assert.equal(hasGlobMeta('*.ts'), true);
  assert.ok(globToRegExp('a/**/b') instanceof RegExp);
});

test('truncateUtf8 never splits a code point and clampInt bounds values', () => {
  const text = 'aé😀z';
  const cut = truncateUtf8(text, 4);
  assert.equal(cut.truncated, true);
  assert.equal(cut.text, 'aé');
  assert.equal(cut.returnedBytes, 3);
  assert.equal(cut.originalBytes, byteLength(text));
  assert.equal(truncateUtf8('abc', 10).truncated, false);
  assert.equal(clampInt(undefined, 5, 1, 10), 5);
  assert.equal(clampInt(99, 5, 1, 10), 10);
  assert.equal(clampInt(-4, 5, 1, 10), 1);
  assert.equal(clampInt(Number.NaN, 5, 1, 10), 5);
});

test('unified diff and patch application round-trip', () => {
  const oldText = 'line1\nline2\nline3\n';
  const newText = 'line1\nline2 changed\nline3\nline4\n';
  const diff = createUnifiedDiff('src/a.txt', oldText, newText, { contextLines: 1 });
  assert.equal(diff.additions, 2);
  assert.equal(diff.deletions, 1);
  assert.ok(diff.hunks >= 1);
  assert.ok(diff.diff.includes('--- a/src/a.txt'));
  assert.ok(diff.diff.includes('+++ b/src/a.txt'));
  const parsed = parseUnifiedPatch(diff.diff);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0]!.path, 'src/a.txt');
  assert.equal(applyFilePatch(oldText, parsed[0]!), newText);

  const noChange = createUnifiedDiff('a', 'x\n', 'x\n');
  assert.equal(noChange.diff, '');
  assert.equal(noChange.hunks, 0);
});

test('patch parser supports new files and rejects deletion/conflicts', () => {
  const newPatch = '--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,2 @@\n+hello\n+world\n';
  const parsedNew = parseUnifiedPatch(newPatch);
  assert.equal(parsedNew[0]!.isNew, true);
  assert.equal(applyFilePatch('', parsedNew[0]!), 'hello\nworld\n');

  const delPatch = '--- a/old.txt\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-bye\n';
  assert.throws(() => parseUnifiedPatch(delPatch), (e: unknown) => e instanceof AppError && e.code === 'PATCH_INVALID');

  const parsed = parseUnifiedPatch('--- a/f.txt\n+++ b/f.txt\n@@ -1,1 +1,1 @@\n-old\n+new\n');
  assert.throws(
    () => applyFilePatch('different\n', parsed[0]!),
    (e: unknown) => e instanceof AppError && e.code === 'PATCH_CONFLICT'
  );
  assert.throws(() => parseUnifiedPatch('not a patch'), (e: unknown) => e instanceof AppError && e.code === 'PATCH_INVALID');
});

test('path classification blocks sensitive paths and gates restricted config paths', () => {
  for (const p of ['.env', '.env.local', '.dev.vars', '.dev.vars.example', '.git/config', '.ssh/id_rsa', '.aws/credentials', '.wrangler/state', '.npmrc', '.netrc', 'certs/server.pem', 'tls.key', 'credentials.json', 'secrets.yaml', 'db.sqlite', 'workspace-mcp/src/server.ts', 'claude-connect/src/server.ts']) {
    assert.equal(classifyPath(p).kind, 'sensitive', `expected sensitive: ${p}`);
  }
  for (const p of ['package.json', 'package-lock.json', 'tsconfig.json', 'wrangler.toml', '.github/workflows/ci.yml', 'scripts/deploy.sh', 'migrations/001.sql', 'Dockerfile', 'docker-compose.yml', 'vite.config.ts', 'Makefile', 'public/_headers']) {
    assert.equal(classifyPath(p).kind, 'restricted', `expected restricted: ${p}`);
  }
  for (const p of ['README.md', 'src/index.ts', 'docs/guide.md', 'tests/unit.test.ts', '.']) {
    assert.equal(classifyPath(p).kind, 'allowed', `expected allowed: ${p}`);
  }
});

test('secret redaction catches common token formats and assignments', () => {
  const github = 'ghp_' + 'A'.repeat(36);
  const anthropic = 'sk-ant-' + 'x'.repeat(24);
  const aws = 'AKIA' + 'ABCDEFGHIJKLMNOP';
  const input = [
    `token=${github}`,
    `key: "${anthropic}"`,
    `aws=${aws}`,
    'API_KEY=supersecretvalue123',
    'password = "hunter2hunter2"',
    '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----',
    'Bearer abcdefghijklmnopqrstuvwxyz123456'
  ].join('\n');
  const result = redactSensitiveText(input);
  assert.ok(result.redactions >= 6);
  assert.ok(!result.text.includes(github));
  assert.ok(!result.text.includes(anthropic));
  assert.ok(!result.text.includes(aws));
  assert.ok(!result.text.includes('supersecretvalue123'));
  assert.ok(!result.text.includes('hunter2hunter2'));
  assert.ok(!result.text.includes('MIIB'));
  assert.ok(result.text.includes('[REDACTED:'));
  assert.equal(containsHighConfidenceSecret('const x = 1;').found, false);
  assert.equal(containsHighConfidenceSecret(`const t = "${github}";`).found, true);
});

test('permissions combine server mode with token scopes', () => {
  const readOnly: AuthContext = { tokenId: 't', scopes: ['read', 'review', 'edit', 'config'], mode: 'read-only' };
  assert.deepEqual(capabilitiesFor(readOnly), ['read']);
  assert.throws(() => requireCapability(readOnly, 'edit'), (e: unknown) => e instanceof AppError && e.code === 'MODE_DENIED');

  const review: AuthContext = { tokenId: 't', scopes: ['read', 'review'], mode: 'review' };
  assert.deepEqual(capabilitiesFor(review), ['read', 'review']);
  requireCapability(review, 'review');
  assert.throws(() => requireCapability(review, 'edit'), (e: unknown) => e instanceof AppError && e.code === 'MODE_DENIED');

  const editNoRead: AuthContext = { tokenId: 't', scopes: ['edit'], mode: 'edit' };
  assert.deepEqual(capabilitiesFor(editNoRead), []);
  assert.equal(hasCapability(editNoRead, 'edit'), false);
  assert.throws(() => requireCapability(editNoRead, 'edit'), (e: unknown) => e instanceof AppError && e.code === 'SCOPE_DENIED');

  const edit: AuthContext = { tokenId: 't', scopes: ['read', 'edit'], mode: 'edit' };
  assert.deepEqual(capabilitiesFor(edit), ['read', 'edit']);
  requireCapability(edit, 'edit');

  const configNo: AuthContext = { tokenId: 't', scopes: ['read'], mode: 'edit' };
  assert.throws(
    () => assertPathPermitted('package.json', configNo, 'read'),
    (e: unknown) => e instanceof AppError && e.code === 'RESTRICTED_PATH'
  );
  assert.throws(
    () => assertPathPermitted('.env', { ...configNo, scopes: ['read', 'config'] }, 'read'),
    (e: unknown) => e instanceof AppError && e.code === 'SENSITIVE_PATH'
  );
  assert.equal(assertPathPermitted('package.json', { ...configNo, scopes: ['read', 'config'] }, 'read').kind, 'restricted');
});

test('config validates modes, limits, paths and Codespaces host detection', () => {
  const root = makeTempDir('cfg-ws');
  const state = makeTempDir('cfg-state');
  try {
    writeWorkspaceFiles(root, { 'a.txt': 'a' });
    assert.throws(() => loadConfig({}), /explicit allowed/);
    const base = {
      WORKSPACE_MCP_ALLOWED_DIRECTORIES: '.',
      WORKSPACE_MCP_WORKSPACE_ROOT: root,
      WORKSPACE_MCP_TOKEN_FILE: path.join(state, 'tokens.json'),
      WORKSPACE_MCP_BACKUP_DIR: path.join(state, 'backups')
    };
    const cfg = loadConfig(base);
    assert.equal(cfg.mode, 'read-only');
    assert.equal(cfg.host, '127.0.0.1');
    assert.equal(cfg.port, 8765);
    assert.deepEqual(cfg.allowedOrigins, ['https://claude.ai', 'https://claude.com']);
    assert.equal(isPathInside(cfg.workspaceRoot, cfg.backupDir), false);

    const cs = loadConfig({
      ...base,
      CODESPACE_NAME: 'demo-space',
      GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN: 'app.github.dev',
      WORKSPACE_MCP_PORT: '8765'
    });
    assert.equal(cs.host, '127.0.0.1');
    assert.ok(cs.allowedHosts.includes('demo-space-8765.app.github.dev'));

    assert.throws(() => loadConfig({ ...base, WORKSPACE_MCP_MODE: 'admin' }), /Invalid WORKSPACE_MCP_MODE/);
    assert.throws(() => loadConfig({ ...base, WORKSPACE_MCP_PORT: '99999' }), /Invalid WORKSPACE_MCP_PORT/);
    assert.throws(() => loadConfig({ ...base, WORKSPACE_MCP_TOKEN_SCOPES: 'root' }), /Invalid scope/);
    assert.throws(() => loadConfig({ ...base, WORKSPACE_MCP_BACKUP_DIR: path.join(root, 'backups') }), /outside the workspace root/);
    assert.throws(() => loadConfig({ ...base, WORKSPACE_MCP_TOKEN_FILE: path.join(root, 'tokens.json') }), /outside the workspace root/);

    // Symlinked parent that resolves into the workspace must be rejected.
    const linkParent = path.join(state, 'link-to-root');
    fs.symlinkSync(root, linkParent);
    assert.throws(
      () => loadConfig({ ...base, WORKSPACE_MCP_BACKUP_DIR: path.join(linkParent, 'nested', 'backups') }),
      /outside the workspace root/
    );
    assert.throws(() => validateConfig({ ...cfg, allowedDirectories: ['../escape'] }), /Invalid allowed directory/);
  } finally {
    rmDir(root);
    rmDir(state);
  }
});

test('errors expose sanitized public shape', () => {
  const known = new AppError('NOT_FOUND', 'File not found', { details: { path: 'x' } });
  assert.deepEqual(toPublicError(known), { code: 'NOT_FOUND', message: 'File not found', details: { path: 'x' } });
  assert.deepEqual(toPublicError(new Error('secret stack detail')), { code: 'INTERNAL_ERROR', message: 'Internal error' });
});
