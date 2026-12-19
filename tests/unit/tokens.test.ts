import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { TokenStore, generateTokenValue, hashToken, readTokenFile, writeTokenFile } from '../../src/authentication/tokens.ts';
import { RequestRateLimiter } from '../../src/security/ratelimit.ts';
import { AppError } from '../../src/utilities/errors.ts';
import { makeTempDir, rmDir, writeWorkspaceFiles, makeConfig } from '../helpers.ts';

function setup() {
  const root = makeTempDir('tok-ws');
  const state = makeTempDir('tok-state');
  writeWorkspaceFiles(root, { 'a.txt': 'a' });
  const tokenFile = path.join(state, 'config', 'tokens.json');
  const config = makeConfig(root, {
    tokenFile,
    backupDir: path.join(state, 'backups')
  });
  return { root, state, tokenFile, config, store: new TokenStore(config) };
}

test('token generation uses >=256-bit entropy, stores only hashes, and file is 0600', () => {
  const ctx = setup();
  try {
    const generated = ctx.store.generate({ name: 'claude', scopes: ['read'], expiresInDays: 30 });
    assert.match(generated.token, /^wsmcp_[A-Za-z0-9_-]{43}$/);
    assert.ok(generated.token.length >= 48);
    assert.equal(generated.record.id.startsWith('tok_'), true);
    assert.equal(generated.record.name, 'claude');
    assert.deepEqual(generated.record.scopes, ['read']);
    const raw = fs.readFileSync(ctx.tokenFile, 'utf8');
    assert.ok(!raw.includes(generated.token));
    assert.ok(raw.includes(hashToken(generated.token)));
    const st = fs.statSync(ctx.tokenFile);
    assert.equal(st.mode & 0o777, 0o600);
    const dirSt = fs.statSync(path.dirname(ctx.tokenFile));
    assert.equal(dirSt.mode & 0o777, 0o700);

    const verified = ctx.store.verify(generated.token);
    assert.equal(verified.ok, true);
    if (verified.ok) {
      assert.equal(verified.token.id, generated.record.id);
      assert.deepEqual(verified.token.scopes, ['read']);
      assert.equal(verified.token.source, 'file');
    }
    assert.deepEqual(ctx.store.verify('wsmcp_wrong'), { ok: false, reason: 'invalid' });
    assert.equal(generateTokenValue().length, 49);
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('rotation revokes the old token immediately and revocation blocks access', () => {
  const ctx = setup();
  try {
    const first = ctx.store.generate({ name: 'claude', scopes: ['read', 'review'], expiresInDays: 30 });
    const rotated = ctx.store.rotate({ id: first.record.id, scopes: ['read'], expiresInDays: 7 });
    assert.notEqual(rotated.token, first.token);
    assert.equal(rotated.revokedId, first.record.id);
    const oldCheck = ctx.store.verify(first.token);
    assert.deepEqual(oldCheck, { ok: false, reason: 'revoked' });
    const newCheck = ctx.store.verify(rotated.token);
    assert.equal(newCheck.ok, true);
    if (newCheck.ok) assert.deepEqual(newCheck.token.scopes, ['read']);

    const revoked = ctx.store.revoke({ name: 'claude' });
    assert.equal(revoked.length, 1);
    assert.deepEqual(ctx.store.verify(rotated.token), { ok: false, reason: 'revoked' });
    assert.equal(ctx.store.activeCount(), 0);
    assert.throws(() => ctx.store.revoke({ id: 'tok_missing' }), (e: unknown) => e instanceof AppError && e.code === 'NOT_FOUND');
    assert.throws(() => ctx.store.generate({ scopes: ['admin' as never] }), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('expired tokens are rejected for file and environment token sources', () => {
  const ctx = setup();
  try {
    const token = generateTokenValue();
    const past = new Date(Date.now() - 60_000).toISOString();
    writeTokenFile(ctx.tokenFile, {
      version: 1,
      tokens: [{
        id: 'tok_expired',
        name: 'expired',
        hash: hashToken(token),
        scopes: ['read'],
        createdAt: new Date(Date.now() - 120_000).toISOString(),
        expiresAt: past
      }]
    });
    assert.deepEqual(ctx.store.verify(token), { ok: false, reason: 'expired' });

    const envToken = generateTokenValue();
    const envConfig = makeConfig(ctx.root, {
      tokenFile: path.join(ctx.state, 'other-tokens.json'),
      backupDir: path.join(ctx.state, 'backups'),
      overrides: {
        WORKSPACE_MCP_TOKEN: envToken,
        WORKSPACE_MCP_TOKEN_SCOPES: 'read,config',
        WORKSPACE_MCP_TOKEN_EXPIRES_AT: new Date(Date.now() + 60_000).toISOString()
      }
    });
    const envStore = new TokenStore(envConfig);
    const ok = envStore.verify(envToken);
    assert.equal(ok.ok, true);
    if (ok.ok) {
      assert.equal(ok.token.source, 'env');
      assert.deepEqual(ok.token.scopes, ['read', 'config']);
    }

    const expiredEnvConfig = makeConfig(ctx.root, {
      tokenFile: path.join(ctx.state, 'other-tokens.json'),
      backupDir: path.join(ctx.state, 'backups'),
      overrides: {
        WORKSPACE_MCP_TOKEN: envToken,
        WORKSPACE_MCP_TOKEN_EXPIRES_AT: past
      }
    });
    assert.deepEqual(new TokenStore(expiredEnvConfig).verify(envToken), { ok: false, reason: 'expired' });
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('token file rejects loose permissions, symlinks, and malformed content', () => {
  const ctx = setup();
  try {
    const generated = ctx.store.generate({ scopes: ['read'] });
    fs.chmodSync(ctx.tokenFile, 0o644);
    assert.throws(() => readTokenFile(ctx.tokenFile), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    fs.chmodSync(ctx.tokenFile, 0o600);

    const link = path.join(ctx.state, 'link-tokens.json');
    fs.symlinkSync(ctx.tokenFile, link);
    assert.throws(() => readTokenFile(link), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');

    const bad = path.join(ctx.state, 'bad.json');
    fs.writeFileSync(bad, '{"version":2,"tokens":[]}', { mode: 0o600 });
    fs.chmodSync(bad, 0o600);
    assert.throws(() => readTokenFile(bad), (e: unknown) => e instanceof AppError && e.code === 'INVALID_ARGUMENT');
    const badHash = path.join(ctx.state, 'badhash.json');
    fs.writeFileSync(badHash, JSON.stringify({ version: 1, tokens: [{ id: 'x', name: 'x', hash: 'zz', scopes: ['read'], createdAt: 'x' }] }), { mode: 0o600 });
    assert.throws(() => readTokenFile(badHash), /invalid record/);
    // Verify still works when the store contains another valid token.
    assert.equal(ctx.store.verify(generated.token).ok, true);
  } finally {
    rmDir(ctx.root);
    rmDir(ctx.state);
  }
});

test('rate limiter enforces request rate and auth failure throttling', () => {
  const limiter = new RequestRateLimiter({ rateLimitPerMin: 2, authFailLimit: 3, authFailWindowSec: 60 });
  assert.equal(limiter.checkRequest('token:a').allowed, true);
  assert.equal(limiter.checkRequest('token:a').allowed, true);
  const denied = limiter.checkRequest('token:a');
  assert.equal(denied.allowed, false);
  assert.ok((denied.retryAfterSec ?? 0) >= 1);
  assert.equal(limiter.checkRequest('token:b').allowed, true);

  for (let i = 0; i < 3; i++) {
    assert.equal(limiter.checkAuthBlocked('1.2.3.4').allowed, true);
    limiter.recordAuthFailure('1.2.3.4');
  }
  const blocked = limiter.checkAuthBlocked('1.2.3.4');
  assert.equal(blocked.allowed, false);
  assert.ok((blocked.retryAfterSec ?? 0) >= 1);
  assert.equal(limiter.checkAuthBlocked('5.6.7.8').allowed, true);
});

test('token scope cannot silently move to another root or expanded directory list', t => {
  const ctx = setup();
  t.after(() => { rmDir(ctx.root); rmDir(ctx.state); });
  const { token } = ctx.store.generate();
  for (const change of [{ workspaceRoot: ctx.state }, { allowedDirectories: ['src'] }]) {
    const other = new TokenStore({ ...ctx.config, ...change });
    assert.equal(other.verify(token).ok, false);
    assert.equal(other.activeCount(), 0);
  }
});
