import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Controller } from '../src/management/controller.ts';
import { baseEnv, getFreePort, makeTempDir, rmDir, makeConfig } from './helpers.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { callTool } from './helpers.ts';

test('dashboard preserves credentials and isolates lifecycle, profiles and recovery', async (t) => {
  const root = makeTempDir('panel');
  const state = makeTempDir('control');
  fs.mkdirSync(root + '/src');
  let panel = new Controller(state, {});
  t.after(async () => {
    await panel.close();
    rmDir(root);
    rmDir(state);
  });
  const act = (action: string, data: unknown = {}) => panel.dispatch(action, data);
  const status = async () =>
    (await act('state')) as {
      running: boolean;
      endpoint: string;
      tokens: { id: string; active: boolean; expiresAt?: string }[];
      operations: { id: string }[];
      selected: string;
    };
  const port = await getFreePort();
  const profile = { name: 'Demo', root, mode: 'edit', dirs: ['src'], port };
  for (const dir of ['/', '/etc', '/tmp', state]) {
    await assert.rejects(act('save', { ...profile, root: dir }));
  }
  await assert.rejects(act('save', { ...profile, port: 8766 }));
  await act('save', profile);
  const selected = (await status()).selected;
  await assert.rejects(act('start'));
  const key = { name: 'Trial', scopes: ['read', 'review', 'edit'], expiresAt: null };
  const { token } = (await act('generate', key)) as { token: string };
  const id = (await status()).tokens[0]!.id;
  const expiresAt = new Date(Date.now() + 86400000).toISOString();
  await act('expire', { id, expiresAt });
  await panel.close();
  panel = new Controller(state, {});
  assert.equal((await status()).tokens[0]!.expiresAt, expiresAt);
  const starts = await Promise.allSettled([act('start'), act('start')]);
  assert.equal(starts.filter((x) => x.status === 'fulfilled').length, 1);
  await act('restart');
  const endpoint = (await status()).endpoint;
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(endpoint), { authProvider: { token: async () => token } }),
  );
  try {
    const result = await callTool(client, 'create_file', { path: 'src/new.txt', content: 'hello\n' });
    assert.equal(result.isError, false);
  } finally {
    await client.close();
  }
  const op = { id: (await status()).operations[0]!.id, confirm: true };
  await assert.rejects(act('restore', op));
  await act('stop');
  assert.match(((await act('preview', op)) as { diff: string }).diff, /-hello/);
  await assert.rejects(act('restore', { id: op.id }));
  await act('restore', op);
  assert.equal(fs.existsSync(root + '/src/new.txt'), false);
  const next = (await act('rotate', { ...key, id })) as { token: string };
  assert.ok(next.token !== token);
  const active = (await status()).tokens.find((x) => x.active)!;
  await act('revoke', { id: active.id });
  await assert.rejects(act('expire', { id: active.id, expiresAt }));
  assert.ok(!JSON.stringify(await status()).includes(token));
  const second = makeTempDir('other');
  t.after(() => rmDir(second));
  await act('save', { ...profile, root: second, dirs: ['.'] });
  assert.equal((await status()).tokens.length, 0);
  await assert.rejects(act('generate', { ...key, profileId: selected }));
  await act('select', { id: selected });
  assert.equal((await status()).tokens.length, 2);
});

test('initial CLI import respects the original key and expiration', async (t) => {
  const root = makeTempDir('project');
  const dir = makeTempDir('profile');
  const options = { tokenFile: dir + '/tokens.json', backupDir: dir + '/backup' };
  const token = new TokenStore(makeConfig(root, options)).generate();
  const panel = new Controller(dir + '/dashboard', baseEnv(root, options));
  t.after(async () => {
    await panel.close();
    rmDir(root);
    rmDir(dir);
  });
  const { tokens } = (await panel.dispatch('state', {})) as { tokens: unknown[] };
  assert.deepEqual(tokens, [token.record]);
});

test('stale browser tabs cannot activate a changed policy or revive a revoked key', async (t) => {
  const root = makeTempDir('policy');
  const state = makeTempDir('records');
  const ctl = new Controller(state, {});
  t.after(async () => {
    await ctl.close();
    rmDir(root);
    rmDir(state);
  });
  const act = (action: string, data: unknown = {}) => ctl.dispatch(action, data);
  const profile = { name: 'Project', root, dirs: ['.'], mode: 'read-only', port: await getFreePort() };
  await act('save', profile);
  const saved = (await act('state')) as { revision: string; selected: string };
  await act('save', { ...profile, id: saved.selected, mode: 'edit', revision: saved.revision });
  await assert.rejects(act('start', { revision: saved.revision }), /another tab/);
  await act('generate', { name: 'Browser', scopes: ['read'], expiresAt: null });
  const { tokens } = (await act('state')) as { tokens: { id: string }[] };
  const id = tokens[0]!.id;
  await act('revoke', { id });
  await assert.rejects(act('expire', { id, expiresAt: null }), /active key/);
});
