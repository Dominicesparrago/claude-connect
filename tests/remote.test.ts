import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import type https from 'node:https';
import { Controller } from '../src/management/controller.ts';
import {
  diagnose,
  launch,
  route,
  ingress,
  probeAddresses,
  validateRoute,
} from '../src/management/providers.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { getFreePort, httpRequest, makeTempDir, rmDir, makeConfig } from './helpers.ts';
import { device, mockProvider } from './mock-provider.ts';

test('provider diagnostics reuse login and flag DNS integration without mutations', async () => {
  const commands: string[] = [];
  const result = await diagnose(
    async (command, ...args) => {
      commands.push([command, ...args].join(' '));
      if (args[0] === 'status')
        return JSON.stringify({
          BackendState: 'Running',
          Self: { DNSName: device + '.' },
          CurrentTailnet: { MagicDNSEnabled: true },
          Health: ['DNS warning'],
        });
      if (args[0] === 'funnel') return '--https';
      if (args[1] === 'systemd-resolved' || command === 'cloudflared') return undefined;
      return 'active';
    },
    () => '/etc/resolv.conf',
  );
  assert.deepEqual(result, {
    tailscale: true,
    funnel: true,
    cloudflare: false,
    loggedIn: true,
    host: device,
    magicDNS: true,
    warning: true,
    resolved: false,
    network: true,
    stub: false,
  });
  assert.deepEqual(commands, [
    'tailscale version',
    'tailscale status --json',
    'tailscale funnel --help',
    'cloudflared --version',
    'systemctl is-active systemd-resolved',
    'systemctl is-active NetworkManager',
  ]);
});

test('unsupported providers, arbitrary destinations and invalid named tunnel configuration fail closed', async () => {
  const tunnel = randomUUID();
  for (const host of [
    '127.0.0.1',
    'https://site.example',
    'name:443',
    '*.example.com',
    'me@site.example',
    'localhost',
    'foo.example/mcp',
    'foo.example?',
    '-x.example',
  ]) {
    await assert.rejects(validateRoute({ host, tunnel, provider: 'cloudflare' }), /exact DNS/);
  }
  await assert.rejects(validateRoute({ provider: 'quick', host: device }), /exact DNS/);
  await assert.rejects(validateRoute({ provider: 'tailscale', host: 'bad.example' }), /exact DNS/);
  await assert.rejects(
    validateRoute({ provider: 'cloudflare', host: 'mcp.example', tunnel: '--url' }),
    /exact DNS/,
  );
  const target = route.parse({ provider: 'cloudflare', host: 'MCP.Example', tunnel });
  assert.ok(target.provider === 'cloudflare');
  const service = 'http://127.0.0.1:49123';
  assert.deepEqual(ingress(target, service).ingress, [
    { hostname: 'mcp.example', path: '^/mcp$', service },
    { service: 'http_status:404' },
  ]);
});

test('public readiness pins only public IPs and uses fresh anonymous TLS without redirects', async () => {
  let calls = 0;
  const request = ((opts: https.RequestOptions, cb: Function) => {
    calls++;
    assert.equal(opts.agent, false);
    assert.equal(opts.rejectUnauthorized, true);
    assert.equal(opts.hostname, device);
    assert.equal(opts.path, '/mcp');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.auth, undefined);
    assert.equal(opts.headers, undefined);
    const req = new EventEmitter();
    return Object.assign(req, {
      end: (...args: unknown[]) => {
        assert.equal(args.length, 0);
        cb({
          resume() {},
          statusCode: [302, 200, 401, 401][calls - 1],
          headers: {
            'www-authenticate': 'Bearer realm="claude-connect"',
            'x-claude-connect-instance': calls === 3 ? 'wrong' : 'proof',
          },
        });
      },
    });
  }) as unknown as typeof https.request;
  await assert.rejects(
    probeAddresses(device, 'proof', [['127.0.0.1', '100.64.0.1'], ['::1']], request),
    /public DNS/,
  );
  const check = () => probeAddresses(device, 'proof', [['8.8.8.8'], []], request);
  for (let i = 0; i < 3; i++) await assert.rejects(check(), /HTTPS/);
  await check();
  assert.equal(calls, 4);
});

test('explicit activation, isolated listener, selected key, live revocation and lifecycle', async (t) => {
  const root = makeTempDir('project'),
    dir = makeTempDir('panel');
  fs.mkdirSync(root + '/src');
  const { mock, log } = mockProvider();
  const ctl = new Controller(dir, {}, mock);
  t.after(async () => {
    await ctl.close();
    rmDir(root);
    rmDir(dir);
  });
  const state = async () =>
    (await ctl.dispatch('state', {})) as {
      selected: string;
      revision: string;
      tokens: { id: string }[];
      remote: { url?: string; active: boolean; error?: string };
    };
  const act = async (action: string, data = {}) => {
    const { selected, revision } = await state();
    return ctl.dispatch(action, { profileId: selected, revision, ...data });
  };
  const local = await getFreePort();
  await act('save', { root, dirs: ['src'], mode: 'read-only', port: local, name: 'Fixture' });
  const generate = async (name: string, expiresAt: string | null) =>
    ((await act('generate', { name, scopes: ['read'], expiresAt })) as { token: string }).token;
  const expiry = new Date(Date.now() + 3600000).toISOString();
  const key = await generate('selected', expiry);
  const { selected, tokens } = await state();
  const other = await generate('other', expiry);
  const permanent = await generate('permanent', null);
  const target = { provider: 'tailscale', host: device };
  await act('start');
  await assert.rejects(act('prepare', { target, key: permanent }), /expiring/);
  await act('prepare', { target, key });
  await act('prepare', { target, key });
  await assert.rejects(act('publish'), /confirmation/);
  assert.equal(log.starts, 0);
  await act('publish', { confirm: true });
  await assert.rejects(act('publish', { confirm: true }));
  assert.equal(log.starts, 1);
  assert.equal((await state()).remote.url, undefined);
  await act('checkPublic');
  assert.equal((await state()).remote.url, 'https://' + device + '/mcp');
  assert.ok(!JSON.stringify(await state()).includes(key));
  const url = new URL(log.url),
    port = Number(url.port);
  assert.equal(url.hostname, '127.0.0.1');
  assert.ok(![local, 8766].includes(port));
  const post = async (path = '/mcp', headers = {}) =>
    httpRequest(port, { method: 'POST', path, headers: { Host: device, ...headers } });
  for (const path of ['/', '/api/state', '/health', '/dashboard/app.js', '/mcp?token=x'])
    assert.equal((await post(path)).status, 404);
  for (const Host of ['localhost', '127.0.0.1:' + port, 'evil.' + device, device + ':8766'])
    assert.equal((await post('/mcp', { Host })).status, 403);
  assert.equal((await post('/mcp', { Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post()).status, 401);
  const auth = (token: string) => post('/mcp', { Authorization: 'Bearer ' + token });
  assert.equal((await auth(other)).status, 401);
  assert.equal((await auth(key)).status, 415);
  const store = new TokenStore(
    makeConfig(root, {
      allowedDirectories: 'src',
      tokenFile: dir + '/' + selected + '/tokens.json',
      backupDir: dir + '/' + selected + '/backups',
    }),
  );
  store.revoke({ id: tokens[0].id });
  assert.equal((await auth(key)).status, 401);
  await act('remoteStop');
  assert.equal(log.stops, 1);
  await assert.rejects(post());
  assert.equal((await httpRequest(local, { path: '/health' })).status, 200);
  await act('prepare', { target, key: other });
  await act('publish', { confirm: true });
  log.exit();
  assert.match((await state()).remote.error ?? '', /exited/);
  await act('stop');
  assert.equal((await state()).remote.active, false);
});

test('Funnel requires an eligible logged-in device and unused Serve configuration', async () => {
  const target = { provider: 'tailscale', host: device };
  let login = 'Running',
    serve = '{}';
  const run = async (_cmd: string, ...args: string[]) => {
    if (args[0] === 'serve') return serve;
    if (args[0] === 'status')
      return JSON.stringify({
        BackendState: login,
        Self: { DNSName: device + '.' },
        CurrentTailnet: { MagicDNSEnabled: true },
      });
    return '--https';
  };
  assert.deepEqual(await validateRoute(target, run), target);
  await assert.rejects(validateRoute({ ...target, host: 'other.example.ts.net' }, run), /login/);
  serve = '{"Web":{}}';
  await assert.rejects(validateRoute(target, run), /unused/);
  serve = 'broken';
  await assert.rejects(validateRoute(target, run), /unused/);
  login = 'NeedsLogin';
  await assert.rejects(validateRoute(target, run), /login/);
});

test('foreground provider commands target only the ephemeral listener and stop their own process', async (t) => {
  const dir = makeTempDir('providers');
  t.after(() => rmDir(dir));
  const url = 'http://127.0.0.1:49312';
  for (const target of [
    { provider: 'tailscale', host: device },
    { provider: 'cloudflare', host: 'mcp.example', tunnel: randomUUID() },
  ] as const) {
    const exe = dir + '/' + (target.provider === 'tailscale' ? 'tailscale' : 'cloudflared');
    fs.writeFileSync(exe, '#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\nexec /bin/sleep 10\n', {
      mode: 0o700,
    });
    await assert.rejects(
      launch(target, 'http://127.0.0.1:8766', dir, () => {}, dir),
      /dedicated/,
    );
    let exited = false;
    const stop = await launch(
      target,
      url,
      dir,
      () => {
        exited = true;
      },
      dir,
    );
    try {
      for (let i = 0; i < 100 && !fs.existsSync(exe + '.args'); i++)
        await new Promise((r) => setTimeout(r, 10));
      const args = fs
        .readFileSync(exe + '.args', 'utf8')
        .trim()
        .split('\n');
      if (target.provider === 'tailscale') assert.deepEqual(args, ['funnel', '--https=443', url]);
      else {
        assert.deepEqual(args, ['tunnel', '--config', dir + '/ingress.yml', 'run', target.tunnel]);
        assert.deepEqual(JSON.parse(fs.readFileSync(dir + '/ingress.yml', 'utf8')), ingress(target, url));
      }
    } finally {
      await stop();
    }
    assert.equal(exited, true);
  }
});
