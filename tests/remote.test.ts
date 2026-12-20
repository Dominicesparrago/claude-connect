import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import type https from 'node:https';
import { Controller } from '../src/management/controller.ts';
import {
  diagnose,
  TlsPending,
  launch,
  route,
  ingress,
  probeAddresses,
  validateRoute,
  verifyFunnel,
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
  const connectionError = (code: string) => {
    const failed = (() => {
      const req = new EventEmitter();
      return Object.assign(req, { end: () => req.emit('error', { code }) });
    }) as unknown as typeof https.request;
    return probeAddresses(device, 'proof', [['8.8.8.8'], []], failed);
  };
  await assert.rejects(connectionError('ECONNRESET'), TlsPending);
  await assert.rejects(connectionError('ERR_TLS_CERT_ALTNAME_INVALID'), /TLS, provider routing/);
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
  log.dns = true;
  await act('publish', { confirm: true });
  await assert.rejects(act('publish', { confirm: true }));
  assert.equal(log.starts, 1);
  assert.equal((await state()).remote.url, undefined);
  log.dns = false;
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
    fs.writeFileSync(
      exe,
      `#!/bin/sh
if [ "$*" = "funnel status --json" ]; then
  echo '${JSON.stringify({ Foreground: { session: funnelConfig(url) } })}'
  exit
fi
printf "%s\\n" "$@" > "$0.args"
exec /bin/sleep 10
`,
      {
        mode: 0o700,
      },
    );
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

function funnelConfig(url: string, host = device, port = '443') {
  const hp = host + ':' + port;
  return {
    TCP: { [port]: { HTTPS: true } },
    Web: { [hp]: { Handlers: { '/': { Proxy: url } } } },
    AllowFunnel: { [hp]: true },
  };
}

test('Funnel JSON requires coherent HTTPS, public host and exact loopback handler in one session', async (t) => {
  const dir = makeTempDir('route');
  t.after(() => rmDir(dir));
  const url = 'http://127.0.0.1:49235';
  const config = funnelConfig(url);
  const set = (value: unknown) =>
    fs.writeFileSync(
      dir + '/tailscale',
      `#!/bin/sh
[ "$*" = "funnel status --json" ] || exit 1
echo '${JSON.stringify(value)}'
`,
      { mode: 0o700 },
    );
  for (const invalid of [
    null,
    {},
    'No serve config',
    funnelConfig(url + '0'),
    funnelConfig(url, 'wrong.' + device),
    funnelConfig(url, device, '8443'),
    { ...config, AllowFunnel: { [device + ':443']: false } },
    { ...config, TCP: { 443: { HTTPS: false } } },
    { Foreground: { one: { TCP: config.TCP }, two: { Web: config.Web, AllowFunnel: config.AllowFunnel } } },
  ]) {
    set(invalid);
    await assert.rejects(verifyFunnel(device, url, dir), /No matching|Unexpected Funnel route/);
  }
  set(config);
  await verifyFunnel(device, url, dir);
});

test('blocked foreground startup is bounded, redacts prompts and reaps only its child', async (t) => {
  const dir = makeTempDir('blocked');
  t.after(() => rmDir(dir));
  for (const [message, pattern] of [
    ['Funnel is not enabled on your tailnet.', /tailnet admin/],
    ['Access denied: check operator permissions', /Linux administrator/],
    ['', /No matching/],
  ] as const) {
    fs.writeFileSync(
      dir + '/tailscale',
      `#!/bin/sh
if [ "$*" = "funnel status --json" ]; then echo '{}'; exit; fi
[ "$1" = funnel ] && [ "$2" = --https=443 ] || exit 2
echo $$ > "$0.pid"
echo "${message} https://evil.invalid/secret wsmcp_PRIVATE" >&2
exec /bin/sleep 20
`,
      { mode: 0o700 },
    );
    const before = Date.now();
    await assert.rejects(
      launch(
        { provider: 'tailscale', host: device },
        'http://127.0.0.1:49561',
        dir,
        () => assert.fail(),
        dir,
        400,
      ),
      (err: Error) => {
        assert.match(err.message, pattern);
        assert.doesNotMatch(err.message, /evil|PRIVATE|secret/);
        return true;
      },
    );
    assert.ok(Date.now() - before < 5000);
    assert.throws(() => process.kill(Number(fs.readFileSync(dir + '/tailscale.pid', 'utf8')), 0), {
      code: 'ESRCH',
    });
  }
});

test('one-click restart pins the explicitly selected workspace key across dashboard restarts', async (t) => {
  const root = makeTempDir('restart'),
    dir = makeTempDir('controller');
  fs.mkdirSync(root + '/src');
  const { mock, log } = mockProvider();
  let ctl = new Controller(dir, {}, mock);
  t.after(async () => {
    await ctl.close();
    rmDir(root);
    rmDir(dir);
  });
  const state = async () =>
    (await ctl.dispatch('state', {})) as {
      selected: string;
      revision: string;
      funnel?: { keyId: string; host: string };
      remote: { url?: string; authenticated?: boolean; phase: string };
      running: boolean;
    };
  const act = async (action: string, data = {}) => {
    const { selected, revision } = await state();
    return ctl.dispatch(action, { profileId: selected, revision, ...data });
  };
  await act('save', { root, dirs: ['src'], mode: 'read-only', port: await getFreePort(), name: 'Example' });
  const generate = async (name: string) =>
    (
      (await act('generate', {
        name,
        scopes: ['read'],
        expiresAt: new Date(Date.now() + 3600000).toISOString(),
      })) as { token: string }
    ).token;
  const other = await generate('other');
  const key = await generate('chosen');
  const start = { host: device, confirm: true };
  await assert.rejects(act('connect', start), /Select/);
  const file = dir + '/' + (await state()).selected + '/tokens.json';
  const original = fs.readFileSync(file, 'utf8');
  const keyId = JSON.parse(original).tokens.find((k: { name: string }) => k.name === 'chosen').id;
  const selection = { ...start, keyId };
  await assert.rejects(act('connect', { ...selection, key }));
  for (const change of [
    { audience: 'another-workspace' },
    { scopes: ['edit'] },
    { expiresAt: undefined },
    { expiresAt: new Date(0).toISOString() },
    { revokedAt: new Date().toISOString() },
  ]) {
    const fixture = JSON.parse(original);
    Object.assign(
      fixture.tokens.find((k: { id: string }) => k.id === keyId),
      change,
    );
    fs.writeFileSync(file, JSON.stringify(fixture));
    await assert.rejects(act('connect', selection), /Select/);
  }
  fs.writeFileSync(file, original);
  assert.equal(log.starts, 0);
  assert.equal((await state()).running, false);
  await act('connect', selection);
  assert.equal((await state()).remote.authenticated, false);
  assert.equal(fs.readFileSync(file, 'utf8'), original);
  const saved = (await state()).funnel!;
  assert.equal(saved.keyId, keyId);
  assert.ok(!fs.readFileSync(dir + '/profiles.json', 'utf8').includes(key));
  await ctl.close();
  ctl = new Controller(dir, {}, mock);
  assert.deepEqual((await state()).funnel, saved);
  await assert.rejects(act('connect', { ...start, host: 'wrong.example.ts.net' }));
  await assert.rejects(act('connect', { ...start, confirm: false }));
  log.dns = true;
  await act('connect', start);
  assert.equal((await state()).remote.authenticated, false);
  assert.equal((await state()).remote.url, undefined);
  const post = (token: string) =>
    httpRequest(Number(new URL(log.url).port), {
      method: 'POST',
      path: '/mcp',
      headers: { Host: device, Authorization: 'Bearer ' + token },
    });
  assert.equal((await post(other)).status, 401);
  assert.equal((await post(key)).status, 415);
  await act('checkPublic');
  assert.equal((await state()).remote.phase, 'dns');
  assert.equal((await state()).remote.url, undefined);
  log.dns = false;
  await act('checkPublic');
  assert.equal((await state()).remote.url, 'https://' + device + '/mcp');
  await act('revoke', { id: saved.keyId });
  await assert.rejects(act('connect', start), /Select/);
  assert.equal(log.starts, 2);
  assert.equal(log.stops, 2);
});

test('Funnel checks share one route clock, stop on success, failure or timeout and ignore stale results', async (t) => {
  const root = makeTempDir('wait');
  const dir = makeTempDir('panel');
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
      remote: { readyAt?: number; lastCheck?: number; nextCheck?: number; phase: string; url?: string };
    };
  const act = async (action: string, data = {}) => {
    const { selected, revision } = await state();
    return ctl.dispatch(action, { profileId: selected, revision, ...data });
  };
  await act('save', { root, dirs: ['src'], mode: 'read-only', port: await getFreePort(), name: 'Wait' });
  await act('generate', {
    name: 'read',
    scopes: ['read'],
    expiresAt: new Date(Date.now() + 3600000).toISOString(),
  });
  const keyId = (await state()).tokens[0].id;
  const start = () => act('connect', { host: device, keyId, confirm: true });
  const now = Date.now();
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now });
  const tick = async (ms: number) => {
    t.mock.timers.tick(ms);
    await new Promise<void>((resolve) => setImmediate(resolve));
    return (await state()).remote;
  };
  log.dns = true;
  await start();
  const first = await tick(29999);
  assert.equal(first.phase, 'dns');
  assert.equal(first.readyAt, now);
  assert.equal(first.lastCheck, now);
  assert.equal(first.nextCheck, now + 30000);
  assert.equal(first.url, undefined);
  const check = mock.checkPublic;
  mock.checkPublic = async () => {
    throw new TlsPending('TLS pending');
  };
  assert.equal((await tick(1)).phase, 'tls');
  mock.checkPublic = check;
  log.dns = false;
  assert.equal((await tick(30000)).phase, 'verified');
  await tick(60000);
  assert.equal(log.checks, 2);
  assert.equal(log.starts, 1);
  await act('remoteStop');
  log.fail = true;
  await start();
  assert.equal((await tick(60000)).phase, 'failed');
  assert.equal(log.checks, 3);
  await act('remoteStop');
  log.fail = false;
  log.dns = true;
  await start();
  for (let i = 1; i < 20; i++) assert.equal((await tick(30000)).phase, 'dns');
  const expired = await tick(30000);
  assert.equal(expired.phase, 'timeout');
  assert.equal(expired.nextCheck, undefined);
  assert.equal(expired.url, undefined);
  await tick(60000);
  assert.equal(log.checks, 23);
  log.dns = false;
  await act('checkPublic');
  assert.equal((await state()).remote.phase, 'verified');
  await act('remoteStop');

  log.dns = true;
  await start();
  await act('remoteStop');
  await tick(30000);
  assert.equal(log.checks, 25);
  await start();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let calls = 0;
  mock.checkPublic = async () => {
    calls++;
    await gate;
  };
  assert.equal((await tick(30000)).phase, 'checking');
  const { selected, revision } = await state();
  const tabs = [1, 2].map(() => ctl.dispatch('checkPublic', { profileId: selected, revision }));
  await act('remoteStop');
  assert.equal(calls, 1);
  mock.checkPublic = check;
  await start();
  release();
  await Promise.all(tabs);
  const replacement = (await state()).remote;
  assert.equal(replacement.phase, 'dns');
  assert.equal(replacement.url, undefined);
  await act('remoteStop');
});
