import assert from 'node:assert/strict';
import { request } from 'node:http';
import { test } from 'node:test';
import { startAdmin } from '../src/management/http.ts';

async function fixture() {
  const calls: string[] = [];
  const forwardedHost = 'example-8766.app.github.dev';
  const admin = await startAdmin({
    port: 0,
    forwardedHost,
    async dispatch(action, data) {
      calls.push(action);
      if (action === 'internal') throw new Error('private details');
      if (action === 'denied') throw Object.assign(new Error('Invalid workspace'), { name: 'ControlError' });
      return { action, data };
    },
  });
  const host = '127.0.0.1:' + admin.port;
  function send(path: string, input: unknown = {}, headers: Record<string, string> = {}, method = 'POST') {
    return new Promise<{ status: number; body: string; cookie: string }>((resolve, reject) => {
      const req = request(
        {
          host: '127.0.0.1',
          port: admin.port,
          path,
          method,
          headers: {
            host,
            origin: 'http://' + host,
            'x-claude-connect': '1',
            'content-type': 'application/json',
            ...headers,
          },
        },
        (res) => {
          let body = '';
          res.setEncoding('utf8').on('data', (s) => {
            body += s;
          });
          res.on('end', () => {
            assert.equal(res.headers['cache-control'], 'no-store');
            assert.equal(res.headers['access-control-allow-origin'], undefined);
            assert.match(String(res.headers['content-security-policy']), /frame-ancestors 'none'/);
            resolve({ status: res.statusCode!, body, cookie: res.headers['set-cookie']?.[0] ?? '' });
          });
        },
      );
      req.on('error', reject);
      req.end(method === 'POST' ? JSON.stringify(input) : undefined);
    });
  }
  return { admin, calls, send, forwardedHost };
}

test('dashboard enforces exact origin, login code, session, CSRF, body and asset boundaries', async (t) => {
  const { admin, calls, send } = await fixture();
  t.after(() => admin.close());
  const login = { code: admin.code };
  assert.equal((await send('/api/state')).status, 401);
  assert.equal((await send('/api/login', login, { host: 'other.invalid' })).status, 403);
  assert.equal((await send('/api/login', login, { origin: 'null' })).status, 403);
  assert.equal((await send('/api/login', login, { 'content-type': 'text/plain' })).status, 415);
  assert.equal((await send('/api/login', [], {})).status, 400);
  assert.equal((await send('/api/login', { value: 'a'.repeat(16384) })).status, 413);
  assert.equal((await send('/api/login', {}, {}, 'GET')).status, 405);
  for (const path of ['/.env', '/dashboard/../src/server.ts', '/api/login?code=x', '/mcp']) {
    assert.equal((await send(path, {}, {}, 'GET')).status, 404);
  }
  const r = await send('/api/login', login);
  assert.equal(r.status, 200);
  assert.equal(r.body, '{}');
  assert.match(r.cookie, /HttpOnly; SameSite=Strict; Max-Age=28800/);
  const cookie = r.cookie.split(';')[0]!;
  assert.equal((await send('/api/login', login)).status, 401);
  assert.equal((await send('/api/state', {}, { cookie, 'x-claude-connect': '' })).status, 403);
  assert.equal((await send('/api/state', {}, { cookie, 'sec-fetch-site': 'cross-site' })).status, 403);
  assert.equal((await send('/api/state', {}, { cookie, origin: 'http://127.0.0.1:8765' })).status, 403);
  assert.deepEqual(calls, []);
  assert.equal((await send('/api/state', {}, { cookie })).status, 200);
  assert.deepEqual(calls, ['state']);
  assert.match((await send('/api/denied', {}, { cookie })).body, /Invalid workspace/);
  assert.doesNotMatch((await send('/api/internal', {}, { cookie })).body, /private details/);
  assert.equal((await send('/api/logout', {}, { cookie })).status, 200);
  assert.equal((await send('/api/state', {}, { cookie })).status, 401);
  assert.equal((await send('/api/login', { code: admin.renewCode() })).status, 200);
});

test('forwarded dashboard requires HTTPS origin and a separate secure cookie', async (t) => {
  const { admin, forwardedHost: host, send } = await fixture();
  t.after(() => admin.close());
  const login = { code: admin.code };
  assert.equal((await send('/api/login', login, { host, origin: 'http://' + host })).status, 403);
  const headers = { host, origin: 'https://' + host };
  const r = await send('/api/login', login, headers);
  assert.match(r.cookie, /^__Host-ClaudeConnect=.*; Secure$/);
  const cookie = r.cookie.split(';')[0]!;
  assert.equal((await send('/api/state', {}, { cookie })).status, 401);
  assert.equal((await send('/api/state', {}, { ...headers, cookie })).status, 200);
});

test('dashboard throttles failed code guesses', async (t) => {
  const { admin, send } = await fixture();
  t.after(() => admin.close());
  for (let i = 0; i < 6; i++) assert.equal((await send('/api/login', { code: 'bad' })).status, 401);
  assert.equal((await send('/api/login', { code: 'bad' })).status, 429);
});

test('dashboard login code and session expire independently', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const { admin, send } = await fixture();
  t.after(() => admin.close());
  const page = await send('/', {}, {}, 'GET');
  assert.equal(page.status, 200);
  assert.ok(page.body.includes('Claude Connect') && !page.body.includes(admin.code));
  t.mock.timers.tick(10 * 60_000);
  assert.equal((await send('/api/login', { code: admin.code })).status, 401);
  const response = await send('/api/login', { code: admin.renewCode() });
  const cookie = response.cookie.split(';')[0]!;
  assert.equal((await send('/api/state', {}, { cookie })).status, 200);
  t.mock.timers.tick(8 * 3600_000);
  assert.equal((await send('/api/state', {}, { cookie })).status, 401);
});
