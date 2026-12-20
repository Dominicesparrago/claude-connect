const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
import { startAdmin } from '../src/management/http.ts';
import { Controller } from '../src/management/controller.ts';
import { getFreePort, httpRequest } from './helpers.ts';
import fs from 'node:fs';
import { mock as clock } from 'node:test';
import assert from 'node:assert/strict';
const browser = await chromium.launch();
const temp = fs.mkdtempSync('/tmp/cc-browser-');
import { mockProvider } from './mock-provider.ts';
const { mock, log } = mockProvider();
const ctl = new Controller(temp + '/controller', {}, mock);
fs.mkdirSync(temp + '/demo/src', { recursive: true });
const server = await startAdmin({ port: 0, dispatch: (a, d) => ctl.dispatch(a, d) });
const context = await browser.newContext();
const p = await context.newPage();
const errors = [];
p.on('pageerror', (e) => errors.push(e.message));
p.setDefaultTimeout(8000);
const click = async (name) => p.getByRole('button', { name, exact: true }).first().click();
const wait = async (text) => p.getByText(text, { exact: true }).first().waitFor();
const port = await getFreePort();
try {
  await p.goto('http://127.0.0.1:' + server.port);
  await wait('Unlock dashboard');
  await p.fill('input[name=code]', server.code);
  await click('Unlock');
  await click('Add workspace');
  await p.fill('[name=name]', 'Project Atlas');
  await p.fill('[name=root]', temp + '/demo');
  await p.fill('[name=port]', String(port));
  await click('Save workspace');
  await click('Create API key');
  await p.locator('dialog button[type=submit], dialog button[data-submit]').first().click();
  await wait('Save your API key');
  const token = await p.inputValue('#secret');
  assert.ok(token.startsWith('wsmcp_'));
  await click('Done');
  const picker = p.locator('#remote-key');
  const firstId = await picker.inputValue();
  assert.ok(firstId);
  assert.match(await picker.locator('option:checked').innerText(), /read.*Expires/);
  assert.equal(await p.locator('[name=key]').count(), 0);
  const sizes = async () => {
    for (const width of [320, 360, 390, 768, 1024, 1440]) {
      await p.setViewportSize({ width, height: 850 });
      const overflow = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      console.log(width, overflow);
      assert.equal(overflow, 0);
    }
  };
  await sizes();
  log.missing = true;
  await click('Start with Tailscale');
  await wait('No matching public Funnel route. Check tailscale funnel status --json.');
  assert.equal(log.checks, 0);
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  await assert.rejects(httpRequest(port, { path: '/health' }));
  await assert.rejects(httpRequest(Number(new URL(log.url).port), { path: '/mcp' }));
  log.missing = false;
  log.dns = true;
  await click('Start with Tailscale');
  await wait('Public HTTPS · DNS pending');
  await sizes();
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  await wait('Estimated remaining');
  await p.waitForFunction(() => document.querySelector('#elapsed').textContent !== '0m 0s');
  await click('Remote Access');
  await wait('Public HTTPS · DNS pending');
  assert.match(await p.innerText('#next-check'), /In [0-9]+s/);
  await p.reload();
  await wait('Public HTTPS · DNS pending');
  assert.notEqual(await p.innerText('#elapsed'), '0m 0s');
  assert.equal(log.checks, 1);
  log.dns = false;
  await p.getByText('Copy HTTPS URL').waitFor({ timeout: 40000 });
  assert.equal(log.checks, 2);
  assert.equal((await httpRequest(port, { path: '/health' })).status, 200);
  await sizes();
  await wait('https://desktop.example.ts.net/mcp');
  await click('Remote Access');
  await wait('https://desktop.example.ts.net/mcp');
  log.lost = true;
  await click('Copy HTTPS URL');
  await wait('Public HTTPS · Setup required');
  assert.equal(log.checks, 2);
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  log.lost = false;
  await click('Overview');
  await wait('Server running');

  await click('Remote Access');
  log.unsupported = true;
  await click('Auto-configure');
  await p.getByText(/Review DNS integration/).waitFor();
  await p.getByText(/Update Tailscale/).waitFor();
  await click('Close');
  log.unsupported = false;
  await click('Auto-configure');
  await p.selectOption('[name=provider]', 'cloudflare');
  await p.fill('[name=host]', 'http://localhost');
  await p.fill('[name=key]', token);
  await click('Test locally');
  await wait('Invalid route');
  await p.selectOption('[name=provider]', 'tailscale');
  await click('Test locally');
  await wait('Start public tunnel');
  assert.equal(log.starts, 2);
  await click('Start public tunnel');
  assert.equal(log.starts, 2);
  log.fail = true;
  await click('Publish now');
  await wait('TLS failed');
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  log.fail = false;
  await click('Retry HTTPS verification');
  await wait('Copy HTTPS URL');
  assert.equal(log.starts, 3);
  const remotePort = Number(new URL(log.url).port);
  const host = 'desktop.example.ts.net';
  const remote = (path, headers = {}) =>
    httpRequest(remotePort, { method: 'POST', path, headers: { Host: host, ...headers } });
  assert.equal((await remote('/api/state')).status, 404);
  assert.equal((await remote('/mcp', { Host: 'localhost' })).status, 403);
  assert.equal((await remote('/mcp', { Origin: 'https://wrong.example' })).status, 403);
  assert.equal((await remote('/mcp')).status, 401);
  await click('Stop remote access');
  await wait('Remote access stopped');
  assert.equal(log.stops, 2);
  await click('Overview');
  await click('Stop server');
  await wait('Server stopped');
  const startRequests = [];
  p.on('request', (req) => {
    if (req.url().endsWith('/api/connect')) startRequests.push(req.postDataJSON());
  });
  await click('Start with Tailscale');
  await wait('https://' + host + '/mcp');
  await wait('Copy HTTPS URL');
  await p.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await click('Copy HTTPS URL');
  await wait('URL copied');
  assert.equal(await p.evaluate(() => navigator.clipboard.readText()), 'https://' + host + '/mcp');
  assert.equal(startRequests.length, 1);
  assert.equal(startRequests[0].keyId, firstId);
  assert.ok(!('key' in startRequests[0]));
  assert.equal(await p.getByText(/Local authentication passed/).count(), 0);
  await p.getByText(/Key metadata and local 401 checked/).waitFor();
  await click('Stop remote access');
  await wait('Remote access stopped');
  await click('Overview');
  await click('Restart');
  await wait('Server restarted');
  await click('API keys');
  await click('Change expiration');
  await p.selectOption('#days', '7');
  await click('Save expiration');
  await wait('Expiration updated');
  const request = async () =>
    (
      await fetch('http://127.0.0.1:' + port + '/mcp', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + token,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'fixture', version: '1' },
          },
        }),
      })
    ).status;
  assert.equal(await request(), 200);
  await click('Regenerate');
  await p.locator('dialog [data-submit]').click();
  await wait('Save your API key');
  assert.equal(await request(), 401);
  await click('Done');
  await click('Remote Access');
  await click('Auto-configure');
  await p.fill('[name=key]', token);
  await click('Test locally');
  await wait('Enter an active expiring read key for this workspace.');
  await click('Close');
  await click('API keys');
  await click('Revoke');
  await click('Revoke key');
  await wait('Key revoked');
  await click('Overview');
  await click('Stop server');
  await wait('Server stopped');
  assert.ok(await p.locator('[data-action=connect]').isDisabled());
  const file = temp + '/controller/' + (await ctl.dispatch('state', {})).selected + '/tokens.json';
  const fixture = JSON.parse(fs.readFileSync(file, 'utf8'));
  const base = { ...fixture.tokens[0], revokedAt: undefined };
  fixture.tokens.push(
    { ...base, id: 'expired', expiresAt: new Date(0).toISOString() },
    { ...base, id: 'foreign', audience: 'different-workspace' },
  );
  fs.writeFileSync(file, JSON.stringify(fixture));
  for (const name of ['First', 'Second']) {
    await click('API keys');
    await click('New key');
    await p.fill('dialog [name=name]', name);
    await click('Create key');
    await wait('Save your API key');
    await click('Done');
    await click('Overview');
  }
  assert.equal(await picker.inputValue(), '');
  assert.equal(await picker.locator('option').count(), 3);
  assert.ok(await p.locator('[data-action=connect]').isDisabled());
  const chosen = await picker.locator('option').last().getAttribute('value');
  await picker.selectOption(chosen);
  log.dns = true;
  await click('Start with Tailscale');
  await wait('Public HTTPS · DNS pending');
  clock.timers.enable({ apis: ['Date'], now: Date.now() + 601000 });
  await p.clock.setFixedTime(Date.now());
  await p.reload();
  await wait('Public HTTPS · Verification timed out');
  await wait('Estimate exceeded');
  await wait('None scheduled');
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  const second = await p.context().newPage();
  second.setDefaultTimeout(8000);
  await second.goto(p.url());
  await second.getByText('Public HTTPS · Verification timed out').waitFor();
  const verify = mock.checkPublic;
  const before = log.checks;
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  mock.checkPublic = async (...args) => {
    await verify(...args);
    await gate;
  };
  log.dns = false;
  await Promise.all(
    [p, second].map(async (tab) => {
      const sent = tab.waitForRequest((req) => req.url().endsWith('/api/checkPublic'));
      await tab.getByRole('button', { name: 'Retry HTTPS verification' }).click();
      await sent;
    }),
  );
  // A state request queues behind both dispatches without waiting for the network probe.
  await second.reload();
  await second.getByText('Public HTTPS · Checking DNS and HTTPS…').waitFor();
  release();
  await wait('Copy HTTPS URL');
  await second.getByText('Copy HTTPS URL').waitFor();
  assert.equal(log.checks, before + 1);
  await second.close();
  mock.checkPublic = verify;
  assert.equal(startRequests.at(-1).keyId, chosen);
  await click('Stop remote access');
  await wait('Remote access stopped');
  assert.equal(await picker.inputValue(), chosen);
  assert.equal(await p.getByText('Copy HTTPS URL').count(), 0);
  await click('Diagnostics');
  await wait('Storage');
  await click('Close');
  await click('Theme');
  await click('Lock');
  await wait('Unlock dashboard');
  assert.deepEqual(errors, []);
  console.log('Browser flow OK');
} catch (e) {
  console.log(errors, await p.locator('[role=alert]').allTextContents());
  throw e;
} finally {
  clock.timers.reset();
  await browser.close();
  await server.close();
  await ctl.close();
  fs.rmSync(temp, { recursive: true });
}
