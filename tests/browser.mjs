const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
import { startAdmin } from '../src/management/http.ts';
import { Controller } from '../src/management/controller.ts';
import { getFreePort } from './helpers.ts';
import fs from 'node:fs';
import assert from 'node:assert/strict';
const browser = await chromium.launch();
const temp = fs.mkdtempSync('/tmp/cc-browser-');
const ctl = new Controller(temp + '/controller', {});
fs.mkdirSync(temp + '/demo/src', { recursive: true });
const server = await startAdmin({ port: 0, dispatch: (a, d) => ctl.dispatch(a, d) });
const p = await browser.newPage();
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
  await click('Activate server');
  await wait('Server running');

  for (const width of [320, 360, 390, 768, 1024, 1440]) {
    await p.setViewportSize({ width, height: 850 });
    const overflow = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    console.log(width, overflow);
    assert.equal(overflow, 0);
  }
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
  await click('Revoke');
  await click('Revoke key');
  await wait('Key revoked');
  await click('Overview');
  await click('Stop server');
  await wait('Server stopped');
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
  await browser.close();
  await server.close();
  await ctl.close();
  fs.rmSync(temp, { recursive: true });
}
