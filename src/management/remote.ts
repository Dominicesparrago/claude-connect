import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { startHttpServer, type RunningServer } from '../transport/http.ts';
import type { ToolEnv } from '../tools/env.ts';
import { ControlError, providers, type Route } from './providers.ts';

async function initialize(port: number, host: string, key: string) {
  return new Promise<void>((resolve, reject) => {
    const fail = () =>
      reject(new ControlError('Local MCP initialization failed. Verify your workspace and key.'));
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: '/mcp',
        method: 'POST',
        agent: false,
        signal: AbortSignal.timeout(4000),
        headers: {
          Host: host,
          Authorization: 'Bearer ' + key,
          Accept: 'application/json, text/event-stream',
          'Content-Type': 'application/json',
        },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('error', fail);
        res.on('end', () => (res.statusCode === 200 && body.includes('"serverInfo"') ? resolve() : fail()));
      },
    );
    req.on('error', fail);
    req.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'dashboard', version: '1' },
        },
      }),
    );
  });
}

export class Remote {
  readonly provider: typeof providers;
  private session?: {
    target: Route;
    keyId: string;
    proof: string;
    listener: RunningServer;
    stop?: () => Promise<void>;
    dir?: string;
    checked?: number;
  };
  private error?: string;

  constructor(provider = providers) {
    this.provider = provider;
  }

  get state() {
    const s = this.session;
    const fresh = s?.checked && Date.now() - s.checked < 300000;
    return {
      active: !!s?.stop,
      prepared: !!s,
      target: s?.target,
      keyId: s?.keyId,
      checked: s?.checked,
      url: fresh ? 'https://' + s.target.host + '/mcp' : undefined,
      error: this.error,
    };
  }

  async prepare(runtime: ToolEnv, target: Route, keyId: string, key: string) {
    if (this.session?.stop) throw new ControlError('Stop remote access before changing routes.');
    await this.close();
    const proof = randomUUID();
    const listener = await startHttpServer(
      { ...runtime, config: { ...runtime.config }, onAuthenticated: undefined },
      { port: 0, remote: { hostname: target.host, keyId, proof } },
    );
    try {
      await initialize(listener.port, target.host, key);
      this.session = { target, keyId, proof, listener };
    } catch (e) {
      await listener.close();
      throw e;
    }
  }

  async activate(dir: string) {
    const s = this.session;
    if (!s || s.stop) throw new ControlError('Prepare a route first or stop the existing tunnel.');
    await this.provider.validateRoute(s.target);
    s.dir = fs.mkdtempSync(path.join(dir, 'remote-'));
    try {
      s.stop = await this.provider.launch(s.target, s.listener.url, s.dir, () => {
        if (this.session !== s) return;
        void this.close(
          'Provider exited. Check login, Funnel eligibility, port 443 permissions or named tunnel credentials.',
        ).catch(() => {
          this.error = 'Provider exited. Inspect local storage and provider status.';
        });
      });
    } catch (e) {
      await this.close();
      throw e;
    }
  }

  async check() {
    const s = this.session;
    if (!s?.stop) throw new ControlError('Start the public tunnel first.');
    s.checked = undefined;
    try {
      await this.provider.checkPublic(s.target.host, s.proof);
      if (this.session === s) s.checked = Date.now();
    } catch (e) {
      if (this.session === s)
        this.error = e instanceof ControlError ? e.message : 'Public check failed. Retry or stop the tunnel.';
      return;
    }
    if (this.session === s) this.error = undefined;
  }

  async close(error?: string) {
    const s = this.session;
    this.session = undefined;
    this.error = error;
    if (!s) return;
    try {
      await s.stop?.();
    } finally {
      await s.listener.close();
      if (s.dir) fs.rmSync(s.dir, { recursive: true, force: true });
    }
  }
}
