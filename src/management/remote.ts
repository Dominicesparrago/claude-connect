import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { startHttpServer, type RunningServer } from '../transport/http.ts';
import type { ToolEnv } from '../tools/env.ts';
import { ControlError, SetupError, DnsError, TlsPending, providers, type Route } from './providers.ts';

async function initialize(port: number, host: string, proof: string, key?: string) {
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
          ...(key ? { Authorization: 'Bearer ' + key } : {}),
          Accept: 'application/json, text/event-stream',
          'Content-Type': 'application/json',
        },
      },
      (res) => {
        if (!key) {
          res.resume();
          if (
            res.statusCode === 401 &&
            res.headers['www-authenticate'] === 'Bearer realm="claude-connect"' &&
            res.headers['x-claude-connect-instance'] === proof
          )
            resolve();
          else fail();
          return;
        }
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

const retryDelay = 30_000;
const propagationWindow = 600_000;

export class Remote {
  readonly provider: typeof providers;
  private session?: {
    target: Route;
    keyId: string;
    proof: string;
    authenticated: boolean;
    listener: RunningServer;
    stop?: () => Promise<void>;
    dir?: string;
    checked?: number;
    readyAt?: number;
    lastCheck?: number;
    nextCheck?: number;
    timer?: NodeJS.Timeout;
    pending?: Promise<void>;
    eligible?: () => boolean;
    automatic?: boolean;
  };
  private error?: string;
  private phase = 'off';

  constructor(provider = providers) {
    this.provider = provider;
  }

  get state() {
    const s = this.session;
    const fresh = s?.checked && Date.now() - s.checked < 300000;
    const deadline = s?.readyAt === undefined ? undefined : s.readyAt + propagationWindow;
    const timedOut = s?.automatic && deadline !== undefined && Date.now() >= deadline;
    return {
      readyAt: s?.readyAt,
      deadline,
      lastCheck: s?.lastCheck,
      nextCheck: timedOut ? undefined : s?.nextCheck,
      automatic: !!s?.automatic && !timedOut,
      phase: fresh ? 'verified' : timedOut && !s?.pending ? 'timeout' : this.phase,
      active: !!s?.stop,
      prepared: !!s,
      target: s?.target,
      keyId: s?.keyId,
      authenticated: s?.authenticated,
      checked: s?.checked,
      url: fresh ? 'https://' + s.target.host + '/mcp' : undefined,
      error: this.error,
    };
  }

  async prepare(runtime: ToolEnv, target: Route, keyId: string, key?: string) {
    if (this.session?.stop) throw new ControlError('Stop remote access before changing routes.');
    await this.close();
    const proof = randomUUID();
    const listener = await startHttpServer(
      { ...runtime, config: { ...runtime.config }, onAuthenticated: undefined },
      { port: 0, remote: { hostname: target.host, keyId, proof } },
    );
    try {
      await initialize(listener.port, target.host, proof, key);
      this.phase = 'prepared';
      this.session = { target, keyId, proof, listener, authenticated: !!key };
    } catch (e) {
      await listener.close();
      throw e;
    }
  }

  async activate(dir: string) {
    const s = this.session;
    if (!s || s.stop) throw new ControlError('Prepare a route first or stop the existing tunnel.');
    this.phase = 'starting';
    try {
      await this.provider.validateRoute(s.target);
      s.dir = fs.mkdtempSync(path.join(dir, 'remote-'));
      s.stop = await this.provider.launch(s.target, s.listener.url, s.dir, (hint) => {
        if (this.session !== s) return;
        void this.close(
          hint ||
            'Provider exited. Check login, Funnel eligibility, port 443 permissions or named tunnel credentials.',
        ).catch(() => {
          this.error = hint || 'Provider exited. Inspect local storage and provider status.';
        });
      });
      if (s.target.provider === 'tailscale') s.readyAt = Date.now();
      this.phase = s.target.provider === 'tailscale' ? 'route' : 'unverified';
    } catch (e) {
      await this.close(e instanceof ControlError ? e.message : 'Provider startup failed.');
      throw e;
    }
  }

  async refreshRoute() {
    const s = this.session;
    if (s?.stop && s.target.provider === 'tailscale') {
      try {
        await this.provider.verifyFunnel(s.target.host, s.listener.url);
      } catch (e) {
        if (this.session === s)
          await this.close(e instanceof SetupError ? e.message : 'Funnel route unavailable. Retry setup.');
      }
    }
    return this.state;
  }

  startVerification(eligible: () => boolean) {
    const s = this.session;
    if (!s?.stop) return;
    s.eligible = eligible;
    s.automatic = s.readyAt !== undefined;
    void this.check();
  }

  check(retryDeadline?: number): Promise<void> {
    const s = this.session;
    if (!s?.stop) throw new ControlError('Start the public tunnel first.');
    if (s.pending) return s.pending;
    clearTimeout(s.timer);
    s.nextCheck = undefined;
    s.checked = undefined;
    if (retryDeadline === undefined) this.error = undefined;
    this.phase = 'checking';
    s.pending = this.verify(retryDeadline).finally(() => {
      s.pending = undefined;
    });
    return s.pending;
  }

  private async verify(retryDeadline?: number) {
    const s = this.session!;
    const eligible = () => {
      try {
        return s.eligible?.() === true;
      } catch {
        return false;
      }
    };
    try {
      await this.refreshRoute();
      if (this.session !== s) return;
      if (!eligible()) {
        await this.close('Key unavailable. Check the workspace key and its expiration.');
        return;
      }
      // Route validation can finish after the retry window closes.
      if (retryDeadline !== undefined && Date.now() >= retryDeadline) {
        this.phase = 'timeout';
        return;
      }
      await this.provider.checkPublic(s.target.host, s.proof);
      if (this.session !== s) return;
      await this.refreshRoute();
      if (this.session !== s) return;
      if (!eligible()) {
        await this.close('Key unavailable. Check the workspace key and its expiration.');
        return;
      }
      this.error = undefined;
      s.automatic = false;
      this.phase = s.target.provider === 'tailscale' ? 'route' : 'unverified';
      s.checked = s.lastCheck = Date.now();
    } catch (e) {
      if (this.session !== s) return;
      s.lastCheck = Date.now();
      this.error = e instanceof ControlError ? e.message : 'Public check failed. Retry or stop the tunnel.';
      this.phase = e instanceof DnsError ? 'dns' : e instanceof TlsPending ? 'tls' : 'failed';
      if (this.phase === 'failed') s.automatic = false;
      if (!s.automatic) return;
      const deadline = this.state.deadline!;
      const next = s.lastCheck + retryDelay;
      if (next >= deadline) return;
      s.nextCheck = next;
      s.timer = setTimeout(() => {
        if (this.session !== s || s.nextCheck !== next || Date.now() >= deadline) return;
        void this.check(deadline);
      }, retryDelay).unref();
    }
  }

  async close(error?: string) {
    const s = this.session;
    clearTimeout(s?.timer);
    this.session = undefined;
    this.phase = error ? 'setup' : 'off';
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
