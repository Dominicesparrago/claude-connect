import http from 'node:http';
import type { Socket } from 'node:net';
import { once } from 'node:events';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import type { ToolEnv } from '../tools/env.ts';
import { registerTools } from '../tools/register.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import type { Scope } from '../config.ts';
import { VALID_SCOPES } from '../config.ts';
import { TokenStore } from '../authentication/tokens.ts';
import { RequestRateLimiter } from '../security/ratelimit.ts';
import { AppError } from '../utilities/errors.ts';
import { byteLength } from '../utilities/bytes.ts';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

export interface RunningServer {
  server: http.Server;
  port: number;
  host: string;
  url: string;
  close(): Promise<void>;
}

interface ParsedHost {
  hostname: string;
  port?: string;
}

function parseHostHeader(raw: string | undefined): ParsedHost | null {
  if (!raw) return null;
  const host = raw.trim().toLowerCase();
  if (host.length === 0 || host.length > 255) return null;
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end === -1) return null;
    const hostname = host.slice(1, end);
    const rest = host.slice(end + 1);
    if (rest === '') return { hostname };
    if (!/^:\d{1,5}$/.test(rest)) return null;
    return { hostname, port: rest.slice(1) };
  }
  const firstColon = host.indexOf(':');
  const lastColon = host.lastIndexOf(':');
  if (firstColon !== -1) {
    if (firstColon !== lastColon) return null;
    const port = host.slice(lastColon + 1);
    if (!/^\d{1,5}$/.test(port)) return null;
    return { hostname: host.slice(0, lastColon), port };
  }
  return { hostname: host };
}

function hostAllowed(parsed: ParsedHost, config: ToolEnv['config']): boolean {
  const full = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
  const allowedHosts = config.allowedHosts.map((h) => h.toLowerCase());
  if (allowedHosts.includes(full) || (parsed.port === "443" && allowedHosts.includes(parsed.hostname))) return true;
  if (LOCAL_HOSTS.has(parsed.hostname)) {
    if (parsed.port === undefined) return true;
    return Number(parsed.port) === config.port;
  }
  return false;
}

function originAllowed(origin: string | undefined, config: ToolEnv['config']): boolean {
  if (origin === undefined) return true;
  const normalized = origin.trim().toLowerCase();
  return config.allowedOrigins.some((o) => o.toLowerCase() === normalized);
}

function extractBearer(req: http.IncomingMessage): string | undefined {
  const raw = req.headers.authorization;
  if (typeof raw !== 'string') return undefined;
  const m = /^Bearer\s+([^\s]+)$/i.exec(raw.trim());
  return m?.[1];
}

function clientIp(req: http.IncomingMessage): string {
  const raw = req.socket.remoteAddress ?? 'unknown';
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

function baseHeaders(origin: string | undefined, config: ToolEnv['config']): Record<string, string> {
  const headers: Record<string, string> = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY'
  };
  if (origin && originAllowed(origin, config)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers.Vary = 'Origin';
  }
  return headers;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>
): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const payload = JSON.stringify(body);
  if (status === 204 || status === 304) {
    res.writeHead(status, { ...(extraHeaders ?? {}) });
    res.end();
    return;
  }
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(byteLength(payload)),
    ...(extraHeaders ?? {})
  });
  res.end(payload);
}

function readRequestBody(
  req: http.IncomingMessage,
  maxBytes: number,
  signal: AbortSignal
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.off('aborted', onAborted);
      signal.removeEventListener('abort', onAbort);
      fn();
    };
    const onData = (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        finish(() => reject(new AppError('INVALID_ARGUMENT', 'Request body too large', { httpStatus: 413 })));
        req.resume();
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => finish(() => resolve(Buffer.concat(chunks, total)));
    const onError = () => finish(() => reject(new AppError('INVALID_ARGUMENT', 'Failed to read request body')));
    const onAborted = () => finish(() => reject(new AppError('INVALID_ARGUMENT', 'Client aborted request')));
    const onAbort = () => finish(() => reject(new AppError('INVALID_ARGUMENT', 'Request aborted')));
    if (signal.aborted) {
      reject(new AppError('INVALID_ARGUMENT', 'Request aborted'));
      return;
    }
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function pipeWebResponse(
  res: http.ServerResponse,
  webResponse: Response,
  headers: Record<string, string>,
  abort: AbortSignal
): Promise<void> {
  if (res.destroyed) {
    try { await webResponse.body?.cancel(); } catch { /* ignore */ }
    return;
  }
  res.statusCode = webResponse.status;
  for (const [key, value] of webResponse.headers) {
    const lower = key.toLowerCase();
    if (lower === 'set-cookie') continue;
    try {
      res.setHeader(key, value);
    } catch {
      // Skip invalid header values.
    }
  }
  for (const [key, value] of Object.entries(headers)) {
    res.setHeader(key, value);
  }
  if (!webResponse.body) {
    res.end();
    return;
  }
  const reader = webResponse.body.getReader();
  let clientClosed = false;
  const onClose = () => {
    clientClosed = true;
    reader.cancel().catch(() => {});
  };
  const onAbort = () => {
    reader.cancel().catch(() => {});
  };
  res.on('close', onClose);
  abort.addEventListener('abort', onAbort, { once: true });
  try {
    res.flushHeaders();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (clientClosed || res.destroyed) break;
      if (value && value.length > 0) {
        const ok = res.write(Buffer.from(value));
        if (!ok) {
          await Promise.race([
            once(res, 'drain'),
            new Promise<void>((resolve) => {
              res.once('close', () => resolve());
              abort.addEventListener('abort', () => resolve(), { once: true });
            })
          ]);
        }
      }
    }
    if (!res.destroyed && !res.writableEnded) res.end();
  } catch {
    if (!res.destroyed) res.destroy();
  } finally {
    res.off('close', onClose);
    abort.removeEventListener('abort', onAbort);
    reader.releaseLock?.();
  }
}

export async function startHttpServer(env: ToolEnv, options?: { port?: number; host?: string; remote?: { hostname: string; keyId: string; proof: string } }): Promise<RunningServer> {
  const remote = options?.remote;
  const tokenStore = new TokenStore(env.config);
  const limiter = new RequestRateLimiter({
    rateLimitPerMin: env.config.rateLimitPerMin,
    authFailLimit: env.config.authFailLimit,
    authFailWindowSec: env.config.authFailWindowSec
  });

  const sdkLogger = {
    // SDK diagnostics can include request data. Log event names only.
    debug: () => env.logger.debug('sdk'),
    warn: () => env.logger.warn('sdk')
  };

  const handler = createMcpHandler(
    (ctx) => {
      const server = new McpServer({ name: 'claude-connect', title: 'Claude Connect', version: env.version });
      const info = ctx.authInfo;
      const scopes = (info?.scopes ?? []).filter((s): s is Scope => (VALID_SCOPES as readonly string[]).includes(s));
      const auth: AuthContext = {
        tokenId: info?.clientId ?? 'anonymous',
        scopes,
        mode: env.config.mode,
        ...(info?.expiresAt !== undefined ? { expiresAt: info.expiresAt } : {})
      };
      registerTools(server, env, auth);
      return server;
    },
    {
      legacy: 'stateless',
      responseMode: 'auto',
      maxRequestBodySize: env.config.maxBodyBytes,
      keepAliveMs: 15_000,
      logger: sdkLogger,
      onerror: () => env.logger.error('mcp_handler_error')
    }
  );

  let active = 0;
  let closing = false;
  let waiters: Array<() => void> = [];
  const notifyDrain = () => {
    if (active === 0) {
      const pending = waiters;
      waiters = [];
      for (const resolve of pending) resolve();
    }
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((error) => {
      env.logger.error('unhandled_request_error');
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'internal_error' }, { ...baseHeaders(undefined, env.config), Connection: 'close' });
      } else if (!res.destroyed) {
        res.destroy();
      }
    });
  });

  server.maxConnections = Math.max(32, env.config.maxConcurrent * 4);
  server.headersTimeout = 15_000;
  server.requestTimeout = env.config.requestTimeoutMs + 15_000;
  server.keepAliveTimeout = 30_000;
  server.maxHeadersCount = remote ? 0 : 100;

  async function handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const base = baseHeaders(originHeader, env.config);
    const pathname = req.url;
    if (req.headersDistinct.host?.length !== 1 || (req.headersDistinct.authorization?.length ?? 0) > 1) {
      sendJson(res, 400, { error: 'invalid_headers' }, { ...base, Connection: 'close' });
      return;
    }

    if (closing) {
      sendJson(res, 503, { error: 'shutting_down' }, { ...base, Connection: 'close' });
      return;
    }

    const parsedHost = parseHostHeader(req.headers.host);
    if (remote
      ? ![remote.hostname, remote.hostname + ':443'].includes(req.headers.host?.toLowerCase() ?? '')
      : !parsedHost || !hostAllowed(parsedHost, env.config)) {
      sendJson(res, 403, { error: 'forbidden_host' }, { ...base, Connection: 'close' });
      return;
    }

    if (!remote && pathname === '/health') {
      if (req.method !== 'GET') {
        sendJson(res, 405, { error: 'method_not_allowed' }, { ...base, Allow: 'GET' });
        return;
      }
      sendJson(res, 200, { status: 'ok' }, base);
      return;
    }

    if (pathname !== '/mcp') {
      sendJson(res, 404, { error: 'not_found' }, base);
      return;
    }

    if (!originAllowed(originHeader, env.config)) {
      sendJson(res, 403, { error: 'forbidden_origin' }, { ...base, Connection: 'close' });
      return;
    }

    if (req.method === 'OPTIONS') {
      if (!originHeader) {
        sendJson(res, 403, { error: 'forbidden_origin' }, base);
        return;
      }
      sendJson(res, 204, {}, {
        ...base,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id',
        'Access-Control-Max-Age': '600'
      });
      return;
    }

    if (req.method !== 'POST') {
      sendJson(res, 405, { error: 'method_not_allowed' }, { ...base, Allow: 'POST, OPTIONS' });
      return;
    }

    if (active >= env.config.maxConcurrent) {
      sendJson(res, 503, { error: 'server_busy' }, { ...base, 'Retry-After': '1' });
      return;
    }

    const ip = clientIp(req);
    const blocked = limiter.checkAuthBlocked(ip);
    if (!blocked.allowed) {
      sendJson(res, 429, { error: 'too_many_requests' }, { ...base, 'Retry-After': String(blocked.retryAfterSec ?? 1) });
      return;
    }

    const token = extractBearer(req);
    if (!token) {
      if (remote) res.setHeader('X-Claude-Connect-Instance', remote.proof);
      else limiter.recordAuthFailure(ip);
      sendJson(res, 401, { error: 'unauthorized' }, { ...base, 'WWW-Authenticate': 'Bearer realm="claude-connect"' });
      return;
    }
    const verification = tokenStore.verify(token);
    if (!verification.ok || (remote && (verification.token.id !== remote.keyId || !verification.token.expiresAt))) {
      limiter.recordAuthFailure(ip);
      env.logger.warn('auth_failed', { reason: verification.ok ? "unselected" : verification.reason, ip });
      sendJson(res, 401, { error: 'unauthorized' }, {
        ...base,
        'WWW-Authenticate': 'Bearer realm="claude-connect", error="invalid_token"'
      });
      return;
    }
    const auth = verification.token;

    const rate = limiter.checkRequest(`token:${auth.id}`);
    if (!rate.allowed) {
      sendJson(res, 429, { error: 'rate_limited' }, { ...base, 'Retry-After': String(rate.retryAfterSec ?? 1) });
      return;
    }

    const contentType = req.headers['content-type'];
    if (typeof contentType !== 'string' || !/^application\/json(?:\s*;|$)/i.test(contentType.trim())) {
      sendJson(res, 415, { error: 'unsupported_media_type' }, base);
      return;
    }

    if (Number(req.headers['content-length']) > env.config.maxBodyBytes) {
      sendJson(res, 413, { error: 'payload_too_large' }, { ...base, Connection: 'close' });
      return;
    }
    active++;
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new Error('request_timeout'));
      if (!res.headersSent) {
        sendJson(res, 504, { error: 'request_timeout' }, { ...base, Connection: 'close' });
      } else if (!res.destroyed) {
        res.destroy();
      }
    }, env.config.requestTimeoutMs);
    timer.unref?.();

    const onResClose = () => {
      if (!res.writableEnded) controller.abort(new Error('client_disconnected'));
    };
    res.on('close', onResClose);

    try {
      let body: Buffer;
      try {
        body = await readRequestBody(req, env.config.maxBodyBytes, controller.signal);
      } catch (error) {
        if (timedOut) return;
        if (error instanceof AppError && error.httpStatus === 413) {
          sendJson(res, 413, { error: 'payload_too_large' }, { ...base, Connection: 'close' });
          return;
        }
        if (!res.headersSent) sendJson(res, 400, { error: 'bad_request' }, base);
        return;
      }
      if (body.length === 0) {
        sendJson(res, 400, { error: 'empty_body' }, base);
        return;
      }

      // A slow upload may outlive an expiration or revocation.
      const current = tokenStore.verify(token);
      if (!current.ok || (remote && (current.token.id !== remote.keyId || !current.token.expiresAt))) {
        sendJson(res, 401, { error: 'unauthorized' }, { ...base, 'WWW-Authenticate': 'Bearer realm="claude-connect"' });
        return;
      }
      env.onAuthenticated?.();
      const protoHeader = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'] : '';
      const scheme = protoHeader.split(',')[0]?.trim().toLowerCase() === 'https' ? 'https' : 'http';
      const hostValue = req.headers.host ?? `${env.config.host}:${env.config.port}`;
      const url = `${scheme}://${hostValue}${req.url ?? '/mcp'}`;

      const forwardHeaders = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        const lower = key.toLowerCase();
        if (['authorization', 'cookie', 'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer', 'content-length', 'host'].includes(lower)) {
          continue;
        }
        if (Array.isArray(value)) {
          for (const v of value) forwardHeaders.append(key, v);
        } else {
          forwardHeaders.set(key, value);
        }
      }
      forwardHeaders.set('content-length', String(body.length));
      forwardHeaders.set('host', hostValue);

      const webRequest = new Request(url, {
        method: 'POST',
        headers: forwardHeaders,
        body: new Uint8Array(body),
        signal: controller.signal
      });

      const webResponse = await handler.fetch(webRequest, {
        authInfo: {
          token: 'redacted',
          clientId: auth.id,
          scopes: auth.scopes,
          ...(auth.expiresAt !== undefined ? { expiresAt: auth.expiresAt } : {})
        }
      });
      if (timedOut) return;
      await pipeWebResponse(res, webResponse, base, controller.signal);
    } catch (error) {
      if (!timedOut && !res.headersSent && !res.destroyed) {
        if (error instanceof AppError) {
          sendJson(res, error.httpStatus ?? 400, { error: error.code.toLowerCase() }, base);
        } else {
          env.logger.error('mcp_request_error');
          sendJson(res, 500, { error: 'internal_error' }, base);
        }
      } else if (!res.destroyed) {
        res.destroy();
      }
    } finally {
      clearTimeout(timer);
      res.off('close', onResClose);
      active--;
      notifyDrain();
    }
  }

  const listenPort = options?.port ?? env.config.port;
  const listenHost = remote ? '127.0.0.1' : options?.host ?? env.config.host;

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once('error', onError);
    server.listen(listenPort, listenHost, () => {
      server.off('error', onError);
      resolve();
    });
  });

  const address = server.address();
  const actualPort = typeof address === 'object' && address ? address.port : listenPort;
  env.config.port = actualPort;
  const url = `http://${listenHost === '0.0.0.0' ? '127.0.0.1' : listenHost}:${actualPort}`;

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    closing = true;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      if (remote) server.closeAllConnections();
    });
    if (active > 0) {
      await Promise.race([
        new Promise<void>((resolve) => waiters.push(resolve)),
        new Promise<void>((resolve) => setTimeout(resolve, 5000))
      ]);
    }
    await handler.close().catch(() => {});
    server.closeAllConnections?.();
    notifyDrain();
  };

  server.on('connection', (socket: Socket) => {
    socket.setNoDelay?.(true);
  });

  return { server, port: actualPort, host: listenHost, url, close };
}

export { byteLength };
