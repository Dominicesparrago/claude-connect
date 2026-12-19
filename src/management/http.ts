import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { once } from 'node:events';
import { PROJECT_ROOT } from '../env.ts';
import { AppError } from '../utilities/errors.ts';
import { RequestRateLimiter } from '../security/ratelimit.ts';

const assets = new Map([
  ['/', ['index.html', 'text/html']],
  ['/index.html', ['index.html', 'text/html']],
  ['/dashboard/style.css', ['dashboard/style.css', 'text/css']],
  ['/dashboard/app.js', ['dashboard/app.js', 'text/javascript']],
]);
const random = () => randomBytes(32).toString('base64url');
const digest = (s: string) => createHash('sha256').update(s).digest();
const matches = (value: unknown, stored: Buffer | undefined) =>
  typeof value === 'string' && !!stored && timingSafeEqual(digest(value), stored);
const limit = 16384;

function send(res: ServerResponse, status: number, data: unknown) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

async function body(req: IncomingMessage) {
  if (Number(req.headers['content-length']) > limit)
    throw new AppError('INVALID_ARGUMENT', 'Too large', { httpStatus: 413 });
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) throw new AppError('INVALID_ARGUMENT', 'Too large', { httpStatus: 413 });
    chunks.push(chunk);
  }
  const obj = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new SyntaxError();
  return obj;
}

interface AdminOptions {
  port: number;
  forwardedHost?: string;
  dispatch: (action: string, data: unknown) => Promise<unknown>;
}

const sessionSeconds = 8 * 3600;
const loginDuration = 10 * 60_000;

export async function startAdmin({ port, forwardedHost, dispatch }: AdminOptions) {
  const limiter = new RequestRateLimiter({ rateLimitPerMin: 180, authFailLimit: 6, authFailWindowSec: 60 });
  let challenge: Buffer | undefined;
  let challengeUntil = 0;
  let session: { hash: Buffer; expires: number; host: string } | undefined;
  function renewCode() {
    const code = random();
    challenge = digest(code);
    challengeUntil = Date.now() + loginDuration;
    return code;
  }

  async function handle(req: IncomingMessage, res: ServerResponse) {
    const fail = (status: number, error: string) => send(res, status, { error });
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    );
    const host = req.headers.host?.toLowerCase();
    if (!host || req.headersDistinct.host?.length !== 1) return fail(403, 'Invalid host');
    const remote = !!forwardedHost && host === forwardedHost.toLowerCase();
    if (!remote && !['localhost:' + port, '127.0.0.1:' + port].includes(host))
      return fail(403, 'Invalid host');

    const path = req.url ?? '';
    const asset = assets.get(path);
    if (asset && req.method === 'GET') {
      const file = await readFile(PROJECT_ROOT + '/' + asset[0]);
      res.writeHead(200, { 'Content-Type': asset[1] + '; charset=utf-8' });
      return res.end(file);
    }

    const action = /^\/api\/([a-zA-Z][a-zA-Z0-9_-]{0,63})$/.exec(path)?.[1];
    if (!action) return fail(404, 'Not found');
    if (req.method !== 'POST') return fail(405, 'Use POST');
    // Origin binds the request to this exact port, unlike a localhost cookie.
    const origin = (remote ? 'https://' : 'http://') + host;
    if (
      req.headers.origin !== origin ||
      req.headers['x-claude-connect'] !== '1' ||
      (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')
    ) {
      return fail(403, 'Same-origin requests required');
    }
    if (!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type'] ?? ''))
      return fail(415, 'Expected JSON');
    // Global limits: the private forwarding proxy may multiplex peers.
    if (!limiter.checkRequest('admin').allowed) return fail(429, 'Too many requests. Wait a minute.');

    const name = remote ? '__Host-ClaudeConnect' : 'ClaudeConnect' + port;
    const cookie = (value: string, seconds: number) =>
      name +
      '=' +
      value +
      '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' +
      seconds +
      (remote ? '; Secure' : '');
    const supplied = req.headers.cookie
      ?.split(';')
      .map((c) => c.trim())
      .find((c) => c.startsWith(name + '='))
      ?.slice(name.length + 1);
    if (
      action !== 'login' &&
      (!session || session.expires <= Date.now() || session.host !== host || !matches(supplied, session.hash))
    ) {
      return fail(401, 'Sign in to continue');
    }

    let data;
    try {
      data = await body(req);
    } catch (e) {
      if (e instanceof AppError && e.httpStatus === 413) {
        res.setHeader('Connection', 'close');
        return fail(413, 'Request too large');
      }
      return fail(400, 'Expected a JSON object');
    }

    if (action === 'login') {
      if (!limiter.checkAuthBlocked('login').allowed) return fail(429, 'Too many attempts. Wait a minute.');
      if (challengeUntil <= Date.now() || !matches(data.code, challenge)) {
        limiter.recordAuthFailure('login');
        return fail(401, 'Invalid or expired login code');
      }
      challenge = undefined;
      const value = random();
      session = { hash: digest(value), expires: Date.now() + sessionSeconds * 1000, host };
      res.setHeader('Set-Cookie', cookie(value, sessionSeconds));
      return send(res, 200, {});
    }
    // The session may have expired or been replaced during an upload.
    if (
      !session ||
      session.expires <= Date.now() ||
      session.host !== host ||
      !matches(supplied, session.hash)
    ) {
      return fail(401, 'Sign in to continue');
    }
    if (action === 'logout') {
      session = undefined;
      res.setHeader('Set-Cookie', cookie('', 0));
      return send(res, 200, {});
    }

    const result = await dispatch(action, data);
    return send(res, 200, result ?? {});
  }

  const server = createServer(
    { maxHeaderSize: 16384, headersTimeout: 5000, requestTimeout: 10000 },
    (req, res) => {
      void handle(req, res).catch((e) => {
        if (res.headersSent) return res.destroy();
        if (e instanceof Error && e.name === 'ControlError') return send(res, 400, { error: e.message });
        send(res, 500, { error: 'Dashboard request failed' });
      });
    },
  );
  server.maxConnections = 32;
  server.setTimeout(30_000);
  server.listen(port, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Dashboard binding failed');
  port = address.port;
  return {
    port,
    code: renewCode(),
    renewCode,
    async close() {
      session = challenge = undefined;
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
