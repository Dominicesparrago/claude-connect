import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { Resolver } from 'node:dns/promises';
import { BlockList } from 'node:net';
import { z } from 'zod';

export class ControlError extends Error {
  override name = 'ControlError';
}

export const hostname = z
  .string()
  .trim()
  .toLowerCase()
  .max(253)
  .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/);
export const route = z.discriminatedUnion('provider', [
  z.object({ provider: z.literal('tailscale'), host: hostname.refine((h) => h.endsWith('.ts.net')) }),
  z.object({ provider: z.literal('cloudflare'), host: hostname, tunnel: z.uuid() }),
]);
export type Route = z.infer<typeof route>;

async function read(command: string, ...args: string[]) {
  try {
    const { stdout, stderr } = await promisify(execFile)(command, args, {
      timeout: 3000,
      killSignal: 'SIGKILL',
    });
    return (args.includes('--help') ? stdout + stderr : stdout).trim();
  } catch (e) {
    // Some CLI builds print help and return a usage exit code.
    if (args.includes('--help') && e instanceof Error && 'stderr' in e && typeof e.stderr === 'string')
      return e.stderr;
    return undefined;
  }
}

export async function diagnose(run = read, resolver = () => fs.realpathSync('/etc/resolv.conf')) {
  const [version, status, funnel, cloudflare, resolved, network] = await Promise.all([
    run('tailscale', 'version'),
    run('tailscale', 'status', '--json'),
    run('tailscale', 'funnel', '--help'),
    run('cloudflared', '--version'),
    run('systemctl', 'is-active', 'systemd-resolved'),
    run('systemctl', 'is-active', 'NetworkManager'),
  ]);
  let info;
  try {
    info = JSON.parse(status || '{}');
  } catch {
    info = {};
  }
  const host = hostname.safeParse(info?.Self?.DNSName?.replace?.(/\.$/, ''));
  let stub = false;
  try {
    stub = resolver() === '/run/systemd/resolve/stub-resolv.conf';
  } catch {}
  const warning =
    Array.isArray(info?.Health) &&
    info.Health.some((x: unknown) => /dns|resolv|networkmanager/i.test(String(x)));
  return {
    tailscale: version !== undefined,
    funnel: funnel?.includes('--https') ?? false,
    loggedIn: info?.BackendState === 'Running',
    host: host.success ? host.data : '',
    magicDNS: info?.CurrentTailnet?.MagicDNSEnabled ?? null,
    cloudflare: cloudflare !== undefined,
    resolved: resolved === 'active',
    network: network === 'active',
    stub,
    warning,
  };
}

export async function validateRoute(input: unknown, run = read) {
  const parsed = route.safeParse(input);
  if (!parsed.success)
    throw new ControlError(
      'Choose Funnel or a named Cloudflare tunnel. Enter just the exact DNS hostname and, for Cloudflare, its tunnel UUID.',
    );
  const target = parsed.data;
  const checks = await diagnose(run);
  if (target.provider === 'tailscale') {
    if (!checks.loggedIn || !checks.funnel || checks.host !== target.host || checks.magicDNS === false)
      throw new ControlError(
        'Check tailscaled, login, MagicDNS and Funnel support. Run Auto-configure again.',
      );
    const status = await run('tailscale', 'serve', 'status', '--json');
    let config;
    try {
      config = JSON.parse(status || 'null');
    } catch {}
    if (
      status !== 'null' &&
      (!config || Array.isArray(config) || typeof config !== 'object' || Object.keys(config).length)
    )
      throw new ControlError(
        'Cannot verify an unused Tailscale Serve configuration. Inspect tailscale serve status and use a dedicated node.',
      );
  } else {
    if (!checks.cloudflare) throw new ControlError('Install cloudflared first.');
    try {
      const file = credentialPath(target.tunnel);
      const stat = fs.lstatSync(file);
      if (
        !stat.isFile() ||
        stat.uid !== process.getuid?.() ||
        stat.mode & 0o077 ||
        JSON.parse(fs.readFileSync(file, 'utf8')).TunnelID !== target.tunnel
      )
        throw Error();
    } catch {
      throw new ControlError(
        'Check your named tunnel UUID and private ~/.cloudflared/<UUID>.json credentials (mode 0600).',
      );
    }
  }
  return target;
}
const credentialPath = (id: string) => path.join(os.homedir(), '.cloudflared', id + '.json');

export function ingress(target: Extract<Route, { provider: 'cloudflare' }>, url: string) {
  return {
    tunnel: target.tunnel,
    'credentials-file': credentialPath(target.tunnel),
    ingress: [{ hostname: target.host, path: '^/mcp$', service: url }, { service: 'http_status:404' }],
  };
}

export class SetupError extends ControlError {}
export class DnsError extends ControlError {}
export class TlsPending extends ControlError {}

const approval =
  'Ask the tailnet admin to enable HTTPS certificates and grant this device the Funnel node attribute in the Tailscale admin console, then retry.';
const permission =
  'Ask the Linux administrator to review Tailscale operator access for your desktop account (tailscale set --operator), then retry. Keep the dashboard unprivileged.';
const missing = 'No matching public Funnel route. First-use approval may be pending. ' + approval;

function setupHint(output: string) {
  if (
    /permission denied|access denied|--operator|operator (?:access|permissions)|not permitted|must be root|sudo tailscale|access refused/i.test(
      output,
    )
  )
    return permission;
  if (
    /not enabled|is disabled|enable (?:funnel|https)|approval required|not allowed|funnel.*policy|login\.tailscale\.com\/f\/|certificate.*required/i.test(
      output,
    )
  )
    return approval;
}

export async function verifyFunnel(host: string, url: string, binPath = process.env.PATH) {
  let config;
  try {
    const { stdout } = await promisify(execFile)('tailscale', ['funnel', 'status', '--json'], {
      timeout: 1500,
      killSignal: 'SIGKILL',
      maxBuffer: 256 * 1024,
      env: { HOME: os.homedir(), PATH: binPath },
    });
    config = stdout.trim() === 'No serve config' ? null : JSON.parse(stdout);
  } catch (e) {
    const hint = e instanceof Error && 'stderr' in e ? setupHint(String(e.stderr)) : undefined;
    throw new SetupError(
      hint ||
        'Cannot read Funnel configuration. Check tailscale funnel status --json and desktop operator access.',
    );
  }
  const hp = host + ':443';
  // A foreground session owns a complete ServeConfig. Never combine evidence across sessions.
  const exact = z.strictObject({
    TCP: z.strictObject({ '443': z.strictObject({ HTTPS: z.literal(true) }) }),
    Web: z.strictObject({
      [hp]: z.object({ Handlers: z.strictObject({ '/': z.strictObject({ Proxy: z.literal(url) }) }) }),
    }),
    AllowFunnel: z.strictObject({ [hp]: z.literal(true) }),
  });
  const foreground = z.strictObject({
    Foreground: z.record(z.string(), exact).refine((entries) => Object.keys(entries).length === 1),
  });
  if (!exact.safeParse(config).success && !foreground.safeParse(config).success)
    throw new SetupError(
      config && Object.keys(config).length
        ? 'Unexpected Funnel route. Inspect tailscale funnel status --json and retry on an unused node. Leave unrelated routes intact.'
        : missing,
    );
}

export async function launch(
  target: Route,
  url: string,
  dir: string,
  onExit: (hint?: string) => void,
  binPath = process.env.PATH,
  startupMs = 8000,
) {
  if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(url) || new URL(url).port === '8766')
    throw new ControlError('Expected a dedicated loopback MCP listener.');
  const file = path.join(dir, 'ingress.yml');
  const funnel = target.provider === 'tailscale';
  if (!funnel) fs.writeFileSync(file, JSON.stringify(ingress(target, url)), { mode: 0o600, flag: 'wx' });
  const child = spawn(
    funnel ? 'tailscale' : 'cloudflared',
    funnel ? ['funnel', '--https=443', url] : ['tunnel', '--config', file, 'run', target.tunnel],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { HOME: os.homedir(), PATH: binPath } },
  );
  let ready = false;
  let exited = false;
  let hint: string | undefined;
  for (const stream of [child.stdout, child.stderr]) {
    let tail = '';
    stream.setEncoding('utf8');
    stream.on('data', (chunk: string) => {
      if (!funnel || hint) return;
      tail = (tail + chunk).slice(-4096);
      hint = setupHint(tail);
    });
  }
  child.once('exit', () => {
    exited = true;
    if (ready) onExit(hint);
  });
  await once(child, 'spawn').catch(() => {
    throw new ControlError('Provider could not start. Check installation and permissions.');
  });
  const stop = async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 2000);
    try {
      await exited;
    } finally {
      clearTimeout(timer);
    }
  };
  if (funnel) {
    const deadline = performance.now() + startupMs;
    try {
      while (true) {
        if (hint || exited) throw new SetupError(hint || 'Funnel exited before publishing. ' + missing);
        try {
          await verifyFunnel(target.host, url, binPath);
          if (!exited && !hint) break;
        } catch (error) {
          if (!(error instanceof SetupError) || error.message === permission) throw error;
          if (performance.now() >= deadline) throw new SetupError(hint || error.message);
          await delay(250);
        }
      }
    } catch (error) {
      await stop();
      throw error;
    }
  }
  ready = true;
  return stop;
}

const reserved = new BlockList();
for (const [ip, bits] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 3],
] as const)
  reserved.addSubnet(ip, bits);

// Pin a public address while retaining TLS SNI and certificate hostname checks.
export async function checkPublic(host: string, proof: string) {
  // MagicDNS on the publishing device can resolve Funnel to the private tailnet.
  const resolver = new Resolver({ timeout: 2000, tries: 2 });
  if (host.endsWith('.ts.net')) resolver.setServers(['1.1.1.1', '8.8.8.8']);
  const addresses = await Promise.all([
    resolver.resolve4(host).catch(() => []),
    resolver.resolve6(host).catch(() => []),
  ]);
  return probeAddresses(host, proof, addresses);
}
export async function probeAddresses(
  host: string,
  proof: string,
  addresses: string[][],
  request = https.request,
) {
  const ip = addresses[0].find((x) => !reserved.check(x)) ?? addresses[1].find((x) => /^[23]/.test(x));
  if (!ip) throw new DnsError('No public DNS address yet. Check public DNS reachability if this persists.');
  await new Promise<void>((resolve, reject) => {
    const fail = () =>
      reject(
        new ControlError(
          'HTTPS check failed. Verify TLS, provider routing and the MCP 401 challenge, then retry.',
        ),
      );
    const req = request(
      {
        hostname: host,
        method: 'POST',
        path: '/mcp',
        agent: false,
        rejectUnauthorized: true,
        family: ip.includes(':') ? 6 : 4,
        lookup: (_host, _opts, done) => done(null, ip, ip.includes(':') ? 6 : 4),
        signal: AbortSignal.timeout(6000),
      },
      (res) => {
        res.resume();
        if (
          res.statusCode === 401 &&
          res.headers['www-authenticate'] === 'Bearer realm="claude-connect"' &&
          res.headers['x-claude-connect-instance'] === proof
        )
          resolve();
        else fail();
      },
    );
    req.on('error', (error: NodeJS.ErrnoException) => {
      // Only transient transport failures qualify. Certificate and challenge errors fail closed.
      if (
        [
          'ECONNRESET',
          'ECONNREFUSED',
          'ETIMEDOUT',
          'ABORT_ERR',
          'ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR',
        ].includes(error.code ?? '')
      )
        reject(new TlsPending('Public HTTPS is not responding yet.'));
      else fail();
    });
    req.end();
  });
}
export const providers = { diagnose, validateRoute, launch, verifyFunnel, checkPublic };
