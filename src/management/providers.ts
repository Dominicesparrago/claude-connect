import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { once } from 'node:events';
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
    const { stdout, stderr } = await promisify(execFile)(command, args, { timeout: 3000 });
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

export async function launch(
  target: Route,
  url: string,
  dir: string,
  onExit: () => void,
  binPath = process.env.PATH,
) {
  if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(url) || new URL(url).port === '8766')
    throw new ControlError('Expected a dedicated loopback MCP listener.');
  const file = path.join(dir, 'ingress.yml');
  const funnel = target.provider === 'tailscale';
  if (!funnel) fs.writeFileSync(file, JSON.stringify(ingress(target, url)), { mode: 0o600, flag: 'wx' });
  const child = spawn(
    funnel ? 'tailscale' : 'cloudflared',
    funnel ? ['funnel', '--https=443', url] : ['tunnel', '--config', file, 'run', target.tunnel],
    { stdio: 'ignore', env: { HOME: os.homedir(), PATH: binPath } },
  );
  child.once('exit', onExit);
  await once(child, 'spawn').catch(() => {
    throw new ControlError('Provider could not start. Check installation and permissions.');
  });
  return async () => {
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
  if (!ip)
    throw new ControlError('No public DNS address. Check propagation and split DNS (especially MagicDNS).');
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
    req.on('error', fail);
    req.end();
  });
}
export const providers = { diagnose, validateRoute, launch, checkPublic };
