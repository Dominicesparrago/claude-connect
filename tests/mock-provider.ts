import { route, DnsError, ControlError, type providers } from '../src/management/providers.ts';
export const device = 'desktop.example.ts.net';
export function mockProvider() {
  const log = {
    starts: 0,
    stops: 0,
    checks: 0,
    url: '',
    missing: false,
    lost: false,
    fail: false,
    dns: false,
    unsupported: false,
    exit: () => {},
  };
  const mock: typeof providers = {
    diagnose: async () => ({
      tailscale: true,
      loggedIn: true,
      funnel: !log.unsupported,
      host: device,
      magicDNS: true,
      network: true,
      resolved: false,
      warning: true,
      stub: false,
      cloudflare: !log.unsupported,
    }),
    validateRoute: async (input) => {
      const parsed = route.safeParse(input);
      if (!parsed.success) throw new ControlError('Invalid route');
      return parsed.data;
    },
    launch: async (_target, url, _dir, onExit) => {
      log.starts++;
      log.url = url;
      if (log.missing)
        throw new ControlError('No matching public Funnel route. Check tailscale funnel status --json.');
      log.exit = onExit;
      return async () => {
        log.stops++;
      };
    },
    verifyFunnel: async () => {
      if (log.lost) throw new ControlError('Lost route');
    },
    checkPublic: async (...args) => {
      if (args.length !== 2 || args[0] !== device || !/^[a-f0-9-]{36}$/.test(args[1]))
        throw Error('Unexpected arguments');
      log.checks++;
      if (log.dns) throw new DnsError('No public DNS address yet.');
      if (log.fail) throw new ControlError('TLS failed');
    },
  };
  return { log, mock };
}
