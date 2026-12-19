import { loadDotEnv } from '../src/env.ts';
import { loadConfig } from '../src/config.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { parseArgs, stringFlag, boolFlag } from './args.ts';

function fail(message: string): never {
  process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
}

try {
  loadDotEnv();
  const { flags } = parseArgs(process.argv.slice(2));
  const config = loadConfig();
  const store = new TokenStore(config);
  const id = stringFlag(flags, 'id');
  const name = stringFlag(flags, 'name');
  const all = boolFlag(flags, 'all');
  let revoked: Array<{ id: string; name: string; revokedAt?: string; active: boolean }>;
  if (all) {
    const active = store.list().filter((t) => t.active);
    if (active.length === 0) fail('No active tokens to revoke');
    revoked = [];
    for (const token of active) {
      const result = store.revoke({ id: token.id });
      revoked.push(...result);
    }
  } else if (id || name) {
    revoked = store.revoke({
      ...(id ? { id } : {}),
      ...(name ? { name } : {})
    });
  } else {
    fail('Specify --id <id>, --name <name>, or --all');
  }
  if (boolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify({ revoked }, null, 2)}\n`);
  } else {
    for (const token of revoked) {
      process.stdout.write(`Revoked ${token.id} (name: ${token.name}) at ${token.revokedAt ?? 'now'}\n`);
    }
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
