import { loadDotEnv } from '../src/env.ts';
import { loadConfig, type Scope } from '../src/config.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { parseArgs, stringFlag, intFlag, boolFlag } from './args.ts';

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
  const scopesRaw = stringFlag(flags, 'scopes');
  let scopes: Scope[] | undefined;
  if (scopesRaw) {
    scopes = scopesRaw.split(',').map((s) => s.trim()).filter(Boolean) as Scope[];
    if ((scopes.includes('review') || scopes.includes('edit')) && !scopes.includes('read')) {
      scopes.unshift('read');
      process.stderr.write('Note: added required read scope alongside review/edit.\n');
    }
  }
  const expiresDaysRaw = intFlag(flags, 'expires-days');
  const expiresInDays = expiresDaysRaw === undefined ? undefined : expiresDaysRaw === 0 ? null : expiresDaysRaw;
  if (expiresInDays !== undefined && expiresInDays !== null && expiresInDays <= 0) {
    fail('--expires-days must be a positive integer or 0/never');
  }
  const result = store.rotate({
    ...(id ? { id } : {}),
    ...(name ? { name } : {}),
    ...(scopes ? { scopes } : {}),
    ...(expiresInDays !== undefined ? { expiresInDays } : {})
  });
  if (boolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify({ token: result.token, tokenRecord: result.record, revokedId: result.revokedId }, null, 2)}\n`);
  } else {
    process.stdout.write(`${result.token}\n`);
    process.stderr.write(
      `Rotated token: revoked ${result.revokedId}, created ${result.record.id} (name: ${result.record.name}, scopes: ${result.record.scopes.join(',')}, expires: ${result.record.expiresAt ?? 'never'}).\n` +
      `The old token is now invalid. Store the new token securely — it is shown only once.\n`
    );
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
