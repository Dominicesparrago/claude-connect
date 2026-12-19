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
  const name = stringFlag(flags, 'name');
  const scopesRaw = stringFlag(flags, 'scopes') ?? 'read';
  const scopes = scopesRaw.split(',').map((s) => s.trim()).filter(Boolean) as Scope[];
  if ((scopes.includes('review') || scopes.includes('edit')) && !scopes.includes('read')) {
    scopes.unshift('read');
    process.stderr.write('Note: added required read scope alongside review/edit.\n');
  }
  const expiresDaysRaw = intFlag(flags, 'expires-days');
  const expiresInDays = expiresDaysRaw === undefined ? 30 : expiresDaysRaw === 0 ? null : expiresDaysRaw;
  if (expiresInDays !== null && expiresInDays <= 0) fail('--expires-days must be a positive integer or 0/never');
  const { token, record } = store.generate({
    ...(name ? { name } : {}),
    scopes,
    expiresInDays
  });
  if (boolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify({ token, tokenRecord: record }, null, 2)}\n`);
  } else {
    process.stdout.write(`${token}\n`);
    process.stderr.write(
      `Created token ${record.id} (name: ${record.name}, scopes: ${record.scopes.join(',')}, expires: ${record.expiresAt ?? 'never'}).\n` +
      `Stored hashed in ${config.tokenFile} (mode 0600). The token is shown only once — store it securely now.\n`
    );
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
