import { loadDotEnv } from '../src/env.ts';
import { loadConfig } from '../src/config.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { parseArgs, boolFlag } from './args.ts';

function fail(message: string): never {
  process.stderr.write(`Error: ${message}\n`);
  process.exit(1);
}

try {
  loadDotEnv();
  const { flags } = parseArgs(process.argv.slice(2));
  const config = loadConfig();
  const store = new TokenStore(config);
  const tokens = store.list();
  if (boolFlag(flags, 'json')) {
    process.stdout.write(`${JSON.stringify({ tokenFile: config.tokenFile, tokens }, null, 2)}\n`);
  } else {
    if (tokens.length === 0) {
      process.stdout.write('No tokens in the token file.\n');
    } else {
      process.stdout.write(`Token file: ${config.tokenFile}\n`);
      for (const token of tokens) {
        process.stdout.write(
          `${token.active ? 'ACTIVE ' : 'INACTIVE'} ${token.id}  name=${token.name}  scopes=${token.scopes.join(',')}  created=${token.createdAt}` +
          `${token.expiresAt ? `  expires=${token.expiresAt}` : '  expires=never'}` +
          `${token.revokedAt ? `  revoked=${token.revokedAt}` : ''}\n`
        );
      }
    }
    if (config.envToken) {
      process.stdout.write('Environment token fallback (WORKSPACE_MCP_TOKEN) is also configured.\n');
    }
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
