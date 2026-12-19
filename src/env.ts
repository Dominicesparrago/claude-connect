import { parseEnv } from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Load connector .env (if present) without overriding variables already set in the environment. */
export function loadDotEnv(filePath: string = path.join(PROJECT_ROOT, '.env')): void {
  if (process.env.WORKSPACE_MCP_LOAD_ENV !== '1') return;
  if (!fs.existsSync(filePath)) throw new Error('Connector .env requested but missing');
  const st = fs.lstatSync(filePath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error('Refusing to load .env: expected a regular non-symlink file');
  }
  if (st.nlink !== 1 || (st.mode & 0o077) || st.uid !== process.getuid?.()) {
    throw new Error('Use an owner-only connector .env (chmod 600)');
  }
  const values = parseEnv(fs.readFileSync(filePath, 'utf8'));
  for (const [name, value] of Object.entries(values)) {
    if (!name.startsWith('WORKSPACE_MCP_')) continue;
    if (name === 'WORKSPACE_MCP_TOKEN') throw new Error('Do not put bearer tokens in .env');
    process.env[name] ??= value;
  }
}
