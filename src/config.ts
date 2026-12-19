import fs from 'node:fs';
import { PROJECT_ROOT } from './env.ts';
import os from 'node:os';
import path from 'node:path';
import { AppError } from './utilities/errors.ts';

export type Mode = 'read-only' | 'review' | 'edit';
export type Scope = 'read' | 'review' | 'edit' | 'config';

export const VALID_SCOPES: readonly Scope[] = ['read', 'review', 'edit', 'config'];

export interface Config {
  workspaceRoot: string;
  mode: Mode;
  allowedDirectories: string[];
  port: number;
  host: string;
  tokenFile: string;
  envToken?: string;
  envTokenScopes: Scope[];
  envTokenExpiresAt?: string;
  backupDir: string;
  backupMaxCount: number;
  backupMaxBytes: number;
  maxFileBytes: number;
  maxBodyBytes: number;
  requestTimeoutMs: number;
  rateLimitPerMin: number;
  authFailLimit: number;
  authFailWindowSec: number;
  maxConcurrent: number;
  maxResponseBytes: number;
  maxReadFileBytes: number;
  maxSearchFiles: number;
  searchTimeoutMs: number;
  allowedHosts: string[];
  allowedOrigins: string[];
  codespaceName?: string;
  codespaceForwardingDomain?: string;
}

function expandHome(input: string): string {
  if (input === '~') return os.homedir();
  if (input.startsWith('~/')) return path.join(os.homedir(), input.slice(2));
  return input;
}

function parseIntEnv(env: NodeJS.ProcessEnv, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || !Number.isInteger(value) || value < min || value > max) {
    throw new AppError('INVALID_ARGUMENT', `Invalid ${name}: expected integer between ${min} and ${max}`);
  }
  return value;
}

function parseScopes(raw: string | undefined, fallback: Scope[]): Scope[] {
  if (!raw || raw.trim() === '') return fallback;
  const scopes = raw.split(',').map((s) => s.trim()).filter(Boolean);
  for (const scope of scopes) {
    if (!VALID_SCOPES.includes(scope as Scope)) {
      throw new AppError('INVALID_ARGUMENT', 'Invalid scope');
    }
  }
  return [...new Set(scopes)] as Scope[];
}

function parseList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw.split(',').map((s) => s.trim()).filter(Boolean);
}

export function isPathInside(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env, overrides?: Partial<Config>): Config {
  const modeRaw = env.WORKSPACE_MCP_MODE?.trim() || 'read-only';
  if (modeRaw !== 'read-only' && modeRaw !== 'review' && modeRaw !== 'edit') {
    throw new AppError('INVALID_ARGUMENT', 'Invalid WORKSPACE_MCP_MODE: expected read-only, review, or edit');
  }
  const mode = modeRaw as Mode;

  const root = env.WORKSPACE_MCP_WORKSPACE_ROOT?.trim();
  const allowedDirectories = parseList(env.WORKSPACE_MCP_ALLOWED_DIRECTORIES);
  if (!root || !path.isAbsolute(expandHome(root)) || !allowedDirectories.length) {
    throw new AppError('INVALID_ARGUMENT', 'Set an absolute workspace root and explicit allowed directories');
  }
  const workspaceRoot = path.resolve(expandHome(root));

  const port = parseIntEnv(env, 'WORKSPACE_MCP_PORT', 8765, 1, 65535);
  const codespaceName = env.CODESPACE_NAME?.trim() || undefined;
  const codespaceForwardingDomain = env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN?.trim() || undefined;
  const host = env.WORKSPACE_MCP_HOST?.trim() || '127.0.0.1';
  if (!['127.0.0.1', '0.0.0.0'].includes(host)) throw new AppError('INVALID_ARGUMENT', 'Unsupported listener address');
  const tokenFile = path.resolve(expandHome(env.WORKSPACE_MCP_TOKEN_FILE?.trim() || '~/.config/claude-connect/tokens.json'));
  const backupDir = path.resolve(expandHome(env.WORKSPACE_MCP_BACKUP_DIR?.trim() || '~/.local/state/claude-connect/backups'));

  const envToken = env.WORKSPACE_MCP_TOKEN?.trim() || undefined;
  if (envToken && !/^wsmcp_[A-Za-z0-9_-]{43}$/.test(envToken)) {
    throw new AppError('INVALID_ARGUMENT', 'Use a connector-generated credential');
  }
  const envTokenScopes = parseScopes(env.WORKSPACE_MCP_TOKEN_SCOPES, ['read']);
  const envTokenExpiresAt = env.WORKSPACE_MCP_TOKEN_EXPIRES_AT?.trim() || undefined;
  if (envTokenExpiresAt && Number.isNaN(Date.parse(envTokenExpiresAt))) {
    throw new AppError('INVALID_ARGUMENT', 'Invalid WORKSPACE_MCP_TOKEN_EXPIRES_AT: expected ISO date');
  }

  const allowedHosts = parseList(env.WORKSPACE_MCP_ALLOWED_HOSTS).map((h) => h.toLowerCase());
  if (codespaceName && codespaceForwardingDomain) {
    allowedHosts.push(`${codespaceName}-${port}.${codespaceForwardingDomain}`.toLowerCase());
  }
  const allowedOrigins = parseList(env.WORKSPACE_MCP_ALLOWED_ORIGINS ?? 'https://claude.ai,https://claude.com');

  const config: Config = {
    workspaceRoot,
    mode,
    allowedDirectories,
    port,
    host,
    tokenFile,
    envToken,
    envTokenScopes,
    envTokenExpiresAt,
    backupDir,
    backupMaxCount: parseIntEnv(env, 'WORKSPACE_MCP_BACKUP_MAX_COUNT', 200, 1, 100000),
    backupMaxBytes: parseIntEnv(env, 'WORKSPACE_MCP_BACKUP_MAX_BYTES', 50 * 1024 * 1024, 1024, 10 * 1024 * 1024 * 1024),
    maxFileBytes: parseIntEnv(env, 'WORKSPACE_MCP_MAX_FILE_BYTES', 1024 * 1024, 1024, 50 * 1024 * 1024),
    maxBodyBytes: parseIntEnv(env, 'WORKSPACE_MCP_MAX_BODY_BYTES', 4 * 1024 * 1024, 1024, 50 * 1024 * 1024),
    requestTimeoutMs: parseIntEnv(env, 'WORKSPACE_MCP_REQUEST_TIMEOUT_MS', 60_000, 1000, 600_000),
    rateLimitPerMin: parseIntEnv(env, 'WORKSPACE_MCP_RATE_LIMIT_PER_MIN', 120, 1, 100000),
    authFailLimit: parseIntEnv(env, 'WORKSPACE_MCP_AUTH_FAIL_LIMIT', 10, 1, 10000),
    authFailWindowSec: parseIntEnv(env, 'WORKSPACE_MCP_AUTH_FAIL_WINDOW_SEC', 300, 1, 86400),
    maxConcurrent: parseIntEnv(env, 'WORKSPACE_MCP_MAX_CONCURRENT', 16, 1, 1000),
    maxResponseBytes: parseIntEnv(env, 'WORKSPACE_MCP_MAX_RESPONSE_BYTES', 128 * 1024, 4096, 10 * 1024 * 1024),
    maxReadFileBytes: parseIntEnv(env, 'WORKSPACE_MCP_MAX_READ_FILE_BYTES', 10 * 1024 * 1024, 4096, 100 * 1024 * 1024),
    maxSearchFiles: parseIntEnv(env, 'WORKSPACE_MCP_MAX_SEARCH_FILES', 2000, 1, 50000),
    searchTimeoutMs: parseIntEnv(env, 'WORKSPACE_MCP_SEARCH_TIMEOUT_MS', 5000, 100, 120_000),
    allowedHosts,
    allowedOrigins,
    codespaceName,
    codespaceForwardingDomain
  };

  if (overrides) Object.assign(config, overrides);
  validateConfig(config);
  return config;
}

export function validateConfig(config: Config): void {
  if (!fs.existsSync(config.workspaceRoot)) {
    throw new AppError('INVALID_ARGUMENT', 'Workspace root does not exist');
  }
  const stat = fs.statSync(config.workspaceRoot);
  if (!stat.isDirectory()) {
    throw new AppError('INVALID_ARGUMENT', 'Workspace root is not a directory');
  }
  const realRoot = fs.realpathSync(config.workspaceRoot);
  const connector = fs.realpathSync(PROJECT_ROOT);
  if (isPathInside(realRoot, connector) || isPathInside(connector, realRoot)) {
    throw new AppError('INVALID_ARGUMENT', 'Connector and workspace must be disjoint');
  }
  config.workspaceRoot = realRoot;

  if (isPathInside(realRoot, config.backupDir)) {
    throw new AppError('INVALID_ARGUMENT', 'Backup directory must be outside the workspace root');
  }
  if (isPathInside(realRoot, config.tokenFile)) {
    throw new AppError('INVALID_ARGUMENT', 'Token file must be outside the workspace root');
  }
  // If paths already exist, also check canonical paths to defeat symlinked parents.
  const nearestExistingAncestor = (target: string): string => {
    let current = path.resolve(target);
    for (;;) {
      if (fs.existsSync(current)) return current;
      const parent = path.dirname(current);
      if (parent === current) return current;
      current = parent;
    }
  };
  for (const [label, p] of [['Backup directory', config.backupDir], ['Token file', config.tokenFile]] as const) {
    try {
      const ancestorReal = fs.realpathSync(nearestExistingAncestor(p));
      if (isPathInside(realRoot, ancestorReal)) {
        throw new AppError('INVALID_ARGUMENT', `${label} must resolve outside the workspace root`);
      }
    } catch (error) {
      if (error instanceof AppError) throw error;
      // Unable to resolve: treat as configuration error for safety.
      throw new AppError('INVALID_ARGUMENT', `${label} could not be validated outside the workspace root`);
    }
  }
  for (const dir of config.allowedDirectories) {
    if (dir !== '.' && dir.split(/[\\/]/).some(part => !part || part === '.')) throw new AppError('INVALID_ARGUMENT', 'Invalid allowed directory');
    if (dir.includes('\0') || dir.startsWith('/') || dir.split(/[\\/]/).includes('..')) {
      throw new AppError('INVALID_ARGUMENT', `Invalid allowed directory: ${dir}`);
    }
  }
}

export function publicConfigSummary(config: Config): Record<string, unknown> {
  return {
    mode: config.mode,
    port: config.port,
    host: config.host,
    allowedDirectories: config.allowedDirectories,
    maxFileBytes: config.maxFileBytes,
    maxReadFileBytes: config.maxReadFileBytes,
    maxResponseBytes: config.maxResponseBytes,
    backupMaxCount: config.backupMaxCount,
    backupMaxBytes: config.backupMaxBytes,
    requestTimeoutMs: config.requestTimeoutMs,
    rateLimitPerMin: config.rateLimitPerMin,
    maxConcurrent: config.maxConcurrent,
    inCodespaces: Boolean(config.codespaceName),
    allowedOrigins: config.allowedOrigins
  };
}
