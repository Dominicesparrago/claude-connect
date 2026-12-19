import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { loadConfig, type Config, type Mode, type Scope } from '../src/config.ts';
import { WorkspaceGuard } from '../src/security/paths.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { BackupManager } from '../src/recovery/backups.ts';
import { GitService } from '../src/git/git.ts';
import { loadIgnoreMatcher } from '../src/filesystem/ignore.ts';
import { PathLockManager } from '../src/filesystem/pathlock.ts';
import { nullLogger, type Logger } from '../src/logging/logger.ts';
import { startHttpServer, type RunningServer } from '../src/transport/http.ts';
import type { ToolEnv } from '../src/tools/env.ts';
import { VERSION } from '../src/version.ts';

export const PROJECT_ROOT = path.resolve(import.meta.dirname, '..');
const TMP_BASE = os.tmpdir();

export function makeTempDir(prefix: string): string {
  fs.mkdirSync(TMP_BASE, { recursive: true });
  return fs.mkdtempSync(path.join(TMP_BASE, `${prefix}-`));
}

export function rmDir(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

export function writeWorkspaceFiles(root: string, files: Record<string, string | Buffer>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

export function gitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    LC_ALL: 'C',
    LANG: 'C',
    HOME: TMP_BASE,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.com',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.com',
    GIT_TERMINAL_PROMPT: '0'
  };
}

export function git(root: string, args: string[]): string {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', env: gitEnv() });
}

export function initGitRepo(root: string, files: Record<string, string | Buffer> = {}): void {
  git(root, ['init', '-b', 'main']);
  writeWorkspaceFiles(root, files);
  git(root, ['add', '-A']);
  git(root, ['commit', '-m', 'initial commit', '--allow-empty']);
}

export interface BaseEnvOptions {
  mode?: Mode;
  allowedDirectories?: string;
  port?: number;
  tokenFile?: string;
  backupDir?: string;
  overrides?: Record<string, string>;
}

export function baseEnv(root: string, options: BaseEnvOptions = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: os.homedir(),
    WORKSPACE_MCP_WORKSPACE_ROOT: root,
    WORKSPACE_MCP_MODE: options.mode ?? 'read-only',
    WORKSPACE_MCP_ALLOWED_DIRECTORIES: options.allowedDirectories ?? '.',
    WORKSPACE_MCP_PORT: String(options.port ?? 8765),
    WORKSPACE_MCP_TOKEN_FILE: options.tokenFile ?? path.join(TMP_BASE, 'claude-connect-test-default', 'tokens.json'),
    WORKSPACE_MCP_BACKUP_DIR: options.backupDir ?? path.join(TMP_BASE, 'claude-connect-test-default', 'backups'),
    WORKSPACE_MCP_BACKUP_MAX_COUNT: '200',
    WORKSPACE_MCP_BACKUP_MAX_BYTES: '52428800',
    WORKSPACE_MCP_MAX_FILE_BYTES: '1048576',
    WORKSPACE_MCP_MAX_BODY_BYTES: '4194304',
    WORKSPACE_MCP_REQUEST_TIMEOUT_MS: '60000',
    WORKSPACE_MCP_RATE_LIMIT_PER_MIN: '1000',
    WORKSPACE_MCP_AUTH_FAIL_LIMIT: '10',
    WORKSPACE_MCP_AUTH_FAIL_WINDOW_SEC: '300',
    WORKSPACE_MCP_MAX_CONCURRENT: '16',
    WORKSPACE_MCP_MAX_RESPONSE_BYTES: '131072',
    WORKSPACE_MCP_MAX_READ_FILE_BYTES: '10485760',
    WORKSPACE_MCP_MAX_SEARCH_FILES: '2000',
    WORKSPACE_MCP_SEARCH_TIMEOUT_MS: '5000',
    WORKSPACE_MCP_ALLOWED_ORIGINS: 'https://claude.ai,https://claude.com',
    WORKSPACE_MCP_ALLOWED_HOSTS: ''
  };
  if (options.overrides) Object.assign(env, options.overrides);
  return env;
}

export function makeConfig(root: string, options: BaseEnvOptions = {}): Config {
  return loadConfig(baseEnv(root, options));
}

export interface TestServerOptions {
  files?: Record<string, string | Buffer>;
  root?: string;
  mode?: Mode;
  scopes?: Scope[];
  tokenOptions?: { name?: string; expiresInDays?: number | null };
  envOverrides?: Record<string, string>;
  logger?: Logger;
  initGit?: boolean;
  allowedDirectories?: string;
  tokenFile?: string;
  backupDir?: string;
  port?: number;
}

export interface TestServer {
  root: string;
  stateDir: string;
  config: Config;
  env: ToolEnv;
  running: RunningServer;
  token: string;
  tokenId: string;
  tokenStore: TokenStore;
  connectClient(token?: string): Promise<{ client: Client; transport: StreamableHTTPClientTransport }>;
  cleanup(): Promise<void>;
}

export async function startTestServer(options: TestServerOptions = {}): Promise<TestServer> {
  const root = options.root ?? makeTempDir('ws');
  const stateDir = makeTempDir('state');
  if (!options.root) {
    if (options.files) writeWorkspaceFiles(root, options.files);
    if (options.initGit) initGitRepo(root);
  } else if (options.files) {
    writeWorkspaceFiles(root, options.files);
  }
  const tokenFile = options.tokenFile ?? path.join(stateDir, 'config', 'tokens.json');
  const backupDir = options.backupDir ?? path.join(stateDir, 'backups');
  const config = makeConfig(root, {
    mode: options.mode ?? 'read-only',
    ...(options.allowedDirectories ? { allowedDirectories: options.allowedDirectories } : {}),
    tokenFile,
    backupDir,
    ...(options.port !== undefined ? { port: options.port } : {}),
    ...(options.envOverrides ? { overrides: options.envOverrides } : {})
  });
  const logger = options.logger ?? nullLogger;
  const guard = new WorkspaceGuard(config);
  const tokenStore = new TokenStore(config);
  const generated = tokenStore.generate({
    name: options.tokenOptions?.name ?? 'test-token',
    scopes: options.scopes ?? ['read'],
    expiresInDays: options.tokenOptions?.expiresInDays === undefined ? 30 : options.tokenOptions.expiresInDays
  });
  const backups = new BackupManager(config, guard, logger);
  await backups.init();
  const env: ToolEnv = {
    config,
    guard,
    backups,
    git: new GitService(guard),
    ignoreMatcher: loadIgnoreMatcher(config.workspaceRoot),
    pathLocks: new PathLockManager(),
    logger,
    version: VERSION
  };
  const running = await startHttpServer(env, { port: 0, host: '127.0.0.1' });

  const connectClient = async (token?: string) => {
    const transport = new StreamableHTTPClientTransport(new URL(`${running.url}/mcp`), {
      authProvider: { token: async () => token ?? generated.token }
    });
    const client = new Client({ name: 'claude-connect-test-client', version: '1.0.0' });
    await client.connect(transport);
    return { client, transport };
  };

  return {
    root,
    stateDir,
    config,
    env,
    running,
    token: generated.token,
    tokenId: generated.record.id,
    tokenStore,
    connectClient,
    async cleanup() {
      await running.close().catch(() => {});
      if (!options.root) rmDir(root);
      rmDir(stateDir);
    }
  };
}

export interface ToolCallOutcome {
  isError: boolean;
  json: any;
  text: string;
  raw: unknown;
}

export async function callTool(client: Client, name: string, args: Record<string, unknown> = {}): Promise<ToolCallOutcome> {
  const raw = await client.callTool({ name, arguments: args });
  const content = (raw as { content?: Array<{ type?: string; text?: string }> }).content ?? [];
  const text = content.filter((c) => c.type === 'text').map((c) => c.text ?? '').join('\n');
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { isError: Boolean((raw as { isError?: boolean }).isError), json, text, raw };
}

export interface RawHttpResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  json: any;
}

export function httpRequest(port: number, options: {
  method?: string;
  path?: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: options.method ?? 'GET',
      path: options.path ?? '/',
      headers: options.headers ?? {}
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        let json: unknown;
        try {
          json = JSON.parse(body);
        } catch {
          json = undefined;
        }
        resolve({ status: res.statusCode ?? 0, headers: res.headers, body, json });
      });
    });
    req.on('error', reject);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

export function runScript(script: string, args: string[], env: NodeJS.ProcessEnv): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [path.join(PROJECT_ROOT, 'scripts', script), ...args], {
    cwd: PROJECT_ROOT,
    env,
    encoding: 'utf8',
    timeout: 30_000
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

export async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

export function waitFor(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
