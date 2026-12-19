import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadDotEnv } from '../src/env.ts';
import { isPathInside, loadConfig, type Config } from '../src/config.ts';
import { WorkspaceGuard } from '../src/security/paths.ts';
import { TokenStore } from '../src/authentication/tokens.ts';
import { classifyPath } from '../src/security/sensitive.ts';
import { AppError } from '../src/utilities/errors.ts';
import { parseArgs, boolFlag } from './args.ts';

type Status = 'PASS' | 'WARN' | 'FAIL';

interface Check {
  name: string;
  status: Status;
  detail: string;
}

const checks: Check[] = [];
function add(name: string, status: Status, detail: string): void {
  checks.push({ name, status, detail });
}

function nearestExistingAncestor(p: string): string {
  let current = path.resolve(p);
  for (;;) {
    if (fs.existsSync(current)) return current;
    const parent = path.dirname(current);
    if (parent === current) return current;
    current = parent;
  }
}

function checkWritablePath(label: string, target: string, root: string): void {
  const ancestor = nearestExistingAncestor(target);
  try {
    const real = fs.realpathSync(ancestor);
    if (isPathInside(root, real)) {
      add(label, 'FAIL', `${label} resolves inside the workspace root (${real})`);
      return;
    }
    if (isPathInside(root, path.resolve(target))) {
      add(label, 'FAIL', `${label} path is inside the workspace root`);
      return;
    }
    fs.accessSync(ancestor, fs.constants.W_OK | fs.constants.X_OK);
    add(label, 'PASS', target === ancestor ? 'path exists and is writable' : 'nearest existing parent is writable');
  } catch (error) {
    add(label, 'FAIL', `not writable: ${(error as Error).message}`);
  }
}

async function checkPortFree(port: number, host: string): Promise<void> {
  await new Promise<void>((resolve) => {
    const server = net.createServer();
    server.once('error', (error: NodeJS.ErrnoException) => {
      if (error.code === 'EADDRINUSE') {
        add('Port availability', 'WARN', `port ${host}:${port} is already in use (server may already be running)`);
      } else {
        add('Port availability', 'WARN', `could not test port ${host}:${port}: ${error.code ?? error.message}`);
      }
      resolve();
    });
    server.once('listening', () => {
      server.close(() => {
        add('Port availability', 'PASS', `port ${host}:${port} is available`);
        resolve();
      });
    });
    server.listen(port, host);
  });
}

async function main(): Promise<void> {
  loadDotEnv();
  const { flags } = parseArgs(process.argv.slice(2));
  const json = boolFlag(flags, 'json');

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  add('Node.js version', nodeMajor >= 24 ? 'PASS' : 'FAIL', `v${process.versions.node} (requires >= 24)`);

  let config: Config | undefined;
  try {
    config = loadConfig();
    add('Configuration', 'PASS', `mode=${config.mode}, workspaceRoot=${config.workspaceRoot}, port=${config.port}`);
  } catch (error) {
    add('Configuration', 'FAIL', error instanceof AppError ? `${error.code}: ${error.message}` : String(error));
  }

  if (config) {
    try {
      await import('../src/transport/http.ts');
      add('Transport dependencies', 'PASS', 'HTTP adapter and SDK available');
    } catch {
      add('Transport dependencies', 'FAIL', 'Run npm ci');
    }
    const disk = fs.statfsSync(nearestExistingAncestor(config.backupDir));
    const free = disk.bavail * disk.bsize;
    add('Storage', free > config.backupMaxBytes ? 'PASS' : 'WARN', Math.floor(free / 1048576) + ' MiB free');
    // Workspace and allowlist checks.
    try {
      const st = fs.statSync(config.workspaceRoot);
      if (!st.isDirectory()) add('Workspace root', 'FAIL', 'workspace root is not a directory');
      else {
        fs.accessSync(config.workspaceRoot, fs.constants.R_OK);
        add('Workspace root', 'PASS', `directory readable: ${config.workspaceRoot}`);
        try {
          fs.accessSync(config.workspaceRoot, fs.constants.W_OK);
        } catch {
          add('Workspace writable', 'WARN', 'workspace is not writable; edit mode writes will fail');
        }
      }
    } catch (error) {
      add('Workspace root', 'FAIL', (error as Error).message);
    }

    try {
      const guard = new WorkspaceGuard(config);
      add('Directory allowlist', 'PASS', `allowlisted: ${guard.allowedDirectories.join(', ')}`);
    } catch (error) {
      add('Directory allowlist', 'FAIL', error instanceof AppError ? error.message : String(error));
    }

    // Sensitive / restricted classification self-test.
    const envClass = classifyPath('.env');
    const pkgClass = classifyPath('package.json');
    const srcClass = classifyPath('src/index.ts');
    if (envClass.kind === 'sensitive' && pkgClass.kind === 'restricted' && srcClass.kind === 'allowed') {
      add('Path protection self-test', 'PASS', '.env blocked, package.json restricted, src/index.ts allowed');
    } else {
      add('Path protection self-test', 'FAIL', 'path classification rules are not behaving as expected');
    }

    // Token store checks.
    try {
      const tokenStore = new TokenStore(config);
      const tokens = tokenStore.list();
      const active = tokens.filter((t) => t.active);
      const tokenParentReal = fs.existsSync(config.tokenFile)
        ? fs.realpathSync(config.tokenFile)
        : fs.realpathSync(nearestExistingAncestor(config.tokenFile));
      if (isPathInside(config.workspaceRoot, tokenParentReal)) {
        add('Token file location', 'FAIL', 'token file resolves inside the workspace root');
      } else {
        add('Token file location', 'PASS', 'outside workspace root');
      }
      if (fs.existsSync(config.tokenFile)) {
        const st = fs.lstatSync(config.tokenFile);
        if (st.isSymbolicLink()) add('Token file permissions', 'FAIL', 'token file is a symlink');
        else if ((st.mode & 0o077) !== 0) add('Token file permissions', 'FAIL', 'token file is group/world accessible (expected 0600)');
        else add('Token file permissions', 'PASS', 'mode 0600 (or stricter)');
      } else {
        add('Token file permissions', 'WARN', 'token file does not exist yet; generate one with npm run token:generate');
      }
      if (active.length > 0) {
        add('Active tokens', 'PASS', `${active.length} active token(s): ` + active.map((t) => `${t.id}[${t.scopes.join(',')}]`).join(', '));
      } else if (config.envToken) {
        add('Active tokens', 'PASS', 'environment token fallback is configured');
      } else {
        add('Active tokens', 'WARN', 'no active tokens configured; connector will reject all requests');
      }
    } catch (error) {
      add('Token store', 'FAIL', error instanceof AppError ? `${error.code}: ${error.message}` : String(error));
    }

    checkWritablePath('Backup storage', config.backupDir, config.workspaceRoot);

    if (config.mode === 'edit') {
      add('Server mode', 'WARN', 'edit mode enabled: modification tools are available subject to token scopes');
    } else if (config.mode === 'review') {
      add('Server mode', 'PASS', 'review mode enabled (read + preview/validation; no writes)');
    } else {
      add('Server mode', 'PASS', 'read-only mode (default)');
    }

    if (config.envToken) {
      add('Environment token fallback', 'WARN', 'WORKSPACE_MCP_TOKEN is set; prefer the 0600 token file for production');
    }

    // Origins / hosts.
    const origins = config.allowedOrigins.map((o) => o.toLowerCase());
    if (origins.includes('https://claude.ai') && origins.includes('https://claude.com')) {
      add('Allowed origins', 'PASS', config.allowedOrigins.join(', '));
    } else {
      add('Allowed origins', 'WARN', `unexpected origin allowlist: ${config.allowedOrigins.join(', ') || '(empty)'}`);
    }

    // Git checks.
    const gitVersion = spawnSync('git', ['--version'], { encoding: 'utf8' });
    if (gitVersion.status === 0) {
      add('Git binary', 'PASS', gitVersion.stdout.trim());
      const inside = spawnSync('git', ['-C', config.workspaceRoot, 'rev-parse', '--is-inside-work-tree'], {
        encoding: 'utf8',
        env: { PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin', LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
      });
      if (inside.status === 0 && inside.stdout.trim() === 'true') {
        const branch = spawnSync('git', ['-C', config.workspaceRoot, 'rev-parse', '--abbrev-ref', 'HEAD'], {
          encoding: 'utf8',
          env: { PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin', LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
        });
        add('Git repository', 'PASS', `workspace is a Git working tree${branch.status === 0 ? ` (branch ${branch.stdout.trim()})` : ''}`);
      } else {
        add('Git repository', 'WARN', 'workspace is not a Git working tree; Git tools will return GIT_ERROR');
      }
    } else {
      add('Git binary', 'WARN', 'git executable not found; Git tools will be unavailable');
    }

    // Port check.
    await checkPortFree(config.port, config.host);

    // Codespaces / endpoint hints.
    if (config.codespaceName && config.codespaceForwardingDomain) {
      const host = `${config.codespaceName}-${config.port}.${config.codespaceForwardingDomain}`.toLowerCase();
      if (config.allowedHosts.includes(host)) {
        add('Codespaces host allowlist', 'PASS', `${host} is allowed`);
      } else {
        add('Codespaces host allowlist', 'FAIL', `${host} is not in the allowed host list`);
      }
      add(
        'Codespaces endpoint',
        'WARN',
        `https://${host}/mcp — port visibility is never changed automatically. Keep port ${config.port} private; change visibility manually only when needed and revert to private afterwards.`
      );
    } else if (config.codespaceName) {
      add('Codespaces endpoint', 'WARN', 'CODESPACE_NAME set but GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN missing; forwarded host not auto-allowed');
    } else {
      add('Listener binding', 'PASS', `${config.host}:${config.port} (local-only unless explicitly configured)`);
    }
  }

  const failures = checks.filter((c) => c.status === 'FAIL');
  const warnings = checks.filter((c) => c.status === 'WARN');
  const ok = failures.length === 0;

  if (json) {
    process.stdout.write(`${JSON.stringify({ ok, checks }, null, 2)}\n`);
  } else {
    for (const check of checks) {
      process.stdout.write(`[${check.status}] ${check.name}: ${check.detail}\n`);
    }
    process.stdout.write(`\nSummary: ${checks.length - failures.length - warnings.length} passed, ${warnings.length} warnings, ${failures.length} failures\n`);
  }
  process.exit(ok ? 0 : 1);
}

main().catch((error) => {
  process.stderr.write(`Doctor failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
