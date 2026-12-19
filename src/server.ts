import { loadDotEnv } from './env.ts';
import { loadConfig } from './config.ts';
import { createLogger } from './logging/logger.ts';
import { WorkspaceGuard } from './security/paths.ts';
import { TokenStore } from './authentication/tokens.ts';
import { BackupManager } from './recovery/backups.ts';
import { GitService } from './git/git.ts';
import { loadIgnoreMatcher } from './filesystem/ignore.ts';
import { PathLockManager } from './filesystem/pathlock.ts';
import { startHttpServer } from './transport/http.ts';
import { VERSION } from './version.ts';
import { AppError } from './utilities/errors.ts';

async function main(): Promise<void> {
  loadDotEnv();
  const logger = createLogger();
  const config = loadConfig();
  const guard = new WorkspaceGuard(config);
  const tokenStore = new TokenStore(config);

  // Validate token-file safety (permissions/format) at startup if present.
  let activeTokens = 0;
  try {
    tokenStore.list();
    activeTokens = tokenStore.activeCount();
  } catch (error) {
    if (error instanceof AppError) {
      logger.error('startup_token_store_invalid', { code: error.code, error: error.message });
      process.exit(1);
    }
    throw error;
  }

  const backups = new BackupManager(config, guard, logger);
  const { interrupted } = await backups.init();
  if (interrupted.length > 0) {
    logger.warn('interrupted_operations_detected', {
      count: interrupted.length,
      ids: interrupted.map((r) => r.id).join(',')
    });
  }

  const git = new GitService(guard);
  const ignoreMatcher = loadIgnoreMatcher(config.workspaceRoot);
  const pathLocks = new PathLockManager();

  const env = {
    config,
    guard,
    backups,
    git,
    ignoreMatcher,
    pathLocks,
    logger,
    version: VERSION
  };

  const running = await startHttpServer(env);

  const endpointHint = config.codespaceName && config.codespaceForwardingDomain
    ? `https://${config.codespaceName}-${running.port}.${config.codespaceForwardingDomain}/mcp`
    : `${running.url}/mcp`;

  logger.info('claude_connect_started', {
    version: VERSION,
    mode: config.mode,
    workspaceRoot: config.workspaceRoot,
    listen: `${running.host}:${running.port}`,
    endpoint: endpointHint,
    activeTokens,
    backupMaxCount: config.backupMaxCount,
    backupMaxBytes: config.backupMaxBytes,
    maxConcurrent: config.maxConcurrent
  });
  if (activeTokens === 0) {
    logger.warn('no_active_tokens', {
      hint: 'Generate a token with: npm run token:generate -- --scopes read'
    });
  }
  if (config.mode !== 'read-only') {
    logger.warn('workspace_modification_enabled', { mode: config.mode });
  }

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) {
      process.exit(1);
    }
    shuttingDown = true;
    logger.info('shutdown_requested', { signal });
    const force = setTimeout(() => {
      logger.error('shutdown_forced');
      process.exit(1);
    }, 10_000);
    force.unref();
    try {
      await running.close();
      logger.info('shutdown_complete');
      process.exit(0);
    } catch (error) {
      logger.error('shutdown_error', { error: error instanceof Error ? error.message : String(error) });
      process.exit(1);
    }
  };

  process.on('SIGINT', () => { void shutdown('SIGINT'); });
  process.on('SIGTERM', () => { void shutdown('SIGTERM'); });
  process.on('uncaughtException', (error) => {
    logger.error('uncaught_exception', { error: error.message });
    process.exit(1);
  });
  process.on('unhandledRejection', (reason) => {
    logger.error('unhandled_rejection', { error: reason instanceof Error ? reason.message : String(reason) });
    process.exit(1);
  });
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${JSON.stringify({ ts: new Date().toISOString(), level: 'error', msg: 'startup_failed', error: message })}\n`);
  process.exit(1);
});
