import type { Config } from '../config.ts';
import type { WorkspaceGuard } from '../security/paths.ts';
import type { BackupManager } from '../recovery/backups.ts';
import type { GitService } from '../git/git.ts';
import type { IgnoreMatcher } from '../filesystem/ignore.ts';
import type { PathLockManager } from '../filesystem/pathlock.ts';
import type { Logger } from '../logging/logger.ts';

export interface ToolEnv {
  onAuthenticated?: () => void;
  config: Config;
  guard: WorkspaceGuard;
  backups: BackupManager;
  git: GitService;
  ignoreMatcher: IgnoreMatcher;
  pathLocks: PathLockManager;
  logger: Logger;
  version: string;
}
