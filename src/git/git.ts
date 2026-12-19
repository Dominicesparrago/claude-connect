import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { WorkspaceGuard } from '../security/paths.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import { filterPathForAuth, requireCapability, assertPathPermitted } from '../permissions/permissions.ts';
import fs from 'node:fs';
import path from 'node:path';
import { readFileFull } from '../filesystem/fsops.ts';
import { createUnifiedDiff } from '../utilities/diff.ts';
import { AppError } from '../utilities/errors.ts';
import { redactSensitiveText } from '../security/sensitive.ts';
import { byteLength, truncateUtf8 } from '../utilities/bytes.ts';

const execFileAsync = promisify(execFile);

function gitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: '/usr/bin:/bin',
    GIT_LITERAL_PATHSPECS: '1',
    GIT_NO_LAZY_FETCH: '1',
    GIT_ALLOW_PROTOCOL: '',
    GIT_NO_REPLACE_OBJECTS: '1',
    LC_ALL: 'C',
    LANG: 'C',
    GIT_TERMINAL_PROMPT: '0',
    GIT_PAGER: 'cat',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_OPTIONAL_LOCKS: '0',
    GIT_EXTERNAL_DIFF: '',
    GIT_ASKPASS: 'true',
    SSH_ASKPASS: 'true'
  };
}

export interface GitStatusEntry {
  path: string;
  originalPath?: string;
  indexStatus: string;
  worktreeStatus: string;
  status: 'modified' | 'added' | 'deleted' | 'renamed' | 'untracked' | 'conflicted' | 'other';
}

export interface GitDiffResult {
  staged: boolean;
  path?: string;
  files: string[];
  diff: string;
  additions: number;
  deletions: number;
  truncated: boolean;
  omittedFiles: number;
  redactions: number;
}

export class GitService {
  private readonly guard: WorkspaceGuard;


  constructor(guard: WorkspaceGuard) {
    this.guard = guard;
  }

  private async run(args: string[], options?: { maxBuffer?: number; timeoutMs?: number }): Promise<string> {
    try {
      const { stdout } = await execFileAsync('/usr/bin/git', [
        '-C', this.guard.root, '--git-dir=.git', '--work-tree=.',
        '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null',
        '-c', 'diff.ignoreSubmodules=all', '-c', 'log.showSignature=false', ...args], {
        encoding: 'utf8',
        env: gitEnv(),
        maxBuffer: options?.maxBuffer ?? 2 * 1024 * 1024,
        timeout: options?.timeoutMs ?? 10_000,
        windowsHide: true
      });
      return stdout;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        throw new AppError('GIT_ERROR', 'Git output exceeded the allowed size');
      }
      if (code === 'ETIMEDOUT' || (error as { killed?: boolean }).killed) {
        throw new AppError('GIT_ERROR', 'Git command timed out');
      }
      throw new AppError('GIT_ERROR', 'Git command failed');
    }
  }

  private async ensureRepo(): Promise<void> {
    // Never discover a parent repository, follow gitdir indirection or run
    // repository-configured filters. Local .git metadata must remain trusted.
    const gitDir = path.join(this.guard.root, '.git');
    if (!fs.lstatSync(gitDir, { throwIfNoEntry: false })?.isDirectory()
        || !fs.lstatSync(path.join(gitDir, 'config'), { throwIfNoEntry: false })?.isFile()
        || fs.existsSync(path.join(gitDir, 'commondir'))) {
      throw new AppError('GIT_ERROR', 'A standalone Git working tree is required');
    }
    const keys = await this.run(['config', '--file', '.git/config', '--no-includes', '--name-only', '-z', '--list']);
    if (keys.split('\0').some(k => /^(filter|include|includeif|extensions|diff|submodule|core\.worktree)(\.|$)/i.test(k))) {
      throw new AppError('GIT_ERROR', 'Unsupported repository configuration');
    }
  }

  private pathAllowed(rel: string, auth: AuthContext): boolean {
    if (/[\x00-\x1f\x7f\ufffd]/.test(rel) || redactSensitiveText(rel).redactions) return false;
    if (!filterPathForAuth(rel, auth)) return false;
    try {
      const { abs } = this.guard.resolveExisting(rel);
      const stat = fs.lstatSync(abs);
      return stat.isFile() && stat.nlink === 1;
    } catch (error) {
      // Deleted files have no current inode. Never follow a changed parent.
      return error instanceof AppError && error.code === 'NOT_FOUND';
    }
  }

  private parseStatusLines(output: string, auth: AuthContext, maxEntries: number): { entries: GitStatusEntry[]; truncated: boolean } {
    const lines = output.split('\0').filter((line) => line.length >= 3);
    const entries: GitStatusEntry[] = [];
    let truncated = false;
    for (const line of lines) {
      const indexStatus = line[0]!;
      const worktreeStatus = line[1]!;
      const rawPath = line.slice(3);
      if (!this.pathAllowed(rawPath, auth)) continue;
      const xy = `${indexStatus}${worktreeStatus}`;
      let status: GitStatusEntry['status'];
      if (xy === '??') status = 'untracked';
      else if (['DD', 'AU', 'UD', 'UA', 'DU', 'AA', 'UU'].includes(xy)) status = 'conflicted';
      else if (xy.includes('R')) status = 'renamed';
      else if (xy.includes('A')) status = 'added';
      else if (xy.includes('D')) status = 'deleted';
      else if (xy.includes('M')) status = 'modified';
      else status = 'other';
      if (entries.length >= maxEntries) {
        truncated = true;
        break;
      }
      entries.push({
        path: rawPath,
        indexStatus,
        worktreeStatus,
        status
      });
    }
    return { entries, truncated };
  }

  private async getStatus(auth: AuthContext, maxEntries = 500): Promise<{ entries: GitStatusEntry[]; truncated: boolean }> {
    await this.ensureRepo();
    const out = await this.run(['status', '--porcelain=v1', '-z', '--no-renames', '--ignore-submodules=all', '--untracked-files=all'], { maxBuffer: 4 * 1024 * 1024 });
    return this.parseStatusLines(out, auth, maxEntries);
  }

  async status(auth: AuthContext, options?: { maxEntries?: number }): Promise<{ entries: GitStatusEntry[]; truncated: boolean; count: number }> {
    requireCapability(auth, 'read');
    const maxEntries = Math.min(1000, Math.max(1, options?.maxEntries ?? 200));
    const result = await this.getStatus(auth, maxEntries);
    return { ...result, count: result.entries.length };
  }

  async changedFiles(auth: AuthContext, options?: { stagedOnly?: boolean }): Promise<{ files: GitStatusEntry[]; count: number }> {
    requireCapability(auth, 'read');
    const { entries } = await this.getStatus(auth, 1000);
    const files = options?.stagedOnly ? entries.filter((e) => e.indexStatus !== ' ' && e.indexStatus !== '?') : entries;
    return { files, count: files.length };
  }

  async branchInfo(auth: AuthContext): Promise<Record<string, unknown>> {
    requireCapability(auth, 'read');
    await this.ensureRepo();
    const branch = (await this.run(['rev-parse', '--abbrev-ref', 'HEAD'])).trim();
    let head: string | null = null;
    try {
      head = (await this.run(['rev-parse', 'HEAD'])).trim();
    } catch {
      head = null;
    }
    let upstream: string | null = null;
    let ahead: number | null = null;
    let behind: number | null = null;
    try {
      upstream = (await this.run(['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}'])).trim();
      const counts = (await this.run(['rev-list', '--left-right', '--count', '@{u}...HEAD'])).trim().split(/\s+/);
      behind = Number(counts[0] ?? 0);
      ahead = Number(counts[1] ?? 0);
    } catch {
      // No upstream configured.
    }
    const status = await this.getStatus(auth, 1);
    return {
      branch: redactSensitiveText(branch).text,
      head,
      dirty: status.entries.length > 0,
      ...(upstream ? { upstream: redactSensitiveText(upstream).text, ahead, behind } : {})
    };
  }

  async diff(
    auth: AuthContext,
    options: { path?: string; staged?: boolean; contextLines?: number; maxBytes?: number }
  ): Promise<GitDiffResult> {
    requireCapability(auth, 'read');
    await this.ensureRepo();
    const contextLines = Math.min(10, Math.max(0, options.contextLines ?? 3));
    const maxBytes = Math.min(256 * 1024, Math.max(1024, options.maxBytes ?? 64 * 1024));
    const staged = Boolean(options.staged);
    const explicitPath = options.path && options.path !== '.'
      ? this.guard.normalizeRelative(options.path) : undefined;
    if (explicitPath) {
      assertPathPermitted(explicitPath, auth, 'git');
      if (!this.pathAllowed(explicitPath, auth)) throw new AppError('INVALID_PATH', 'Expected one permitted regular file');
    }
    // Git pathspecs can select an entire subtree. Select by exact name from
    // raw records, then diff only inspected blobs and guarded local text.
    const raw = await this.run(['diff', '--raw', '-z', '--no-abbrev', '--no-ext-diff',
      '--no-textconv', '--ignore-submodules=all', '--no-renames', ...(staged ? ['--cached'] : []), '--']);
    const records = raw.split('\0');
    const files: string[] = [];
    let diff = '', additions = 0, deletions = 0, omittedFiles = 0, redactions = 0;
    let truncated = false;
    const limit = 512 * 1024;
    const blob = async (hash: string) => /^0+$/.test(hash) ? ''
      : this.run(['cat-file', 'blob', hash], { maxBuffer: limit });
    let attempts = 0;
    for (let i = 0; i + 1 < records.length; i += 2) {
      const rel = records[i+1]!;
      if ((explicitPath && rel !== explicitPath) || !this.pathAllowed(rel, auth)) continue;
      const record = /^:(100644|100755|000000) (100644|100755|000000) ([0-9a-f]{40,64}) ([0-9a-f]{40,64}) [AMD]$/.exec(records[i]!);
      if (!record || ++attempts > 25 || truncated) { omittedFiles++; continue; }
      try {
        const before = await blob(record[3]!);
        const after = staged ? await blob(record[4]!) : record[2] === '000000' ? ''
          : (await readFileFull(this.guard, rel, limit)).content;
        if (/[\0\ufffd]/.test(before + after) || (before + after).split('\n', 10001).length > 10000) {
          omittedFiles++;
          continue;
        }
        const previous = redactSensitiveText(before);
        const current = redactSensitiveText(after);
        redactions += previous.redactions + current.redactions;
        const result = createUnifiedDiff(rel, previous.text, current.text,
          { contextLines, maxBytes, isNewFile: record[1] === '000000' });
        files.push(rel);
        additions += result.additions;
        deletions += result.deletions;
        diff += result.diff;
        truncated = result.truncated || byteLength(diff) > maxBytes;
      } catch {
        omittedFiles++;
      }
    }
    return { staged, path: explicitPath, files, diff: truncateUtf8(diff, maxBytes).text,
      additions, deletions, truncated: truncated || omittedFiles > 0, omittedFiles, redactions };
  }

  async fileHistory(
    auth: AuthContext,
    options: { path: string; maxEntries?: number }
  ): Promise<{ path: string; entries: Array<{ commit: string; shortCommit: string; date: string }>; truncated: boolean }> {
    requireCapability(auth, 'read');
    await this.ensureRepo();
    const rel = this.guard.normalizeRelative(options.path, { allowRoot: false });
    assertPathPermitted(rel, auth, 'git');
    if (!this.pathAllowed(rel, auth)) throw new AppError('INVALID_PATH', 'Expected one permitted regular file');
    const limit = Math.min(100, Math.max(1, options.maxEntries ?? 20));
    const out = await this.run(
      ['log', '--no-color', '--no-notes', '--no-show-signature', '--format=%H%x00%h%x00%aI', '-n', String(limit + 1), '--', rel],
      { maxBuffer: 1024 * 1024 }
    );
    const lines = out.split('\n').filter(Boolean);
    const truncated = lines.length > limit;
    const entries = lines.slice(0, limit).map((line) => {
      const parts = line.split('\0');
      return {
        commit: parts[0] ?? '',
        shortCommit: parts[1] ?? '',
        date: parts[2] ?? ''
      };
    });
    return { path: rel, entries, truncated };
  }

  async changedSince(
    auth: AuthContext,
    options: { ref?: string; maxEntries?: number }
  ): Promise<{ ref: string; files: Array<{ path: string; status: string }>; truncated: boolean }> {
    requireCapability(auth, 'read');
    await this.ensureRepo();
    const ref = options.ref?.trim() || 'HEAD';
    if (!/^[A-Za-z0-9][A-Za-z0-9._/@{}~^:-]{0,119}$/.test(ref) || ref.startsWith('-')) {
      throw new AppError('INVALID_ARGUMENT', 'Invalid checkpoint reference');
    }
    const commit = (await this.run(['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`])).trim();
    const maxEntries = Math.min(1000, Math.max(1, options.maxEntries ?? 200));
    const out = await this.run(['diff', '--no-ext-diff', '--no-textconv', '--name-status', '--no-renames', commit, '--'], { maxBuffer: 4 * 1024 * 1024 });
    const untrackedOut = await this.run(['ls-files', '--others', '--exclude-standard'], { maxBuffer: 4 * 1024 * 1024 });
    const files: Array<{ path: string; status: string }> = [];
    let truncated = false;
    const seen = new Set<string>();
    const add = (p: string, status: string) => {
      if (seen.has(p)) return;
      if (!this.pathAllowed(p, auth)) return;
      if (files.length >= maxEntries) {
        truncated = true;
        return;
      }
      seen.add(p);
      files.push({ path: p, status });
    };
    for (const line of out.split('\n').filter(Boolean)) {
      const parts = line.split('\t');
      if (parts.length < 2) continue;
      add(parts[1]!, parts[0]!);
    }
    for (const line of untrackedOut.split('\n').filter(Boolean)) {
      add(line, '??');
    }
    return { ref: redactSensitiveText(ref).text, files, truncated };
  }

}
