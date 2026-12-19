import fs from 'node:fs';
import path from 'node:path';
import type { Config } from '../config.ts';
import { isPathInside } from '../config.ts';
import { AppError } from '../utilities/errors.ts';

export interface ResolvedPath {
  rel: string;
  abs: string;
}

export interface ResolvedCreatePath extends ResolvedPath {
  parentRel: string;
  parentAbs: string;
}

export class WorkspaceGuard {
  readonly root: string;
  readonly allowedDirectories: string[];
  readonly allowAllDirectories: boolean;

  constructor(config: Config) {
    this.root = fs.realpathSync(config.workspaceRoot);
    const allowed: string[] = [];
    for (const raw of config.allowedDirectories) {
      const normalized = this.normalizeBasic(raw);
      if (normalized === '.') {
        allowed.push('.');
        continue;
      }
      const abs = path.join(this.root, ...normalized.split('/'));
      if (!fs.existsSync(abs)) {
        throw new AppError('INVALID_ARGUMENT', `Allowed directory does not exist: ${normalized}`);
      }
      const lst = fs.lstatSync(abs);
      if (lst.isSymbolicLink() || !lst.isDirectory()) {
        throw new AppError('INVALID_ARGUMENT', `Allowed directory must be a real directory: ${normalized}`);
      }
      const real = fs.realpathSync(abs);
      if (real !== abs || !isPathInside(this.root, real)) {
        throw new AppError('INVALID_ARGUMENT', `Allowed directory escapes workspace: ${normalized}`);
      }
      const rel = this.toPosixRelative(real);
      if (!allowed.includes(rel)) allowed.push(rel);
    }
    this.allowedDirectories = allowed;
    this.allowAllDirectories = allowed.includes('.');
  }

  private normalizeBasic(input: string): string {
    if (typeof input !== 'string') throw new AppError('INVALID_PATH', 'Path must be a string');
    if (input.includes('\0')) throw new AppError('INVALID_PATH', 'Path contains a NUL byte');
    if (input.includes('\\')) throw new AppError('INVALID_PATH', 'Backslash path separators are not accepted');
    if (input.startsWith('/') || /^[A-Za-z]:/.test(input)) {
      throw new AppError('INVALID_PATH', 'Absolute paths are not accepted; use workspace-relative paths');
    }
    const segments = input.split('/');
    if (segments.some((s) => s === '..')) {
      throw new AppError('PATH_OUTSIDE_WORKSPACE', 'Parent directory traversal is not allowed');
    }
    if (Buffer.from(input).toString() !== input || /[\x00-\x1f\x7f]/.test(input)) throw new AppError('INVALID_PATH', 'Invalid path characters');
    const normalized = path.posix.normalize(input).replace(/\/$/, '');
    if (normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) {
      throw new AppError('PATH_OUTSIDE_WORKSPACE', 'Path escapes workspace');
    }
    return normalized === '' ? '.' : normalized;
  }

  normalizeRelative(input: string | undefined, options?: { allowRoot?: boolean; defaultRoot?: boolean }): string {
    if (input === undefined || input === '') {
      if (options?.defaultRoot) return '.';
      throw new AppError('INVALID_PATH', 'Path is required');
    }
    const normalized = this.normalizeBasic(input);
    if (normalized === '.') {
      if (!options?.allowRoot) {
        throw new AppError('INVALID_PATH', 'Path must refer to a file or subdirectory');
      }
      return '.';
    }
    if (!this.allowAllDirectories) {
      const permitted = this.allowedDirectories.some((dir) => normalized === dir || normalized.startsWith(`${dir}/`));
      if (!permitted) {
        throw new AppError('PATH_NOT_ALLOWED', 'Path is outside the configured directory allowlist');
      }
    }
    return normalized;
  }

  isAllowedContainerRoot(rel: string): boolean {
    return rel === '.' && this.allowAllDirectories;
  }

  isPathAllowlisted(rel: string): boolean {
    if (rel === '.') return true;
    if (this.allowAllDirectories) return true;
    return this.allowedDirectories.some((dir) => rel === dir || rel.startsWith(`${dir}/`));
  }

  toAbsolute(rel: string): string {
    if (rel === '.') return this.root;
    return path.join(this.root, ...rel.split('/'));
  }

  toPosixRelative(abs: string): string {
    const rel = path.relative(this.root, abs);
    if (rel === '') return '.';
    return rel.split(path.sep).join('/');
  }

  assertInsideRoot(absPath: string): void {
    const resolved = path.resolve(absPath);
    if (!isPathInside(this.root, resolved)) {
      throw new AppError('PATH_OUTSIDE_WORKSPACE', 'Path escapes workspace boundary');
    }
  }

  /** Validate every path component is a real (non-symlink) entry. */
  private assertRealComponents(rel: string): void {
    if (rel === '.') return;
    const segments = rel.split('/');
    let current = this.root;
    for (let i = 0; i < segments.length; i++) {
      current = path.join(current, segments[i]!);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(current);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'ENOENT') throw new AppError('NOT_FOUND', `Path not found: ${segments.slice(0, i + 1).join('/')}`);
        throw new AppError('INVALID_PATH', 'Unable to inspect path component');
      }
      if (st.isSymbolicLink()) {
        throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${segments.slice(0, i + 1).join('/')}`);
      }
    }
    const real = fs.realpathSync(current);
    if (!isPathInside(this.root, real)) {
      throw new AppError('PATH_OUTSIDE_WORKSPACE', 'Resolved path escapes workspace boundary');
    }
  }

  resolveExisting(input: string | undefined, options?: { allowRoot?: boolean; defaultRoot?: boolean }): ResolvedPath {
    const rel = this.normalizeRelative(input, options);
    this.assertRealComponents(rel);
    return { rel, abs: this.toAbsolute(rel) };
  }

  resolveContainer(input: string | undefined): ResolvedPath {
    const rel = this.normalizeRelative(input, { allowRoot: true, defaultRoot: true });
    if (rel === '.') {
      if (!this.allowAllDirectories) {
        // Root container is still inspectable, with results filtered to allowlisted directories.
        return { rel, abs: this.root };
      }
      return { rel, abs: this.root };
    }
    this.assertRealComponents(rel);
    const abs = this.toAbsolute(rel);
    const st = fs.lstatSync(abs);
    if (!st.isDirectory()) throw new AppError('NOT_A_DIRECTORY', 'Path is not a directory');
    return { rel, abs };
  }

  resolveForCreate(input: string | undefined): ResolvedCreatePath {
    const rel = this.normalizeRelative(input, { allowRoot: false });
    const segments = rel.split('/');
    const leaf = segments[segments.length - 1]!;
    const parentRel = segments.length === 1 ? '.' : segments.slice(0, -1).join('/');
    this.assertRealComponents(parentRel);
    const parentAbs = this.toAbsolute(parentRel);
    const st = fs.lstatSync(parentAbs);
    if (!st.isDirectory()) throw new AppError('NOT_A_DIRECTORY', 'Parent path is not a directory');
    const abs = path.join(parentAbs, leaf);
    this.assertInsideRoot(abs);
    return { rel, abs, parentRel, parentAbs };
  }

  /**
   * Verify an already-open file descriptor refers to a path inside the workspace.
   * Used after O_NOFOLLOW opens to close the TOCTOU window on Linux.
   */
  verifyOpenDescriptor(fd: number, expectedAbs: string): void {
    const expected = path.resolve(expectedAbs);
    this.assertInsideRoot(expected);
    try {
      const target = fs.readlinkSync(`/proc/self/fd/${fd}`);
      const real = fs.realpathSync(target);
      if (!isPathInside(this.root, real)) {
        throw new AppError('PATH_OUTSIDE_WORKSPACE', 'Open descriptor resolves outside workspace');
      }
      if (target !== expected || real !== expected) {
        throw new AppError('INVALID_PATH', 'Path changed during operation');
      }
    } catch (error) {
      if (error instanceof AppError) throw error;
      throw new AppError('INVALID_PATH', 'Cannot validate Linux file descriptor');
    }
  }
}
