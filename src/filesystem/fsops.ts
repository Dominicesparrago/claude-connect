import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Config } from '../config.ts';
import type { WorkspaceGuard } from '../security/paths.ts';
import type { IgnoreMatcher } from './ignore.ts';
import { AppError } from '../utilities/errors.ts';
import { byteLength, truncateUtf8 } from '../utilities/bytes.ts';
import { containsHighConfidenceSecret, redactSensitiveText } from '../security/sensitive.ts';

export const DEFAULT_IGNORED_DIRS = new Set([
  'node_modules', 'dist', 'build', 'coverage', '.cache', '.next', 'vendor', '.turbo', '.parcel-cache'
]);

const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

export function isIgnoredDirName(name: string): boolean {
  return DEFAULT_IGNORED_DIRS.has(name);
}

export function looksBinary(buf: Buffer): boolean {
  if (buf.includes(0)) return true;
  let control = 0;
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i++) {
    const b = buf[i]!;
    if (b < 0x09 || (b > 0x0d && b < 0x20) || b === 0x7f) control++;
  }
  return limit > 0 && control / limit > 0.05;
}

export function decodeUtf8(buf: Buffer, truncated: boolean): string {
  if (!truncated) {
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf);
    } catch {
      throw new AppError('BINARY_FILE', 'File is not valid UTF-8 text');
    }
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(buf).replace(/\uFFFD+$/u, '');
}

export type NewlineStyle = 'lf' | 'crlf';

export function detectNewlineStyle(text: string): NewlineStyle {
  const crlf = (text.match(/\r\n/g) ?? []).length;
  const totalLf = (text.match(/\n/g) ?? []).length;
  const loneLf = totalLf - crlf;
  return crlf > 0 && crlf >= loneLf ? 'crlf' : 'lf';
}

export function applyNewlineStyle(text: string, style: NewlineStyle): string {
  const normalized = text.replace(/\r\n/g, '\n');
  return style === 'crlf' ? normalized.replace(/\n/g, '\r\n') : normalized;
}

export interface FileHandleInfo {
  handle: fs.promises.FileHandle;
  stat: fs.Stats;
  abs: string;
}

export async function openRegularFile(guard: WorkspaceGuard, rel: string, flags: number): Promise<FileHandleInfo> {
  const { abs } = guard.resolveExisting(rel);
  guard.assertInsideRoot(abs);
  let handle: fs.promises.FileHandle;
  try {
    handle = await fs.promises.open(abs, flags | O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') throw new AppError('NOT_FOUND', `File not found: ${rel}`);
    if (code === 'ELOOP') throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${rel}`);
    if (code === 'EACCES' || code === 'EPERM') throw new AppError('PERMISSION_DENIED', 'Filesystem permission denied');
    if (code === 'EISDIR') throw new AppError('NOT_A_FILE', `Path is not a file: ${rel}`);
    throw new AppError('INTERNAL_ERROR', 'Unable to open file');
  }
  try {
    guard.verifyOpenDescriptor(handle.fd, abs);
    const stat = await handle.stat();
    if (!stat.isFile()) throw new AppError('NOT_A_FILE', `Path is not a regular file: ${rel}`);
    if (stat.nlink !== 1) throw new AppError('HARDLINK_BLOCKED', `Hard-linked files are not permitted: ${rel}`);
    return { handle, stat, abs };
  } catch (error) {
    await handle.close().catch(() => {});
    throw error;
  }
}

async function hashHandle(handle: fs.promises.FileHandle): Promise<{ hash: string; bytes: number }> {
  const hash = crypto.createHash('sha256');
  const chunk = Buffer.allocUnsafe(64 * 1024);
  let position = 0;
  let total = 0;
  for (;;) {
    const { bytesRead } = await handle.read(chunk, 0, chunk.length, position);
    if (bytesRead === 0) break;
    hash.update(chunk.subarray(0, bytesRead));
    position += bytesRead;
    total += bytesRead;
    if (total > 128 * 1024 * 1024) throw new AppError('FILE_TOO_LARGE', 'Hashing limit exceeded');
  }
  return { hash: hash.digest('hex'), bytes: total };
}

async function readHandleBytes(handle: fs.promises.FileHandle, maxBytes: number): Promise<{ buffer: Buffer; truncated: boolean }> {
  const chunks: Buffer[] = [];
  let total = 0;
  let position = 0;
  let truncated = false;
  const chunkSize = 64 * 1024;
  while (total < maxBytes) {
    const toRead = Math.min(chunkSize, maxBytes - total);
    const buf = Buffer.allocUnsafe(toRead);
    const { bytesRead } = await handle.read(buf, 0, toRead, position);
    if (bytesRead === 0) break;
    chunks.push(buf.subarray(0, bytesRead));
    total += bytesRead;
    position += bytesRead;
    if (bytesRead < toRead) break;
  }
  // Check whether more bytes remain.
  const probe = Buffer.allocUnsafe(1);
  const { bytesRead: extra } = await handle.read(probe, 0, 1, position);
  if (extra > 0) truncated = true;
  return { buffer: Buffer.concat(chunks, total), truncated };
}

export interface ReadFileResult {
  path: string;
  content: string;
  size: number;
  bytesRead: number;
  sha256: string;
  truncated: boolean;
  newlineStyle: NewlineStyle;
  redactions: number;
  redactionKinds: string[];
  mtime: string;
  mode: string;
}

export async function readFileBounded(
  guard: WorkspaceGuard,
  rel: string,
  options: { maxBytes: number; maxReadFileBytes: number }
): Promise<ReadFileResult> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    if (stat.size > options.maxReadFileBytes) {
      throw new AppError('FILE_TOO_LARGE', `File exceeds maximum readable size (${options.maxReadFileBytes} bytes)`);
    }
    // Redact before slicing so that a short prefix cannot expose a partial token.
    const { buffer } = await readHandleBytes(handle, stat.size + 1);
    if (buffer.length !== stat.size) throw new AppError('HASH_MISMATCH', 'File changed while reading');
    if (looksBinary(buffer)) throw new AppError('BINARY_FILE', 'Binary files are not returned as text');
    const content = decodeUtf8(buffer, false);
    const hash = crypto.createHash('sha256').update(buffer).digest('hex');
    const redacted = redactSensitiveText(content);
    const { text, returnedBytes, truncated } = truncateUtf8(redacted.text, options.maxBytes);
    return {
      path: rel,
      content: text,
      size: stat.size,
      bytesRead: returnedBytes,
      sha256: hash,
      truncated,
      newlineStyle: detectNewlineStyle(content),
      redactions: redacted.redactions,
      redactionKinds: redacted.kinds,
      mtime: stat.mtime.toISOString(),
      mode: (stat.mode & 0o777).toString(8).padStart(3, '0')
    };
  } finally {
    await handle.close().catch(() => {});
  }
}

export interface FullFile {
  path: string;
  content: string;
  sha256: string;
  size: number;
  mode: number;
  stat: fs.Stats;
  newlineStyle: NewlineStyle;
}

export async function readFileFull(guard: WorkspaceGuard, rel: string, maxReadFileBytes: number): Promise<FullFile> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    if (stat.size > maxReadFileBytes) {
      throw new AppError('FILE_TOO_LARGE', `File exceeds maximum readable size (${maxReadFileBytes} bytes)`);
    }
    const { buffer } = await readHandleBytes(handle, stat.size + 1);
    const head = buffer.subarray(0, Math.min(buffer.length, 8192));
    if (looksBinary(head)) throw new AppError('BINARY_FILE', 'Binary files cannot be modified as text');
    const content = decodeUtf8(buffer, false);
    if (buffer.length !== stat.size) throw new AppError('HASH_MISMATCH', 'File changed while reading');
    const hash = crypto.createHash('sha256').update(buffer).digest('hex');
    return {
      path: rel,
      content,
      sha256: hash,
      size: stat.size,
      mode: stat.mode & 0o777,
      stat,
      newlineStyle: detectNewlineStyle(content)
    };
  } finally {
    await handle.close().catch(() => {});
  }
}

export interface ReadLinesResult {
  path: string;
  content: string;
  startLine: number;
  endLine: number;
  totalLines: number;
  sha256: string;
  size: number;
  truncated: boolean;
  redactions: number;
  redactionKinds: string[];
}

export async function readLines(
  guard: WorkspaceGuard,
  rel: string,
  options: { startLine: number; endLine?: number; maxBytes: number; maxReadFileBytes: number }
): Promise<ReadLinesResult> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    if (stat.size > options.maxReadFileBytes) {
      throw new AppError('FILE_TOO_LARGE', `File exceeds maximum readable size (${options.maxReadFileBytes} bytes)`);
    }
    const { buffer } = await readHandleBytes(handle, stat.size + 1);
    const head = buffer.subarray(0, Math.min(buffer.length, 8192));
    if (looksBinary(head)) throw new AppError('BINARY_FILE', 'Binary files are not returned as text');
    const text = decodeUtf8(buffer, false);
    if (buffer.length !== stat.size) throw new AppError('HASH_MISMATCH', 'File changed while reading');
    const hash = crypto.createHash('sha256').update(buffer).digest('hex');
    const redacted = redactSensitiveText(text);
    const normalized = redacted.text.replace(/\r\n/g, '\n');
    const lines = normalized.split('\n');
    if (normalized.endsWith('\n')) lines.pop();
    const totalLines = text === '' ? 0 : lines.length;
    if (totalLines === 0) {
      const emptyRedacted = redactSensitiveText('');
      return {
        path: rel,
        content: '',
        startLine: options.startLine,
        endLine: 0,
        totalLines: 0,
        sha256: hash,
        size: stat.size,
        truncated: false,
        redactions: emptyRedacted.redactions,
        redactionKinds: emptyRedacted.kinds
      };
    }
    if (options.startLine > totalLines) {
      throw new AppError('INVALID_ARGUMENT', `startLine ${options.startLine} is beyond total lines (${totalLines})`);
    }
    const endLine = Math.min(options.endLine ?? totalLines, totalLines);
    if (endLine < options.startLine) {
      throw new AppError('INVALID_ARGUMENT', 'endLine must be greater than or equal to startLine');
    }
    const selected: string[] = [];
    let bytes = 0;
    let truncated = false;
    let actualEnd = options.startLine - 1;
    for (let i = options.startLine; i <= endLine; i++) {
      const line = lines[i - 1] ?? '';
      const addition = byteLength(line) + (selected.length > 0 ? 1 : 0);
      if (bytes + addition > options.maxBytes) {
        truncated = true;
        break;
      }
      selected.push(line);
      bytes += addition;
      actualEnd = i;
    }

    return {
      path: rel,
      content: selected.join('\n'),
      startLine: options.startLine,
      endLine: actualEnd,
      totalLines,
      sha256: hash,
      size: stat.size,
      truncated,
      redactions: redacted.redactions,
      redactionKinds: redacted.kinds
    };
  } finally {
    await handle.close().catch(() => {});
  }
}

export interface FileInfoResult {
  path: string;
  type: 'file';
  size: number;
  mode: string;
  mtime: string;
  sha256: string;
  isBinary: boolean;
  extension: string;
  lineCount?: number;
  newlineStyle?: NewlineStyle;
}

export async function getFileInfo(guard: WorkspaceGuard, rel: string, maxReadFileBytes: number): Promise<FileInfoResult> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    const headLen = Math.min(stat.size, 8192);
    let binary = false;
    if (headLen > 0) {
      const head = Buffer.allocUnsafe(headLen);
      await handle.read(head, 0, headLen, 0);
      binary = looksBinary(head);
    }
    const { hash } = await hashHandle(handle);
    const result: FileInfoResult = {
      path: rel,
      type: 'file',
      size: stat.size,
      mode: (stat.mode & 0o777).toString(8).padStart(3, '0'),
      mtime: stat.mtime.toISOString(),
      sha256: hash,
      isBinary: binary,
      extension: path.posix.extname(rel)
    };
    if (!binary && stat.size <= Math.min(maxReadFileBytes, 1024 * 1024)) {
      const { buffer } = await readHandleBytes(handle, stat.size + 1);
      try {
        const text = decodeUtf8(buffer, false);
        const lines = text === '' ? [] : text.replace(/\r\n/g, '\n').split('\n');
        if (text.endsWith('\n')) lines.pop();
        result.lineCount = text === '' ? 0 : lines.length;
        result.newlineStyle = detectNewlineStyle(text);
      } catch {
        result.isBinary = true;
      }
    }
    return result;
  } finally {
    await handle.close().catch(() => {});
  }
}

export async function getFileHash(guard: WorkspaceGuard, rel: string): Promise<{ path: string; sha256: string; size: number; mtime: string }> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    const { hash } = await hashHandle(handle);
    return { path: rel, sha256: hash, size: stat.size, mtime: stat.mtime.toISOString() };
  } finally {
    await handle.close().catch(() => {});
  }
}

export async function readTextForSearch(
  guard: WorkspaceGuard,
  rel: string,
  maxBytes: number
): Promise<{ content: string; size: number }> {
  const { handle, stat } = await openRegularFile(guard, rel, fs.constants.O_RDONLY);
  try {
    if (stat.size > maxBytes) throw new AppError('FILE_TOO_LARGE', 'File exceeds search size limit');
    const { buffer } = await readHandleBytes(handle, stat.size + 1);
    if (looksBinary(buffer.subarray(0, Math.min(buffer.length, 8192)))) {
      throw new AppError('BINARY_FILE', 'Binary file');
    }
    return { content: decodeUtf8(buffer, false), size: stat.size };
  } finally {
    await handle.close().catch(() => {});
  }
}

export interface DirectoryEntry {
  name: string;
  rel: string;
  type: 'file' | 'dir' | 'other';
  size: number | null;
  mtime: string;
  mode: string;
}

// Limit even a single directory before sorting or collecting metadata.
async function directoryNames(guard: WorkspaceGuard, abs: string): Promise<fs.Dirent[]> {
  const handle = await fs.promises.open(abs, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | O_NOFOLLOW);
  try {
    guard.verifyOpenDescriptor(handle.fd, abs);
    const entries: fs.Dirent[] = [];
    const directory = await fs.promises.opendir('/proc/self/fd/' + handle.fd);
    for await (const entry of directory) {
      if (entries.length >= 10000) throw new AppError('FILE_TOO_LARGE', 'Directory exceeds 10000 entries');
      if (!/[\x00-\x1f\x7f\ufffd]/.test(entry.name) && !redactSensitiveText(entry.name).redactions) entries.push(entry);
    }
    guard.verifyOpenDescriptor(handle.fd, abs);
    return entries;
  } finally {
    await handle.close();
  }
}

export async function listDirectoryEntries(
  guard: WorkspaceGuard,
  rel: string
): Promise<{ entries: DirectoryEntry[]; skippedSymlinks: number }> {
  const resolved = guard.resolveContainer(rel);
  const dirents = await directoryNames(guard, resolved.abs);
  const entries: DirectoryEntry[] = [];
  let skippedSymlinks = 0;
  for (const dirent of dirents) {
    const entryRel = resolved.rel === '.' ? dirent.name : `${resolved.rel}/${dirent.name}`;
    if (!guard.isPathAllowlisted(entryRel)) continue;
    const abs = path.join(resolved.abs, dirent.name);
    let st: fs.Stats;
    try {
      st = await fs.promises.lstat(abs);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      skippedSymlinks++;
      continue;
    }
    if (!st.isDirectory() && (!st.isFile() || st.nlink !== 1)) continue;
    const type = st.isDirectory() ? 'dir' : st.isFile() ? 'file' : 'other';
    entries.push({
      name: dirent.name,
      rel: entryRel,
      type,
      size: type === 'file' ? st.size : null,
      mtime: st.mtime.toISOString(),
      mode: (st.mode & 0o777).toString(8).padStart(3, '0')
    });
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return { entries, skippedSymlinks };
}

export interface WalkEntry {
  rel: string;
  abs: string;
  type: 'file' | 'dir';
  size: number | null;
  mtime: string;
  depth: number;
}

export interface WalkStats {
  visited: number;
  truncated: boolean;
  skippedSymlinks: number;
  skippedIgnored: number;
  stoppedByDeadline: boolean;
}

export async function walkWorkspace(
  guard: WorkspaceGuard,
  startRel: string,
  options: {
    maxDepth: number;
    maxEntries: number;
    includeIgnored?: boolean;
    ignoreMatcher?: IgnoreMatcher;
    deadlineMs?: number;
    onEntry: (entry: WalkEntry) => Promise<boolean | 'skip' | void> | boolean | 'skip' | void;
  }
): Promise<WalkStats> {
  const start = guard.resolveContainer(startRel);
  const stats: WalkStats = { visited: 0, truncated: false, skippedSymlinks: 0, skippedIgnored: 0, stoppedByDeadline: false };
  const deadline = options.deadlineMs ? Date.now() + options.deadlineMs : undefined;
  const includeIgnored = options.includeIgnored ?? false;

  const visitDir = async (absDir: string, relDir: string, depth: number): Promise<boolean> => {
    let dirents: fs.Dirent[];
    try {
      dirents = await directoryNames(guard, absDir);
    } catch {
      stats.truncated = true;
      return true;
    }
    dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const dirent of dirents) {
      if (deadline && Date.now() > deadline) {
        stats.stoppedByDeadline = true;
        return false;
      }
      if (stats.visited >= options.maxEntries) {
        stats.truncated = true;
        return false;
      }
      const entryRel = relDir === '.' ? dirent.name : `${relDir}/${dirent.name}`;
      if (!guard.isPathAllowlisted(entryRel)) continue;
      const abs = path.join(absDir, dirent.name);
      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(abs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        stats.skippedSymlinks++;
        continue;
      }
      if (st.isFile() && st.nlink !== 1) continue;
      if (st.isDirectory()) {
        if (!includeIgnored && isIgnoredDirName(dirent.name)) {
          stats.skippedIgnored++;
          continue;
        }
        if (!includeIgnored && options.ignoreMatcher?.isIgnored(entryRel, true)) {
          stats.skippedIgnored++;
          continue;
        }
        if (depth > options.maxDepth) continue;
        stats.visited++;
        const cont = await options.onEntry({ rel: entryRel, abs, type: 'dir', size: null, mtime: st.mtime.toISOString(), depth });
        if (cont === false) return false;
        if (cont !== 'skip' && depth < options.maxDepth) {
          const deeper = await visitDir(abs, entryRel, depth + 1);
          if (!deeper) return false;
        }
      } else if (st.isFile()) {
        if (!includeIgnored && options.ignoreMatcher?.isIgnored(entryRel, false)) {
          stats.skippedIgnored++;
          continue;
        }
        if (depth > options.maxDepth) continue;
        stats.visited++;
        const cont = await options.onEntry({ rel: entryRel, abs, type: 'file', size: st.size, mtime: st.mtime.toISOString(), depth });
        if (cont === false) return false;
      }
    }
    return true;
  };

  await visitDir(start.abs, start.rel, 1);
  return stats;
}

export interface WriteResult {
  path: string;
  created: boolean;
  bytes: number;
  sha256Before?: string;
  sha256After: string;
  mode: string;
  newlineStyle: NewlineStyle;
  redactions: number;
  redactionKinds: string[];
}

function assertTextContent(content: string): void {
  if (typeof content !== 'string') throw new AppError('INVALID_ARGUMENT', 'Content must be a string');
  if (content.includes('\0')) throw new AppError('INVALID_ARGUMENT', 'NUL bytes are not allowed in text files');
}

function assertNoHighConfidenceSecrets(content: string): void {
  const scan = containsHighConfidenceSecret(content);
  if (scan.found) {
    throw new AppError('SENSITIVE_CONTENT', `Refusing to write content containing detected secrets (${scan.kinds.join(', ')})`);
  }
}

async function writeTempFile(parentAbs: string, content: Buffer, mode: number): Promise<string> {
  const tempPath = path.join(parentAbs, `.claude-connect-tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`);
  const handle = await fs.promises.open(
    tempPath,
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW,
    0o600
  );
  try {
    let offset = 0;
    while (offset < content.length) {
      const { bytesWritten } = await handle.write(content, offset, content.length - offset);
      if (bytesWritten <= 0) throw new AppError('INTERNAL_ERROR', 'Failed to write temporary file');
      offset += bytesWritten;
    }
    await handle.chmod(mode & 0o777);
    await handle.sync();
  } catch (error) {
    await fs.promises.unlink(tempPath).catch(() => {});
    throw error;
  } finally {
    await handle.close();
  }
  return tempPath;
}

// Keep both sides of publication relative to the same verified directory
// descriptor, even if an editor replaces an ancestor while we are writing.
async function publish(guard: WorkspaceGuard, rel: string, buf: Buffer, mode: number, expectedHash: string, current?: FullFile) {
  const { parentAbs, abs } = guard.resolveForCreate(rel);
  const parent = await fs.promises.open(parentAbs, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | O_NOFOLLOW);
  try {
    guard.verifyOpenDescriptor(parent.fd, parentAbs);
    const pinned = '/proc/self/fd/' + parent.fd;
    const destination = path.join(pinned, path.basename(abs));
    const temp = await writeTempFile(pinned, buf, mode);
    try {
      if (current) {
        const latest = await getFileHash(guard, rel);
        const st = fs.lstatSync(destination);
        if (latest.sha256 !== current.sha256 || st.ino !== current.stat.ino ||
            st.dev !== current.stat.dev || st.ctimeMs !== current.stat.ctimeMs || st.nlink !== 1) {
          throw new AppError('HASH_MISMATCH', 'File changed during modification', {
            details: { path: rel, expectedHash: current.sha256, actualHash: latest.sha256 }
          });
        }
      }
      guard.verifyOpenDescriptor(parent.fd, parentAbs);
      if (current) fs.renameSync(temp, destination);
      else fs.linkSync(temp, destination);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new AppError('ALREADY_EXISTS', 'File already exists');
      throw error;
    } finally {
      await fs.promises.unlink(temp).catch(() => {});
    }
    await parent.sync();
  } finally {
    await parent.close();
  }
  if ((await getFileHash(guard, rel)).sha256 !== expectedHash) {
    throw new AppError('INTERNAL_ERROR', 'Post-write verification failed');
  }
}

export async function ensureParentDirs(guard: WorkspaceGuard, rel: string): Promise<{ parentRel: string; parentAbs: string }> {
  const segments = rel.split('/');
  const leaf = segments.pop()!;
  void leaf;
  let currentRel = '.';
  for (const segment of segments) {
    currentRel = currentRel === '.' ? segment : `${currentRel}/${segment}`;
    const abs = guard.toAbsolute(currentRel);
    let st: fs.Stats | undefined;
    try {
      st = await fs.promises.lstat(abs);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (!st) {
      guard.assertInsideRoot(abs);
      await fs.promises.mkdir(abs, { mode: 0o755 });
      continue;
    }
    if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${currentRel}`);
    if (!st.isDirectory()) throw new AppError('NOT_A_DIRECTORY', `Parent is not a directory: ${currentRel}`);
  }
  const parentRel = segments.length === 0 ? '.' : segments.join('/');
  const parentAbs = guard.toAbsolute(parentRel);
  const pst = await fs.promises.lstat(parentAbs);
  if (pst.isSymbolicLink() || !pst.isDirectory()) throw new AppError('NOT_A_DIRECTORY', 'Parent path is not a directory');
  return { parentRel, parentAbs };
}

export async function writeNewFileAtomic(
  guard: WorkspaceGuard,
  rel: string,
  content: string,
  options: { mode?: number; createParents?: boolean; checkSecrets?: boolean; allowSensitiveContent?: boolean }
): Promise<WriteResult> {
  assertTextContent(content);
  if ((options.checkSecrets ?? true) && !options.allowSensitiveContent) assertNoHighConfidenceSecrets(content);
  guard.normalizeRelative(rel, { allowRoot: false });
  if (options.createParents) await ensureParentDirs(guard, rel);
  const mode = options.mode ?? 0o644;
  const buf = Buffer.from(content, 'utf8');
  if (buf.length > 0 && buf.includes(0)) throw new AppError('INVALID_ARGUMENT', 'NUL bytes are not allowed');
  const expectedHash = crypto.createHash('sha256').update(buf).digest('hex');
  await publish(guard, rel, buf, mode, expectedHash);
  const redacted = redactSensitiveText(content);
  return {
    path: rel,
    created: true,
    bytes: buf.length,
    sha256After: expectedHash,
    mode: (mode & 0o777).toString(8).padStart(3, '0'),
    newlineStyle: detectNewlineStyle(content),
    redactions: redacted.redactions,
    redactionKinds: redacted.kinds
  };
}

export async function writeExistingFileAtomic(
  guard: WorkspaceGuard,
  rel: string,
  proposedContent: string,
  options: {
    expectedHash?: string;
    preserveNewline?: boolean;
    checkSecrets?: boolean;
    allowSensitiveContent?: boolean;
    maxFileBytes?: number;
    maxReadFileBytes?: number;
  }
): Promise<WriteResult> {
  assertTextContent(proposedContent);
  const current = await readFileFull(guard, rel, options.maxReadFileBytes ?? 10 * 1024 * 1024);
  if (options.expectedHash !== undefined && current.sha256 !== options.expectedHash.toLowerCase()) {
    throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
      details: { path: rel, expectedHash: options.expectedHash, actualHash: current.sha256 }
    });
  }
  const preserveNewline = options.preserveNewline ?? true;
  let finalContent = proposedContent;
  if (preserveNewline) finalContent = applyNewlineStyle(finalContent, current.newlineStyle);
  if ((options.checkSecrets ?? true) && !options.allowSensitiveContent) assertNoHighConfidenceSecrets(finalContent);
  const buf = Buffer.from(finalContent, 'utf8');
  if (buf.length > 0 && buf.includes(0)) throw new AppError('INVALID_ARGUMENT', 'NUL bytes are not allowed');
  if (options.maxFileBytes !== undefined && buf.length > options.maxFileBytes) {
    throw new AppError('FILE_TOO_LARGE', `Proposed content exceeds maximum file size (${options.maxFileBytes} bytes)`);
  }
  const afterHash = crypto.createHash('sha256').update(buf).digest('hex');
  await publish(guard, rel, buf, current.mode, afterHash, current);
  return {
    path: rel,
    created: false,
    bytes: buf.length,
    sha256Before: current.sha256,
    sha256After: afterHash,
    mode: (current.mode & 0o777).toString(8).padStart(3, '0'),
    newlineStyle: preserveNewline ? current.newlineStyle : detectNewlineStyle(finalContent),
    redactions: 0,
    redactionKinds: []
  };
}

export async function createDirectorySafe(
  guard: WorkspaceGuard,
  rel: string,
  options: { recursive?: boolean }
): Promise<{ path: string; created: boolean }> {
  guard.normalizeRelative(rel, { allowRoot: false });
  const segments = rel.split('/');
  if (!options.recursive) {
    const parentRel = segments.length === 1 ? '.' : segments.slice(0, -1).join('/');
    const parent = guard.resolveExisting(parentRel, { allowRoot: true });
    const pst = await fs.promises.lstat(parent.abs);
    if (!pst.isDirectory()) throw new AppError('NOT_A_DIRECTORY', 'Parent path is not a directory');
  }
  let currentRel = '.';
  for (let i = 0; i < segments.length; i++) {
    currentRel = currentRel === '.' ? segments[i]! : `${currentRel}/${segments[i]!}`;
    const abs = guard.toAbsolute(currentRel);
    guard.assertInsideRoot(abs);
    let st: fs.Stats | undefined;
    try {
      st = await fs.promises.lstat(abs);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    const isLast = i === segments.length - 1;
    if (st) {
      if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${currentRel}`);
      if (!st.isDirectory()) throw new AppError('NOT_A_DIRECTORY', `Path is not a directory: ${currentRel}`);
      if (isLast) throw new AppError('ALREADY_EXISTS', `Path already exists: ${rel}`);
      continue;
    }
    await fs.promises.mkdir(abs, { mode: 0o755 });
    if (isLast) return { path: rel, created: true };
  }
  throw new AppError('ALREADY_EXISTS', `Path already exists: ${rel}`);
}
