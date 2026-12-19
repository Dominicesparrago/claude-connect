import path from 'node:path';
import type { WorkspaceGuard } from '../security/paths.ts';
import type { IgnoreMatcher } from './ignore.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import { filterPathForAuth, assertPathPermitted } from '../permissions/permissions.ts';
import { AppError } from '../utilities/errors.ts';
import { hasGlobMeta, matchGlob } from '../utilities/glob.ts';
import { byteLength, truncateUtf8 } from '../utilities/bytes.ts';
import { readTextForSearch, walkWorkspace } from './fsops.ts';
import { redactSensitiveText } from '../security/sensitive.ts';

export interface SearchContext {
  guard: WorkspaceGuard;
  ignoreMatcher: IgnoreMatcher;
  auth: AuthContext;
  maxSearchFiles: number;
  searchTimeoutMs: number;
}

function extensionMatches(rel: string, extensions?: string[]): boolean {
  if (!extensions || extensions.length === 0) return true;
  const ext = path.posix.extname(rel).toLowerCase();
  return extensions.some((raw) => {
    const normalized = raw.toLowerCase().startsWith('.') ? raw.toLowerCase() : `.${raw.toLowerCase()}`;
    return ext === normalized;
  });
}

export interface SearchFilesResult {
  pattern: string;
  results: Array<{ path: string; size: number | null; mtime: string }>;
  offset: number;
  returned: number;
  hasMore: boolean;
  truncated: boolean;
  visited: number;
  skippedSymlinks: number;
}

export async function searchFiles(
  ctx: SearchContext,
  options: {
    pattern: string;
    path?: string;
    extensions?: string[];
    caseSensitive?: boolean;
    maxResults?: number;
    offset?: number;
    includeIgnored?: boolean;
    maxDepth?: number;
  }
): Promise<SearchFilesResult> {
  const startRel = ctx.guard.normalizeRelative(options.path ?? '.', { allowRoot: true, defaultRoot: true });
  assertPathPermitted(startRel, ctx.auth, 'read');
  const pattern = options.pattern;
  if (typeof pattern !== 'string' || pattern.length === 0 || pattern.length > 200) {
    throw new AppError('INVALID_ARGUMENT', 'Search pattern must be 1-200 characters');
  }
  const caseSensitive = options.caseSensitive ?? true;
  const maxResults = Math.min(200, Math.max(1, options.maxResults ?? 50));
  const offset = Math.min(1000, Math.max(0, options.offset ?? 0));
  const glob = hasGlobMeta(pattern);
  const matcher = (rel: string): boolean => {
    const base = path.posix.basename(rel);
    if (glob) {
      if (pattern.includes('/')) return matchGlob(pattern, rel, caseSensitive);
      return matchGlob(pattern, base, caseSensitive);
    }
    const target = pattern.includes('/') ? rel : base;
    return caseSensitive ? target.includes(pattern) : target.toLowerCase().includes(pattern.toLowerCase());
  };

  const results: Array<{ path: string; size: number | null; mtime: string }> = [];
  let hasMore = false;
  let stopped = false;
  const stats = await walkWorkspace(
    ctx.guard,
    startRel,
    {
      maxDepth: Math.min(20, Math.max(1, options.maxDepth ?? 12)),
      maxEntries: Math.max(1000, ctx.maxSearchFiles * 8),
      includeIgnored: options.includeIgnored ?? false,
      ignoreMatcher: ctx.ignoreMatcher,
      deadlineMs: ctx.searchTimeoutMs,
      onEntry: (entry) => {
        if (filterPathForAuth(entry.rel, ctx.auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
        if (entry.type !== 'file') return true;
        if (!extensionMatches(entry.rel, options.extensions)) return true;
        if (!matcher(entry.rel)) return true;
        if (results.length >= offset + maxResults) {
          hasMore = true;
          stopped = true;
          return false;
        }
        results.push({ path: entry.rel, size: entry.size, mtime: entry.mtime });
        return true;
      }
    }
  );
  const page = results.slice(offset, offset + maxResults);
  return {
    pattern,
    results: page,
    offset,
    returned: page.length,
    hasMore: hasMore || results.length > offset + page.length,
    truncated: stopped || stats.truncated || stats.stoppedByDeadline,
    visited: stats.visited,
    skippedSymlinks: stats.skippedSymlinks
  };
}

export function validateSearchRegex(pattern: string): RegExp {
  if (pattern.length === 0 || pattern.length > 200) {
    throw new AppError('INVALID_ARGUMENT', 'Regex pattern must be 1-200 characters');
  }
  // Only allow a simple sequence of words with whitespace separators,
  // a single literal alternative group and an optional trailing word class.
  const simple = /^(?:[a-zA-Z0-9_]+|\([a-zA-Z0-9_]+(?:\|[a-zA-Z0-9_]+)+\))(?:\\s\+(?:[a-zA-Z0-9_]+|\([a-zA-Z0-9_]+(?:\|[a-zA-Z0-9_]+)+\)))*(?:\\s\+\\w\+)?$/;
  if (!simple.test(pattern) || pattern.split('(').length > 2) {
    throw new AppError('INVALID_ARGUMENT', 'Use literal search or simple words separated by \\s+ with one optional (a|b) group and trailing \\w+');
  }
  try {
    return new RegExp(pattern);
  } catch {
    throw new AppError('INVALID_ARGUMENT', 'Invalid regular expression');
  }
}

export interface SearchTextMatch {
  path: string;
  line: number;
  column: number;
  match: string;
  preview: string;
  context?: { before: string[]; after: string[] };
}

export interface SearchTextResult {
  query: string;
  regex: boolean;
  caseSensitive: boolean;
  results: SearchTextMatch[];
  offset: number;
  returned: number;
  hasMore: boolean;
  truncated: boolean;
  filesScanned: number;
  skippedFiles: number;
  skippedSymlinks: number;
  redactions: number;
  stopReason?: 'result_limit' | 'timeout' | 'file_limit' | 'entry_limit';
}

export async function searchText(
  ctx: SearchContext,
  options: {
    query: string;
    path?: string;
    regex?: boolean;
    caseSensitive?: boolean;
    extensions?: string[];
    maxResults?: number;
    offset?: number;
    contextLines?: number;
    maxFileBytes?: number;
    maxFiles?: number;
    includeIgnored?: boolean;
  }
): Promise<SearchTextResult> {
  const startRel = ctx.guard.normalizeRelative(options.path ?? '.', { allowRoot: true, defaultRoot: true });
  assertPathPermitted(startRel, ctx.auth, 'read');
  const query = options.query;
  if (typeof query !== 'string' || query.length === 0 || query.length > 200) {
    throw new AppError('INVALID_ARGUMENT', 'Search query must be 1-200 characters');
  }
  const regexMode = options.regex ?? false;
  const caseSensitive = options.caseSensitive ?? false;
  const maxResults = Math.min(200, Math.max(1, options.maxResults ?? 50));
  const offset = Math.min(1000, Math.max(0, options.offset ?? 0));
  const contextLines = Math.min(5, Math.max(0, options.contextLines ?? 1));
  const maxFileBytes = Math.min(5 * 1024 * 1024, Math.max(1024, options.maxFileBytes ?? 1024 * 1024));
  const maxFiles = Math.min(ctx.maxSearchFiles, 5000, Math.max(1, options.maxFiles ?? ctx.maxSearchFiles));

  let regex: RegExp | undefined;
  if (regexMode) {
    regex = validateSearchRegex(query);
    if (!caseSensitive) regex = new RegExp(regex.source, regex.flags.includes('i') ? regex.flags : `${regex.flags}i`);
  }
  const needle = caseSensitive ? query : query.toLowerCase();

  const results: SearchTextMatch[] = [];
  let hasMore = false;
  let stopReason: SearchTextResult['stopReason'];
  let filesScanned = 0;
  let skippedFiles = 0;
  let redactions = 0;
  const deadline = Date.now() + ctx.searchTimeoutMs;
  const limit = offset + maxResults;

  const stats = await walkWorkspace(
    ctx.guard,
    startRel,
    {
      maxDepth: 20,
      maxEntries: Math.max(1000, maxFiles * 8),
      includeIgnored: options.includeIgnored ?? false,
      ignoreMatcher: ctx.ignoreMatcher,
      deadlineMs: ctx.searchTimeoutMs,
      onEntry: async (entry) => {
        if (filterPathForAuth(entry.rel, ctx.auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
        if (entry.type !== 'file') return true;
        if (Date.now() > deadline) {
          stopReason = 'timeout';
          return false;
        }
        if (!extensionMatches(entry.rel, options.extensions)) return true;
        if (filesScanned >= maxFiles) {
          stopReason = 'file_limit';
          return false;
        }
        if ((entry.size ?? 0) > maxFileBytes) {
          skippedFiles++;
          return true;
        }
        let content: string;
        try {
          const read = await readTextForSearch(ctx.guard, entry.rel, maxFileBytes);
          const safe = redactSensitiveText(read.content);
          redactions += safe.redactions;
          content = safe.text;
        } catch {
          skippedFiles++;
          return true;
        }
        filesScanned++;
        const rawLines = content.replace(/\r\n/g, '\n').split('\n');
        if (content.endsWith('\n')) rawLines.pop();
        let lineCounter = 0;
        for (let i = 0; i < rawLines.length; i++) {
          if ((lineCounter++ & 0xff) === 0 && Date.now() > deadline) {
            stopReason = 'timeout';
            return false;
          }
          const line = rawLines[i]!;
          if (line.length > 4000) continue;
          let matchIndex = -1;
          let matchText = '';
          if (regex) {
            const m = regex.exec(line);
            if (m) {
              matchIndex = m.index;
              matchText = m[0];
            }
          } else if (caseSensitive) {
            matchIndex = line.indexOf(needle);
            if (matchIndex >= 0) matchText = query;
          } else {
            matchIndex = line.toLowerCase().indexOf(needle);
            if (matchIndex >= 0) matchText = line.slice(matchIndex, matchIndex + query.length);
          }
          if (matchIndex < 0) continue;
          if (results.length >= limit) {
            hasMore = true;
            stopReason = 'result_limit';
            return false;
          }
          const previewSource = line.length > 400 ? `${line.slice(0, 400)}…` : line;
          const redactedPreview = redactSensitiveText(previewSource);
          redactions += redactedPreview.redactions;
          const matchRedacted = redactSensitiveText(matchText);
          redactions += matchRedacted.redactions;
          let context: SearchTextMatch['context'];
          if (contextLines > 0) {
            const before: string[] = [];
            const after: string[] = [];
            for (let b = Math.max(0, i - contextLines); b < i; b++) {
              const red = redactSensitiveText(rawLines[b]!.slice(0, 300));
              redactions += red.redactions;
              before.push(red.text);
            }
            for (let a = i + 1; a <= Math.min(rawLines.length - 1, i + contextLines); a++) {
              const red = redactSensitiveText(rawLines[a]!.slice(0, 300));
              redactions += red.redactions;
              after.push(red.text);
            }
            context = { before, after };
          }
          results.push({
            path: entry.rel,
            line: i + 1,
            column: matchIndex + 1,
            match: matchRedacted.text,
            preview: redactedPreview.text,
            ...(context ? { context } : {})
          });
        }
        return true;
      }
    }
  );
  if (stats.stoppedByDeadline && !stopReason) stopReason = 'timeout';
  if (stats.truncated && !stopReason) stopReason = 'entry_limit';
  const page = results.slice(offset, offset + maxResults);
  return {
    query,
    regex: regexMode,
    caseSensitive,
    results: page,
    offset,
    returned: page.length,
    hasMore: hasMore || results.length > offset + page.length,
    truncated: Boolean(stopReason) || stats.truncated || stats.stoppedByDeadline,
    filesScanned,
    skippedFiles,
    skippedSymlinks: stats.skippedSymlinks,
    redactions,
    ...(stopReason ? { stopReason } : {})
  };
}

export function boundSearchPreview(text: string, maxBytes = 1024): string {
  return truncateUtf8(text, maxBytes).text;
}

export { byteLength };
