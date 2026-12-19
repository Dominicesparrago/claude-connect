import path from 'node:path';
import type { ToolEnv } from './env.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import { assertPathPermitted, filterPathForAuth, requireCapability, hasConfigScope } from '../permissions/permissions.ts';
import { classifyPath, redactSensitiveText } from '../security/sensitive.ts';
import { AppError } from '../utilities/errors.ts';
import { truncateUtf8, byteLength } from '../utilities/bytes.ts';
import { readTextForSearch, walkWorkspace, getFileInfo } from '../filesystem/fsops.ts';
import { searchText } from '../filesystem/search.ts';
import { openRegularFile, readFileBounded } from '../filesystem/fsops.ts';
import fs from 'node:fs';

export const CODE_EXTENSIONS = new Set([
  '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.go', '.rs', '.java', '.kt', '.kts', '.cs', '.rb', '.php',
  '.swift', '.c', '.cc', '.cpp', '.h', '.hpp', '.scala', '.lua',
  '.sh', '.bash', '.zsh'
]);

export interface SymbolHit {
  path: string;
  line: number;
  column: number;
  kind: string;
  name: string;
  signature: string;
}

interface SymbolPattern {
  kind: string;
  re: RegExp;
  group?: number;
}

const SYMBOL_PATTERNS: SymbolPattern[] = [
  { kind: 'function', re: /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)?/, group: 1 },
  { kind: 'class', re: /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:public\s+|private\s+|protected\s+)?class\s+([A-Za-z_$][\w$]*)/, group: 1 },
  { kind: 'interface', re: /^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)/, group: 1 },
  { kind: 'type', re: /^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=/, group: 1 },
  { kind: 'enum', re: /^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)/, group: 1 },
  { kind: 'variable', re: /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/, group: 1 },
  { kind: 'variable', re: /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b/, group: 1 },
  { kind: 'method', re: /^\s+(?:public\s+|private\s+|protected\s+|static\s+|async\s+|readonly\s+|override\s+)*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::[^={]+)?\{/, group: 1 },
  { kind: 'function', re: /^\s*(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(/, group: 1 },
  { kind: 'class', re: /^\s*class\s+([A-Za-z_][\w]*)\b/, group: 1 },
  { kind: 'function', re: /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w]*)\s*\(/, group: 1 },
  { kind: 'type', re: /^\s*type\s+([A-Za-z_][\w]*)\s+(?:struct|interface|func|[A-Za-z_])/, group: 1 },
  { kind: 'function', re: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][\w]*)/, group: 1 },
  { kind: 'type', re: /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|union)\s+([A-Za-z_][\w]*)/, group: 1 },
  { kind: 'module', re: /^\s*(?:pub\s+)?mod\s+([A-Za-z_][\w]*)/, group: 1 },
  { kind: 'type', re: /^\s*(?:public\s+|private\s+|protected\s+|abstract\s+|final\s+|static\s+)*(?:class|interface|enum|record|struct)\s+([A-Za-z_][\w]*)/, group: 1 },
  { kind: 'function', re: /^\s*(?:public|private|protected|static|final|abstract|\s)*[\w<>\[\],.? ]+\s+([A-Za-z_][\w]*)\s*\([^;]*\)\s*(?:throws [\w., ]+)?\{/, group: 1 },
  { kind: 'function', re: /^\s*def\s+(?:self\.)?([A-Za-z_][\w!?=]*)/, group: 1 },
  { kind: 'class', re: /^\s*(?:class|module)\s+([A-Z][\w:]*)/, group: 1 },
  { kind: 'function', re: /^\s*(?:pub\s+)?function\s+([A-Za-z_][\w]*)\s*\(/, group: 1 },
  { kind: 'function', re: /^\s*([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{/, group: 1 }
];

export function extractSymbols(relPath: string, content: string, maxLineLength = 240): SymbolHit[] {
  const hits: SymbolHit[] = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const ext = path.posix.extname(relPath).toLowerCase();
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    if (raw.length > 4000) continue;
    for (const pattern of SYMBOL_PATTERNS) {
      const m = pattern.re.exec(raw);
      if (!m) continue;
      const name = m[pattern.group ?? 1];
      if (!name) continue;
      if (['if', 'for', 'while', 'switch', 'catch', 'return', 'else', 'new', 'await', 'super', 'this'].includes(name)) continue;
      if (ext === '.py' && pattern.kind === 'class' && !/^\s*class\s+[A-Za-z_]/.test(raw)) continue;
      const signature = raw.trim().length > maxLineLength ? `${raw.trim().slice(0, maxLineLength)}…` : raw.trim();
      const redacted = redactSensitiveText(signature).text;
      hits.push({
        path: relPath,
        line: i + 1,
        column: raw.indexOf(name) + 1,
        kind: pattern.kind,
        name,
        signature: redacted
      });
      break;
    }
  }
  return hits;
}

export interface FindSymbolOptions {
  query: string;
  path?: string;
  kind?: string;
  extensions?: string[];
  max_results?: number;
  case_sensitive?: boolean;
}

export async function findSymbol(env: ToolEnv, auth: AuthContext, options: FindSymbolOptions): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const startRel = env.guard.normalizeRelative(options.path ?? '.', { allowRoot: true, defaultRoot: true });
  assertPathPermitted(startRel, auth, 'read');
  const query = options.query.trim();
  if (query.length === 0 || query.length > 120) throw new AppError('INVALID_ARGUMENT', 'query must be 1-120 characters');
  const maxResults = Math.min(200, Math.max(1, options.max_results ?? 50));
  const caseSensitive = options.case_sensitive ?? false;
  const needle = caseSensitive ? query : query.toLowerCase();
  const extFilter = options.extensions && options.extensions.length > 0
    ? new Set(options.extensions.map((e) => (e.startsWith('.') ? e : `.${e}`).toLowerCase()))
    : CODE_EXTENSIONS;
  const results: SymbolHit[] = [];
  let hasMore = false;
  let filesScanned = 0;
  const maxFiles = Math.min(2000, env.config.maxSearchFiles);
  const deadline = Date.now() + env.config.searchTimeoutMs;

  await walkWorkspace(env.guard, startRel, {
    maxDepth: 20,
    maxEntries: Math.max(2000, maxFiles * 4),
    ignoreMatcher: env.ignoreMatcher,
    deadlineMs: env.config.searchTimeoutMs,
    onEntry: async (entry) => {
      if (filterPathForAuth(entry.rel, auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
      if (entry.type !== 'file') return true;
      if (Date.now() > deadline) return false;
      const ext = path.posix.extname(entry.rel).toLowerCase();
      if (!extFilter.has(ext)) return true;
      if (filesScanned >= maxFiles) return false;
      if ((entry.size ?? 0) > 512 * 1024) return true;
      let content: string;
      try {
        content = (await readTextForSearch(env.guard, entry.rel, 512 * 1024)).content;
      } catch {
        return true;
      }
      filesScanned++;
      for (const hit of extractSymbols(entry.rel, redactSensitiveText(content).text)) {
        if (options.kind && hit.kind !== options.kind) continue;
        const target = caseSensitive ? hit.name : hit.name.toLowerCase();
        if (!target.includes(needle)) continue;
        if (results.length >= maxResults) {
          hasMore = true;
          return false;
        }
        results.push(hit);
      }
      return true;
    }
  });

  return {
    query,
    results,
    returned: results.length,
    hasMore,
    filesScanned,
    truncated: hasMore
  };
}

export async function fileOutline(env: ToolEnv, auth: AuthContext, inputPath: string, maxSymbols = 300): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const rel = env.guard.normalizeRelative(inputPath, { allowRoot: false });
  assertPathPermitted(rel, auth, 'read');
  const resolved = env.guard.resolveExisting(rel);
  const read = await readFileBounded(env.guard, resolved.rel, {
    maxBytes: Math.min(1024 * 1024, env.config.maxReadFileBytes),
    maxReadFileBytes: env.config.maxReadFileBytes
  });
  const ext = path.posix.extname(rel).toLowerCase();
  if (ext === '.json') {
    let keys: Array<{ key: string; line: number }> = [];
    try {
      const parsed = JSON.parse(read.content) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        keys = Object.keys(parsed).slice(0, maxSymbols).map((key) => ({ key, line: 0 }));
      }
    } catch {
      // Fall through to empty outline for invalid JSON.
    }
    return { path: rel, language: 'json', symbols: [], topLevelKeys: keys, sha256: read.sha256, truncated: read.truncated };
  }
  const all = extractSymbols(rel, read.content);
  const symbols = all.slice(0, maxSymbols);
  const imports: Array<{ line: number; text: string }> = [];
  const lines = read.content.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length && imports.length < 80; i++) {
    const line = lines[i]!;
    if (/^\s*(?:import\s|from\s+\S+\s+import\s|#include\s|require\s*\()/.test(line) || /^\s*using\s+[\w.]+;/.test(line)) {
      const red = redactSensitiveText(line.trim().slice(0, 200));
      imports.push({ line: i + 1, text: red.text });
    }
  }
  return {
    path: rel,
    language: ext.replace(/^\./, '') || 'text',
    symbols,
    symbolCount: all.length,
    imports,
    sha256: read.sha256,
    truncated: read.truncated || all.length > maxSymbols
  };
}

export async function findReferences(env: ToolEnv, auth: AuthContext, options: {
  symbol: string;
  path?: string;
  extensions?: string[];
  max_results?: number;
  case_sensitive?: boolean;
  include_context?: boolean;
}): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const symbol = options.symbol.trim();
  if (!/^[A-Za-z_$][A-Za-z0-9_$]{0,119}$/.test(symbol)) {
    throw new AppError('INVALID_ARGUMENT', 'symbol must be a valid identifier');
  }
  if (options.path !== undefined) {
    const rel = env.guard.normalizeRelative(options.path, { allowRoot: true, defaultRoot: true });
    assertPathPermitted(rel === '.' ? '.' : rel, auth, 'read');
  }
  const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const result = await searchText({
    guard: env.guard,
    ignoreMatcher: env.ignoreMatcher,
    auth,
    maxSearchFiles: env.config.maxSearchFiles,
    searchTimeoutMs: env.config.searchTimeoutMs
  }, {
    query: `\\b${escaped}\\b`,
    regex: true,
    caseSensitive: options.case_sensitive ?? true,
    path: options.path,
    extensions: options.extensions,
    maxResults: Math.min(200, Math.max(1, options.max_results ?? 50)),
    contextLines: options.include_context ? 1 : 0
  });
  return {
    symbol,
    references: result.results.map((r) => ({
      path: r.path,
      line: r.line,
      column: r.column,
      preview: r.preview,
      ...(r.context ? { context: r.context } : {})
    })),
    returned: result.returned,
    hasMore: result.hasMore,
    truncated: result.truncated,
    filesScanned: result.filesScanned,
    skippedFiles: result.skippedFiles,
    redactions: result.redactions,
    ...(result.stopReason ? { stopReason: result.stopReason } : {})
  };
}

const MANIFEST_PATHS = [
  'package.json',
  'package-lock.json',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'Cargo.toml',
  'composer.json',
  'Gemfile'
];

function summarizeDependencies(rel: string, content: string): Record<string, unknown> {
  const base = path.posix.basename(rel);
  if (base === 'package.json' || base === 'composer.json') {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    const pick = (key: string): Record<string, string> => {
      const value = parsed[key];
      if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 300)) {
        out[k] = typeof v === 'string' ? v : String(v);
      }
      return out;
    };
    const result: Record<string, unknown> = {};
    if (typeof parsed.name === 'string') result.name = parsed.name;
    if (typeof parsed.version === 'string') result.version = parsed.version;
    const depKeys = base === 'package.json'
      ? ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']
      : ['require', 'require-dev'];
    for (const key of depKeys) {
      const deps = pick(key);
      if (Object.keys(deps).length > 0) result[key] = deps;
    }
    if (base === 'package.json' && parsed.scripts && typeof parsed.scripts === 'object') {
      result.scriptNames = Object.keys(parsed.scripts as Record<string, unknown>).slice(0, 100);
    }
    return result;
  }
  if (base === 'package-lock.json') {
    const parsed = JSON.parse(content) as Record<string, unknown>;
    const packages = parsed.packages;
    return {
      lockfileVersion: parsed.lockfileVersion ?? null,
      name: typeof parsed.name === 'string' ? parsed.name : undefined,
      version: typeof parsed.version === 'string' ? parsed.version : undefined,
      packageCount: packages && typeof packages === 'object' ? Object.keys(packages as Record<string, unknown>).length : 0,
      dependencyCount: parsed.dependencies && typeof parsed.dependencies === 'object'
        ? Object.keys(parsed.dependencies as Record<string, unknown>).length
        : 0
    };
  }
  if (base === 'requirements.txt') {
    const requirements: Array<{ name: string; spec: string }> = [];
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const m = /^([A-Za-z0-9_.-]+)\s*(.*)$/.exec(line);
      if (!m) continue;
      requirements.push({ name: m[1]!, spec: (m[2] ?? '').slice(0, 80) });
      if (requirements.length >= 200) break;
    }
    return { requirements };
  }
  if (base === 'go.mod') {
    const moduleMatch = /^\s*module\s+(\S+)/m.exec(content);
    const requires: Array<{ module: string; version: string }> = [];
    const lines = content.split(/\r?\n/);
    let inRequireBlock = false;
    for (const raw of lines) {
      const line = raw.trim();
      if (/^require\s*\($/.test(line)) { inRequireBlock = true; continue; }
      if (inRequireBlock && line === ')') { inRequireBlock = false; continue; }
      const m = inRequireBlock
        ? /^(\S+)\s+(\S+)/.exec(line)
        : /^require\s+(\S+)\s+(\S+)/.exec(line);
      if (m) {
        requires.push({ module: m[1]!, version: m[2]! });
        if (requires.length >= 200) break;
      }
    }
    return { module: moduleMatch?.[1], requires };
  }
  if (base === 'Cargo.toml' || base === 'pyproject.toml') {
    const sections: Record<string, Array<{ name: string; spec: string }>> = {};
    let current = '';
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.trim();
      const section = /^\[([^\]]+)\]/.exec(line);
      if (section) {
        current = section[1]!;
        continue;
      }
      if (!line || line.startsWith('#')) continue;
      const m = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line);
      if (!m) continue;
      if (/dependencies|requires|optional-dependencies|dev-dependencies/i.test(current)) {
        const list = (sections[current] ??= []);
        if (list.length < 200) list.push({ name: m[1]!, spec: m[2]!.slice(0, 100) });
      }
    }
    return { sections };
  }
  if (base === 'Gemfile') {
    const gems: Array<{ name: string; spec: string }> = [];
    for (const raw of content.split(/\r?\n/)) {
      const m = /^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/.exec(raw);
      if (m) {
        gems.push({ name: m[1]!, spec: m[2] ?? '' });
        if (gems.length >= 200) break;
      }
    }
    return { gems };
  }
  return {};
}

export async function dependencySummary(env: ToolEnv, auth: AuthContext): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const manifests: Array<Record<string, unknown>> = [];
  const skipped: Array<{ path: string; reason: string }> = [];
  let restrictedSeen = false;

  for (const rel of MANIFEST_PATHS) {
    if (!env.guard.isPathAllowlisted(rel)) continue;
    const classification = classifyPath(rel);
    if (classification.kind === 'sensitive') continue;
    if (classification.kind === 'restricted' && !hasConfigScope(auth)) {
      restrictedSeen = true;
      continue;
    }
    let content: string;
    let size: number;
    try {
      const read = await readTextForSearch(env.guard, rel, 2 * 1024 * 1024);
      content = redactSensitiveText(read.content).text;
      size = read.size;
    } catch (error) {
      if (error instanceof AppError && error.code === 'NOT_FOUND') continue;
      skipped.push({ path: rel, reason: error instanceof AppError ? error.code : 'UNREADABLE' });
      continue;
    }
    try {
      const summary = summarizeDependencies(rel, content);
      manifests.push({ path: rel, bytes: size, ...summary });
    } catch {
      skipped.push({ path: rel, reason: 'PARSE_ERROR' });
    }
  }

  if (restrictedSeen && manifests.length === 0) {
    throw new AppError('RESTRICTED_PATH', "Dependency manifests are restricted configuration; explicit 'config' token scope is required");
  }
  return {
    manifests,
    skipped,
    ...(restrictedSeen ? { note: 'Some restricted manifests were omitted because the token lacks the config scope' } : {})
  };
}

export async function projectMap(env: ToolEnv, auth: AuthContext, options: { path?: string; max_depth?: number; max_entries?: number }): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const maxDepth = Math.min(5, Math.max(1, options.max_depth ?? 2));
  const maxEntries = Math.min(1000, Math.max(1, options.max_entries ?? 250));
  const root = env.guard.normalizeRelative(options.path ?? '.', { allowRoot: true, defaultRoot: true });
  assertPathPermitted(root, auth, 'read');
  const topStats = new Map<string, { files: number; dirs: number; bytes: number }>();
  const rootEntries: Array<{ path: string; type: 'file' | 'dir'; size: number | null }> = [];
  const dirs: Array<{ path: string; depth: number }> = [];
  const keyFiles: string[] = [];
  let totalFiles = 0;
  let totalBytes = 0;
  let truncated = false;

  const stats = await walkWorkspace(env.guard, root, {
    maxDepth,
    maxEntries: Math.min(env.config.maxSearchFiles * 4, 20000),
    ignoreMatcher: env.ignoreMatcher,
    deadlineMs: env.config.searchTimeoutMs,
    onEntry: (entry) => {
      if (filterPathForAuth(entry.rel, auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
      const depth = entry.depth;
      if (entry.type === 'dir') {
        if (dirs.length < maxEntries) dirs.push({ path: entry.rel, depth });
      } else {
        totalFiles++;
        totalBytes += entry.size ?? 0;
      }
      const relWithinRoot = root === '.' ? entry.rel : entry.rel.slice(root.length + 1);
      const top = relWithinRoot.split('/')[0]!;
      const stat = topStats.get(top) ?? { files: 0, dirs: 0, bytes: 0 };
      if (entry.type === 'file') {
        stat.files++;
        stat.bytes += entry.size ?? 0;
      } else {
        stat.dirs++;
      }
      topStats.set(top, stat);
      if (depth === 1) {
        if (rootEntries.length < maxEntries) {
          rootEntries.push({ path: entry.rel, type: entry.type, size: entry.size });
        } else {
          truncated = true;
        }
      }
      if (depth <= 2 && entry.type === 'file') {
        const base = path.posix.basename(entry.rel).toLowerCase();
        if (['package.json', 'readme.md', 'tsconfig.json', 'pyproject.toml', 'go.mod', 'cargo.toml', 'dockerfile', 'makefile'].includes(base)) {
          if (keyFiles.length < 30) keyFiles.push(entry.rel);
        }
      }
      return true;
    }
  });
  truncated = truncated || stats.truncated || stats.stoppedByDeadline;

  let gitBranch: string | null = null;
  try {
    const info = await env.git.branchInfo(auth);
    if (typeof info.branch === 'string') gitBranch = info.branch;
  } catch {
    gitBranch = null;
  }

  return {
    root,
    maxDepth,
    totalFiles,
    totalBytes,
    topLevel: [...topStats.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([name, s]) => ({ name, files: s.files, dirs: s.dirs, bytes: s.bytes })),
    rootEntries,
    directories: dirs,
    keyFiles,
    gitBranch,
    truncated
  };
}

export async function summarizeWorkspace(env: ToolEnv, auth: AuthContext): Promise<Record<string, unknown>> {
  requireCapability(auth, 'read');
  const byExtension = new Map<string, { files: number; bytes: number }>();
  const largest: Array<{ path: string; size: number }> = [];
  let fileCount = 0;
  let dirCount = 0;
  let totalBytes = 0;
  let symlinksSkipped = 0;
  const deadlineMs = Math.max(2000, Math.min(10_000, env.config.searchTimeoutMs * 2));
  const stats = await walkWorkspace(env.guard, '.', {
    maxDepth: 20,
    maxEntries: 20000,
    ignoreMatcher: env.ignoreMatcher,
    deadlineMs,
    onEntry: (entry) => {
      if (filterPathForAuth(entry.rel, auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
      if (entry.type === 'dir') {
        dirCount++;
        return true;
      }
      fileCount++;
      const size = entry.size ?? 0;
      totalBytes += size;
      const ext = path.posix.extname(entry.rel).toLowerCase() || '(none)';
      const stat = byExtension.get(ext) ?? { files: 0, bytes: 0 };
      stat.files++;
      stat.bytes += size;
      byExtension.set(ext, stat);
      if (largest.length < 10) {
        largest.push({ path: entry.rel, size });
        largest.sort((a, b) => b.size - a.size);
      } else if (size > (largest[largest.length - 1]?.size ?? 0)) {
        largest[largest.length - 1] = { path: entry.rel, size };
        largest.sort((a, b) => b.size - a.size);
      }
      return true;
    }
  });
  symlinksSkipped = stats.skippedSymlinks;
  let gitBranch: string | null = null;
  try {
    const info = await env.git.branchInfo(auth);
    if (typeof info.branch === 'string') gitBranch = info.branch;
  } catch {
    gitBranch = null;
  }
  return {
    fileCount,
    directoryCount: dirCount,
    totalBytes,
    byExtension: [...byExtension.entries()]
      .sort((a, b) => b[1].bytes - a[1].bytes || b[1].files - a[1].files)
      .slice(0, 20)
      .map(([extension, s]) => ({ extension, files: s.files, bytes: s.bytes })),
    largestFiles: largest,
    skippedSymlinks: symlinksSkipped,
    skippedIgnored: stats.skippedIgnored,
    gitBranch,
    truncated: stats.truncated || stats.stoppedByDeadline
  };
}

export { getFileInfo, openRegularFile, fs, byteLength, truncateUtf8 };
