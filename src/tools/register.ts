import path from 'node:path';
import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/server';
import type { ToolEnv } from './env.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import {
  assertPathPermitted,
  capabilitiesFor,
  filterPathForAuth,
  hasConfigScope,
  requireCapability
} from '../permissions/permissions.ts';
import { publicConfigSummary } from '../config.ts';
import { AppError } from '../utilities/errors.ts';
import { byteLength, clampInt } from '../utilities/bytes.ts';
import {
  getFileHash,
  getFileInfo,
  listDirectoryEntries,
  readFileBounded,
  readLines,
  walkWorkspace,
  createDirectorySafe,
  type DirectoryEntry
} from '../filesystem/fsops.ts';
import { searchFiles, searchText } from '../filesystem/search.ts';
import {
  applyPatchOp,
  batchEditOp,
  createFileOp,
  previewDiffOp,
  replaceTextOp,
  validateChangesOp,
  writeFileOp
} from './operations.ts';
import {
  dependencySummary,
  fileOutline,
  findReferences,
  findSymbol,
  projectMap,
  summarizeWorkspace
} from './analysis.ts';
import {
  fitContentPayload,
  fitFilesPayload,
  trimArrayPayload,
} from './format.ts';

type ToolResult = { content: Array<{ type: 'text'; text: string }>; isError?: boolean };

const READ_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false
} as const;

const WRITE_CREATE_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false
} as const;

const WRITE_MODIFY_ANNOTATIONS = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false
} as const;

export const REQUIRED_TOOLS = [
  'workspace_info',
  'list_directory',
  'file_tree',
  'file_info',
  'read_file',
  'read_lines',
  'read_multiple_files',
  'search_files',
  'search_text',
  'get_file_hash',
  'workspace_summary',
  'create_file',
  'create_directory',
  'replace_text',
  'apply_patch',
  'preview_diff',
  'write_file',
  'batch_edit',
  'validate_changes',
  'git_status',
  'git_diff',
  'git_branch_info',
  'git_file_history',
  'git_changed_files'
] as const;

export const OPTIONAL_TOOLS = [
  'find_symbol',
  'find_references',
  'file_outline',
  'dependency_summary',
  'project_map',
  'changed_since'
] as const;

export const ALL_TOOL_NAMES = [...REQUIRED_TOOLS, ...OPTIONAL_TOOLS];

function createRunner(env: ToolEnv, auth: AuthContext, name: string) {
  return async (fn: () => Promise<unknown>): Promise<ToolResult> => {
    try {
      const payload = await fn();
      let text = JSON.stringify(payload);
      if (byteLength(text) > env.config.maxResponseBytes) {
        text = JSON.stringify({ truncated: true, message: 'Response exceeded budget. Narrow the requested range or inspect file hashes before retrying a write.' });
      }
      return { content: [{ type: 'text', text }] };
    } catch (error) {
      if (error instanceof AppError) {
        env.logger.warn('tool_error', { tool: name, code: error.code, tokenId: auth.tokenId });
        return {
          content: [{
            type: 'text',
            text: JSON.stringify({
              error: {
                code: error.code,
                message: error.message,
                ...(error.details ? { details: error.details } : {})
              }
            })
          }],
          isError: true
        };
      }
      env.logger.error('tool_internal_error', {
        tool: name,
        tokenId: auth.tokenId
      });
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: { code: 'INTERNAL_ERROR', message: 'Internal error' } }) }],
        isError: true
      };
    }
  };
}

export function registerTools(server: McpServer, env: ToolEnv, auth: AuthContext): void {
  const budget = () => Math.max(4096, env.config.maxResponseBytes - 256);
  const readContentBudget = () => Math.max(1024, env.config.maxResponseBytes - 2048);

  // ---------------------------------------------------------------------------
  // Workspace / read tools
  // ---------------------------------------------------------------------------

  server.registerTool('workspace_info', {
    title: 'Workspace Info',
    description: 'Describe the authorized workspace connector: mode, effective capabilities, token scopes, workspace root, and safety limits. Start here to understand what this connector allows.',
    inputSchema: z.object({}),
    annotations: READ_ANNOTATIONS
  }, async () => {
    const run = createRunner(env, auth, 'workspace_info');
    return run(async () => {
      requireCapability(auth, 'read');
      return {
        service: 'claude-connect',
        version: env.version,
        workspaceRoot: env.config.workspaceRoot,
        mode: env.config.mode,
        capabilities: capabilitiesFor(auth),
        tokenScopes: auth.scopes,
        configScope: hasConfigScope(auth),
        allowedDirectories: env.config.allowedDirectories,
        limits: publicConfigSummary(env.config),
        notes: [
          'All paths are workspace-relative POSIX paths.',
          'Protected sensitive paths (secrets, .git internals, keys) are always blocked.',
          'Restricted configuration paths require the config token scope.',
          'Modifications require expected_sha256 from a prior read and create recovery snapshots outside the workspace.'
        ]
      };
    });
  });

  server.registerTool('list_directory', {
    title: 'List Directory',
    description: 'List entries in a workspace directory. Hidden entries are excluded unless include_hidden is true. Sensitive paths are always hidden; restricted configuration paths require config scope.',
    inputSchema: z.object({
      path: z.string().optional().describe('Workspace-relative directory path (default ".")'),
      include_hidden: z.boolean().optional().describe('Include dotfiles/dotdirs (default false)'),
      max_entries: z.number().int().min(1).max(1000).optional(),
      offset: z.number().int().min(0).max(10000).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'list_directory');
    return run(async () => {
      requireCapability(auth, 'read');
      const rel = env.guard.normalizeRelative(args.path ?? '.', { allowRoot: true, defaultRoot: true });
      assertPathPermitted(rel, auth, 'read');
      const resolved = env.guard.resolveContainer(rel);
      const { entries, skippedSymlinks } = await listDirectoryEntries(env.guard, resolved.rel);
      const filtered: DirectoryEntry[] = [];
      for (const entry of entries) {
        if (filterPathForAuth(entry.rel, auth) === undefined) continue;
        if (!args.include_hidden && entry.name.startsWith('.')) continue;
        if (env.ignoreMatcher.isIgnored(entry.rel, entry.type === 'dir')) continue;
        filtered.push(entry);
      }
      const offset = args.offset ?? 0;
      const maxEntries = args.max_entries ?? 500;
      const page = filtered.slice(offset, offset + maxEntries);
      let payload: Record<string, unknown> = {
        path: resolved.rel,
        entries: page.map((e) => ({
          name: e.name,
          path: e.rel,
          type: e.type,
          size: e.size,
          mtime: e.mtime,
          mode: e.mode
        })),
        offset,
        returned: page.length,
        total: filtered.length,
        hasMore: offset + page.length < filtered.length,
        skippedSymlinks
      };
      payload = trimArrayPayload(payload, 'entries', budget(), { hasMoreKey: 'hasMore', countKey: 'returned' });
      return payload;
    });
  });

  server.registerTool('file_tree', {
    title: 'File Tree',
    description: 'Show a bounded directory tree for a workspace path. Respects ignore rules, allowlists, sensitive-path blocking, and config-scope restrictions.',
    inputSchema: z.object({
      path: z.string().optional().describe('Workspace-relative directory (default ".")'),
      max_depth: z.number().int().min(1).max(10).optional(),
      max_entries: z.number().int().min(1).max(1000).optional(),
      include_hidden: z.boolean().optional(),
      include_ignored: z.boolean().optional().describe('Include ignored entries subject to security policy')
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'file_tree');
    return run(async () => {
      requireCapability(auth, 'read');
      const startRel = env.guard.normalizeRelative(args.path ?? '.', { allowRoot: true, defaultRoot: true });
      assertPathPermitted(startRel, auth, 'read');
      const maxDepth = clampInt(args.max_depth, 3, 1, 10);
      const maxEntries = clampInt(args.max_entries, 300, 1, 1000);
      const includeHidden = args.include_hidden ?? false;
      const entries: Array<{ path: string; type: 'file' | 'dir'; depth: number; size: number | null }> = [];
      let truncated = false;
      const stats = await walkWorkspace(env.guard, startRel, {
        maxDepth,
        maxEntries,
        includeIgnored: args.include_ignored ?? false,
        ignoreMatcher: env.ignoreMatcher,
        deadlineMs: env.config.searchTimeoutMs,
        onEntry: (entry) => {
          if (filterPathForAuth(entry.rel, auth) === undefined) return entry.type === 'dir' ? 'skip' : true;
          const base = path.posix.basename(entry.rel);
          if (!includeHidden && base.startsWith('.')) return entry.type === 'dir' ? 'skip' : true;
          if (entries.length >= maxEntries) {
            truncated = true;
            return false;
          }
          entries.push({ path: entry.rel, type: entry.type, depth: entry.depth, size: entry.size });
          return true;
        }
      });
      truncated = truncated || stats.truncated || stats.stoppedByDeadline;
      const lines: string[] = [];
      for (const entry of entries) {
        const indent = '  '.repeat(Math.max(0, entry.depth - 1));
        const base = path.posix.basename(entry.path);
        lines.push(`${indent}${base}${entry.type === 'dir' ? '/' : ''}${entry.type === 'file' && entry.size !== null ? ` (${entry.size} B)` : ''}`);
      }
      let payload: Record<string, unknown> = {
        root: startRel,
        maxDepth,
        entries,
        tree: lines.join('\n'),
        returned: entries.length,
        truncated,
        skippedSymlinks: stats.skippedSymlinks,
        skippedIgnored: stats.skippedIgnored
      };
      // If over budget, trim entries and rebuild the tree from the kept entries.
      let size = byteLength(JSON.stringify(payload));
      while (size > budget() && entries.length > 0) {
        entries.pop();
        payload.entries = entries;
        payload.returned = entries.length;
        payload.truncated = true;
        const rebuilt = entries.map((entry) => {
          const indent = '  '.repeat(Math.max(0, entry.depth - 1));
          const base = path.posix.basename(entry.path);
          return `${indent}${base}${entry.type === 'dir' ? '/' : ''}${entry.type === 'file' && entry.size !== null ? ` (${entry.size} B)` : ''}`;
        });
        payload.tree = rebuilt.join('\n');
        size = byteLength(JSON.stringify(payload));
      }
      return payload;
    });
  });

  server.registerTool('file_info', {
    title: 'File Info',
    description: 'Return metadata for a file: size, mode, mtime, SHA-256, binary flag, line count, and newline style.',
    inputSchema: z.object({ path: z.string() }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'file_info');
    return run(async () => {
      requireCapability(auth, 'read');
      const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
      assertPathPermitted(rel, auth, 'read');
      const resolved = env.guard.resolveExisting(rel);
      return getFileInfo(env.guard, resolved.rel, env.config.maxReadFileBytes);
    });
  });

  server.registerTool('read_file', {
    title: 'Read File',
    description: 'Read a UTF-8 text file. Returns content with detected secrets redacted, full-file SHA-256 (for use as expected_sha256 in edits), and truncation metadata.',
    inputSchema: z.object({
      path: z.string(),
      if_none_match: z.string().regex(/^[a-f0-9]{64}$/).optional().describe('Return only metadata if this SHA-256 is unchanged'),
      max_bytes: z.number().int().min(128).max(10 * 1024 * 1024).optional().describe('Maximum content bytes to return')
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'read_file');
    return run(async () => {
      requireCapability(auth, 'read');
      const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
      assertPathPermitted(rel, auth, 'read');
      const resolved = env.guard.resolveExisting(rel);
      if (args.if_none_match) {
        const current = await getFileHash(env.guard, resolved.rel);
        if (current.sha256 === args.if_none_match) return { path: rel, unchanged: true, sha256: current.sha256 };
      }
      const maxBytes = clampInt(args.max_bytes, Math.min(64 * 1024, readContentBudget()), 128, readContentBudget());
      const result = await readFileBounded(env.guard, resolved.rel, {
        maxBytes,
        maxReadFileBytes: env.config.maxReadFileBytes
      });
      return fitContentPayload(result as unknown as Record<string, unknown>, budget());
    });
  });

  server.registerTool('read_lines', {
    title: 'Read Lines',
    description: 'Read a 1-based inclusive line range from a UTF-8 text file. Returns file SHA-256, total line count, and truncation metadata.',
    inputSchema: z.object({
      path: z.string(),
      start_line: z.number().int().min(1),
      end_line: z.number().int().min(1).optional(),
      max_bytes: z.number().int().min(128).max(10 * 1024 * 1024).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'read_lines');
    return run(async () => {
      requireCapability(auth, 'read');
      const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
      assertPathPermitted(rel, auth, 'read');
      const resolved = env.guard.resolveExisting(rel);
      if (args.end_line !== undefined && args.end_line < args.start_line) {
        throw new AppError('INVALID_ARGUMENT', 'end_line must be greater than or equal to start_line');
      }
      const maxBytes = clampInt(args.max_bytes, Math.min(64 * 1024, readContentBudget()), 128, readContentBudget());
      const result = await readLines(env.guard, resolved.rel, {
        startLine: args.start_line,
        ...(args.end_line !== undefined ? { endLine: args.end_line } : {}),
        maxBytes,
        maxReadFileBytes: env.config.maxReadFileBytes
      });
      return fitContentPayload(result as unknown as Record<string, unknown>, budget());
    });
  });

  server.registerTool('read_multiple_files', {
    title: 'Read Multiple Files',
    description: 'Read up to 20 text files in one call under a shared response budget. Per-file policy errors are returned per entry.',
    inputSchema: z.object({
      paths: z.array(z.string()).min(1).max(20),
      max_bytes_per_file: z.number().int().min(128).max(1024 * 1024).optional(),
      max_total_bytes: z.number().int().min(256).max(10 * 1024 * 1024).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'read_multiple_files');
    return run(async () => {
      requireCapability(auth, 'read');
      const totalBudget = clampInt(args.max_total_bytes, Math.min(64 * 1024, readContentBudget()), 256, readContentBudget());
      const perFile = clampInt(args.max_bytes_per_file, 32 * 1024, 128, totalBudget);
      const files: Array<Record<string, unknown>> = [];
      let remaining = totalBudget;
      let omitted = 0;
      let truncated = false;
      for (const inputPath of args.paths) {
        if (remaining <= 0) {
          omitted++;
          truncated = true;
          continue;
        }
        try {
          const rel = env.guard.normalizeRelative(inputPath, { allowRoot: false });
          assertPathPermitted(rel, auth, 'read');
          const resolved = env.guard.resolveExisting(rel);
          const read = await readFileBounded(env.guard, resolved.rel, {
            maxBytes: Math.min(perFile, remaining),
            maxReadFileBytes: env.config.maxReadFileBytes
          });
          files.push(read as unknown as Record<string, unknown>);
          remaining -= read.bytesRead;
        } catch (error) {
          if (error instanceof AppError) {
            files.push({ path: inputPath, error: { code: error.code, message: error.message } });
          } else {
            files.push({ path: inputPath, error: { code: 'INTERNAL_ERROR', message: 'Unable to read file' } });
          }
        }
      }
      let payload: Record<string, unknown> = {
        files,
        requested: args.paths.length,
        returned: files.length,
        omitted,
        truncated
      };
      payload = fitFilesPayload(payload, budget());
      return payload;
    });
  });

  server.registerTool('search_files', {
    title: 'Search Files',
    description: 'Find files by name substring or glob pattern (*, **, ?, {a,b}). Respects ignore rules and path permissions.',
    inputSchema: z.object({
      pattern: z.string().min(1).max(200),
      path: z.string().optional(),
      extensions: z.array(z.string()).max(20).optional(),
      case_sensitive: z.boolean().optional(),
      max_results: z.number().int().min(1).max(200).optional(),
      offset: z.number().int().min(0).max(1000).optional(),
      include_ignored: z.boolean().optional(),
      max_depth: z.number().int().min(1).max(20).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'search_files');
    return run(async () => {
      requireCapability(auth, 'read');
      const result = await searchFiles({
        guard: env.guard,
        ignoreMatcher: env.ignoreMatcher,
        auth,
        maxSearchFiles: env.config.maxSearchFiles,
        searchTimeoutMs: env.config.searchTimeoutMs
      }, {
        pattern: args.pattern,
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.extensions ? { extensions: args.extensions } : {}),
        ...(args.case_sensitive !== undefined ? { caseSensitive: args.case_sensitive } : {}),
        ...(args.max_results !== undefined ? { maxResults: args.max_results } : {}),
        ...(args.offset !== undefined ? { offset: args.offset } : {}),
        ...(args.include_ignored !== undefined ? { includeIgnored: args.include_ignored } : {}),
        ...(args.max_depth !== undefined ? { maxDepth: args.max_depth } : {})
      });
      return trimArrayPayload(result as unknown as Record<string, unknown>, 'results', budget(), {
        hasMoreKey: 'hasMore',
        countKey: 'returned'
      });
    });
  });

  server.registerTool('search_text', {
    title: 'Search Text',
    description: 'Search file contents by literal string or safe regular expression. Returns line/column matches with redacted previews and context. Unsafe regex features (lookaround, backreferences, nested quantifiers) are rejected.',
    inputSchema: z.object({
      query: z.string().min(1).max(200),
      path: z.string().optional(),
      regex: z.boolean().optional(),
      case_sensitive: z.boolean().optional(),
      extensions: z.array(z.string()).max(20).optional(),
      max_results: z.number().int().min(1).max(200).optional(),
      offset: z.number().int().min(0).max(1000).optional(),
      context_lines: z.number().int().min(0).max(5).optional(),
      include_ignored: z.boolean().optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'search_text');
    return run(async () => {
      requireCapability(auth, 'read');
      const result = await searchText({
        guard: env.guard,
        ignoreMatcher: env.ignoreMatcher,
        auth,
        maxSearchFiles: env.config.maxSearchFiles,
        searchTimeoutMs: env.config.searchTimeoutMs
      }, {
        query: args.query,
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.regex !== undefined ? { regex: args.regex } : {}),
        ...(args.case_sensitive !== undefined ? { caseSensitive: args.case_sensitive } : {}),
        ...(args.extensions ? { extensions: args.extensions } : {}),
        ...(args.max_results !== undefined ? { maxResults: args.max_results } : {}),
        ...(args.offset !== undefined ? { offset: args.offset } : {}),
        ...(args.context_lines !== undefined ? { contextLines: args.context_lines } : {}),
        ...(args.include_ignored !== undefined ? { includeIgnored: args.include_ignored } : {})
      });
      return trimArrayPayload(result as unknown as Record<string, unknown>, 'results', budget(), {
        hasMoreKey: 'hasMore',
        countKey: 'returned'
      });
    });
  });

  server.registerTool('get_file_hash', {
    title: 'Get File Hash',
    description: 'Compute the SHA-256 hash and size of a file without returning its content.',
    inputSchema: z.object({ path: z.string() }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'get_file_hash');
    return run(async () => {
      requireCapability(auth, 'read');
      const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
      assertPathPermitted(rel, auth, 'read');
      const resolved = env.guard.resolveExisting(rel);
      return getFileHash(env.guard, resolved.rel);
    });
  });

  server.registerTool('workspace_summary', {
    title: 'Workspace Summary',
    description: 'Summarize the authorized workspace: file/directory counts, total bytes, extension breakdown, largest files, and current Git branch (if available).',
    inputSchema: z.object({}),
    annotations: READ_ANNOTATIONS
  }, async () => {
    const run = createRunner(env, auth, 'workspace_summary');
    return run(async () => summarizeWorkspace(env, auth));
  });

  // ---------------------------------------------------------------------------
  // Modification tools
  // ---------------------------------------------------------------------------

  server.registerTool('create_directory', {
    title: 'Create Directory',
    description: 'Create a new directory inside the workspace (requires edit capability; config scope for restricted locations).',
    inputSchema: z.object({
      path: z.string(),
      recursive: z.boolean().optional().describe('Create missing parent directories (default false)')
    }),
    annotations: WRITE_CREATE_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'create_directory');
    return run(async () => {
      const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
      assertPathPermitted(rel, auth, 'write');
      return createDirectorySafe(env.guard, rel, { recursive: args.recursive ?? false });
    });
  });

  server.registerTool('create_file', {
    title: 'Create File',
    description: 'Create a new UTF-8 text file without overwriting existing files. Writes a recovery journal entry outside the workspace and refuses content containing detected secrets. Requires edit capability.',
    inputSchema: z.object({
      path: z.string(),
      content: z.string(),
      create_parents: z.boolean().optional().describe('Create missing parent directories (default false)'),
      mode: z.string().optional().describe('Octal permissions such as "644" (default 644)')
    }),
    annotations: WRITE_CREATE_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'create_file');
    return run(async () => createFileOp(env, auth, args));
  });

  server.registerTool('write_file', {
    title: 'Write File',
    description: 'Overwrite an existing UTF-8 text file (or create it with create_if_missing). Requires expected_sha256 from a prior read for existing files to prevent stale writes. Preserves permissions and newline style; creates a recovery snapshot.',
    inputSchema: z.object({
      path: z.string(),
      content: z.string(),
      expected_sha256: z.string().optional().describe('Required for existing files: SHA-256 returned by read_file/file_info/get_file_hash'),
      create_if_missing: z.boolean().optional()
    }),
    annotations: WRITE_MODIFY_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'write_file');
    return run(async () => writeFileOp(env, auth, args));
  });

  server.registerTool('replace_text', {
    title: 'Replace Text',
    description: 'Replace an exact literal text occurrence in a file. Requires expected_sha256; ambiguous matches are rejected unless replace_all is true. Creates a recovery snapshot and preserves newline style.',
    inputSchema: z.object({
      path: z.string(),
      old_text: z.string().min(1),
      new_text: z.string(),
      expected_sha256: z.string(),
      replace_all: z.boolean().optional()
    }),
    annotations: WRITE_MODIFY_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'replace_text');
    return run(async () => replaceTextOp(env, auth, args));
  });

  server.registerTool('apply_patch', {
    title: 'Apply Patch',
    description: 'Apply a unified diff to one or more workspace files. Existing files require expected_sha256 (single file) or expected_hashes (multi-file). New files are allowed; file deletion is rejected. Journaled for recovery.',
    inputSchema: z.object({
      patch: z.string(),
      path: z.string().optional().describe('Optional explicit path; must match the patch header for single-file patches'),
      expected_sha256: z.string().optional(),
      expected_hashes: z.record(z.string(), z.string()).optional()
    }),
    annotations: WRITE_MODIFY_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'apply_patch');
    return run(async () => applyPatchOp(env, auth, args));
  });

  server.registerTool('preview_diff', {
    title: 'Preview Diff',
    description: 'Preview a unified diff for a proposed full-content write or exact text replacement without modifying files. Requires review capability (server mode review/edit and token scopes read+review).',
    inputSchema: z.object({
      path: z.string(),
      new_content: z.string().optional(),
      old_text: z.string().optional(),
      new_text: z.string().optional(),
      replace_all: z.boolean().optional(),
      context_lines: z.number().int().min(0).max(10).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'preview_diff');
    return run(async () => previewDiffOp(env, auth, args));
  });

  server.registerTool('batch_edit', {
    title: 'Batch Edit',
    description: 'Apply up to 20 create/write/replace/patch edits. Validates before writing and attempts rollback on failure. Existing files require expected_sha256. Creates one recovery journal entry.',
    inputSchema: z.object({
      edits: z.array(z.object({
        operation: z.enum(['create', 'write', 'replace', 'patch']),
        path: z.string(),
        content: z.string().optional(),
        expected_sha256: z.string().optional(),
        old_text: z.string().optional(),
        new_text: z.string().optional(),
        replace_all: z.boolean().optional(),
        patch: z.string().optional(),
        mode: z.string().optional()
      })).min(1).max(20)
    }),
    annotations: WRITE_MODIFY_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'batch_edit');
    return run(async () => batchEditOp(env, auth, args));
  });

  server.registerTool('validate_changes', {
    title: 'Validate Changes',
    description: 'Run static validation checks on changed files (explicit paths or Git working-tree changes): UTF-8 readability, JSON syntax, merge conflict markers, mixed newlines, size limits, and potential secrets. Requires review capability.',
    inputSchema: z.object({
      paths: z.array(z.string()).max(50).optional(),
      max_files: z.number().int().min(1).max(50).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'validate_changes');
    return run(async () => validateChangesOp(env, auth, args));
  });

  // ---------------------------------------------------------------------------
  // Read-only Git tools
  // ---------------------------------------------------------------------------

  server.registerTool('git_status', {
    title: 'Git Status',
    description: 'Show read-only Git working-tree status. Sensitive paths are filtered out; restricted paths require config scope.',
    inputSchema: z.object({
      max_entries: z.number().int().min(1).max(1000).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'git_status');
    return run(async () => env.git.status(auth, { ...(args.max_entries !== undefined ? { maxEntries: args.max_entries } : {}) }));
  });

  server.registerTool('git_diff', {
    title: 'Git Diff',
    description: 'Show read-only Git diff for the workspace or a single path. Uses fixed Git arguments with external diff and textconv disabled; output is redacted and bounded.',
    inputSchema: z.object({
      path: z.string().optional(),
      staged: z.boolean().optional(),
      context_lines: z.number().int().min(0).max(10).optional(),
      max_bytes: z.number().int().min(1024).max(262144).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'git_diff');
    return run(async () => {
      const maxBytes = clampInt(args.max_bytes, Math.min(64 * 1024, budget()), 1024, Math.min(256 * 1024, budget()));
      return env.git.diff(auth, {
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.staged !== undefined ? { staged: args.staged } : {}),
        ...(args.context_lines !== undefined ? { contextLines: args.context_lines } : {}),
        maxBytes
      });
    });
  });

  server.registerTool('git_branch_info', {
    title: 'Git Branch Info',
    description: 'Show read-only Git branch, HEAD commit, upstream tracking, and dirty state.',
    inputSchema: z.object({}),
    annotations: READ_ANNOTATIONS
  }, async () => {
    const run = createRunner(env, auth, 'git_branch_info');
    return run(async () => env.git.branchInfo(auth));
  });

  server.registerTool('git_file_history', {
    title: 'Git File History',
    description: 'Show read-only commit history for a workspace file. Restricted paths require config scope.',
    inputSchema: z.object({
      path: z.string(),
      max_entries: z.number().int().min(1).max(100).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'git_file_history');
    return run(async () => env.git.fileHistory(auth, {
      path: args.path,
      ...(args.max_entries !== undefined ? { maxEntries: args.max_entries } : {})
    }));
  });

  server.registerTool('git_changed_files', {
    title: 'Git Changed Files',
    description: 'List files with uncommitted Git changes, optionally limited to staged changes. Sensitive/restricted paths are filtered.',
    inputSchema: z.object({
      staged_only: z.boolean().optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'git_changed_files');
    return run(async () => env.git.changedFiles(auth, {
      ...(args.staged_only !== undefined ? { stagedOnly: args.staged_only } : {})
    }));
  });

  // ---------------------------------------------------------------------------
  // Optional analysis tools
  // ---------------------------------------------------------------------------

  server.registerTool('find_symbol', {
    title: 'Find Symbol',
    description: 'Find function/class/type/enum/variable declarations by name across code files using lightweight static pattern matching.',
    inputSchema: z.object({
      query: z.string().min(1).max(120),
      path: z.string().optional(),
      kind: z.string().max(40).optional(),
      extensions: z.array(z.string()).max(20).optional(),
      max_results: z.number().int().min(1).max(200).optional(),
      case_sensitive: z.boolean().optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'find_symbol');
    return run(async () => {
      const result = await findSymbol(env, auth, {
        query: args.query,
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.kind !== undefined ? { kind: args.kind } : {}),
        ...(args.extensions ? { extensions: args.extensions } : {}),
        ...(args.max_results !== undefined ? { max_results: args.max_results } : {}),
        ...(args.case_sensitive !== undefined ? { case_sensitive: args.case_sensitive } : {})
      });
      return trimArrayPayload(result, 'results', budget(), { countKey: 'returned' });
    });
  });

  server.registerTool('find_references', {
    title: 'Find References',
    description: 'Find identifier references across workspace text files. Returns redacted previews and respects all path restrictions.',
    inputSchema: z.object({
      symbol: z.string().min(1).max(120),
      path: z.string().optional(),
      extensions: z.array(z.string()).max(20).optional(),
      max_results: z.number().int().min(1).max(200).optional(),
      case_sensitive: z.boolean().optional(),
      include_context: z.boolean().optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'find_references');
    return run(async () => {
      const result = await findReferences(env, auth, {
        symbol: args.symbol,
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.extensions ? { extensions: args.extensions } : {}),
        ...(args.max_results !== undefined ? { max_results: args.max_results } : {}),
        ...(args.case_sensitive !== undefined ? { case_sensitive: args.case_sensitive } : {}),
        ...(args.include_context !== undefined ? { include_context: args.include_context } : {})
      });
      return trimArrayPayload(result, 'references', budget(), { hasMoreKey: 'hasMore', countKey: 'returned' });
    });
  });

  server.registerTool('file_outline', {
    title: 'File Outline',
    description: 'Return a lightweight outline of a source file: top-level symbols, line numbers, signatures, and imports. JSON files return top-level keys.',
    inputSchema: z.object({
      path: z.string(),
      max_symbols: z.number().int().min(1).max(500).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'file_outline');
    return run(async () => {
      const result = await fileOutline(env, auth, args.path, args.max_symbols ?? 300);
      return trimArrayPayload(result, 'symbols', budget(), { countKey: 'symbolCount' });
    });
  });

  server.registerTool('dependency_summary', {
    title: 'Dependency Summary',
    description: 'Summarize dependency manifests (package.json, lockfile metadata, requirements.txt, go.mod, Cargo.toml, pyproject.toml, composer.json, Gemfile). Restricted manifests require config scope.',
    inputSchema: z.object({}),
    annotations: READ_ANNOTATIONS
  }, async () => {
    const run = createRunner(env, auth, 'dependency_summary');
    return run(async () => dependencySummary(env, auth));
  });

  server.registerTool('project_map', {
    title: 'Project Map',
    description: 'Provide a bounded structural overview of the workspace: top-level directories, counts, key files, and Git branch.',
    inputSchema: z.object({
      path: z.string().optional(),
      max_depth: z.number().int().min(1).max(5).optional(),
      max_entries: z.number().int().min(1).max(1000).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'project_map');
    return run(async () => {
      let result = await projectMap(env, auth, {
        ...(args.path !== undefined ? { path: args.path } : {}),
        ...(args.max_depth !== undefined ? { max_depth: args.max_depth } : {}),
        ...(args.max_entries !== undefined ? { max_entries: args.max_entries } : {})
      });
      result = trimArrayPayload(result, 'directories', budget());
      result = trimArrayPayload(result, 'rootEntries', budget());
      return result;
    });
  });

  server.registerTool('changed_since', {
    title: 'Changed Since',
    description: 'List files changed since a Git checkpoint (commit, tag, branch, or HEAD), including uncommitted changes and untracked files. Restricted/sensitive paths are filtered.',
    inputSchema: z.object({
      ref: z.string().max(120).optional().describe('Git ref (default HEAD)'),
      max_entries: z.number().int().min(1).max(1000).optional()
    }),
    annotations: READ_ANNOTATIONS
  }, async (args) => {
    const run = createRunner(env, auth, 'changed_since');
    return run(async () => {
      const result = await env.git.changedSince(auth, {
        ...(args.ref !== undefined ? { ref: args.ref } : {}),
        ...(args.max_entries !== undefined ? { maxEntries: args.max_entries } : {})
      });
      return trimArrayPayload(result as unknown as Record<string, unknown>, 'files', budget(), { countKey: 'returned' });
    });
  });
}
