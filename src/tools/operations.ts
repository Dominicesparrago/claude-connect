import crypto from 'node:crypto';
import fs from 'node:fs';
import type { ToolEnv } from './env.ts';
import type { AuthContext } from '../permissions/permissions.ts';
import { assertPathPermitted, requireCapability } from '../permissions/permissions.ts';
import { AppError } from '../utilities/errors.ts';
import { createUnifiedDiff } from '../utilities/diff.ts';
import { applyFilePatch, parseUnifiedPatch } from '../utilities/patch.ts';
import {
  applyNewlineStyle,
  getFileHash,
  readFileFull,
  writeExistingFileAtomic,
  writeNewFileAtomic,
  type FullFile,
  type WriteResult
} from '../filesystem/fsops.ts';
import { containsHighConfidenceSecret, redactSensitiveText } from '../security/sensitive.ts';
import { byteLength, truncateUtf8 } from '../utilities/bytes.ts';

const SHA256_RE = /^[0-9a-f]{64}$/i;

export function assertExpectedHash(value: string | undefined, label = 'expected_sha256'): string {
  if (!value) throw new AppError('INVALID_ARGUMENT', `${label} is required`);
  if (!SHA256_RE.test(value)) throw new AppError('INVALID_ARGUMENT', `${label} must be a 64-character hex SHA-256`);
  return value.toLowerCase();
}

function checkContentForWrite(content: string, rel: string, maxFileBytes: number): Buffer {
  if (content.includes('\0')) throw new AppError('INVALID_ARGUMENT', 'NUL bytes are not allowed in text files');
  const scan = redactSensitiveText(content);
  if (scan.redactions) {
    throw new AppError('SENSITIVE_CONTENT', `Refusing to write content containing detected secrets (${scan.kinds.join(', ')})`);
  }
  const buf = Buffer.from(content, 'utf8');
  if (buf.length > maxFileBytes) {
    throw new AppError('FILE_TOO_LARGE', `Proposed content for ${rel} exceeds maximum file size (${maxFileBytes} bytes)`);
  }
  return buf;
}

interface PlannedWrite {
  rel: string;
  create: boolean;
  proposedContent: string;
  current?: FullFile;
  expectedHash?: string;
  mode?: number;
  createParents?: boolean;
}

interface TransactionResult {
  operationId: string;
  results: Array<{
    path: string;
    created: boolean;
    bytes: number;
    sha256Before?: string;
    sha256After: string;
    mode: string;
    newlineStyle: string;
  }>;
}

async function applyTransactionalWrites(
  env: ToolEnv,
  auth: AuthContext,
  tool: string,
  writes: PlannedWrite[]
): Promise<TransactionResult> {
  if (writes.length === 0) throw new AppError('INVALID_ARGUMENT', 'No changes to apply');
  // Pre-flight content validation outside the lock so obvious failures do not create backups.
  const finalContents: string[] = [];
  for (const write of writes) {
    if (write.current && redactSensitiveText(write.current.content).redactions) {
      throw new AppError('SENSITIVE_CONTENT', 'Cannot snapshot files containing detected secrets');
    }
    let finalContent = write.proposedContent;
    if (!write.create && write.current) {
      finalContent = applyNewlineStyle(finalContent, write.current.newlineStyle);
    }
    checkContentForWrite(finalContent, write.rel, env.config.maxFileBytes);
    finalContents.push(finalContent);
  }

  const paths = writes.map((w) => w.rel);
  if (new Set(paths).size !== paths.length) throw new AppError('INVALID_ARGUMENT', 'Duplicate edit path');
  return env.pathLocks.withLocks(['\0journal', ...paths], async () => {
    // Re-verify current state under locks.
    for (const write of writes) {
      if (write.create) {
        const abs = env.guard.toAbsolute(write.rel);
        try {
          const st = await fs.promises.lstat(abs);
          if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${write.rel}`);
          throw new AppError('ALREADY_EXISTS', `File already exists: ${write.rel}`);
        } catch (error) {
          if (error instanceof AppError) throw error;
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        }
      } else {
        const latest = await getFileHash(env.guard, write.rel);
        const expected = write.expectedHash ?? write.current?.sha256;
        if (!write.current || latest.sha256 !== write.current.sha256 || (expected && latest.sha256 !== expected)) {
          throw new AppError('HASH_MISMATCH', `File changed since it was read: ${write.rel}`, {
            details: { path: write.rel, expectedHash: expected, actualHash: latest.sha256 }
          });
        }
      }
    }

    const snapshots = writes.map((write, index) => {
      if (write.create) {
        return { rel: write.rel, existed: false, mode: write.mode ?? 0o644 };
      }
      const current = write.current!;
      return {
        rel: write.rel,
        existed: true,
        content: Buffer.from(current.content, 'utf8'),
        mode: current.mode
      };
    });

    // Record intended hashes before publication so a restart can distinguish
    // our partially completed batch from subsequent edits.
    const record = await env.backups.createOperation(tool, snapshots.map((snap, i) => ({
      ...snap, afterHash: crypto.createHash('sha256').update(finalContents[i]!).digest('hex')
    })));
    await env.backups.markApplying(record.id);

    const results: TransactionResult['results'] = [];
    const applied: Array<{ write: PlannedWrite; result: WriteResult; index: number }> = [];
    try {
      for (let i = 0; i < writes.length; i++) {
        const write = writes[i]!;
        const finalContent = finalContents[i]!;
        let result: WriteResult;
        if (write.create) {
          result = await writeNewFileAtomic(env.guard, write.rel, finalContent, {
            mode: write.mode,
            createParents: write.createParents ?? false,
            checkSecrets: false,
            allowSensitiveContent: true
          });
        } else {
          result = await writeExistingFileAtomic(env.guard, write.rel, finalContent, {
            expectedHash: write.current!.sha256,
            preserveNewline: false,
            checkSecrets: false,
            allowSensitiveContent: true,
            maxFileBytes: env.config.maxFileBytes,
            maxReadFileBytes: env.config.maxReadFileBytes
          });
        }
        applied.push({ write, result, index: i });
        results.push({
          path: result.path,
          created: result.created,
          bytes: result.bytes,
          ...(result.sha256Before ? { sha256Before: result.sha256Before } : {}),
          sha256After: result.sha256After,
          mode: result.mode,
          newlineStyle: result.newlineStyle
        });
      }
    } catch (error) {
      // Preserve failed journals even if prior writes roll back. Verification
      // can fail after publication of the last attempted file.
      for (let i = applied.length - 1; i >= 0; i--) {
        const { write, result } = applied[i]!;
        try {
          if (write.create) {
            const abs = env.guard.toAbsolute(write.rel);
            const st = await fs.promises.lstat(abs);
            if (st.isFile() && !st.isSymbolicLink()) {
              const latest = await getFileHash(env.guard, write.rel);
              if (latest.sha256 === result.sha256After) fs.unlinkSync(env.guard.resolveExisting(write.rel).abs);
            }
          } else {
            const snapshot = writes[i]!.current!;
            const latest = await getFileHash(env.guard, write.rel);
            if (latest.sha256 === result.sha256After) {
              await writeExistingFileAtomic(env.guard, write.rel, snapshot.content, {
                expectedHash: result.sha256After,
                preserveNewline: false,
                checkSecrets: false,
                allowSensitiveContent: true,
                maxReadFileBytes: env.config.maxReadFileBytes
              });
            }
          }
        } catch {
          // Leave newer work intact for explicit recovery.
        }
      }
      const code = error instanceof AppError ? error.code : 'INTERNAL_ERROR';
      await env.backups.markFailed(record.id, code).catch(() => {});
      throw new AppError(code, 'Write failed. Inspect recovery journal ' + record.id, {
        details: { operationId: record.id }
      });
    }

    const afterHashes: Record<string, string> = {};
    for (const r of results) afterHashes[r.path] = r.sha256After;
    await env.backups.markApplied(record.id, afterHashes);
    return { operationId: record.id, results };
  });
}

export async function createFileOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { path: string; content: string; create_parents?: boolean; mode?: string }
): Promise<Record<string, unknown>> {
  const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
  assertPathPermitted(rel, auth, 'write');
  // Validate parent chain early (unless create_parents will create it).
  if (!args.create_parents) {
    env.guard.resolveForCreate(rel);
  }
  const abs = env.guard.toAbsolute(rel);
  try {
    const st = await fs.promises.lstat(abs);
    if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${rel}`);
    throw new AppError('ALREADY_EXISTS', `File already exists: ${rel}`);
  } catch (error) {
    if (error instanceof AppError) throw error;
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  let mode: number | undefined;
  if (args.mode !== undefined) {
    if (!/^[0-7]{3,4}$/.test(args.mode)) throw new AppError('INVALID_ARGUMENT', 'mode must be an octal permission such as 644');
    mode = parseInt(args.mode, 8);
    if ((mode & ~0o664) !== 0 || !(mode & 0o400)) throw new AppError('INVALID_ARGUMENT', 'Use owner-readable, non-executable permissions such as 600 or 644');
  }
  const result = await applyTransactionalWrites(env, auth, 'create_file', [{
    rel,
    create: true,
    proposedContent: args.content,
    mode,
    createParents: args.create_parents ?? false
  }]);
  const written = result.results[0]!;
  return {
    operationId: result.operationId,
    ...written,
    redactions: 0
  };
}

export async function writeFileOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { path: string; content: string; expected_sha256?: string; create_if_missing?: boolean }
): Promise<Record<string, unknown>> {
  const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
  assertPathPermitted(rel, auth, 'write');
  let exists = true;
  try {
    await getFileHash(env.guard, rel);
  } catch (error) {
    if (error instanceof AppError && error.code === 'NOT_FOUND') exists = false;
    else throw error;
  }
  if (!exists) {
    if (!args.create_if_missing) {
      throw new AppError('NOT_FOUND', `File not found: ${rel} (set create_if_missing to create it)`);
    }
    env.guard.resolveForCreate(rel);
    const result = await applyTransactionalWrites(env, auth, 'write_file', [{
      rel,
      create: true,
      proposedContent: args.content
    }]);
    return { operationId: result.operationId, ...result.results[0] };
  }
  const expected = assertExpectedHash(args.expected_sha256);
  const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
  if (current.sha256 !== expected) {
    throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
      details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
    });
  }
  const result = await applyTransactionalWrites(env, auth, 'write_file', [{
    rel,
    create: false,
    proposedContent: args.content,
    current,
    expectedHash: expected
  }]);
  return { operationId: result.operationId, ...result.results[0] };
}

export function computeReplacement(
  content: string,
  oldText: string,
  newText: string,
  replaceAll: boolean,
  rel: string
): string {
  if (typeof oldText !== 'string' || oldText.length === 0) throw new AppError('INVALID_ARGUMENT', 'old_text must be non-empty');
  if (oldText.length > 200_000) throw new AppError('INVALID_ARGUMENT', 'old_text is too large');
  let index = content.indexOf(oldText);
  if (index === -1) throw new AppError('NO_MATCH', `old_text was not found in ${rel}`);
  if (!replaceAll) {
    const second = content.indexOf(oldText, index + 1);
    if (second !== -1) {
      throw new AppError('AMBIGUOUS_MATCH', 'old_text occurs multiple times; provide more context or set replace_all=true', {
        details: { path: rel }
      });
    }
    return content.slice(0, index) + newText + content.slice(index + oldText.length);
  }
  let size = content.length;
  for (; index >= 0; index = content.indexOf(oldText, index + oldText.length)) {
    size += newText.length - oldText.length;
    if (size > 16 * 1024 * 1024) throw new AppError('FILE_TOO_LARGE', 'Replacement exceeds safety limit');
  }
  return content.replaceAll(oldText, () => newText);
}

export async function replaceTextOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { path: string; old_text: string; new_text: string; expected_sha256?: string; replace_all?: boolean }
): Promise<Record<string, unknown>> {
  const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
  assertPathPermitted(rel, auth, 'write');
  const expected = assertExpectedHash(args.expected_sha256);
  const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
  if (current.sha256 !== expected) {
    throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
      details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
    });
  }
  const proposed = computeReplacement(current.content, args.old_text, args.new_text, args.replace_all ?? false, rel);
  const result = await applyTransactionalWrites(env, auth, 'replace_text', [{
    rel,
    create: false,
    proposedContent: proposed,
    current,
    expectedHash: expected
  }]);
  return { operationId: result.operationId, ...result.results[0] };
}

export async function previewDiffOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { path: string; new_content?: string; old_text?: string; new_text?: string; replace_all?: boolean; context_lines?: number }
): Promise<Record<string, unknown>> {
  requireCapability(auth, 'review');
  const rel = env.guard.normalizeRelative(args.path, { allowRoot: false });
  assertPathPermitted(rel, auth, 'read');
  const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
  if (redactSensitiveText(current.content).redactions) {
    throw new AppError('SENSITIVE_CONTENT', 'Cannot preview files with detected credentials');
  }
  const hasFull = args.new_content !== undefined;
  const hasReplace = args.old_text !== undefined || args.new_text !== undefined;
  if (hasFull === hasReplace) {
    throw new AppError('INVALID_ARGUMENT', 'Provide exactly one of new_content or old_text/new_text');
  }
  let proposed: string;
  if (hasFull) {
    proposed = args.new_content!;
  } else {
    if (args.old_text === undefined || args.new_text === undefined) {
      throw new AppError('INVALID_ARGUMENT', 'Both old_text and new_text are required');
    }
    proposed = computeReplacement(current.content, args.old_text, args.new_text, args.replace_all ?? false, rel);
  }
  proposed = applyNewlineStyle(proposed, current.newlineStyle);
  const bytes = checkContentForWrite(proposed, rel, env.config.maxFileBytes);
  const maxBytes = Math.max(4096, env.config.maxResponseBytes - 4096);
  if ([current.content, proposed].some(text => text.split('\n', 25001).length > 25000)) {
    throw new AppError('FILE_TOO_LARGE', 'Preview limited to 25000 lines');
  }
  const diff = createUnifiedDiff(rel, current.content, proposed, {
    contextLines: args.context_lines ?? 3,
    maxBytes
  });
  return {
    path: rel,
    sha256_before: current.sha256,
    sha256_after: crypto.createHash('sha256').update(bytes).digest('hex'),
    warnings: [
      ...(diff.truncated ? ['Preview truncated'] : []),
      ...(current.content.endsWith('\n') !== proposed.endsWith('\n') ? ['Final newline changed'] : [])
    ],
    would_change: current.content !== proposed,
    diff: diff.diff,
    additions: diff.additions,
    deletions: diff.deletions,
    hunks: diff.hunks,
    truncated: diff.truncated
  };
}

export async function applyPatchOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { patch: string; path?: string; expected_sha256?: string; expected_hashes?: Record<string, string> }
): Promise<Record<string, unknown>> {
  if (typeof args.patch !== 'string' || args.patch.length === 0) throw new AppError('INVALID_ARGUMENT', 'patch is required');
  if (args.patch.length > env.config.maxBodyBytes) throw new AppError('INVALID_ARGUMENT', 'patch is too large');
  const parsedFiles = parseUnifiedPatch(args.patch);
  if (parsedFiles.length > 20) throw new AppError('INVALID_ARGUMENT', 'Patch touches too many files (max 20)');
  const planned: PlannedWrite[] = [];
  const seen = new Set<string>();

  for (const file of parsedFiles) {
    const headerRel = env.guard.normalizeRelative(file.path, { allowRoot: false });
    let rel = headerRel;
    if (args.path !== undefined) {
      if (parsedFiles.length > 1) throw new AppError('INVALID_ARGUMENT', 'path cannot be combined with a multi-file patch');
      const explicit = env.guard.normalizeRelative(args.path, { allowRoot: false });
      if (explicit !== headerRel) {
        throw new AppError('PATCH_INVALID', 'Patch file header does not match the provided path');
      }
      rel = explicit;
    }
    if (seen.has(rel)) throw new AppError('PATCH_INVALID', `Duplicate file in patch: ${rel}`);
    seen.add(rel);
    assertPathPermitted(rel, auth, 'write');

    if (file.isNew) {
      const abs = env.guard.toAbsolute(rel);
      try {
        const st = await fs.promises.lstat(abs);
        if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${rel}`);
        throw new AppError('ALREADY_EXISTS', `File already exists: ${rel}`);
      } catch (error) {
        if (error instanceof AppError) throw error;
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      env.guard.resolveForCreate(rel);
      const proposed = applyFilePatch('', file);
      planned.push({ rel, create: true, proposedContent: proposed });
    } else {
      let expected: string | undefined;
      if (args.expected_hashes && args.expected_hashes[rel] !== undefined) {
        expected = assertExpectedHash(args.expected_hashes[rel], `expected_hashes[${rel}]`);
      } else if (args.expected_sha256 !== undefined) {
        if (parsedFiles.length > 1) {
          throw new AppError('INVALID_ARGUMENT', 'Use expected_hashes for multi-file patches');
        }
        expected = assertExpectedHash(args.expected_sha256);
      }
      if (!expected) {
        throw new AppError('INVALID_ARGUMENT', `expected_sha256 is required for existing file ${rel}`);
      }
      const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
      if (current.sha256 !== expected) {
        throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
          details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
        });
      }
      const proposed = applyFilePatch(current.content, file);
      planned.push({ rel, create: false, proposedContent: proposed, current, expectedHash: expected });
    }
  }

  const result = await applyTransactionalWrites(env, auth, 'apply_patch', planned);
  return { operationId: result.operationId, results: result.results };
}

export interface BatchEditInput {
  operation: 'create' | 'write' | 'replace' | 'patch';
  path: string;
  content?: string;
  expected_sha256?: string;
  old_text?: string;
  new_text?: string;
  replace_all?: boolean;
  patch?: string;
  mode?: string;
}

export async function batchEditOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { edits: BatchEditInput[] }
): Promise<Record<string, unknown>> {
  if (!Array.isArray(args.edits) || args.edits.length === 0) throw new AppError('INVALID_ARGUMENT', 'edits must be a non-empty array');
  if (args.edits.length > 20) throw new AppError('INVALID_ARGUMENT', 'A batch may contain at most 20 edits');
  const seen = new Set<string>();
  const planned: PlannedWrite[] = [];

  for (const edit of args.edits) {
    const rel = env.guard.normalizeRelative(edit.path, { allowRoot: false });
    if (seen.has(rel)) throw new AppError('INVALID_ARGUMENT', `Duplicate path in batch: ${rel}`);
    seen.add(rel);
    assertPathPermitted(rel, auth, 'write');

    if (edit.operation === 'create') {
      if (typeof edit.content !== 'string') throw new AppError('INVALID_ARGUMENT', `content is required for create of ${rel}`);
      const abs = env.guard.toAbsolute(rel);
      try {
        const st = await fs.promises.lstat(abs);
        if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${rel}`);
        throw new AppError('ALREADY_EXISTS', `File already exists: ${rel}`);
      } catch (error) {
        if (error instanceof AppError) throw error;
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      env.guard.resolveForCreate(rel);
      let mode: number | undefined;
      if (edit.mode !== undefined) {
        if (!/^[0-7]{3,4}$/.test(edit.mode)) throw new AppError('INVALID_ARGUMENT', 'mode must be an octal permission');
        mode = parseInt(edit.mode, 8);
        if ((mode & ~0o664) !== 0 || !(mode & 0o400)) throw new AppError('INVALID_ARGUMENT', 'Use owner-readable, non-executable permissions such as 600 or 644');
      }
      planned.push({ rel, create: true, proposedContent: edit.content, mode });
    } else if (edit.operation === 'write') {
      if (typeof edit.content !== 'string') throw new AppError('INVALID_ARGUMENT', `content is required for write of ${rel}`);
      const expected = assertExpectedHash(edit.expected_sha256);
      const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
      if (current.sha256 !== expected) {
        throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
          details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
        });
      }
      planned.push({ rel, create: false, proposedContent: edit.content, current, expectedHash: expected });
    } else if (edit.operation === 'replace') {
      if (typeof edit.old_text !== 'string' || typeof edit.new_text !== 'string') {
        throw new AppError('INVALID_ARGUMENT', `old_text and new_text are required for replace of ${rel}`);
      }
      const expected = assertExpectedHash(edit.expected_sha256);
      const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
      if (current.sha256 !== expected) {
        throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
          details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
        });
      }
      const proposed = computeReplacement(current.content, edit.old_text, edit.new_text, edit.replace_all ?? false, rel);
      planned.push({ rel, create: false, proposedContent: proposed, current, expectedHash: expected });
    } else if (edit.operation === 'patch') {
      if (typeof edit.patch !== 'string' || edit.patch.length === 0) {
        throw new AppError('INVALID_ARGUMENT', `patch is required for patch of ${rel}`);
      }
      const parsed = parseUnifiedPatch(edit.patch);
      if (parsed.length !== 1) throw new AppError('PATCH_INVALID', 'Each patch edit must touch exactly one file');
      const file = parsed[0]!;
      const headerRel = env.guard.normalizeRelative(file.path, { allowRoot: false });
      if (headerRel !== rel) throw new AppError('PATCH_INVALID', 'Patch header path does not match edit path');
      if (file.isNew) {
        const abs = env.guard.toAbsolute(rel);
        try {
          const st = await fs.promises.lstat(abs);
          if (st.isSymbolicLink()) throw new AppError('SYMLINK_BLOCKED', `Symbolic links are not permitted: ${rel}`);
          throw new AppError('ALREADY_EXISTS', `File already exists: ${rel}`);
        } catch (error) {
          if (error instanceof AppError) throw error;
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        }
        env.guard.resolveForCreate(rel);
        planned.push({ rel, create: true, proposedContent: applyFilePatch('', file) });
      } else {
        const expected = assertExpectedHash(edit.expected_sha256);
        const current = await readFileFull(env.guard, rel, Math.min(env.config.maxFileBytes, env.config.maxReadFileBytes));
        if (current.sha256 !== expected) {
          throw new AppError('HASH_MISMATCH', 'File changed since it was read (expected hash does not match)', {
            details: { path: rel, expectedHash: expected, actualHash: current.sha256 }
          });
        }
        planned.push({ rel, create: false, proposedContent: applyFilePatch(current.content, file), current, expectedHash: expected });
      }
    } else {
      throw new AppError('INVALID_ARGUMENT', `Unknown batch operation: ${String((edit as { operation?: unknown }).operation)}`);
    }
  }

  const result = await applyTransactionalWrites(env, auth, 'batch_edit', planned);
  return { operationId: result.operationId, results: result.results };
}

export async function validateChangesOp(
  env: ToolEnv,
  auth: AuthContext,
  args: { paths?: string[]; max_files?: number }
): Promise<Record<string, unknown>> {
  requireCapability(auth, 'review');
  const maxFiles = Math.min(50, Math.max(1, args.max_files ?? 20));
  let targets: string[] = [];
  let source: 'arguments' | 'git' = 'arguments';
  if (args.paths && args.paths.length > 0) {
    if (args.paths.length > maxFiles) throw new AppError('INVALID_ARGUMENT', `At most ${maxFiles} paths may be validated at once`);
    targets = args.paths.map((p) => env.guard.normalizeRelative(p, { allowRoot: false }));
  } else {
    source = 'git';
    const status = await env.git.status(auth, { maxEntries: 200 });
    const candidates = status.entries
      .filter((e) => e.status !== 'deleted')
      .map((e) => e.path);
    const existing: string[] = [];
    for (const rel of candidates) {
      try {
        const st = await fs.promises.lstat(env.guard.toAbsolute(rel));
        if (st.isFile() && !st.isSymbolicLink()) existing.push(rel);
      } catch {
        // Skip missing files.
      }
      if (existing.length >= maxFiles) break;
    }
    targets = existing;
  }

  const issues: Array<{ path: string; line?: number; severity: 'error' | 'warning'; code: string; message: string }> = [];
  let checked = 0;
  let bytes = 0;
  for (const rel of targets) {
    assertPathPermitted(rel, auth, 'read');
    let file: FullFile;
    try {
      file = await readFileFull(env.guard, rel, env.config.maxReadFileBytes);
    } catch (error) {
      const code = error instanceof AppError ? error.code : 'INTERNAL_ERROR';
      issues.push({ path: rel, severity: 'error', code, message: error instanceof AppError ? error.message : 'Unable to read file' });
      continue;
    }
    checked++;
    bytes += byteLength(file.content);
    const normalized = file.content.replace(/\r\n/g, '\n');
    const lines = normalized.split('\n');
    if (file.content.includes('\r\n') && /(^|[^\r])\n/.test(file.content)) {
      issues.push({ path: rel, severity: 'warning', code: 'MIXED_NEWLINES', message: 'File mixes CRLF and LF line endings' });
    }
    if (lines.some((l) => l.startsWith('<<<<<<< ')) && lines.some((l) => l.startsWith('>>>>>>> ')) && lines.some((l) => l === '=======')) {
      issues.push({ path: rel, severity: 'error', code: 'CONFLICT_MARKERS', message: 'File contains unresolved merge conflict markers' });
    }
    if (file.size > env.config.maxFileBytes) {
      issues.push({ path: rel, severity: 'warning', code: 'FILE_TOO_LARGE', message: `File exceeds WORKSPACE_MCP_MAX_FILE_BYTES (${env.config.maxFileBytes})` });
    }
    const ext = rel.slice(rel.lastIndexOf('.')).toLowerCase();
    if (ext === '.json') {
      try {
        JSON.parse(file.content);
      } catch (error) {
        issues.push({ path: rel, severity: 'error', code: 'INVALID_JSON', message: 'Invalid JSON' });
      }
    }
    const secretScan = containsHighConfidenceSecret(file.content);
    if (secretScan.found) {
      issues.push({ path: rel, severity: 'error', code: 'POTENTIAL_SECRET', message: `Potential secret detected (${secretScan.kinds.join(', ')})` });
    }
  }
  return {
    source,
    checked,
    bytes,
    issues,
    summary: {
      errors: issues.filter((i) => i.severity === 'error').length,
      warnings: issues.filter((i) => i.severity === 'warning').length,
      ok: issues.every((i) => i.severity !== 'error')
    }
  };
}

export { crypto, truncateUtf8 };
