import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Config } from '../config.ts';
import type { WorkspaceGuard } from '../security/paths.ts';
import { createUnifiedDiff } from '../utilities/diff.ts';
import { classifyPath, redactSensitiveText } from '../security/sensitive.ts';
import { AppError } from '../utilities/errors.ts';
import { getFileHash, readFileFull, writeExistingFileAtomic, writeNewFileAtomic } from '../filesystem/fsops.ts';
import type { Logger } from '../logging/logger.ts';

export type RecoveryStatus =
  | 'prepared'
  | 'applying'
  | 'applied'
  | 'failed'
  | 'rolled_back'
  | 'interrupted'
  | 'restored'
  | 'restore_failed';

export interface RecoveryFile {
  path: string;
  existed: boolean;
  mode?: number;
  bytes?: number;
  beforeHash?: string;
  afterHash?: string;
  snapshotFile?: string;
}

export interface RecoveryRecord {
  id: string;
  tool: string;
  createdAt: string;
  completedAt?: string;
  restoredAt?: string;
  status: RecoveryStatus;
  files: RecoveryFile[];
  errorCode?: string;
  interruptedAt?: string;
}

export interface SnapshotInput {
  afterHash?: string;
  rel: string;
  existed: boolean;
  content?: string | Buffer;
  mode?: number;
}

export interface RestoreOutcome {
  operationId: string;
  restored: Array<{ path: string; action: 'restored' | 'removed' | 'already_clean' }>;
  status: RecoveryStatus;
}

function sha256(data: Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function sanitizeOperationId(id: string): string {
  if (!/^op_[A-Za-z0-9_-]{6,80}$/.test(id)) throw new AppError('INVALID_ARGUMENT', 'Invalid operation id');
  return id;
}

export class BackupManager {
  private readonly backupDir: string;
  private readonly operationsDir: string;
  private readonly maxCount: number;
  private readonly maxBytes: number;
  private readonly guard: WorkspaceGuard;
  private readonly logger?: Logger;

  constructor(config: Config, guard: WorkspaceGuard, logger?: Logger) {
    const workspace = crypto.createHash('sha256').update(guard.root).digest('hex');
    this.backupDir = path.resolve(config.backupDir, workspace);
    this.operationsDir = path.join(this.backupDir, 'operations');
    this.maxCount = config.backupMaxCount;
    this.maxBytes = config.backupMaxBytes;
    this.guard = guard;
    this.logger = logger;
  }

  async init(): Promise<{ interrupted: RecoveryRecord[] }> {
    for (const dir of [this.backupDir, this.operationsDir]) {
      await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
      const stat = await fs.promises.lstat(dir);
      if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077) ||
          await fs.promises.realpath(dir) !== dir) {
        throw new AppError('INVALID_ARGUMENT', 'Recovery storage must be private and free of symbolic links');
      }
    }
    const interrupted: RecoveryRecord[] = [];
    const records = await this.listRecords();
    for (const record of records) {
      if (record.status === 'prepared' || record.status === 'applying') {
        record.status = 'interrupted';
        record.interruptedAt = new Date().toISOString();
        await this.writeRecord(record);
        interrupted.push(record);
        this.logger?.warn('Interrupted operation detected', { operationId: record.id, tool: record.tool });
      }
    }
    await this.prune();
    return { interrupted };
  }

  private opDir(id: string): string {
    return path.join(this.operationsDir, id);
  }

  private metaPath(id: string): string {
    return path.join(this.opDir(id), 'meta.json');
  }

  private async writeRecord(record: RecoveryRecord): Promise<void> {
    const dir = this.opDir(record.id);
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
    const temp = path.join(dir, `.meta.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    const fd = await fs.promises.open(temp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      await fd.writeFile(`${JSON.stringify(record, null, 2)}\n`, 'utf8');
      await fd.sync();
    } finally {
      await fd.close();
    }
    await fs.promises.rename(temp, this.metaPath(record.id));
  }

  private async readRecord(id: string): Promise<RecoveryRecord> {
    sanitizeOperationId(id);
    let raw: string;
    try {
      raw = await fs.promises.readFile(this.metaPath(id), 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new AppError('NOT_FOUND_RECOVERY', `Recovery operation not found: ${id}`);
      }
      throw error;
    }
    const record = JSON.parse(raw) as RecoveryRecord;
    if (!record || record.id !== id || !Array.isArray(record.files)) {
      throw new AppError('INTERNAL_ERROR', 'Recovery metadata is malformed');
    }
    return record;
  }

  async listRecords(): Promise<RecoveryRecord[]> {
    let entries: string[];
    try {
      entries = await fs.promises.readdir(this.operationsDir);
    } catch {
      return [];
    }
    const records: RecoveryRecord[] = [];
    for (const entry of entries) {
      if (!entry.startsWith('op_')) continue;
      try {
        records.push(await this.readRecord(entry));
      } catch {
        // Ignore unreadable/corrupt metadata entries.
      }
    }
    records.sort((a, b) => (a.createdAt < b.createdAt ? 1 : a.createdAt > b.createdAt ? -1 : 0));
    return records;
  }

  async list(): Promise<Array<Omit<RecoveryRecord, 'files'> & { files: Array<{ path: string; existed: boolean; beforeHash?: string; afterHash?: string }> }>> {
    const records = await this.listRecords();
    return records.map((r) => ({
      ...r,
      files: r.files.map((f) => ({
        path: f.path,
        existed: f.existed,
        ...(f.beforeHash ? { beforeHash: f.beforeHash } : {}),
        ...(f.afterHash ? { afterHash: f.afterHash } : {})
      }))
    }));
  }

  private async directoryBytes(dir: string): Promise<number> {
    let total = 0;
    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      return 0;
    }
    for (const entry of entries) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) total += await this.directoryBytes(p);
      else if (entry.isFile()) {
        try {
          total += (await fs.promises.lstat(p)).size;
        } catch {
          // ignore
        }
      }
    }
    return total;
  }

  async totalBytes(): Promise<number> {
    return this.directoryBytes(this.operationsDir);
  }

  async prune(protectedId?: string, reserveBytes = 0, reserveCount = 0): Promise<void> {
    const records = await this.listRecords();
    const candidates = records
      .filter((r) => r.id !== protectedId && ['applied', 'restored', 'rolled_back'].includes(r.status))
      .sort((a, b) => (a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : 0));
    let count = records.length + reserveCount;
    let bytes = await this.totalBytes() + reserveBytes;
    for (const record of candidates) {
      if (count <= this.maxCount && bytes <= this.maxBytes) break;
      const dir = this.opDir(record.id);
      const size = await this.directoryBytes(dir);
      await fs.promises.rm(dir, { recursive: true, force: true });
      count--;
      bytes -= size;
    }
  }

  async createOperation(tool: string, files: SnapshotInput[]): Promise<RecoveryRecord> {
    const id = `op_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;
    const dir = this.opDir(id);
    const snapshots: Array<{ file: RecoveryFile; buffer?: Buffer }> = [];
    let neededBytes = 1024;
    for (let i = 0; i < files.length; i++) {
      const input = files[i]!;
      const file: RecoveryFile = { path: input.rel, existed: input.existed };
      if (input.afterHash) file.afterHash = input.afterHash;
      if (input.mode !== undefined) file.mode = input.mode;
      if (input.existed) {
        const buffer = Buffer.isBuffer(input.content) ? input.content : Buffer.from(input.content ?? '', 'utf8');
        file.bytes = buffer.length;
        file.beforeHash = sha256(buffer);
        file.snapshotFile = `snap-${i}.bin`;
        neededBytes += buffer.length;
        snapshots.push({ file, buffer });
      } else {
        snapshots.push({ file });
      }
    }

    neededBytes += Buffer.byteLength(JSON.stringify(snapshots.map(s => s.file), null, 2)) + snapshots.length * 200;
    if (neededBytes > this.maxBytes) throw new AppError('BACKUP_STORAGE_LIMIT', 'Snapshot exceeds backup budget');
    // Ensure retention limits can accommodate this operation before writing snapshots.
    let currentBytes = await this.totalBytes();
    let currentCount = (await this.listRecords()).length;
    if (currentCount + 1 > this.maxCount || currentBytes + neededBytes > this.maxBytes) {
      await this.prune(undefined, neededBytes, 1);
      currentBytes = await this.totalBytes();
      currentCount = (await this.listRecords()).length;
    }
    if (currentCount + 1 > this.maxCount) {
      throw new AppError('BACKUP_STORAGE_LIMIT', 'Backup retention count limit reached and no old snapshots can be pruned');
    }
    if (currentBytes + neededBytes > this.maxBytes) {
      throw new AppError('BACKUP_STORAGE_LIMIT', 'Backup storage limit exceeded');
    }

    const record: RecoveryRecord = {
      id,
      tool,
      createdAt: new Date().toISOString(),
      status: 'prepared',
      files: snapshots.map((s) => s.file)
    };
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      for (const snap of snapshots) {
        if (snap.buffer && snap.file.snapshotFile) {
          const p = path.join(dir, snap.file.snapshotFile);
          await fs.promises.writeFile(p, snap.buffer, { mode: 0o600, flag: 'wx', flush: true });
          await fs.promises.chmod(p, 0o600).catch(() => {});
        }
      }
      await this.writeRecord(record);
    } catch (error) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
      const code = (error as NodeJS.ErrnoException).code;
      if (code === 'ENOSPC' || code === 'EDQUOT') {
        throw new AppError('BACKUP_STORAGE_LIMIT', 'Insufficient storage for recovery snapshot');
      }
      throw error;
    }
    return record;
  }

  async markApplying(id: string): Promise<void> {
    const record = await this.readRecord(id);
    record.status = 'applying';
    await this.writeRecord(record);
  }

  async markApplied(id: string, afterHashes: Record<string, string>): Promise<void> {
    const record = await this.readRecord(id);
    record.status = 'applied';
    record.completedAt = new Date().toISOString();
    for (const file of record.files) {
      if (afterHashes[file.path]) file.afterHash = afterHashes[file.path];
    }
    await this.writeRecord(record);
    await this.prune();
  }

  async markFailed(id: string, errorCode: string): Promise<void> {
    const record = await this.readRecord(id);
    record.status = 'failed';
    record.completedAt = new Date().toISOString();
    record.errorCode = errorCode;
    await this.writeRecord(record);
  }

  async markRolledBack(id: string): Promise<void> {
    const record = await this.readRecord(id);
    record.status = 'rolled_back';
    record.completedAt = new Date().toISOString();
    await this.writeRecord(record);
  }

  async preview(operationId: string): Promise<string> {
    const record = await this.readRecord(operationId);
    let output = '';
    for (const file of record.files) {
      const rel = this.guard.normalizeRelative(file.path, { allowRoot: false });
      if (classifyPath(rel).kind !== 'allowed') throw new AppError('RESTRICTED_PATH', 'Preview unavailable for restricted paths');
      const current = await readFileFull(this.guard, rel, 1024 * 1024);
      if (current.sha256 !== file.afterHash) throw new AppError('RECOVERY_CONFLICT', 'File changed since the operation');
      let original = '';
      if (file.existed) {
        if (!file.snapshotFile || !/^snap-\d+\.bin$/.test(file.snapshotFile)) throw new AppError('NOT_FOUND_RECOVERY', 'Invalid snapshot');
        const bytes = await fs.promises.readFile(path.join(this.opDir(operationId), file.snapshotFile));
        if (sha256(bytes) !== file.beforeHash) throw new AppError('RECOVERY_CONFLICT', 'Snapshot hash mismatch');
        original = bytes.toString('utf8');
      }
      if ([original,current.content].some(x=>x.split('\n',10001).length>10000)) throw new AppError('FILE_TOO_LARGE','Preview too large');
      const diff = createUnifiedDiff(rel, redactSensitiveText(current.content).text, redactSensitiveText(original).text,
        { maxBytes: 32768 });
      output += (file.existed ? '' : 'Remove '+rel+'\n') + diff.diff + '\n';
      if (output.length > 32768 || diff.truncated) return output.slice(0,32768)+'\n[Preview truncated]';
    }
    return output;
  }

  async restore(operationId: string, options: { confirm: boolean; force?: boolean; allowRestricted?: boolean }): Promise<RestoreOutcome> {
    if (!options.confirm) {
      throw new AppError('INVALID_ARGUMENT', 'Restoration requires explicit confirmation');
    }
    const record = await this.readRecord(operationId);
    const dir = this.opDir(record.id);

    interface Action {
      file: RecoveryFile;
      kind: 'restore' | 'remove' | 'skip';
      currentHash?: string;
      content?: Buffer;
    }
    const actions: Action[] = [];
    const conflicts: Array<{ path: string; reason: string }> = [];

    for (const file of record.files) {
      const rel = this.guard.normalizeRelative(file.path, { allowRoot: false });
      const classification = classifyPath(rel);
      if (classification.kind === 'sensitive') {
        throw new AppError('SENSITIVE_PATH', `Refusing to restore protected resource: ${rel}`);
      }
      if (classification.kind === 'restricted' && !options.allowRestricted) {
        throw new AppError('RESTRICTED_PATH', `Restoring restricted path requires --allow-restricted: ${rel}`);
      }
      let currentHash: string | undefined;
      let currentExists = true;
      try {
        currentHash = (await getFileHash(this.guard, rel)).sha256;
      } catch (error) {
        if (error instanceof AppError && error.code === 'NOT_FOUND') {
          currentExists = false;
        } else {
          throw error;
        }
      }

      if (!file.existed) {
        if (!currentExists) {
          actions.push({ file, kind: 'skip' });
        } else if (file.afterHash && currentHash === file.afterHash) {
          actions.push({ file, kind: 'remove', currentHash });
        } else if (options.force) {
          actions.push({ file, kind: 'remove', currentHash });
        } else {
          conflicts.push({ path: rel, reason: 'Created file has been modified since the operation' });
        }
        continue;
      }

      // Original file existed; load and verify snapshot.
      if (!file.snapshotFile || !/^snap-\d+\.bin$/.test(file.snapshotFile) || !file.beforeHash) {
        throw new AppError('INTERNAL_ERROR', 'Recovery snapshot metadata is incomplete');
      }
      const snapshotPath = path.join(dir, file.snapshotFile);
      let content: Buffer;
      try {
        content = await fs.promises.readFile(snapshotPath);
      } catch {
        throw new AppError('NOT_FOUND_RECOVERY', `Recovery snapshot missing for ${rel}`);
      }
      if (sha256(content) !== file.beforeHash) {
        throw new AppError('INTERNAL_ERROR', `Recovery snapshot hash mismatch for ${rel}`);
      }
      if (!currentExists) {
        if (options.force) actions.push({ file, kind: 'restore', content, currentHash });
        else conflicts.push({ path: rel, reason: 'File was deleted after the operation' });
        continue;
      }
      if (currentHash === file.beforeHash) {
        actions.push({ file, kind: 'skip', currentHash });
      } else if (file.afterHash && currentHash === file.afterHash) {
        actions.push({ file, kind: 'restore', content, currentHash });
      } else if (options.force) {
        actions.push({ file, kind: 'restore', content, currentHash });
      } else {
        conflicts.push({ path: rel, reason: 'File has newer changes not produced by this operation' });
      }
    }

    if (conflicts.length > 0) {
      throw new AppError('RECOVERY_CONFLICT', 'Restoration would overwrite newer work; re-run with --force to override', {
        details: { conflicts }
      });
    }

    const restored: RestoreOutcome['restored'] = [];
    try {
      for (const action of actions) {
        const rel = action.file.path;
        if (action.kind === 'skip') {
          restored.push({ path: rel, action: 'already_clean' });
        } else if (action.kind === 'remove') {
          const abs = this.guard.toAbsolute(rel);
          this.guard.assertInsideRoot(abs);
          const st = await fs.promises.lstat(abs);
          if (st.isSymbolicLink() || !st.isFile()) {
            throw new AppError('RECOVERY_CONFLICT', `Refusing to remove non-regular file: ${rel}`);
          }
          if ((await getFileHash(this.guard, rel)).sha256 !== action.currentHash) {
            throw new AppError('RECOVERY_CONFLICT', 'File changed during restoration');
          }
          fs.unlinkSync(this.guard.resolveExisting(rel).abs);
          restored.push({ path: rel, action: 'removed' });
        } else if (action.kind === 'restore' && action.content) {
          const text = action.content.toString('utf8');
          if (action.currentHash) {
            await writeExistingFileAtomic(this.guard, rel, text, {
              expectedHash: action.currentHash,
              preserveNewline: false,
              checkSecrets: false,
              allowSensitiveContent: true,
              maxReadFileBytes: this.guard ? 100 * 1024 * 1024 : 10 * 1024 * 1024
            });
          } else {
            await writeNewFileAtomic(this.guard, rel, text, {
              mode: action.file.mode,
              createParents: false,
              checkSecrets: false,
              allowSensitiveContent: true
            });
          }
          restored.push({ path: rel, action: 'restored' });
        }
      }
    } catch (error) {
      const failed = await this.readRecord(record.id);
      failed.status = 'restore_failed';
      failed.errorCode = error instanceof AppError ? error.code : 'INTERNAL_ERROR';
      await this.writeRecord(failed);
      throw error;
    }

    const updated = await this.readRecord(record.id);
    updated.status = 'restored';
    updated.restoredAt = new Date().toISOString();
    await this.writeRecord(updated);
    return { operationId: record.id, restored, status: 'restored' };
  }
}
