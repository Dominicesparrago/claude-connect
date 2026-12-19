import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Config, Scope } from '../config.ts';
import { VALID_SCOPES } from '../config.ts';
import { AppError } from '../utilities/errors.ts';

export interface TokenRecord {
  audience?: string;
  id: string;
  name: string;
  hash: string;
  scopes: Scope[];
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
}

interface TokenFile {
  version: 1;
  tokens: TokenRecord[];
}

export interface TokenSummary {
  id: string;
  name: string;
  scopes: Scope[];
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
  active: boolean;
}

export interface VerifiedToken {
  id: string;
  scopes: Scope[];
  expiresAt?: number;
  source: 'file' | 'env';
}

export type VerifyFailureReason = 'invalid' | 'expired' | 'revoked';

export interface GenerateTokenOptions {
  name?: string;
  scopes?: Scope[];
  expiresInDays?: number | null;
  expiresAt?: string | null;
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

function tokenHashBuffer(token: string): Buffer {
  return crypto.createHash('sha256').update(token, 'utf8').digest();
}

function hashBuffersEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function validateScopes(scopes: Scope[]): Scope[] {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new AppError('INVALID_ARGUMENT', 'At least one token scope is required');
  }
  for (const scope of scopes) {
    if (!VALID_SCOPES.includes(scope)) throw new AppError('INVALID_ARGUMENT', `Invalid scope: ${scope}`);
  }
  return [...new Set(scopes)];
}

function assertTokenFilePathSafe(filePath: string): void {
  if (fs.existsSync(filePath)) {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink()) throw new AppError('INVALID_ARGUMENT', 'Token file must not be a symbolic link');
    if (!st.isFile() || st.nlink !== 1 || st.size > 1024 * 1024 || st.uid !== process.getuid?.()) throw new AppError('INVALID_ARGUMENT', 'Token file must be a regular file');
    if ((st.mode & 0o077) !== 0) {
      throw new AppError('INVALID_ARGUMENT', 'Token file permissions are too open; expected 0600');
    }
  }
}

export function readTokenFile(filePath: string): TokenFile {
  if (!fs.existsSync(filePath)) return { version: 1, tokens: [] };
  assertTokenFilePathSafe(filePath);
  const raw = fs.readFileSync(filePath, 'utf8');
  if (Buffer.byteLength(raw, 'utf8') > 1024 * 1024) {
    throw new AppError('INVALID_ARGUMENT', 'Token file is unexpectedly large');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new AppError('INVALID_ARGUMENT', 'Token file is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || (parsed as TokenFile).version !== 1 || !Array.isArray((parsed as TokenFile).tokens)) {
    throw new AppError('INVALID_ARGUMENT', 'Token file has an unsupported format');
  }
  const tokens: TokenRecord[] = [];
  for (const entry of (parsed as TokenFile).tokens) {
    if (
      !entry || typeof entry !== 'object' ||
      typeof entry.id !== 'string' ||
      typeof entry.name !== 'string' ||
      typeof entry.hash !== 'string' || !/^[0-9a-f]{64}$/.test(entry.hash) ||
      !Array.isArray(entry.scopes) ||
      (entry.expiresAt !== undefined && !Number.isFinite(Date.parse(entry.expiresAt))) ||
      (entry.revokedAt !== undefined && !Number.isFinite(Date.parse(entry.revokedAt))) ||
      typeof entry.createdAt !== 'string'
    ) {
      throw new AppError('INVALID_ARGUMENT', 'Token file contains an invalid record');
    }
    tokens.push({
      audience: entry.audience,
      id: entry.id,
      name: entry.name,
      hash: entry.hash,
      scopes: validateScopes(entry.scopes as Scope[]),
      createdAt: entry.createdAt,
      ...(entry.expiresAt ? { expiresAt: entry.expiresAt } : {}),
      ...(entry.revokedAt ? { revokedAt: entry.revokedAt } : {})
    });
  }
  return { version: 1, tokens };
}

export function writeTokenFile(filePath: string, data: TokenFile): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const parent = fs.lstatSync(dir);
  if (!parent.isDirectory() || parent.uid !== process.getuid?.() || (parent.mode & 0o077)) {
    throw new AppError('INVALID_ARGUMENT', 'Use a dedicated private token directory (0700)');
  }
  assertTokenFilePathSafe(filePath);
  const tempPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  const fd = fs.openSync(tempPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(tempPath, 0o600);
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.unlinkSync(tempPath); } catch { /* ignore */ }
    throw error;
  }
}

export function generateTokenValue(): string {
  // 32 random bytes = 256 bits of entropy, prefixed for identification.
  return `wsmcp_${crypto.randomBytes(32).toString('base64url')}`;
}

export class TokenStore {
  private readonly config: Config;

  constructor(config: Config) {
    this.config = config;
  }

  get tokenFile(): string {
    return this.config.tokenFile;
  }

  private get audience(): string {
    return hashToken(JSON.stringify([this.config.workspaceRoot, ...this.config.allowedDirectories]));
  }

  private envTokenInfo(): { hash: Buffer; scopes: Scope[]; expiresAt?: string } | undefined {
    if (!this.config.envToken) return undefined;
    return {
      hash: tokenHashBuffer(this.config.envToken),
      scopes: this.config.envTokenScopes,
      expiresAt: this.config.envTokenExpiresAt
    };
  }

  /** Verify a bearer token. Reads the token file each call so rotation/revocation is immediate. */
  verify(token: string): { ok: true; token: VerifiedToken } | { ok: false; reason: VerifyFailureReason } {
    if (!token || token.length > 512) return { ok: false, reason: 'invalid' };
    const providedHash = tokenHashBuffer(token);
    const now = Date.now();

    let fileData: TokenFile | undefined;
    try {
      fileData = readTokenFile(this.config.tokenFile);
    } catch {
      return { ok: false, reason: 'invalid' };
    }

    let matchedRecord: TokenRecord | undefined;
    if (fileData) {
      for (const record of fileData.tokens) {
        let recordHash: Buffer;
        try {
          recordHash = Buffer.from(record.hash, 'hex');
        } catch {
          continue;
        }
        // Compare against every record to reduce timing leakage.
        if (hashBuffersEqual(providedHash, recordHash)) matchedRecord = record;
      }
    }

    const envInfo = this.envTokenInfo();
    const envMatches = envInfo ? hashBuffersEqual(providedHash, envInfo.hash) : false;

    if (matchedRecord) {
      if (matchedRecord.revokedAt) return { ok: false, reason: 'revoked' };
      if (matchedRecord.expiresAt && Date.parse(matchedRecord.expiresAt) <= now) {
        return { ok: false, reason: 'expired' };
      }
      if (matchedRecord.audience !== this.audience) return { ok: false, reason: 'invalid' };
      return {
        ok: true,
        token: {
          id: matchedRecord.id,
          scopes: matchedRecord.scopes,
          source: 'file',
          ...(matchedRecord.expiresAt ? { expiresAt: Math.floor(Date.parse(matchedRecord.expiresAt) / 1000) } : {})
        }
      };
    }
    if (envMatches && envInfo) {
      if (envInfo.expiresAt && Date.parse(envInfo.expiresAt) <= now) return { ok: false, reason: 'expired' };
      return {
        ok: true,
        token: {
          id: 'env',
          scopes: envInfo.scopes,
          source: 'env',
          ...(envInfo.expiresAt ? { expiresAt: Math.floor(Date.parse(envInfo.expiresAt) / 1000) } : {})
        }
      };
    }
    return { ok: false, reason: 'invalid' };
  }

  private exclusive<T>(operation: () => T): T {
    const lock = this.tokenFile + '.lock';
    fs.mkdirSync(path.dirname(this.tokenFile), { recursive: true, mode: 0o700 });
    try {
      fs.mkdirSync(lock, { mode: 0o700 });
    } catch {
      throw new AppError('INVALID_ARGUMENT', 'Token store busy or unavailable. Check the token directory and lock.');
    }
    try {
      return operation();
    } finally {
      fs.rmdirSync(lock);
    }
  }

  listForWorkspace(): TokenSummary[] {
    return readTokenFile(this.tokenFile).tokens
      .filter(record => record.audience === this.audience)
      .map(record => this.toSummary(record));
  }

  private absoluteExpiry(value: string | null) {
    if (value === null) return undefined;
    const time = Date.parse(value);
    if (!(time > Date.now())) throw new AppError('INVALID_ARGUMENT', 'Choose a future expiration');
    return new Date(time).toISOString();
  }

  setExpiration(id: string, expiresAt: string | null): TokenSummary {
    return this.exclusive(() => {
      const data = readTokenFile(this.tokenFile);
      const record = data.tokens.find(t => t.id === id && t.audience === this.audience);
      if (!record || !this.toSummary(record).active) {
        throw new AppError('INVALID_ARGUMENT', 'Only an active key can change expiration');
      }
      record.expiresAt = this.absoluteExpiry(expiresAt);
      writeTokenFile(this.tokenFile, data);
      return this.toSummary(record);
    });
  }

  generate(options: GenerateTokenOptions = {}) {
    return this.exclusive(() => this.generateLocked(options));
  }

  rotate(options: { id?: string; name?: string; expiresInDays?: number | null; expiresAt?: string | null; scopes?: Scope[] } = {}) {
    return this.exclusive(() => this.rotateLocked(options));
  }

  revoke(options: { id?: string; name?: string }) {
    return this.exclusive(() => this.revokeLocked(options));
  }

  private generateLocked(options: GenerateTokenOptions = {}): { token: string; record: TokenSummary } {
    const data = readTokenFile(this.config.tokenFile);
    const scopes = validateScopes(options.scopes ?? ['read']);
    const now = new Date();
    const expiresInDays = options.expiresInDays === undefined ? 30 : options.expiresInDays;
    const record: TokenRecord = {
      audience: this.audience,
      id: `tok_${crypto.randomBytes(6).toString('hex')}`,
      name: options.name?.trim() || `connector-${now.toISOString().slice(0, 10)}`,
      hash: '',
      scopes,
      createdAt: now.toISOString(),
      ...(expiresInDays === null || expiresInDays <= 0
        ? {}
        : { expiresAt: new Date(now.getTime() + expiresInDays * 86400_000).toISOString() })
    };
    if (options.expiresAt !== undefined) record.expiresAt = this.absoluteExpiry(options.expiresAt);
    const token = generateTokenValue();
    record.hash = hashToken(token);
    data.tokens.push(record);
    writeTokenFile(this.config.tokenFile, data);
    return { token, record: this.toSummary(record) };
  }

  private rotateLocked(options: { id?: string; name?: string; expiresInDays?: number | null; expiresAt?: string | null; scopes?: Scope[] }): {
    token: string;
    record: TokenSummary;
    revokedId: string;
  } {
    const data = readTokenFile(this.config.tokenFile);
    const now = Date.now();
    const active = data.tokens.filter((t) => t.audience === this.audience && !t.revokedAt && (!t.expiresAt || Date.parse(t.expiresAt) > now));
    let target: TokenRecord | undefined;
    if (options.id) target = active.find((t) => t.id === options.id);
    else if (options.name) {
      const matches = active.filter((t) => t.name === options.name);
      if (matches.length > 1) throw new AppError('AMBIGUOUS_MATCH', 'Multiple active tokens share that name; specify --id');
      target = matches[0];
    } else if (active.length === 1) {
      target = active[0];
    } else if (active.length === 0) {
      throw new AppError('NOT_FOUND', 'No active token available to rotate');
    } else {
      throw new AppError('AMBIGUOUS_MATCH', 'Multiple active tokens exist; specify --id or --name');
    }
    if (!target) throw new AppError('NOT_FOUND', 'Active token not found');
    const scopes = validateScopes(options.scopes ?? target.scopes);
    const expiresInDays = options.expiresInDays === undefined ? 30 : options.expiresInDays;
    const token = generateTokenValue();
    const newRecord: TokenRecord = {
      audience: this.audience,
      id: `tok_${crypto.randomBytes(6).toString('hex')}`,
      name: target.name,
      hash: hashToken(token),
      scopes,
      createdAt: new Date().toISOString(),
      ...(expiresInDays === null || expiresInDays <= 0
        ? {}
        : { expiresAt: new Date(Date.now() + expiresInDays * 86400_000).toISOString() })
    };
    if (options.expiresAt !== undefined) newRecord.expiresAt = this.absoluteExpiry(options.expiresAt);
    target.revokedAt = new Date().toISOString();
    data.tokens.push(newRecord);
    writeTokenFile(this.config.tokenFile, data);
    return { token, record: this.toSummary(newRecord), revokedId: target.id };
  }

  private revokeLocked(options: { id?: string; name?: string }): TokenSummary[] {
    const data = readTokenFile(this.config.tokenFile);
    const matches = data.tokens.filter((t) => {
      if (t.revokedAt) return false;
      if (options.id) return t.id === options.id;
      if (options.name) return t.name === options.name;
      return false;
    });
    if (!options.id && !options.name) throw new AppError('INVALID_ARGUMENT', 'Specify --id or --name to revoke');
    if (matches.length === 0) throw new AppError('NOT_FOUND', 'No matching active token found');
    const now = new Date().toISOString();
    for (const token of matches) token.revokedAt = now;
    writeTokenFile(this.config.tokenFile, data);
    return matches.map((t) => this.toSummary(t));
  }

  list(): TokenSummary[] {
    return readTokenFile(this.config.tokenFile).tokens.map((t) => this.toSummary(t));
  }

  activeCount(): number {
    let count = 0;
    try {
      const now = Date.now();
      count = readTokenFile(this.config.tokenFile).tokens.filter(
        (t) => t.audience === this.audience && !t.revokedAt && (!t.expiresAt || Date.parse(t.expiresAt) > now)
      ).length;
    } catch {
      count = 0;
    }
    if (this.config.envToken) count++;
    return count;
  }

  private toSummary(record: TokenRecord): TokenSummary {
    const now = Date.now();
    const active = record.audience === this.audience && !record.revokedAt && (!record.expiresAt || Date.parse(record.expiresAt) > now);
    return {
      id: record.id,
      name: record.name,
      scopes: record.scopes,
      createdAt: record.createdAt,
      ...(record.expiresAt ? { expiresAt: record.expiresAt } : {}),
      ...(record.revokedAt ? { revokedAt: record.revokedAt } : {}),
      active
    };
  }
}
