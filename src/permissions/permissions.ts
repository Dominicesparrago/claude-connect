import type { Config, Mode, Scope } from '../config.ts';
import { classifyPath, type PathClassification } from '../security/sensitive.ts';
import { AppError } from '../utilities/errors.ts';

export interface AuthContext {
  tokenId: string;
  scopes: Scope[];
  mode: Mode;
  expiresAt?: number;
}

export type Capability = 'read' | 'review' | 'edit';

const MODE_CAPABILITIES: Record<Mode, Capability[]> = {
  'read-only': ['read'],
  review: ['read', 'review'],
  edit: ['read', 'review', 'edit']
};

export function capabilitiesFor(auth: AuthContext): Capability[] {
  const modeCaps = new Set(MODE_CAPABILITIES[auth.mode]);
  const caps: Capability[] = [];
  const hasRead = auth.scopes.includes('read');
  for (const cap of ['read', 'review', 'edit'] as const) {
    if (!modeCaps.has(cap)) continue;
    if (cap === 'read' && hasRead) caps.push(cap);
    // review and edit are layered on top of read so a token always has the
    // baseline read capability needed to inspect what it is editing.
    if (cap === 'review' && hasRead && auth.scopes.includes('review')) caps.push(cap);
    if (cap === 'edit' && hasRead && auth.scopes.includes('edit')) caps.push(cap);
  }
  return caps;
}

export function hasCapability(auth: AuthContext, cap: Capability): boolean {
  return capabilitiesFor(auth).includes(cap);
}

export function hasConfigScope(auth: AuthContext): boolean {
  return auth.scopes.includes('config');
}

export function requireCapability(auth: AuthContext, cap: Capability): void {
  const modeAllows = MODE_CAPABILITIES[auth.mode].includes(cap);
  if (!modeAllows) {
    throw new AppError('MODE_DENIED', `Operation requires ${cap} capability, but server mode is ${auth.mode}`);
  }
  if (cap === 'review' || cap === 'edit') {
    if (!auth.scopes.includes('read')) {
      throw new AppError('SCOPE_DENIED', `Operation requires token scope 'read' in addition to '${cap}'`);
    }
  }
  if (!auth.scopes.includes(cap)) {
    throw new AppError('SCOPE_DENIED', `Operation requires token scope '${cap}'`);
  }
}

export function requireConfigScope(auth: AuthContext, classification: PathClassification): void {
  if (classification.kind === 'restricted' && !hasConfigScope(auth)) {
    throw new AppError('RESTRICTED_PATH', `Access requires explicit 'config' token scope (${classification.reason})`);
  }
}

/** Check path classification for a direct operation (not listing/filtering). */
export function assertPathPermitted(relPath: string, auth: AuthContext, operation: 'read' | 'write' | 'git'): PathClassification {
  const classification = classifyPath(relPath);
  if (classification.kind === 'sensitive') {
    throw new AppError('SENSITIVE_PATH', `Access to protected resource denied (${classification.reason})`);
  }
  if (classification.kind === 'restricted') {
    if (!hasConfigScope(auth)) {
      throw new AppError('RESTRICTED_PATH', `Access to restricted resource requires explicit 'config' token scope (${classification.reason})`);
    }
  }
  if (operation === 'write') {
    requireCapability(auth, 'edit');
  } else {
    requireCapability(auth, 'read');
  }
  return classification;
}

/** Filter helper for listings/searches/Git metadata. Returns undefined when hidden. */
export function filterPathForAuth(relPath: string, auth: AuthContext): string | undefined {
  const classification = classifyPath(relPath);
  if (classification.kind === 'sensitive') return undefined;
  if (classification.kind === 'restricted' && !hasConfigScope(auth)) return undefined;
  return relPath;
}

export function authFromConfig(tokenId: string, scopes: Scope[], config: Config, expiresAt?: number): AuthContext {
  return { tokenId, scopes, mode: config.mode, expiresAt };
}
