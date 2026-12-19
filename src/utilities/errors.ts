export type ErrorCode =
  | 'INVALID_ARGUMENT'
  | 'INVALID_PATH'
  | 'PATH_OUTSIDE_WORKSPACE'
  | 'PATH_NOT_ALLOWED'
  | 'SYMLINK_BLOCKED'
  | 'HARDLINK_BLOCKED'
  | 'SENSITIVE_PATH'
  | 'RESTRICTED_PATH'
  | 'PERMISSION_DENIED'
  | 'MODE_DENIED'
  | 'SCOPE_DENIED'
  | 'AUTH_REQUIRED'
  | 'AUTH_INVALID'
  | 'AUTH_EXPIRED'
  | 'AUTH_REVOKED'
  | 'RATE_LIMITED'
  | 'NOT_FOUND'
  | 'ALREADY_EXISTS'
  | 'NOT_A_FILE'
  | 'NOT_A_DIRECTORY'
  | 'BINARY_FILE'
  | 'FILE_TOO_LARGE'
  | 'SENSITIVE_CONTENT'
  | 'HASH_MISMATCH'
  | 'AMBIGUOUS_MATCH'
  | 'NO_MATCH'
  | 'PATCH_INVALID'
  | 'PATCH_CONFLICT'
  | 'VALIDATION_FAILED'
  | 'GIT_ERROR'
  | 'BACKUP_STORAGE_LIMIT'
  | 'RECOVERY_CONFLICT'
  | 'NOT_FOUND_RECOVERY'
  | 'INTERNAL_ERROR';

export class AppError extends Error {
  readonly code: ErrorCode;
  readonly details?: Record<string, unknown>;
  readonly httpStatus?: number;

  constructor(code: ErrorCode, message: string, options?: { details?: Record<string, unknown>; httpStatus?: number; cause?: unknown }) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    this.details = options?.details;
    this.httpStatus = options?.httpStatus;
    if (options?.cause !== undefined) this.cause = options.cause;
  }
}

export function toPublicError(error: unknown): { code: string; message: string; details?: Record<string, unknown> } {
  if (error instanceof AppError) {
    return {
      code: error.code,
      message: error.message,
      ...(error.details ? { details: error.details } : {})
    };
  }
  return { code: 'INTERNAL_ERROR', message: 'Internal error' };
}

export function isAppError(error: unknown): error is AppError {
  return error instanceof AppError;
}
