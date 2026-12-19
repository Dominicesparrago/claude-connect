export function byteLength(text: string): number {
  return Buffer.byteLength(text, 'utf8');
}

export interface TruncatedText {
  text: string;
  truncated: boolean;
  originalBytes: number;
  returnedBytes: number;
}

/** Truncate a UTF-8 string at a byte boundary without splitting a code point. */
export function truncateUtf8(text: string, maxBytes: number): TruncatedText {
  const originalBytes = byteLength(text);
  if (originalBytes <= maxBytes) {
    return { text, truncated: false, originalBytes, returnedBytes: originalBytes };
  }
  if (maxBytes <= 0) {
    return { text: '', truncated: true, originalBytes, returnedBytes: 0 };
  }
  const buf = Buffer.from(text, 'utf8').subarray(0, maxBytes);
  let decoded = new TextDecoder('utf-8', { fatal: false }).decode(buf);
  // Drop any replacement character produced by cutting a multi-byte sequence.
  decoded = decoded.replace(/\uFFFD+$/u, '');
  return { text: decoded, truncated: true, originalBytes, returnedBytes: Buffer.byteLength(decoded, 'utf8') };
}

export function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(value)));
}
