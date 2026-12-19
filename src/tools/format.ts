import { byteLength, truncateUtf8 } from '../utilities/bytes.ts';

export function jsonBytes(payload: unknown): number {
  return byteLength(JSON.stringify(payload));
}

/** Trim a top-level string `content` field until the JSON payload fits the budget. */
export function fitContentPayload(payload: Record<string, unknown>, maxBytes: number): Record<string, unknown> {
  const out: Record<string, unknown> = { ...payload };
  let size = jsonBytes(out);
  if (size <= maxBytes) return out;
  if (typeof out.content === 'string') {
    const content = out.content;
    const contentBytes = byteLength(content);
    const overflow = size - maxBytes;
    const target = Math.max(0, contentBytes - overflow - 64);
    out.content = truncateUtf8(content, target).text;
    out.truncated = true;
    size = jsonBytes(out);
    while (size > maxBytes && typeof out.content === 'string' && out.content.length > 0) {
      const nextLen = Math.max(0, Math.floor(out.content.length * 0.9) - 1);
      out.content = out.content.slice(0, nextLen);
      size = jsonBytes(out);
    }
  }
  return out;
}

/** Trim an array field (from the end) until the JSON payload fits the budget. */
export function trimArrayPayload(
  payload: Record<string, unknown>,
  key: string,
  maxBytes: number,
  options?: { hasMoreKey?: string; countKey?: string; onTrim?: () => void }
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...payload };
  const arr = out[key];
  if (!Array.isArray(arr)) return fitContentPayload(out, maxBytes);
  let size = jsonBytes(out);
  if (size <= maxBytes) return out;
  const trimmed = [...arr];
  while (trimmed.length > 0 && size > maxBytes) {
    trimmed.pop();
    out[key] = trimmed;
    if (options?.countKey) out[options.countKey] = trimmed.length;
    if (options?.hasMoreKey) out[options.hasMoreKey] = true;
    out.truncated = true;
    options?.onTrim?.();
    size = jsonBytes(out);
  }
  return out;
}

/** Trim nested content fields in a files array until the payload fits. */
export function fitFilesPayload(payload: Record<string, unknown>, maxBytes: number): Record<string, unknown> {
  const out: Record<string, unknown> = { ...payload };
  if (!Array.isArray(out.files)) return fitContentPayload(out, maxBytes);
  let size = jsonBytes(out);
  if (size <= maxBytes) return out;
  const files = (out.files as Array<Record<string, unknown>>).map((f) => ({ ...f }));
  out.files = files;
  for (let i = files.length - 1; i >= 0 && size > maxBytes; i--) {
    const file = files[i]!;
    if (typeof file.content !== 'string') continue;
    const content = file.content;
    const overflow = size - maxBytes;
    const target = Math.max(0, byteLength(content) - overflow - 128);
    file.content = truncateUtf8(content, target).text;
    file.truncated = true;
    size = jsonBytes(out);
  }
  while (files.length > 1 && size > maxBytes) {
    files.pop();
    out.omitted = (Number(out.omitted) || 0) + 1;
    out.truncated = true;
    size = jsonBytes(out);
  }
  return out;
}

export function truncateRawText(text: string, maxBytes: number): string {
  if (byteLength(text) <= maxBytes) return text;
  const marker = '\n...[response truncated]...';
  return truncateUtf8(text, Math.max(0, maxBytes - byteLength(marker))).text + marker;
}
