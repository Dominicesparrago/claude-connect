export interface DiffResult {
  diff: string;
  additions: number;
  deletions: number;
  hunks: number;
  truncated: boolean;
}

interface LineOp {
  type: ' ' | '-' | '+';
  line: string;
  oldIndex: number;
  newIndex: number;
}

function splitLines(text: string): { lines: string[]; endsWithNewline: boolean } {
  if (text === '') return { lines: [], endsWithNewline: false };
  const endsWithNewline = text.endsWith('\n');
  const body = endsWithNewline ? text.slice(0, -1) : text;
  return { lines: body.split('\n'), endsWithNewline };
}

function diffLineOps(a: string[], b: string[]): LineOp[] {
  const n = a.length;
  const m = b.length;
  // Trim common prefix/suffix first to keep the DP small.
  let prefix = 0;
  while (prefix < n && prefix < m && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] === b[m - 1 - suffix]) suffix++;

  const ops: LineOp[] = [];
  for (let i = 0; i < prefix; i++) ops.push({ type: ' ', line: a[i]!, oldIndex: i, newIndex: i });

  const aMid = a.slice(prefix, n - suffix);
  const bMid = b.slice(prefix, m - suffix);
  const midOps: LineOp[] = [];

  if (aMid.length * bMid.length <= 2_000_000) {
    const cols = bMid.length + 1;
    const dp = new Uint32Array((aMid.length + 1) * cols);
    for (let i = aMid.length - 1; i >= 0; i--) {
      for (let j = bMid.length - 1; j >= 0; j--) {
        dp[i * cols + j] = aMid[i] === bMid[j]
          ? dp[(i + 1) * cols + j + 1]! + 1
          : Math.max(dp[(i + 1) * cols + j]!, dp[i * cols + j + 1]!);
      }
    }
    let i = 0;
    let j = 0;
    while (i < aMid.length && j < bMid.length) {
      if (aMid[i] === bMid[j]) {
        midOps.push({ type: ' ', line: aMid[i]!, oldIndex: prefix + i, newIndex: prefix + j });
        i++;
        j++;
      } else if (dp[(i + 1) * cols + j]! >= dp[i * cols + j + 1]!) {
        midOps.push({ type: '-', line: aMid[i]!, oldIndex: prefix + i, newIndex: prefix + j });
        i++;
      } else {
        midOps.push({ type: '+', line: bMid[j]!, oldIndex: prefix + i, newIndex: prefix + j });
        j++;
      }
    }
    while (i < aMid.length) {
      midOps.push({ type: '-', line: aMid[i]!, oldIndex: prefix + i, newIndex: prefix + j });
      i++;
    }
    while (j < bMid.length) {
      midOps.push({ type: '+', line: bMid[j]!, oldIndex: prefix + i, newIndex: prefix + j });
      j++;
    }
  } else {
    // Large change fallback: mark the whole differing middle as replaced.
    for (let i = 0; i < aMid.length; i++) {
      midOps.push({ type: '-', line: aMid[i]!, oldIndex: prefix + i, newIndex: prefix });
    }
    for (let j = 0; j < bMid.length; j++) {
      midOps.push({ type: '+', line: bMid[j]!, oldIndex: prefix + aMid.length, newIndex: prefix + j });
    }
  }
  ops.push(...midOps);
  for (let k = 0; k < suffix; k++) {
    const oldIdx = n - suffix + k;
    const newIdx = m - suffix + k;
    ops.push({ type: ' ', line: a[oldIdx]!, oldIndex: oldIdx, newIndex: newIdx });
  }
  return ops;
}

function formatHunk(ops: LineOp[], start: number, end: number, context: number): string {
  let oldStart = 0;
  let newStart = 0;
  let oldCount = 0;
  let newCount = 0;
  let found = false;
  for (let i = start; i < end; i++) {
    const op = ops[i]!;
    if (op.type !== '+') {
      if (!found) oldStart = op.oldIndex;
      found = true;
      oldCount++;
    }
  }
  found = false;
  for (let i = start; i < end; i++) {
    const op = ops[i]!;
    if (op.type !== '-') {
      if (!found) newStart = op.newIndex;
      found = true;
      newCount++;
    }
  }
  if (oldCount === 0) {
    // Pure insertion: point at the line before which insertion happens.
    const prevOld = ops.slice(0, start).filter((o) => o.type !== '+').length;
    oldStart = prevOld;
  }
  if (newCount === 0) {
    const prevNew = ops.slice(0, start).filter((o) => o.type !== '-').length;
    newStart = prevNew;
  }
  const oldRange = oldCount === 1 ? `${oldStart + 1}` : `${oldCount === 0 ? oldStart : oldStart + 1},${oldCount}`;
  const newRange = newCount === 1 ? `${newStart + 1}` : `${newCount === 0 ? newStart : newStart + 1},${newCount}`;
  const lines = [`@@ -${oldRange} +${newRange} @@`];
  for (let i = start; i < end; i++) {
    const op = ops[i]!;
    lines.push(`${op.type}${op.line}`);
  }
  void context;
  return lines.join('\n');
}

export function createUnifiedDiff(
  path: string,
  oldContent: string,
  newContent: string,
  options?: { contextLines?: number; maxBytes?: number; isNewFile?: boolean }
): DiffResult {
  const context = Math.max(0, Math.min(10, options?.contextLines ?? 3));
  const maxBytes = options?.maxBytes ?? 128 * 1024;
  const oldNorm = oldContent.replace(/\r\n/g, '\n');
  const newNorm = newContent.replace(/\r\n/g, '\n');
  const a = splitLines(oldNorm).lines;
  const b = splitLines(newNorm).lines;
  const ops = diffLineOps(a, b);

  let additions = 0;
  let deletions = 0;
  for (const op of ops) {
    if (op.type === '+') additions++;
    if (op.type === '-') deletions++;
  }

  const changeIndices = ops.map((op, idx) => (op.type === ' ' ? -1 : idx)).filter((idx) => idx >= 0);
  const headers = [
    `--- ${options?.isNewFile ? '/dev/null' : `a/${path}`}`,
    `+++ b/${path}`
  ];
  if (changeIndices.length === 0) {
    return { diff: '', additions: 0, deletions: 0, hunks: 0, truncated: false };
  }

  const ranges: Array<[number, number]> = [];
  let rangeStart = Math.max(0, changeIndices[0]! - context);
  let rangeEnd = Math.min(ops.length, changeIndices[0]! + context + 1);
  for (let i = 1; i < changeIndices.length; i++) {
    const idx = changeIndices[i]!;
    const start = Math.max(0, idx - context);
    const end = Math.min(ops.length, idx + context + 1);
    if (start <= rangeEnd) {
      rangeEnd = Math.max(rangeEnd, end);
    } else {
      ranges.push([rangeStart, rangeEnd]);
      rangeStart = start;
      rangeEnd = end;
    }
  }
  ranges.push([rangeStart, rangeEnd]);

  const out: string[] = [...headers];
  let hunks = 0;
  for (const [start, end] of ranges) {
    out.push(formatHunk(ops, start, end, context));
    hunks++;
  }
  let diff = out.join('\n');
  if (!diff.endsWith('\n')) diff += '\n';
  let truncated = false;
  if (Buffer.byteLength(diff, 'utf8') > maxBytes) {
    truncated = true;
    diff = `${new TextDecoder().decode(Buffer.from(diff, 'utf8').subarray(0, maxBytes))}\n... [diff truncated] ...\n`;
  }
  return { diff, additions, deletions, hunks, truncated };
}
