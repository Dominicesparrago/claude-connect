import { AppError } from './errors.ts';

export interface PatchFile {
  path: string;
  oldPath: string;
  newPath: string;
  isNew: boolean;
  isDelete: boolean;
  hunks: PatchHunk[];
}

interface PatchHunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  lines: Array<{ type: ' ' | '-' | '+'; text: string }>;
  oldNoNewline?: boolean;
  newNoNewline?: boolean;
}

function stripDiffPrefix(p: string): string {
  const trimmed = p.split('\t')[0]!.trim();
  if (trimmed === '/dev/null') return trimmed;
  return trimmed.replace(/^[ab]\//, '');
}

export function parseUnifiedPatch(patch: string): PatchFile[] {
  const text = patch.replace(/\r\n/g, '\n');
  if (text.split('\n', 50001).length > 50000) throw new AppError('PATCH_INVALID', 'Too many patch lines');
  const lines = text.split('\n');
  const files: PatchFile[] = [];
  let current: PatchFile | undefined;
  let currentHunk: PatchHunk | undefined;
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    if (line.startsWith('--- ')) {
      const oldPath = stripDiffPrefix(line.slice(4));
      const next = lines[i + 1];
      if (!next || !next.startsWith('+++ ')) {
        throw new AppError('PATCH_INVALID', 'Unified diff missing +++ header');
      }
      const newPath = stripDiffPrefix(next.slice(4));
      current = {
        path: newPath === '/dev/null' ? oldPath : newPath,
        oldPath,
        newPath,
        isNew: oldPath === '/dev/null',
        isDelete: newPath === '/dev/null',
        hunks: []
      };
      files.push(current);
      currentHunk = undefined;
      i += 2;
      continue;
    }
    if (line.startsWith('@@ ')) {
      if (!current) throw new AppError('PATCH_INVALID', 'Hunk found before file header');
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!m) throw new AppError('PATCH_INVALID', `Invalid hunk header: ${line.slice(0, 80)}`);
      currentHunk = {
        oldStart: Number(m[1]),
        oldCount: m[2] === undefined ? 1 : Number(m[2]),
        newStart: Number(m[3]),
        newCount: m[4] === undefined ? 1 : Number(m[4]),
        lines: []
      };
      current.hunks.push(currentHunk);
      i++;
      continue;
    }
    if (line.startsWith('\\ No newline at end of file')) {
      if (currentHunk) {
        // Applies to the previous line; record conservatively on the hunk.
        currentHunk.newNoNewline = true;
      }
      i++;
      continue;
    }
    if (currentHunk) {
      if (line === '' && i === lines.length - 1) {
        i++;
        continue;
      }
      const prefix = line[0];
      if (prefix === ' ' || prefix === '-' || prefix === '+') {
        currentHunk.lines.push({ type: prefix, text: line.slice(1) });
        i++;
        continue;
      }
      if (line.startsWith('diff --git') || line.startsWith('index ')) {
        currentHunk = undefined;
        i++;
        continue;
      }
      throw new AppError('PATCH_INVALID', `Unexpected patch line: ${line.slice(0, 80)}`);
    }
    i++;
  }
  if (files.length === 0) throw new AppError('PATCH_INVALID', 'No file headers found in patch');
  for (const file of files) {
    if ((!file.isNew && file.oldPath !== file.newPath) || file.hunks.length > 500) {
      throw new AppError('PATCH_INVALID', 'Unsupported rename or excessive hunks');
    }
    for (const h of file.hunks) {
      if (h.lines.filter(l => l.type !== '+').length !== h.oldCount ||
          h.lines.filter(l => l.type !== '-').length !== h.newCount) {
        throw new AppError('PATCH_INVALID', 'Inconsistent patch hunk sizes');
      }
    }
    if (file.isDelete) throw new AppError('PATCH_INVALID', `File deletion is not supported: ${file.path}`);
    if (file.hunks.length === 0) throw new AppError('PATCH_INVALID', `No hunks for file: ${file.path}`);
  }
  return files;
}

function splitLinesKeep(text: string): { lines: string[]; endsWithNewline: boolean } {
  if (text === '') return { lines: [], endsWithNewline: false };
  const endsWithNewline = text.endsWith('\n');
  const body = endsWithNewline ? text.slice(0, -1) : text;
  return { lines: body.split('\n'), endsWithNewline };
}

export function applyFilePatch(original: string, file: PatchFile): string {
  const normalizedOriginal = original.replace(/\r\n/g, '\n');
  const { lines, endsWithNewline } = splitLinesKeep(normalizedOriginal);
  let result = [...lines];
  let offset = 0;

  for (let h = 0; h < file.hunks.length; h++) {
    const hunk = file.hunks[h]!;
    const oldLines = hunk.lines.filter((l) => l.type !== '+').map((l) => l.text);
    const newLines = hunk.lines.filter((l) => l.type !== '-').map((l) => l.text);
    let startIndex: number;
    if (file.isNew) {
      startIndex = 0;
    } else if (hunk.oldCount === 0) {
      startIndex = hunk.oldStart + offset;
    } else {
      startIndex = hunk.oldStart - 1 + offset;
    }
    if (startIndex < 0 || startIndex > result.length) {
      throw new AppError('PATCH_CONFLICT', `Hunk ${h + 1} for ${file.path} is outside the file`, {
        details: { file: file.path, hunk: h + 1 }
      });
    }
    for (let k = 0; k < oldLines.length; k++) {
      if (result[startIndex + k] !== oldLines[k]) {
        throw new AppError('PATCH_CONFLICT', `Patch context mismatch in ${file.path} at hunk ${h + 1}`, {
          details: { file: file.path, hunk: h + 1, line: startIndex + k + 1 }
        });
      }
    }
    result.splice(startIndex, oldLines.length, ...newLines);
    offset += newLines.length - oldLines.length;
  }

  let output = result.join('\n');
  if (file.isNew) {
    // Standard patches imply a trailing newline unless the hunk says otherwise.
    if (!endsWithNewline && result.length > 0) output += '\n';
  } else if (endsWithNewline) {
    output += '\n';
  }
  return output;
}
