export function hasGlobMeta(pattern: string): boolean {
  return /[*?{}[\]]/.test(pattern);
}

function escapeRegexChar(ch: string): string {
  return /[\\^$.*+?()[\]{}|]/.test(ch) ? `\\${ch}` : ch;
}

/** Convert a glob supporting *, **, ?, {a,b} and character classes to a RegExp. */
export function globToRegExp(glob: string, caseSensitive = true): RegExp {
  const pattern = glob.replace(/\\/g, '/').replace(/^\.\//, '');
  if (pattern.length > 256 || (pattern.match(/\*\*?/g)?.length ?? 0) > 2 ||
      (pattern.match(/\{/g)?.length ?? 0) > 1) {
    throw new Error('Glob exceeds complexity limit');
  }
  let out = '^';
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i += 2;
        if (pattern[i] === '/') {
          out += '(?:.*/)?';
          i += 1;
        } else {
          out += '.*';
        }
      } else {
        out += '[^/]*';
        i += 1;
      }
    } else if (ch === '?') {
      out += '[^/]';
      i += 1;
    } else if (ch === '{') {
      const close = pattern.indexOf('}', i + 1);
      if (close === -1) {
        out += '\\{';
        i += 1;
      } else {
        const alts = pattern.slice(i + 1, close).split(',').map((part) =>
          Array.from(part).map(escapeRegexChar).join('')
        );
        out += `(?:${alts.join('|')})`;
        i = close + 1;
      }
    } else if (ch === '[') {
      const close = pattern.indexOf(']', i + 1);
      if (close === -1) {
        out += '\\[';
        i += 1;
      } else {
        let body = pattern.slice(i + 1, close);
        if (body.startsWith('!')) body = `^${body.slice(1)}`;
        out += `[${body.replace(/\\/g, '\\\\')}]`;
        i = close + 1;
      }
    } else {
      out += escapeRegexChar(ch);
      i += 1;
    }
  }
  out += '$';
  return new RegExp(out, caseSensitive ? '' : 'i');
}

export function matchGlob(pattern: string, value: string, caseSensitive = true): boolean {
  try {
    return globToRegExp(pattern, caseSensitive).test(value);
  } catch {
    return false;
  }
}
