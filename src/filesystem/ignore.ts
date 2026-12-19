import fs from 'node:fs';
import path from 'node:path';
import { globToRegExp } from '../utilities/glob.ts';

interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

export interface IgnoreMatcher {
  isIgnored(relPath: string, isDirectory: boolean): boolean;
}

export function loadIgnoreMatcher(workspaceRoot: string): IgnoreMatcher {
  const rules: IgnoreRule[] = [];
  const gitignorePath = path.join(workspaceRoot, '.gitignore');
  try {
    const st = fs.lstatSync(gitignorePath);
    if (!st.isFile() || st.nlink !== 1 || st.isSymbolicLink() || st.size > 128 * 1024) return { isIgnored: () => false };
    const fd = fs.openSync(gitignorePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    let content: string;
    try {
      const opened = fs.fstatSync(fd);
      if (opened.ino !== st.ino || opened.dev !== st.dev || opened.nlink !== 1) throw new Error('Ignore file changed');
      content = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    for (const rawLine of content.split(/\r?\n/)) {
      let line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      let negated = false;
      if (line.startsWith('!')) {
        negated = true;
        line = line.slice(1);
      }
      if (!line) continue;
      const dirOnly = line.endsWith('/');
      if (dirOnly) line = line.slice(0, -1);
      if (line.startsWith('/')) line = line.slice(1);
      if (!line) continue;
      let glob = line;
      if (!glob.includes('/')) glob = `**/${glob}`;
      try {
        rules.push({ negated, dirOnly, regex: globToRegExp(glob, true) });
      } catch {
        // Ignore malformed ignore patterns.
      }
    }
  } catch {
    return { isIgnored: () => false };
  }
  return {
    isIgnored(relPath: string, isDirectory: boolean): boolean {
      let ignored = false;
      for (const rule of rules) {
        if (rule.dirOnly && !isDirectory) continue;
        if (rule.regex.test(relPath)) ignored = !rule.negated;
      }
      return ignored;
    }
  };
}
