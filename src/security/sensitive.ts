export type PathClassification =
  | { kind: 'allowed' }
  | { kind: 'restricted'; reason: string }
  | { kind: 'sensitive'; reason: string };

const SENSITIVE_DIRS = new Set([
  'node_modules', 'dist', 'build', 'coverage', '.cache', '.next', 'vendor',
  'workspace-mcp', 'claude-connect', '.codex', '.claude', 'backups', 'backup', 'private', 'uploads',
  'payment-evidence', 'payment-proofs', 'customer-data', 'db-dumps', 'secrets',
  '.git', '.ssh', '.aws', '.wrangler', '.gnupg', '.cloudflared', '.kube', '.azure', '.config', '.mcp'
]);

const SENSITIVE_NAMES = [
  /^(?:credentials|secrets?|\.env|\.dev\.vars)(?:\..*)?$/i,
  /^(?:dump|backup|production|customers?|payments?)[._-].*\.(?:sql|json|csv|txt|xml|ndjson)$/i,
  /\.(?:bak|backup|crt|cer|der|kdbx|ovpn|zip|tar|gz|tgz|7z|rar|log)$/i,
  /^\.env$/i,
  /^\.env\..+$/i,
  /^\.dev\.vars$/i,
  /^\.dev\.vars\..+$/i,
  /^\.npmrc$/i,
  /^\.netrc$/i,
  /^\.git-credentials$/i,
  /^\.pypirc$/i,
  /^credentials\..+$/i,
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
  /^.+\.(?:pem|key|p12|pfx|jks|keystore)$/i,
  /^.+\.(?:sqlite|sqlite3|db|dump)$/i,
  /^.+\.(?:sql|bak|backup)\.(?:gz|zip|tar|tgz)$/i,
  /^\.mcp\.json$/i,
  /^mcp\.json$/i,
  /^tokens?\.json$/i,
  /^secrets?\.(?:json|ya?ml|toml|env)$/i
];

const RESTRICTED_DIRS = new Set([
  '.github', '.gitlab', '.circleci', '.devcontainer', '.husky', 'scripts', 'migrations', '.vscode'
]);

const RESTRICTED_NAMES = [
  /^(?:\.gitmodules|\.gitlab-ci\.yml|\.yarnrc.*|\.pnpmfile.*|pnpm-workspace\.yaml|deno\.jsonc?|pyproject\.toml|requirements.*\.txt|setup\.py|Pipfile.*|Cargo\.(?:toml|lock)|go\.(?:mod|sum)|composer\.(?:json|lock)|Gemfile.*|AGENTS\.md|CLAUDE\.md)$/i,
  /^(?:start|startup|bootstrap|install|postinstall|preinstall|deploy|server|worker|pilot|entrypoint)\.[cm]?[jt]s$/i,
  /\.(?:ps1|bat|cmd|exe|dll|so|wasm)$/i,
  /^package\.json$/i,
  /^package-lock\.json$/i,
  /^npm-shrinkwrap\.json$/i,
  /^(?:pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/i,
  /^tsconfig(?:\..+)?\.json$/i,
  /^jsconfig(?:\..+)?\.json$/i,
  /^vite\.config\..+$/i,
  /^vitest\.config\..+$/i,
  /^jest\.config\..+$/i,
  /^eslint\.config\..+$/i,
  /^prettier\.config\..+$/i,
  /^.+\.config\.(?:js|cjs|mjs|ts|cts|mts|json)$/i,
  /^wrangler(?:\..+)?\.(?:jsonc?|toml)$/i,
  /^Dockerfile(?:\..+)?$/i,
  /^docker-compose(?:\..+)?\.ya?ml$/i,
  /^compose\.ya?ml$/i,
  /^Makefile$/i,
  /^Procfile$/i,
  /^justfile$/i,
  /^.+\.(?:sh|bash|zsh)$/i,
  /^public\/_headers$/i,
  /^_headers$/i,
  /^_redirects$/i,
  /^(?:vercel|netlify|fly|render)\.(?:json|toml|ya?ml)$/i,
  /^\.gitignore$/i,
  /^\.gitattributes$/i,
  /^\.editorconfig$/i,
  /^\.prettierrc(?:\..+)?$/i,
  /^\.eslintrc(?:\..+)?$/i,
  /^\.nvmrc$/i,
  /^\.node-version$/i,
  /^\.tool-versions$/i,
  /^\.dockerignore$/i
];

/** Classify a normalized relative POSIX path. Never relies solely on names for content safety. */
export function classifyPath(relPath: string): PathClassification {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
  if (normalized === '' || normalized === '.') return { kind: 'allowed' };
  const segments = normalized.split('/');
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i]!;
    if (SENSITIVE_DIRS.has(segment.toLowerCase())) {
      return { kind: 'sensitive', reason: `protected directory: ${segment}` };
    }
    if (SENSITIVE_NAMES.some(re => re.test(segment))) {
      return { kind: 'sensitive', reason: 'protected sensitive file pattern' };
    }
  }
  const base = segments[segments.length - 1]!;
  if (segments.some(segment => RESTRICTED_DIRS.has(segment.toLowerCase()))) {
    return { kind: 'restricted', reason: 'restricted configuration directory' };
  }
  for (const re of RESTRICTED_NAMES) {
    if (re.test(base) || re.test(normalized)) {
      return { kind: 'restricted', reason: 'restricted executable/deployment configuration' };
    }
  }
  return { kind: 'allowed' };
}

interface SecretPattern {
  kind: string;
  re: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { kind: 'connector_token', re: /wsmcp_[A-Za-z0-9_-]{43}/g },
  { kind: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { kind: 'github_token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { kind: 'anthropic_key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'openai_key', re: /\bsk-[A-Za-z0-9_-]{24,}\b/g },
  { kind: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'slack_token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'gitlab_token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { kind: 'bearer_token', re: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/-]{24,}=*/g }
];

const ASSIGNMENT_SECRET_RE = /((?:^|[^a-z0-9_.-])[a-z0-9_.-]{0,80}(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|credential)[a-z0-9_.-]{0,80}["']?[ \t]*[:=][ \t]*)(?:"[^"\n]*"|'[^'\n]*'|`[^`\n]*`|[^\s"',;]{12,})/gi;

export interface RedactionResult {
  text: string;
  redactions: number;
  kinds: string[];
}

export function redactSensitiveText(input: string): RedactionResult {
  let text = input;
  let redactions = 0;
  const kinds = new Set<string>();
  for (const pattern of SECRET_PATTERNS) {
    pattern.re.lastIndex = 0;
    text = text.replace(pattern.re, () => {
      redactions++;
      kinds.add(pattern.kind);
      return `[REDACTED:${pattern.kind}]`;
    });
  }
  text = text.replace(ASSIGNMENT_SECRET_RE, (_, prefix: string) => {
    if (_.includes('[REDACTED:') && _.endsWith(']')) return _;
    redactions++;
    kinds.add('secret_assignment');
    return prefix + '[REDACTED:secret_assignment]';
  });
  return { text, redactions, kinds: [...kinds] };
}

export function containsHighConfidenceSecret(input: string): { found: boolean; kinds: string[] } {
  const kinds = new Set<string>();
  for (const pattern of SECRET_PATTERNS) {
    pattern.re.lastIndex = 0;
    if (pattern.re.test(input)) kinds.add(pattern.kind);
    pattern.re.lastIndex = 0;
  }
  return { found: kinds.size > 0, kinds: [...kinds] };
}
