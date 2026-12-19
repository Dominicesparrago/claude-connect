import { redactSensitiveText } from '../security/sensitive.ts';

type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVELS: Record<LogLevel, number> = { debug: 10, info: 20, warn: 30, error: 40 };

const SENSITIVE_KEY_RE = /token|secret|password|passwd|authorization|cookie|credential|apikey|api_key|content/i;

export interface Logger {
  debug(message: string, fields?: Record<string, unknown>): void;
  info(message: string, fields?: Record<string, unknown>): void;
  warn(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
}

function sanitizeFields(fields: Record<string, unknown> | undefined): Record<string, unknown> | undefined {
  if (!fields) return undefined;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields)) {
    if (SENSITIVE_KEY_RE.test(key)) continue;
    if (typeof value === 'string') {
      out[key] = redactSensitiveText(value).text;
    } else if (typeof value === 'number' || typeof value === 'boolean' || value === null || value === undefined) {
      out[key] = value;
    } else if (value instanceof Error) {
      out[key] = redactSensitiveText(value.message).text;
    } else {
      out[key] = '[omitted]';
    }
  }
  return out;
}

export function createLogger(level: LogLevel = (process.env.WORKSPACE_MCP_LOG_LEVEL as LogLevel) || 'info'): Logger {
  const threshold = LEVELS[level] ?? LEVELS.info;
  const emit = (lvl: LogLevel, message: string, fields?: Record<string, unknown>) => {
    if (LEVELS[lvl] < threshold) return;
    const record: Record<string, unknown> = {
      ts: new Date().toISOString(),
      level: lvl,
      msg: redactSensitiveText(message).text
    };
    const safeFields = sanitizeFields(fields);
    if (safeFields) Object.assign(record, safeFields);
    process.stderr.write(`${JSON.stringify(record)}\n`);
  };
  return {
    debug: (m, f) => emit('debug', m, f),
    info: (m, f) => emit('info', m, f),
    warn: (m, f) => emit('warn', m, f),
    error: (m, f) => emit('error', m, f)
  };
}

export const nullLogger: Logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {}
};
