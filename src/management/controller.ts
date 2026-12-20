import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { classifyPath } from '../security/sensitive.ts';
import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { loadConfig, isPathInside } from '../config.ts';
import { TokenStore, type TokenSummary } from '../authentication/tokens.ts';
import { AsyncMutex } from '../filesystem/lock.ts';
import { PathLockManager } from '../filesystem/pathlock.ts';
import { loadIgnoreMatcher } from '../filesystem/ignore.ts';
import { WorkspaceGuard } from '../security/paths.ts';
import { GitService } from '../git/git.ts';
import { BackupManager } from '../recovery/backups.ts';
import { startHttpServer, type RunningServer } from '../transport/http.ts';
import { nullLogger } from '../logging/logger.ts';
import { VERSION } from '../version.ts';
import { AppError } from '../utilities/errors.ts';

import { Remote } from './remote.ts';
import { ControlError, providers, hostname } from './providers.ts';
import type { ToolEnv } from '../tools/env.ts';
export { ControlError };

const name = z.string().trim().min(1).max(100);
const label = z
  .string()
  .trim()
  .min(1)
  .max(4096)
  .regex(/^[^\x00-\x1f]+$/);
const profile = z.object({
  id: z.uuid(),
  name,
  root: label,
  dirs: z
    .array(label.refine((x) => !x.includes(',')))
    .min(1)
    .max(100),
  mode: z.enum(['read-only', 'review', 'edit']),
  port: z.int().min(1024).max(65535),
});
const funnelHost = hostname.refine((h) => h.endsWith('.ts.net'));
const stored = profile.extend({
  tokenFile: label,
  backupDir: label,
  funnel: z.object({ host: funnelHost, keyId: z.string().min(1).max(128) }).optional(),
});
const settings = z.object({ selected: z.uuid().nullable(), profiles: z.array(stored).max(100) });
type Settings = z.infer<typeof settings>;
type Profile = z.infer<typeof stored>;
const id = z.string().min(1).max(128);
const expiresAt = z.iso
  .datetime()
  .nullable()
  .refine((x) => x === null || Date.parse(x) > Date.now());
const scopes = z
  .array(z.enum(['read', 'review', 'edit']))
  .min(1)
  .max(3)
  .refine((x) => x.includes('read'));
const credentials = z.object({ scopes, expiresAt });

function eligibleKey(tokens: TokenSummary[], keyId?: string) {
  return tokens.some((t) => t.id === keyId && t.active && t.expiresAt && t.scopes.includes('read'));
}

function probe(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.listen(port, '127.0.0.1', () => server.close(() => resolve(true)));
  });
}

function message(error: unknown) {
  if (error instanceof ControlError || error instanceof AppError) return error.message;
  if (error instanceof z.ZodError) return 'Check the profile, scope and expiration fields.';
  if ((error as NodeJS.ErrnoException)?.code === 'EADDRINUSE')
    return 'The MCP port is in use. Stop the other server first.';
  return 'Operation failed. Check workspace access and private storage permissions.';
}

// Keep the network wait outside the mutation lock so stop and other tabs can proceed.
class Verification {
  readonly done: Promise<void>;
  constructor(done: Promise<void>) {
    this.done = done;
  }
}

export class Controller {
  private readonly mutex = new AsyncMutex();
  private readonly dir: string;
  private readonly env: NodeJS.ProcessEnv;
  private config: Settings = { profiles: [], selected: null };
  private readonly remote: Remote;
  private runtime?: ToolEnv;
  private running?: RunningServer;
  private startedAt: number | null = null;
  private lastUse?: number;
  private closed = false;
  private revision = randomUUID();

  constructor(stateDir: string, env: NodeJS.ProcessEnv, provider = providers) {
    this.remote = new Remote(provider);
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    this.dir = fs.realpathSync(stateDir);
    const stat = fs.lstatSync(stateDir);
    if (!stat.isDirectory() || stat.uid !== process.getuid?.() || stat.mode & 0o077) {
      throw new ControlError('Dashboard storage must be a private directory (0700).');
    }
    this.env = {
      ...env,
      WORKSPACE_MCP_HOST: '127.0.0.1',
      WORKSPACE_MCP_TOKEN: undefined,
      WORKSPACE_MCP_TOKEN_EXPIRES_AT: undefined,
      WORKSPACE_MCP_TOKEN_SCOPES: undefined,
    };
    if (fs.existsSync(this.file)) {
      this.config = settings.parse(JSON.parse(fs.readFileSync(this.file, 'utf8')));
    } else if (env.WORKSPACE_MCP_WORKSPACE_ROOT) {
      const c = loadConfig(this.env);
      const p = stored.parse({
        id: randomUUID(),
        name: path.basename(c.workspaceRoot),
        root: c.workspaceRoot,
        dirs: c.allowedDirectories,
        mode: c.mode,
        port: c.port,
        tokenFile: c.tokenFile,
        backupDir: c.backupDir,
      });
      this.resolve(p);
      this.persist({ profiles: [p], selected: p.id });
    }
  }

  private get file() {
    return path.join(this.dir, 'profiles.json');
  }

  private persist(next: Settings) {
    settings.parse(next);
    const temp = this.file + '.' + randomUUID();
    fs.writeFileSync(temp, JSON.stringify(next), { flag: 'wx', mode: 0o600, flush: true });
    fs.renameSync(temp, this.file);
    this.config = next;
    this.revision = randomUUID();
    this.lastUse = undefined;
  }

  private resolve(p: Profile) {
    if (p.port === 8766) throw new ControlError('Port 8766 is reserved for the dashboard.');
    const base = ['/workspaces', '/tmp', os.homedir()].find((x) => x !== p.root && isPathInside(x, p.root));
    if (
      !base ||
      !path.isAbsolute(p.root) ||
      isPathInside(p.root, os.homedir()) ||
      p.root.split('/').some((x) => x.startsWith('.')) ||
      classifyPath(path.relative(base, p.root)).kind === 'sensitive'
    ) {
      throw new ControlError('Use a non-hidden project directory below /workspaces, /tmp or your home.');
    }
    const cfg = loadConfig({
      ...this.env,
      WORKSPACE_MCP_WORKSPACE_ROOT: p.root,
      WORKSPACE_MCP_ALLOWED_DIRECTORIES: p.dirs.join(','),
      WORKSPACE_MCP_MODE: p.mode,
      WORKSPACE_MCP_TOKEN_FILE: p.tokenFile,
      WORKSPACE_MCP_BACKUP_DIR: p.backupDir,
      WORKSPACE_MCP_PORT: String(p.port),
    });
    const privatePaths = [
      this.dir,
      ...this.config.profiles.flatMap((x) => [path.dirname(x.tokenFile), x.backupDir]),
    ];
    if (
      cfg.workspaceRoot !== p.root ||
      privatePaths.some((dir) => isPathInside(dir, p.root) || isPathInside(p.root, dir))
    ) {
      throw new ControlError('Choose a canonical project path outside private storage.');
    }
    const guard = new WorkspaceGuard(cfg);
    return { cfg, guard, tokens: new TokenStore(cfg), backups: new BackupManager(cfg, guard) };
  }

  private async state(p?: Profile) {
    const host =
      this.env.CODESPACE_NAME && this.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN
        ? 'https://' +
          this.env.CODESPACE_NAME +
          '-' +
          p?.port +
          '.' +
          this.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN
        : 'http://127.0.0.1:' + p?.port;
    const base = {
      revision: this.revision,
      profiles: this.config.profiles.map((x) => profile.parse(x)),
      selected: this.config.selected,
      running: !!this.running,
      funnel: p?.funnel,
      remote: await this.remote.refreshRoute(),
      startedAt: this.startedAt,
      lastUse: this.lastUse,
      endpoint: p ? host + '/mcp' : '',
      tokens: [],
      operations: [],
      storageBytes: 0,
    };
    if (!p) return base;
    try {
      const { tokens, backups } = this.resolve(p);
      const summaries = tokens.listForWorkspace();
      if (base.remote.prepared && !eligibleKey(summaries, base.remote.keyId)) {
        await this.remote.close('Key unavailable. Select an active expiring read key for this workspace.');
        base.remote = this.remote.state;
      }
      return {
        ...base,
        tokens: summaries,
        operations: (await backups.list()).slice(0, 200),
        storageBytes: await backups.totalBytes(),
      };
    } catch (error) {
      return { ...base, error: message(error) };
    }
  }

  private async stop(error?: string) {
    await this.remote.close(error);
    this.runtime = undefined;
    await this.running?.close();
    this.running = undefined;
    this.startedAt = null;
  }

  async close() {
    this.closed = true;
    await this.mutex.run(() => this.stop());
  }

  async dispatch(action: string, data: unknown): Promise<unknown> {
    const result = await this.mutex.run(async () => {
      if (this.closed) throw new ControlError('Dashboard is closing.');
      try {
        return await this.act(action, data);
      } catch (error) {
        throw new ControlError(message(error));
      }
    });
    if (result instanceof Verification) {
      await result.done;
      return {};
    }
    return result;
  }

  private async act(action: string, data: unknown) {
    const current = this.config.profiles.find((x) => x.id === this.config.selected);
    if (action === 'state') return this.state(current);
    const { profileId, revision } = z
      .object({
        profileId: z.uuid().nullable().optional(),
        revision: z.uuid().optional(),
      })
      .parse(data);
    if (revision && revision !== this.revision)
      throw new ControlError('Settings or keys changed in another tab. Refresh before continuing.');
    if (profileId !== undefined && profileId !== this.config.selected)
      throw new ControlError('Active profile changed. Refresh first.');
    if (action === 'remoteStop') {
      await this.remote.close();
      this.revision = randomUUID();
      return {};
    }
    if (action === 'detect') return this.remote.provider.diagnose();
    if (action === 'stop') {
      await this.stop();
      return {};
    }
    if (this.running && ['save', 'select', 'restore'].includes(action))
      throw new ControlError('Stop the MCP server first.');
    if (action === 'select') {
      const target = this.config.profiles.find((x) => x.id === z.object({ id }).parse(data).id);
      if (!target) throw new ControlError('Profile not found.');
      this.persist({ ...this.config, selected: target.id });
      return {};
    }
    if (action === 'save') {
      const input = profile.partial({ id: true }).parse(data);
      if (input.id && (input.id !== current?.id || input.root !== current.root)) {
        throw new ControlError('Add a new profile to change the workspace root.');
      }
      const uuid = input.id ?? randomUUID();
      const dir = path.join(this.dir, uuid);
      const p = {
        ...input,
        funnel: input.id ? current?.funnel : undefined,
        id: uuid,
        tokenFile: input.id ? current!.tokenFile : path.join(dir, 'tokens.json'),
        backupDir: input.id ? current!.backupDir : path.join(dir, 'backups'),
      };
      this.resolve(p);
      const profiles = this.config.profiles.filter((x) => x.id !== p.id);
      if (profiles.some((x) => x.root === p.root))
        throw new ControlError('A profile already exists for this workspace.');
      this.persist({ profiles: [...profiles, p], selected: p.id });
      return {};
    }
    if (!current) throw new ControlError('Add a workspace first.');
    const { cfg, guard, tokens, backups } = this.resolve(current);
    const startVerification = () => {
      const keyId = this.remote.state.keyId;
      this.remote.startVerification(() => eligibleKey(tokens.listForWorkspace(), keyId));
    };
    if (action === 'connect') {
      if (!revision || !profileId || this.env.CODESPACE_NAME)
        throw new ControlError('Refresh Remote Access on your desktop outside Codespaces.');
      if (this.remote.state.prepared) throw new ControlError('Stop or discard the existing setup first.');
      const { host, keyId: selected } = z
        .object({
          host: funnelHost,
          confirm: z.literal(true),
          keyId: id.optional(),
          key: z.never().optional(),
        })
        .parse(data);
      const keyId = selected ?? current.funnel?.keyId;
      if (
        !keyId ||
        (!selected && host !== current.funnel?.host) ||
        !eligibleKey(tokens.listForWorkspace(), keyId)
      )
        throw new ControlError('Select an active expiring read key for this workspace first.');
      const local = !this.running;
      try {
        if (local) await this.act('start', { revision, profileId });
        await this.remote.prepare(this.runtime!, { provider: 'tailscale', host }, keyId);
        await this.remote.activate(this.dir);
        if (!eligibleKey(tokens.listForWorkspace(), keyId))
          throw new ControlError('Key unavailable. Select an active expiring read key for this workspace.');
        if (selected) {
          const updated = { ...current, funnel: { host, keyId } };
          this.persist({
            ...this.config,
            profiles: this.config.profiles.map((p) => (p === current ? updated : p)),
          });
        } else this.revision = randomUUID();
        startVerification();
      } catch (error) {
        const reason = message(error);
        if (local) await this.stop(reason);
        else await this.remote.close(reason);
        throw error;
      }
      return {};
    }
    if (['prepare', 'publish', 'checkPublic'].includes(action)) {
      if (!this.runtime || !revision || !profileId)
        throw new ControlError('Activate local MCP and refresh the workspace first.');
      if (this.env.CODESPACE_NAME)
        throw new ControlError('Use Remote Access on your desktop outside Codespaces.');
      if (action === 'prepare') {
        const { key, target } = z.object({ key: z.string().max(512), target: z.unknown() }).parse(data);
        const verified = tokens.verify(key);
        if (!verified.ok || !verified.token.expiresAt || !verified.token.scopes.includes('read'))
          throw new ControlError('Enter an active expiring read key for this workspace.');
        const route = await this.remote.provider.validateRoute(target);
        await this.remote.prepare(this.runtime, route, verified.token.id, key);
        this.revision = randomUUID();
      } else {
        if (!eligibleKey(tokens.listForWorkspace(), this.remote.state.keyId)) {
          await this.remote.close();
          throw new ControlError('Key unavailable. Prepare again with a valid expiring key.');
        }
        if (action === 'publish') {
          if (!z.object({ confirm: z.literal(true) }).safeParse(data).success)
            throw new ControlError('Explicit confirmation required.');
          await this.remote.activate(this.dir);
          this.revision = randomUUID();
          startVerification();
        } else return new Verification(this.remote.check());
      }
      return {};
    }
    if (action === 'doctor') {
      const available = !!this.running || (await probe(cfg.port));
      const free = fs.statfsSync(this.dir);
      const active = tokens.activeCount();
      return {
        checks: [
          { name: 'Workspace', ok: true, detail: guard.allowedDirectories.join(', ') },
          {
            name: 'MCP port',
            ok: available,
            detail: this.running ? 'Listening' : available ? 'Available' : 'Already in use',
          },
          { name: 'Credentials', ok: active > 0, detail: active + ' active' },
          {
            name: 'Storage',
            ok: free.bavail * free.bsize > cfg.backupMaxBytes,
            detail: Math.floor((free.bavail * free.bsize) / 1048576) + ' MiB free',
          },
        ],
      };
    }
    if (action === 'start' || action === 'restart') {
      if (action === 'start' && this.running) throw new ControlError('The MCP server is already running.');
      if (!tokens.listForWorkspace().some((t) => t.active && t.scopes.includes('read')))
        throw new ControlError('Generate an active read key first.');
      if (this.running) await this.stop();
      if (!(await probe(cfg.port)))
        throw new ControlError('MCP port in use. Stop the external server first.');
      await backups.init();
      const runtime = {
        config: cfg,
        guard,
        backups,
        git: new GitService(guard),
        ignoreMatcher: loadIgnoreMatcher(guard.root),
        pathLocks: new PathLockManager(),
        logger: nullLogger,
        version: VERSION,
        onAuthenticated: () => {
          this.lastUse = Date.now();
        },
      };
      this.running = await startHttpServer(runtime);
      this.runtime = runtime;
      this.startedAt = Date.now();
      return {};
    }
    if (action === 'preview') return { diff: await backups.preview(z.object({ id }).parse(data).id) };
    if (action === 'restore') {
      const req = z.object({ id, confirm: z.literal(true) }).parse(data);
      if (!(await probe(cfg.port)))
        throw new ControlError('MCP port in use. Stop the external server first.');
      const record = (await backups.list()).find((item) => item.id === req.id);
      if (!record || record.status === 'restored')
        throw new ControlError('Snapshot unavailable or already restored.');
      await backups.restore(req.id, { confirm: true });
      return {};
    }
    if (action === 'generate' || action === 'rotate') {
      const input = credentials.parse(data);
      const opts = { scopes: input.scopes, expiresAt: input.expiresAt };
      const result =
        action === 'generate'
          ? tokens.generate({ ...opts, name: z.object({ name }).parse(data).name })
          : tokens.rotate({ ...opts, id: z.object({ id }).parse(data).id });
      this.revision = randomUUID();
      if (action === 'rotate' && z.object({ id }).parse(data).id === this.remote.state.keyId)
        await this.remote.close();
      return { token: result.token };
    }
    if (action === 'expire') {
      const req = z.object({ id, expiresAt }).parse(data);
      tokens.setExpiration(req.id, req.expiresAt);
      if (req.id === this.remote.state.keyId) await this.remote.close();
      this.revision = randomUUID();
      return {};
    }
    if (action === 'revoke') {
      const req = z.object({ id }).parse(data);
      if (!tokens.listForWorkspace().some((t) => t.id === req.id))
        throw new ControlError('Unknown credential.');
      tokens.revoke({ id: req.id });
      if (req.id === this.remote.state.keyId) await this.remote.close();
      this.revision = randomUUID();
      return {};
    }
    throw new ControlError('Unknown action.');
  }
}
