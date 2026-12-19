import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { loadDotEnv } from '../src/env.ts';
import { Controller } from '../src/management/controller.ts';
import { startAdmin } from '../src/management/http.ts';

process.umask(0o077);
const env = process.env;
const dir = path.join(os.homedir(), '.local/state/claude-connect/dashboard');
const socket = path.join(dir, 'control.sock');
const port = 8766;
const forwardedHost =
  env.CODESPACE_NAME && env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN
    ? `${env.CODESPACE_NAME}-${port}.${env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}`
    : undefined;
const url = forwardedHost ? 'https://' + forwardedHost : 'http://127.0.0.1:' + port;

async function visibility() {
  if (!env.CODESPACE_NAME) return new Map<number, string>();
  const { stdout } = await promisify(execFile)(
    'gh',
    ['codespace', 'ports', '-c', env.CODESPACE_NAME, '--json', 'sourcePort,visibility'],
    { timeout: 10000 },
  );
  const ports: { sourcePort: number; visibility: string }[] = JSON.parse(stdout);
  return new Map(ports.map((p) => [p.sourcePort, p.visibility]));
}

async function main() {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(dir);
  if (fs.realpathSync(dir) !== dir || !st.isDirectory() || st.uid !== process.getuid!() || st.mode & 0o077) {
    throw Error('Unsafe state directory');
  }
  const command = process.argv[2];
  if (command === 'login' || command === 'stop') {
    if (command === 'login' && !process.stdout.isTTY) throw Error('Private terminal required');
    const client = net.connect(socket);
    client.setTimeout(3000, () => client.destroy(Error('Timeout')));
    client.write(command + '\n');
    for await (const chunk of client) process.stdout.write(chunk);
    return;
  }
  if (command === 'background') {
    const child = spawn(process.execPath, [import.meta.filename, 'serve'], {
      detached: true,
      stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
    });
    const timeout = setTimeout(() => child.kill(), 20000);
    child.once('exit', () => {
      clearTimeout(timeout);
      process.exitCode = 1;
      console.error('Startup failed. Run npm run dashboard in the foreground.');
    });
    child.once('message', () => {
      clearTimeout(timeout);
      child.removeAllListeners('exit');
      child.disconnect();
      child.unref();
      console.log(url + ' • Use npm run dashboard:login in a private terminal.');
    });
    return;
  }
  loadDotEnv();
  let ports = await visibility();
  if (ports.has(port) && ports.get(port) !== 'private') throw Error('Admin port must be private');
  const controller = new Controller(dir, env);
  let lastCheck = Date.now();
  const admin = await startAdmin({
    port,
    forwardedHost,
    dispatch: async (action, data) => {
      if (action === 'state' && Date.now() - lastCheck > 30000) {
        lastCheck = Date.now();
        ports = await visibility().catch(() => new Map());
      }
      if (ports.has(port) && ports.get(port) !== 'private') {
        void close();
        throw Error('Unsafe port visibility');
      }
      const result = await controller.dispatch(action, data);
      if (action !== 'state') return result;
      const state = result as { selected: string | null; profiles: { id: string; port: number }[] };
      const current = state.profiles.find((p) => p.id === state.selected);
      return { ...state, visibility: current ? (ports.get(current.port) ?? 'unknown') : 'unknown' };
    },
  });
  // Only remove a stale socket after this process owns the fixed management port.
  if (fs.lstatSync(socket, { throwIfNoEntry: false })?.isSocket()) fs.unlinkSync(socket);
  const local = net.createServer((client) => {
    client.on('error', () => {});
    client.setTimeout(2000, () => client.destroy());
    client.once('data', (buf) => {
      if (buf.toString() === 'login\n')
        client.end(url + '\nOne-time dashboard code: ' + admin.renewCode() + '\n');
      else if (buf.toString() === 'stop\n') {
        client.end('Stopping Claude Connect.\n');
        void close();
      } else client.destroy();
    });
  });
  let closing = false;
  async function close() {
    if (closing) return;
    closing = true;
    local.close();
    await admin.close();
    await controller.close();
  }
  local.on('error', () => {
    process.exitCode = 1;
    void close();
  });
  local.listen(socket, () => {
    process.send?.('ready');
    console.log(url);
    console.log('In another private terminal run npm run dashboard:login to get a one-time code.');
  });
  process.once('SIGINT', () => void close());
  process.once('SIGTERM', () => void close());
}
main().catch(() => {
  console.error(
    'Dashboard unavailable. Check the configuration, private port 8766, Codespaces access and state directory. Start it before requesting a login code.',
  );
  process.exit(1);
});
