import { loadDotEnv } from '../src/env.ts';
import { loadConfig } from '../src/config.ts';
import { WorkspaceGuard } from '../src/security/paths.ts';
import { BackupManager } from '../src/recovery/backups.ts';
import { AppError } from '../src/utilities/errors.ts';
import { parseArgs, stringFlag, boolFlag } from './args.ts';

function fail(message: string, details?: unknown): never {
  process.stderr.write(`Error: ${message}\n`);
  if (details !== undefined) process.stderr.write(`${JSON.stringify(details, null, 2)}\n`);
  process.exit(1);
}

async function main(): Promise<void> {
  loadDotEnv();
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const command = positional[0];
  const id = positional[1];
  const json = boolFlag(flags, 'json');
  if (!command || !['list', 'show', 'restore'].includes(command)) {
    fail('Usage: recover list [--json] | recover show <operation-id> [--json] | recover restore <operation-id> --confirm [--force] [--allow-restricted]');
  }
  const config = loadConfig();
  const guard = new WorkspaceGuard(config);
  const backups = new BackupManager(config, guard);
  const { interrupted } = await backups.init();

  if (command === 'list') {
    const records = await backups.list();
    if (json) {
      process.stdout.write(`${JSON.stringify({ interrupted: interrupted.map((r) => r.id), operations: records }, null, 2)}\n`);
      return;
    }
    if (records.length === 0) {
      process.stdout.write('No recovery operations recorded.\n');
      return;
    }
    for (const record of records) {
      process.stdout.write(
        `${record.id}  status=${record.status}  tool=${record.tool}  created=${record.createdAt}` +
        `${record.completedAt ? `  completed=${record.completedAt}` : ''}` +
        `${record.restoredAt ? `  restored=${record.restoredAt}` : ''}` +
        `${record.errorCode ? `  error=${record.errorCode}` : ''}\n`
      );
      for (const file of record.files) {
        process.stdout.write(`    - ${file.path} (${file.existed ? 'existed' : 'created'})\n`);
      }
    }
  } else if (command === 'show') {
    if (!id) fail('Usage: recover show <operation-id>');
    const record = (await backups.listRecords()).find((r) => r.id === id);
    if (!record) fail(`Recovery operation not found: ${id}`);
    if (json) {
      process.stdout.write(`${JSON.stringify(record, null, 2)}\n`);
      return;
    }
    process.stdout.write(`Operation: ${record.id}\nTool: ${record.tool}\nStatus: ${record.status}\nCreated: ${record.createdAt}\n`);
    if (record.completedAt) process.stdout.write(`Completed: ${record.completedAt}\n`);
    if (record.restoredAt) process.stdout.write(`Restored: ${record.restoredAt}\n`);
    if (record.errorCode) process.stdout.write(`Error code: ${record.errorCode}\n`);
    for (const file of record.files) {
      process.stdout.write(
        `  - ${file.path}: ${file.existed ? 'existed' : 'created'}` +
        `${file.beforeHash ? ` before=${file.beforeHash}` : ''}` +
        `${file.afterHash ? ` after=${file.afterHash}` : ''}\n`
      );
    }
  } else if (command === 'restore') {
    if (!id) fail('Usage: recover restore <operation-id> --confirm [--force] [--allow-restricted]');
    if (!boolFlag(flags, 'confirm')) {
      fail('Restoration requires explicit --confirm. Review the operation with "recover show <id>" first.');
    }
    try {
      const outcome = await backups.restore(id, {
        confirm: true,
        force: boolFlag(flags, 'force'),
        allowRestricted: boolFlag(flags, 'allow-restricted')
      });
      if (json) {
        process.stdout.write(`${JSON.stringify(outcome, null, 2)}\n`);
      } else {
        process.stdout.write(`Restored operation ${outcome.operationId} (status: ${outcome.status})\n`);
        for (const item of outcome.restored) {
          process.stdout.write(`  - ${item.path}: ${item.action}\n`);
        }
      }
    } catch (error) {
      if (error instanceof AppError) fail(error.message, error.details);
      throw error;
    }
  }
}

main().catch((error) => {
  fail(error instanceof Error ? error.message : String(error));
});
