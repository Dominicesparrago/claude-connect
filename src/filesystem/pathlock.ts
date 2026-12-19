/**
 * Per-path asynchronous locking. Locks are acquired in sorted order to avoid
 * deadlocks when a batch touches multiple paths.
 */
export class PathLockManager {
  private readonly tails = new Map<string, Promise<void>>();

  private async acquireOne(key: string): Promise<() => void> {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const previous = this.tails.get(key) ?? Promise.resolve();
    const next = previous.then(() => gate);
    this.tails.set(key, next);
    await previous;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      release();
      if (this.tails.get(key) === next) this.tails.delete(key);
    };
  }

  async withLocks<T>(paths: string[], fn: () => Promise<T> | T): Promise<T> {
    const unique = [...new Set(paths)].sort();
    const releases: Array<() => void> = [];
    try {
      for (const p of unique) {
        releases.push(await this.acquireOne(p));
      }
      return await fn();
    } finally {
      for (let i = releases.length - 1; i >= 0; i--) {
        releases[i]!();
      }
    }
  }
}
