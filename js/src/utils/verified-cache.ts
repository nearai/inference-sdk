const TTL_MS = 30_000;
const CAPACITY = 64;

export type Download<T> = { key: string; value: T; expiresAt: number };

// Share downloads, but only retain material after its caller verifies it.
export class VerifiedCache<T> {
  private readonly entries = new Map<string, Download<T>>();
  private readonly pending = new Map<string, Promise<Download<T>>>();

  peek(key: string): Download<T> | undefined {
    const hit = this.entries.get(key);
    if (hit && hit.expiresAt > performance.now()) return hit;
    this.entries.delete(key);
    return undefined;
  }

  evict(entry: Download<T>) {
    if (this.entries.get(entry.key) === entry) this.entries.delete(entry.key);
  }

  entry(key: string, value: T): Download<T> {
    return { key, value, expiresAt: performance.now() + TTL_MS };
  }

  get(key: string, load: () => Promise<T>): Promise<Download<T>> {
    return this.getEntry(key, async () => this.entry(key, await load()));
  }

  getEntry(
    key: string,
    load: () => Promise<Download<T>>,
  ): Promise<Download<T>> {
    const hit = this.peek(key);
    if (hit) return Promise.resolve(hit);
    const active = this.pending.get(key);
    if (active) return active;
    const request = load().finally(() => this.pending.delete(key));
    this.pending.set(key, request);
    return request;
  }

  remember(entry: Download<T>) {
    if (entry.expiresAt <= performance.now() || this.entries.has(entry.key))
      return;
    if (this.entries.size >= CAPACITY) {
      const oldest = this.entries.keys().next();
      if (!oldest.done) this.entries.delete(oldest.value);
    }
    this.entries.set(entry.key, entry);
  }
}
