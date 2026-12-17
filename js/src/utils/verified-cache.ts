const TTL_MS = 30_000;
const CAPACITY = 64;

export type Download<T> = { key: string; value: T; expiresAt: number };

// Share downloads, but only retain material after its caller verifies it.
export class VerifiedCache<T> {
  private readonly entries = new Map<string, Download<T>>();
  private readonly pending = new Map<string, Promise<Download<T>>>();

  get(key: string, load: () => Promise<T>): Promise<Download<T>> {
    const hit = this.entries.get(key);
    if (hit && hit.expiresAt > performance.now()) return Promise.resolve(hit);
    this.entries.delete(key);
    const active = this.pending.get(key);
    if (active) return active;
    const request = load()
      .then((value) => ({ key, value, expiresAt: performance.now() + TTL_MS }))
      .finally(() => this.pending.delete(key));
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
