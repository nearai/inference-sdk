const TTL_MS = 30_000;
const CAPACITY = 64;

export type Download<T> = { key: string; value: T; expiresAt: number };
type CacheLoader<T> = () => Promise<T>;

// Share downloads, but only retain material after its caller verifies it.
export class VerifiedCache<T> {
  readonly #entries = new Map<string, Download<T>>();
  readonly #pending = new Map<string, Promise<Download<T>>>();

  peek(key: string): Download<T> | undefined {
    const hit = this.#entries.get(key);
    if (hit && hit.expiresAt > performance.now()) return hit;
    this.#entries.delete(key);
    return undefined;
  }

  evict(entry: Download<T>) {
    if (this.#entries.get(entry.key) === entry) this.#entries.delete(entry.key);
  }

  entry(key: string, value: T): Download<T> {
    return { key, value, expiresAt: performance.now() + TTL_MS };
  }

  get(key: string, load: CacheLoader<T>): Promise<Download<T>> {
    return this.getEntry(key, async () => this.entry(key, await load()));
  }

  getEntry(key: string, load: CacheLoader<Download<T>>): Promise<Download<T>> {
    const hit = this.peek(key);
    if (hit) return Promise.resolve(hit);
    const active = this.#pending.get(key);
    if (active) return active;
    const request = load().finally(() => this.#pending.delete(key));
    this.#pending.set(key, request);
    return request;
  }

  remember(entry: Download<T>) {
    if (this.peek(entry.key) || entry.expiresAt <= performance.now()) return;
    if (this.#entries.size >= CAPACITY) {
      // A slow verification may finish after more recent downloads.
      let oldest: Download<T> | undefined;
      for (const item of this.#entries.values()) {
        if (!oldest || item.expiresAt < oldest.expiresAt) oldest = item;
      }
      if (oldest) this.#entries.delete(oldest.key);
    }
    this.#entries.set(entry.key, entry);
  }
}
