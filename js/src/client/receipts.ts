import {
  type CapturedResponse,
  verifyCapturedResponse,
} from '../response/verify';
import type { VerifiedCompletionResult } from '../types/response';
import { ApiError, isApiError } from '../utils/errors';

export type ResponseRecord = {
  captured?: CapturedResponse;
  bodyFailure?: { cause: unknown };
  verification?: Promise<VerifiedCompletionResult>;
};

type Entry = ResponseRecord & {
  expiresAt?: number;
  timer?: ReturnType<typeof setTimeout>;
};

export function captureRecord(
  captured: CapturedResponse,
  onSettled?: () => void,
): ResponseRecord {
  const record: ResponseRecord = { captured };
  void captured.responseBody.then(onSettled, (cause: unknown) => {
    record.bodyFailure = { cause };
    record.captured = undefined;
    onSettled?.();
  });
  return record;
}

function canRetryLookup(error: unknown) {
  return (
    isApiError(error) &&
    (error.retryable ||
      error.failure.code === 'api.completion_signature_unavailable')
  );
}

async function checkRecord(record: ResponseRecord, captured: CapturedResponse) {
  try {
    const result = await verifyCapturedResponse(captured);
    record.captured = undefined;
    return result;
  } catch (error) {
    if (!record.bodyFailure && canRetryLookup(error))
      record.verification = undefined;
    else record.captured = undefined;
    throw error;
  }
}

export async function verifyRecord(
  record?: ResponseRecord,
): Promise<VerifiedCompletionResult> {
  if (record?.bodyFailure) throw record.bodyFailure.cause;
  if (!record?.verification) {
    if (!record?.captured)
      throw new ApiError({ code: 'api.completion_not_found' });
    record.verification = checkRecord(record, record.captured);
  }
  return structuredClone(await record.verification);
}

export class Receipts {
  #ttl: number;
  #entries = new Map<string, Entry>();

  constructor(ttl: number) {
    this.#ttl = ttl;
  }

  verify(id: string) {
    return verifyRecord(this.#get(id));
  }

  clear() {
    for (const entry of this.#entries.values()) clearTimeout(entry.timer);
    this.#entries.clear();
    this.#entries = new Map();
  }

  recorder() {
    // An in-flight request belongs to the cache that started it.
    const entries = this.#entries;
    return (captured: CapturedResponse) => {
      if (!this.#ttl || entries !== this.#entries) return;
      const { id } = captured;
      if (this.#get(id))
        throw new ApiError({ code: 'api.duplicate_completion_id' });
      const entry: Entry = captureRecord(captured, () =>
        this.#expire(id, entry),
      );
      entries.set(id, entry);
    };
  }

  #get(id: string) {
    const entry = this.#entries.get(id);
    if (entry?.expiresAt === undefined || entry.expiresAt > Date.now())
      return entry;
    clearTimeout(entry.timer);
    this.#entries.delete(id);
  }

  #expire(id: string, entry: Entry) {
    if (this.#entries.get(id) !== entry) return;
    const deadline = Date.now() + this.#ttl;
    entry.expiresAt = deadline;
    const release = () => {
      if (this.#entries.get(id) !== entry) return;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        this.#entries.delete(id);
        return;
      }
      // JS timers use signed 32-bit delays.
      entry.timer = setTimeout(release, Math.min(remaining, 2 ** 31 - 1));
      entry.timer.unref?.();
    };
    release();
  }
}
