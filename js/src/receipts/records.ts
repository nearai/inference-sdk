import type { VerifiedCompletionResult } from '../types/inference-client';
import { ApiError, isApiError } from '../utils/errors';
import { type CapturedResponse, verifyCapturedResponse } from './verify';

export type ResponseRecord = {
  captured?: CapturedResponse;
  bodyFailure?: { cause: unknown };
  verification?: Promise<VerifiedCompletionResult>;
  expiresAt?: number;
  expiry?: ReturnType<typeof setTimeout>;
};

type OnResponseSettled = () => void;

export function retainResponse(
  record: ResponseRecord,
  captured: CapturedResponse,
  onSettled?: OnResponseSettled,
) {
  if (record.captured || record.bodyFailure || record.verification) {
    throw new ApiError({ code: 'api.duplicate_completion_id' });
  }
  record.captured = captured;
  void captured.responseBody.then(onSettled, (cause: unknown) => {
    // An incomplete body can never be verified. Keep only its original error.
    record.captured = undefined;
    record.bodyFailure = { cause };
    onSettled?.();
  });
}

export async function verifyRecord(
  record: ResponseRecord | undefined,
): Promise<VerifiedCompletionResult> {
  return structuredClone(await verifyOnce(record));
}

function verifyOnce(
  record: ResponseRecord | undefined,
): Promise<VerifiedCompletionResult> {
  if (record?.verification !== undefined) return record.verification;
  if (record?.bodyFailure) {
    record.verification = Promise.reject(record.bodyFailure.cause);
    return record.verification;
  }
  if (record?.captured === undefined) {
    return Promise.reject(new ApiError({ code: 'api.completion_not_found' }));
  }
  record.verification = verifyCapturedResponse(record.captured).then(
    (result) => {
      record.captured = undefined;
      return result;
    },
    (cause: unknown) => {
      // Keep the captured bytes so a later call can retry a transient lookup.
      if (
        !record.bodyFailure &&
        isApiError(cause) &&
        (cause.retryable ||
          cause.failure.code === 'api.completion_signature_unavailable')
      ) {
        record.verification = undefined;
      } else {
        record.captured = undefined;
      }
      throw cause;
    },
  );
  return record.verification;
}

export class Receipts {
  #ttl: number;
  #generation = 0;
  #records = new Map<string, ResponseRecord>();

  constructor(ttl: number) {
    this.#ttl = ttl;
  }

  verify(id: string): Promise<VerifiedCompletionResult> {
    return verifyRecord(this.#get(id));
  }

  /** Clear captured response verification records. */
  clear(): void {
    this.#generation++;
    for (const record of this.#records.values()) {
      clearTimeout(record.expiry);
    }
    this.#records.clear();
  }

  // A request that started before clear() must not repopulate the cache on retry.
  recorder() {
    const generation = this.#generation;
    return (captured: CapturedResponse) => {
      if (generation === this.#generation && this.#ttl !== 0)
        this.#save(captured);
    };
  }

  #save(captured: CapturedResponse): void {
    const id = captured.id;
    if (this.#get(id) !== undefined) {
      throw new ApiError({ code: 'api.duplicate_completion_id' });
    }
    const record: ResponseRecord = {};
    this.#records.set(id, record);
    retainResponse(record, captured, () => this.#scheduleExpiry(id, record));
  }

  #scheduleExpiry(id: string, record: ResponseRecord): void {
    if (this.#records.get(id) !== record) return;
    const expiresAt = Date.now() + this.#ttl;
    record.expiresAt = expiresAt;
    const release = (): void => {
      if (this.#records.get(id) !== record) return;
      const remaining = expiresAt - Date.now();
      if (remaining <= 0) {
        this.#records.delete(id);
        return;
      }
      // JavaScript timers accept at most a signed 32-bit delay.
      record.expiry = setTimeout(release, Math.min(remaining, 2 ** 31 - 1));
      record.expiry.unref?.();
    };
    release();
  }

  #get(id: string): ResponseRecord | undefined {
    const record = this.#records.get(id);
    if (record?.expiresAt !== undefined && record.expiresAt <= Date.now()) {
      clearTimeout(record.expiry);
      this.#records.delete(id);
      return undefined;
    }
    return record;
  }
}
