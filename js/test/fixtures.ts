import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import type {
  GoldenMeasurementsReport,
  GoldenMeasurementsResult,
  GoldenMeasurementsVerifier,
  ModelAttestation,
} from '../src/browser';
import type { VerifiedTdxQuote } from '../src/types/verification';

export const nonce = '11'.repeat(32);
export const signingAddress = `0x${'22'.repeat(20)}`;
export const tlsFingerprint = '33'.repeat(32);
export const appCompose =
  '{"services":{"model":"example@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}';

export function acceptReports({
  models,
}: Parameters<GoldenMeasurementsVerifier>[0]): GoldenMeasurementsResult {
  const report: GoldenMeasurementsReport = {
    boot: 'verified',
    mrKms: 'verified',
  };
  return {
    schemaVersion: 1,
    digest: 'ab'.repeat(32),
    publishedAt: '2025-02-01T00:00:00Z',
    gateway: report,
    models: models.map(() => report),
  };
}

type Deferred<T> = {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
};

export function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

export function sha256(value: Uint8Array | string): Buffer {
  return createHash('sha256').update(value).digest();
}

function sha384(value: Uint8Array): Buffer {
  return createHash('sha384').update(value).digest();
}

export function createRuntimeEvent(event: string, payload = '') {
  const eventType = 0x08000001;
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32LE(eventType);
  const digest = sha384(
    Buffer.concat([
      prefix,
      Buffer.from(`:${event}:`),
      Buffer.from(payload.replace(/^0x/i, ''), 'hex'),
    ]),
  );
  return {
    digest: digest.toString('hex'),
    event_type: eventType,
    event,
    event_payload: payload,
    imr: 3,
  };
}

type RuntimeEventDigest = Pick<ReturnType<typeof createRuntimeEvent>, 'digest'>;

export function replayRtmr3(events: readonly RuntimeEventDigest[]) {
  let rtMr3: Buffer = Buffer.alloc(48);
  for (const event of events) {
    rtMr3 = sha384(Buffer.concat([rtMr3, Buffer.from(event.digest, 'hex')]));
  }
  return rtMr3;
}

/** A quote using the Gateway TLS report-data layout. */
export function createGatewayTlsQuote(
  overrides: Partial<VerifiedTdxQuote> = {},
): VerifiedTdxQuote {
  const reportData = Buffer.concat([
    sha256(
      Buffer.concat([
        Buffer.from(signingAddress.slice(2), 'hex'),
        Buffer.from(tlsFingerprint, 'hex'),
      ]),
    ),
    Buffer.from(nonce, 'hex'),
  ]);
  const mrConfigId = Buffer.concat([
    Buffer.from([0x01]),
    sha256(appCompose),
    Buffer.alloc(15),
  ]);

  return {
    tcbStatus: 'UpToDate',
    advisoryIds: [],
    debugEnabled: false,
    reportData,
    mrConfigId,
    rtMr3: replayRtmr3([createRuntimeEvent('system-ready')]),
    ...overrides,
  };
}

/** A Cloud model quote using the signer-and-nonce report-data layout. */
export function createModelQuote(
  overrides: Partial<VerifiedTdxQuote> = {},
): VerifiedTdxQuote {
  return createGatewayTlsQuote({
    reportData: Buffer.concat([
      Buffer.from(signingAddress.slice(2), 'hex'),
      Buffer.alloc(12),
      Buffer.from(nonce, 'hex'),
    ]),
    ...overrides,
  });
}

export function createModelAttestation(
  overrides: Partial<ModelAttestation> = {},
): ModelAttestation {
  return {
    nonce,
    signer: { signingAlgo: 'ecdsa', signingAddress },
    intelQuote: 'aa',
    eventLog: [createRuntimeEvent('system-ready')],
    appCompose,
    ...overrides,
  };
}
