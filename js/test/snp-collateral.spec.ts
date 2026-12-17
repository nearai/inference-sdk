import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { type AmdSnpCollateral, verifyModelAttestation } from '../src';
import {
  prepareModel,
  verifySnpReport,
  verifyModelHardware,
} from '../src/core/model-hardware';
import * as kds from '../src/core/snp-collateral';
import { createDeferred, createModelAttestation, nonce } from './fixtures';

const path = '/vcek/v1/Turin/chip?fmcSPL=1';
const throttled = (delay: string) =>
  new Response(null, { status: 429, headers: { 'Retry-After': delay } });

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

test('overlapping KDS downloads share a retry and cache the result for 30 seconds', async () => {
  jest.useFakeTimers();
  const path = '/vcek/v1/Turin/chip?fmcSPL=2';
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(throttled('10'))
    .mockResolvedValueOnce(new Response('ok'))
    .mockResolvedValueOnce(new Response('new'));
  const results = Promise.all([path, path, path].map(kds.fetchSnpCollateral));
  await jest.advanceTimersByTimeAsync(9999);
  expect(get).toHaveBeenCalledTimes(1);
  await jest.advanceTimersByTimeAsync(1);
  const entries = await results;
  expect(entries.map(({ value }) => value)).toEqual(['6f6b', '6f6b', '6f6b']);
  kds.cacheVerifiedSnpCollateral(...entries);
  expect(get).toHaveBeenCalledTimes(2);
  await jest.advanceTimersByTimeAsync(29999);
  const cached = await kds.fetchSnpCollateral(path);
  expect(cached.value).toBe('6f6b');
  kds.cacheVerifiedSnpCollateral(cached);
  expect(get).toHaveBeenCalledTimes(2);
  await jest.advanceTimersByTimeAsync(1);
  await expect(kds.fetchSnpCollateral(path)).resolves.toMatchObject({
    value: '6e6577',
  });
  expect(get).toHaveBeenCalledTimes(3);
});

test('reuses collateral verified during backoff without extending its expiry', async () => {
  jest.useFakeTimers();
  const url = '/vcek/v1/Turin/chip?fmcSPL=4';
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response('ok'))
    .mockResolvedValueOnce(throttled('10'))
    .mockResolvedValueOnce(new Response('new'));
  const entry = await kds.fetchSnpCollateral(url);
  const pending = kds.fetchSnpCollateral(url);
  await jest.advanceTimersByTimeAsync(1000);
  kds.cacheVerifiedSnpCollateral(entry);
  await jest.advanceTimersByTimeAsync(9000);
  expect(await pending).toBe(entry);
  expect(get).toHaveBeenCalledTimes(2);
});

test('retries once after 10 seconds when CORS hides Retry-After', async () => {
  jest.useFakeTimers();
  const url = '/vcek/v1/Turin/chip?fmcSPL=3';
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response(null, { status: 429 }))
    .mockResolvedValueOnce(new Response('ok'));
  const result = expect(kds.fetchSnpCollateral(url)).resolves.toMatchObject({
    value: '6f6b',
  });
  await jest.advanceTimersByTimeAsync(9999);
  expect(get).toHaveBeenCalledTimes(1);
  await jest.advanceTimersByTimeAsync(1);
  await result;
  expect(get).toHaveBeenCalledTimes(2);
});

test.each([
  [6000, 2],
  [20000, 1],
])(
  'applies the 10s fallback within the original 30s budget after %i ms',
  async (elapsed, attempts) => {
    jest.useFakeTimers();
    const get = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementationOnce(async () => {
        await new Promise((resolve) => setTimeout(resolve, elapsed));
        return new Response(null, { status: 429 });
      })
      .mockImplementation(async () => new Response(null, { status: 429 }));
    const result = expect(kds.fetchSnpCollateral(path)).rejects.toMatchObject({
      failure: { code: 'quote.collateral_unavailable', retryable: true },
    });
    await jest.advanceTimersByTimeAsync(elapsed + 9999);
    expect(get).toHaveBeenCalledTimes(1);
    await jest.advanceTimersByTimeAsync(1);
    await result;
    expect(get).toHaveBeenCalledTimes(attempts);
  },
);

test.each([
  ['0', 2],
  ['30', 1],
  ['invalid', 1],
] as const)('bounded retry for Retry-After %s', async (delay, count) => {
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async () => throttled(delay));
  await expect(kds.fetchSnpCollateral(path)).rejects.toMatchObject({
    failure: { code: 'quote.collateral_unavailable', retryable: true },
  });
  await expect(kds.fetchSnpCollateral(path)).rejects.toBeDefined();
  expect(get).toHaveBeenCalledTimes(count * 2);
});

const fixture = (file: string) =>
  readFileSync(resolve(__dirname, '../../rs/src/dstack/fixtures', file));

test('supplied SNP collateral verifies both certificate sources without KDS', async () => {
  const clock = jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  const get = jest.spyOn(kds, 'fetchSnpCollateral');
  const crl = fixture('turin.crl');
  const vcek = fixture('turin-vcek.pem');
  const chain = fixture('../../snp/turin-ask.der');
  const detached = fixture('turin.scale').toString('hex');
  const embedded = readFileSync(
    resolve(__dirname, '../../test-fixtures/turin-with-chain.scale'),
  ).toString('hex');
  async function verify(raw: string, collateral: AmdSnpCollateral) {
    const proof = await prepareModel(raw);
    if (proof.kind !== 'sev-snp') throw new Error('expected SNP');
    return verifySnpReport(raw, proof, { kind: 'amd', collateral });
  }
  for (const [raw, collateral] of [
    [detached, { crl, vcek, chain }],
    [embedded, { crl }],
  ] as const) {
    const claims = await verify(raw, collateral);
    expect(claims.report_data).toBe(detached.slice(2 * 0x54, 2 * 0x94));
    // This signed hardware fixture lacks a KMS deployment.
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ dstackAttestation: raw }),
        clientBinding: { nonce },
        collateral: { cpu: { kind: 'amd', collateral } },
      }),
    ).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('expected dstack KMS key provider'),
      }),
    });
  }
  for (const bad of [
    { crl: new Uint8Array(), vcek, chain },
    { crl, chain },
    { crl, vcek },
  ]) {
    await expect(verify(detached, bad)).rejects.toMatchObject({
      failure: { code: 'input.invalid' },
    });
  }
  await expect(verify(embedded, { crl, vcek, chain })).rejects.toMatchObject({
    failure: { code: 'input.invalid' },
  });
  await expect(
    verify(detached, { crl, vcek: chain, chain }),
  ).rejects.toMatchObject({ failure: { code: 'quote.verification_failed' } });
  clock.mockReturnValue(1799456400000);
  await expect(verify(embedded, { crl })).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
  });
  expect(get).not.toHaveBeenCalled();
  expect(http).not.toHaveBeenCalled();
});

function collateralResponse(url: string) {
  const file = url.endsWith('/crl')
    ? 'turin.crl'
    : url.endsWith('/cert_chain')
      ? '../../snp/turin-ask.der'
      : 'turin-vcek.pem';
  return new Response(new Uint8Array(fixture(file)));
}

test('refetches a malformed CRL immediately after SNP verification fails', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  let crls = 0;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    if (String(url).endsWith('/crl') && ++crls === 1)
      return new Response('invalid CRL');
    return collateralResponse(String(url));
  });
  const model = createModelAttestation({
    dstackAttestation: fixture('turin.scale').toString('hex'),
  });
  await jest.isolateModulesAsync(async () => {
    const { verifyModelHardware } = await import('../src/core/model-hardware');
    await expect(verifyModelHardware(model)).rejects.toMatchObject({
      failure: { code: 'quote.verification_failed' },
    });
    // With a valid CRL this fixture passes SNP verification and reaches deployment checks.
    await expect(verifyModelHardware(model)).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('expected dstack KMS key provider'),
      }),
    });
    expect(crls).toBe(2);
  });
});

test('reports sharing KDS downloads still authenticate each signature', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const report = fixture('turin.scale');
  const damaged = Buffer.from(report);
  damaged[4 + 0x2a0] ^= 1;
  const ready = createDeferred<void>();
  const download = kds.fetchSnpCollateral;
  let requests = 0;
  jest.spyOn(kds, 'fetchSnpCollateral').mockImplementation((path) => {
    const result = download(path);
    if (++requests === 6) ready.resolve();
    return result;
  });
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => {
      await ready.promise;
      return collateralResponse(String(url));
    });
  const verify = (raw: Buffer) =>
    verifyModelHardware(
      createModelAttestation({ dstackAttestation: raw.toString('hex') }),
    );
  await Promise.all([
    expect(verify(report)).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('expected dstack KMS key provider'),
      }),
    }),
    expect(verify(damaged)).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('invalid SNP report signature'),
      }),
    }),
  ]);
  await expect(verify(damaged)).rejects.toMatchObject({
    cause: expect.objectContaining({
      message: expect.stringContaining('invalid SNP report signature'),
    }),
  });
  expect(get).toHaveBeenCalledTimes(3);
});

test('refetches only the CRL after it crosses nextUpdate within the cache TTL', async () => {
  const nextUpdate = Date.parse('2027-01-09T01:00:00Z');
  const now = jest.spyOn(Date, 'now').mockReturnValue(nextUpdate - 1000);
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => collateralResponse(String(url)));
  const model = createModelAttestation({
    dstackAttestation: fixture('turin.scale').toString('hex'),
  });
  await jest.isolateModulesAsync(async () => {
    const { verifyModelHardware } = await import('../src/core/model-hardware');
    await expect(verifyModelHardware(model)).rejects.toMatchObject({
      cause: { message: 'expected dstack KMS key provider' },
    });
    now.mockReturnValue(nextUpdate);
    const expired = { cause: { message: 'AMD CRL outside validity period' } };
    await expect(verifyModelHardware(model)).rejects.toMatchObject(expired);
    expect(get).toHaveBeenCalledTimes(3);
    await expect(verifyModelHardware(model)).rejects.toMatchObject(expired);
    expect(get).toHaveBeenCalledTimes(4);
    expect(String(get.mock.calls[3][0])).toMatch(/\/crl$/);
  });
});
