import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import measurements from '../../test-fixtures/snp-measurements.json';
import {
  type AmdSnpCollateral,
  createDefaultAmdCpuVerifier,
  parseModelCpuCollateralParams,
  type SnpReportEvidence,
  type SnpReportVerificationResult,
  verifyModelAttestation,
} from '../src/browser';
import { prepareDstack } from '../src/attestation/dstack';
import { localAmdCpuVerifier } from '../src/hardware/amd';
import * as kds from '../src/hardware/snp-collateral';
import { VerifiedCache } from '../src/hardware/verified-cache';
import {
  createDeferred,
  createModelAttestation,
  createModelQuote,
  nonce,
  sha256,
} from './fixtures';

const path = '/vcek/v1/Turin/chip?fmcSPL=1';
const throttled = (delay: string) =>
  new Response(null, { status: 429, headers: { 'Retry-After': delay } });

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

test('overlapping KDS downloads share a retry and cache the result for 30 seconds', async () => {
  jest.useFakeTimers();
  const cache = new VerifiedCache<string>();
  const path = '/vcek/v1/Turin/chip?fmcSPL=2';
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(throttled('10'))
    .mockResolvedValueOnce(new Response('ok'))
    .mockResolvedValueOnce(new Response('new'));
  const results = Promise.all(
    [path, path, path].map((url) => kds.fetchSnpCollateral(url, cache)),
  );
  await jest.advanceTimersByTimeAsync(9999);
  expect(get).toHaveBeenCalledTimes(1);
  await jest.advanceTimersByTimeAsync(1);
  const entries = await results;
  expect(entries.map(({ value }) => value)).toEqual(['6f6b', '6f6b', '6f6b']);
  for (const entry of entries) cache.remember(entry);
  expect(get).toHaveBeenCalledTimes(2);
  await jest.advanceTimersByTimeAsync(29999);
  const cached = await kds.fetchSnpCollateral(path, cache);
  expect(cached.value).toBe('6f6b');
  cache.remember(cached);
  expect(get).toHaveBeenCalledTimes(2);
  await jest.advanceTimersByTimeAsync(1);
  await expect(kds.fetchSnpCollateral(path, cache)).resolves.toMatchObject({
    value: '6e6577',
  });
  expect(get).toHaveBeenCalledTimes(3);
  expect(get).toHaveBeenLastCalledWith(
    path,
    expect.objectContaining({ cache: 'no-store', redirect: 'error' }),
  );
});

test('stores later verified collateral when the previous entry has expired', async () => {
  jest.useFakeTimers();
  const cache = new VerifiedCache<string>();
  const download = jest.fn(async () => 'collateral');
  const first = await cache.get(path, download);
  jest.advanceTimersByTime(10_000);
  const second = await cache.get(path, download);

  // Both downloads finished before either verification completed.
  jest.advanceTimersByTime(2_000);
  const crl = cache.entry('/crl', 'crl');
  cache.remember(crl);
  for (let i = 0; i < 62; i++) cache.remember(cache.entry(String(i), 'other'));
  cache.remember(first);
  jest.advanceTimersByTime(18_000);
  cache.remember(second);
  cache.evict(first); // A late failure must not discard the replacement.
  await cache.get(path, download);
  expect(download).toHaveBeenCalledTimes(2);
  expect(cache.peek('/crl')?.value).toBe('crl');
  jest.advanceTimersByTime(9_999);
  cache.remember(await cache.get(path, download));
  expect(download).toHaveBeenCalledTimes(2);
  jest.advanceTimersByTime(1);
  expect(cache.peek(path)).toBeUndefined();
  await cache.get(path, download);
  expect(download).toHaveBeenCalledTimes(3);
});

test('at capacity evicts the earliest expiry even if verified last', () => {
  jest.useFakeTimers();
  const cache = new VerifiedCache<string>();
  const oldest = cache.entry('old', 'old');
  jest.advanceTimersByTime(1);
  for (let i = 0; i < 63; i++) cache.remember(cache.entry(String(i), 'other'));
  cache.remember(oldest);
  cache.remember(cache.entry('new', 'new'));
  expect(cache.peek('old')).toBeUndefined();
  expect(cache.peek('new')?.value).toBe('new');
  for (let i = 0; i < 63; i++)
    expect(cache.peek(String(i))?.value).toBe('other');
});

test('reuses collateral verified during backoff without extending its expiry', async () => {
  jest.useFakeTimers();
  const cache = new VerifiedCache<string>();
  const url = '/vcek/v1/Turin/chip?fmcSPL=4';
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response('ok'))
    .mockResolvedValueOnce(throttled('10'))
    .mockResolvedValueOnce(new Response('new'));
  const entry = await kds.fetchSnpCollateral(url, cache);
  const pending = kds.fetchSnpCollateral(url, cache);
  await jest.advanceTimersByTimeAsync(1000);
  cache.remember(entry);
  await jest.advanceTimersByTimeAsync(9000);
  expect((await pending).value).toBe('6f6b');
  expect(get).toHaveBeenCalledTimes(2);
  jest.advanceTimersByTime(20_000);
  expect(cache.peek(url)).toBeUndefined();
});

test.each([null, 'invalid'])(
  'uses the 10-second KDS fallback for Retry-After %s on both retries',
  async (header) => {
    jest.useFakeTimers();
    const get = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () =>
        header === null
          ? new Response(null, { status: 429 })
          : throttled(header),
      );
    const result = expect(
      kds.fetchSnpCollateral(path, new VerifiedCache()),
    ).rejects.toMatchObject({
      failure: { code: 'quote.collateral_unavailable', retryable: true },
    });
    await jest.advanceTimersByTimeAsync(9999);
    expect(get).toHaveBeenCalledTimes(1);
    await jest.advanceTimersByTimeAsync(10000);
    expect(get).toHaveBeenCalledTimes(2);
    await jest.advanceTimersByTimeAsync(1);
    await result;
    expect(get).toHaveBeenCalledTimes(3);
  },
);

test('skips the KDS fallback if it would consume the remaining budget', async () => {
  jest.useFakeTimers();
  const get = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    await new Promise((resolve) => setTimeout(resolve, 20000));
    return new Response(null, { status: 429 });
  });
  const result = expect(
    kds.fetchSnpCollateral(path, new VerifiedCache()),
  ).rejects.toMatchObject({
    failure: { code: 'quote.collateral_unavailable', retryable: true },
  });
  await jest.advanceTimersByTimeAsync(20000);
  await result;
  expect(get).toHaveBeenCalledTimes(1);
});

test('a failed KDS download leaves the cache ready for a new request', async () => {
  const cache = new VerifiedCache<string>();
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async () => throttled('0'));
  await expect(kds.fetchSnpCollateral(path, cache)).rejects.toMatchObject({
    failure: { code: 'quote.collateral_unavailable', retryable: true },
  });
  expect(get).toHaveBeenCalledTimes(3);
  get.mockResolvedValueOnce(new Response('ok'));
  await expect(kds.fetchSnpCollateral(path, cache)).resolves.toMatchObject({
    value: '6f6b',
  });
  expect(get).toHaveBeenCalledTimes(4);
});

const fixture = (file: string) =>
  readFileSync(resolve(__dirname, '../../test-fixtures', file));

test('supplied SNP collateral verifies both certificate sources without KDS', async () => {
  const clock = jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  const get = jest.spyOn(kds, 'fetchSnpCollateral');
  const crl = fixture('turin.crl');
  const vcek = fixture('turin-vcek.pem');
  const chain = fixture('turin-ask.der');
  const detached = fixture('turin.scale').toString('hex');
  const embedded = fixture('turin-with-chain.scale').toString('hex');
  async function verify(raw: string, collateral: AmdSnpCollateral) {
    const proof = await prepareDstack(raw);
    if (proof.kind !== 'sev-snp') throw new Error('expected SNP');
    return localAmdCpuVerifier({ kind: 'amd', collateral })({
      report: Buffer.from(proof.report, 'hex'),
      certChain: proof.cert_chain.map((cert) => Buffer.from(cert, 'hex')),
    });
  }
  for (const [raw, collateral] of [
    [detached, { crl, vcek, chain }],
    [embedded, { crl }],
  ] as const) {
    const claims = await verify(raw, collateral);
    expect(Buffer.from(claims.reportData).toString('hex')).toBe(
      measurements.turin.report_data,
    );
    expect(Buffer.from(claims.measurement).toString('hex')).toBe(
      measurements.turin.measurement,
    );
    expect(Buffer.from(claims.hostData).toString('hex')).toBe(
      measurements.turin.host_data,
    );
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
      ? 'turin-ask.der'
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
  const params = {
    attestation: model,
    clientBinding: { nonce },
    verifiers: { cpu: { amd: createDefaultAmdCpuVerifier() } },
  };
  await expect(verifyModelAttestation(params)).rejects.toMatchObject({
    failure: { code: 'quote.verification_failed' },
  });
  // With a valid CRL this fixture passes SNP verification and reaches deployment checks.
  await expect(verifyModelAttestation(params)).rejects.toMatchObject({
    cause: { message: 'expected dstack KMS key provider' },
  });
  expect(crls).toBe(2);
});

test('reports sharing KDS downloads still authenticate each signature', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const report = fixture('turin.scale');
  const damaged = Buffer.from(report);
  damaged[4 + 0x2a0] ^= 1;
  const ready = createDeferred<void>();
  const download = kds.fetchSnpCollateral;
  let requests = 0;
  jest.spyOn(kds, 'fetchSnpCollateral').mockImplementation((path, cache) => {
    const result = download(path, cache);
    if (++requests === 6) ready.resolve();
    return result;
  });
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => {
      await ready.promise;
      return collateralResponse(String(url));
    });
  const amd = createDefaultAmdCpuVerifier();
  const verify = (raw: Buffer) =>
    verifyModelAttestation({
      attestation: createModelAttestation({
        dstackAttestation: raw.toString('hex'),
      }),
      clientBinding: { nonce },
      verifiers: { cpu: { amd } },
    });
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

test('a change in reported microcode fetches a separate VCEK for the same chip', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => collateralResponse(String(url)));
  const proof = await prepareDstack(fixture('turin.scale').toString('hex'));
  if (proof.kind !== 'sev-snp') throw new Error('expected SNP');
  const report = Buffer.from(proof.report, 'hex');
  const verify = createDefaultAmdCpuVerifier();
  await verify({ report, certChain: [] });
  // REPORTED_TCB microcode. The original VCEK cannot authenticate this level.
  report[0x187]++;
  await expect(verify({ report, certChain: [] })).rejects.toMatchObject({
    cause: { message: 'VCEK TCB mismatch' },
  });
  expect(get).toHaveBeenCalledTimes(4);
  const first = new URL(String(get.mock.calls[1][0]));
  first.searchParams.set('ucodeSPL', String(report[0x187]));
  expect(get.mock.calls[3][0]).toBe(first.href);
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
  const params = {
    attestation: model,
    clientBinding: { nonce },
    verifiers: { cpu: { amd: createDefaultAmdCpuVerifier() } },
  };
  await expect(verifyModelAttestation(params)).rejects.toMatchObject({
    cause: { message: 'expected dstack KMS key provider' },
  });
  now.mockReturnValue(nextUpdate);
  const expired = { cause: { message: 'AMD CRL outside validity period' } };
  await expect(verifyModelAttestation(params)).rejects.toMatchObject(expired);
  expect(get).toHaveBeenCalledTimes(3);
  await expect(verifyModelAttestation(params)).rejects.toMatchObject(expired);
  expect(get).toHaveBeenCalledTimes(4);
  expect(String(get.mock.calls[3][0])).toMatch(/\/crl$/);
});

test.each(['?route=one', '#section', '?', '#'])(
  'rejects KDS base suffix %s before fetching collateral',
  async (suffix) => {
    const get = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(new Response(null, { status: 400 }));
    const model = createModelAttestation({
      dstackAttestation: fixture('turin.scale').toString('hex'),
    });
    const amd = createDefaultAmdCpuVerifier({
      kdsUrl: `https://proxy.example/amd${suffix}`,
    });
    await expect(
      verifyModelAttestation({
        attestation: model,
        clientBinding: { nonce },
        verifiers: { cpu: { amd } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'kdsUrl', reason: 'invalid_url' },
      },
    });
    expect(get).not.toHaveBeenCalled();
  },
);

test('AMD KDS preserves proxy prefixes and VCEK parameters with a separate cache per verifier', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  const get = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => collateralResponse(String(url)));
  const model = createModelAttestation({
    dstackAttestation: fixture('turin.scale').toString('hex'),
  });
  const paths = await parseModelCpuCollateralParams(model);
  if (paths.kind !== 'amd') throw new Error('expected AMD');
  const base = 'https://proxy.example/%3F%23/amd';
  const amd = createDefaultAmdCpuVerifier({ kdsUrl: `${base}/` });
  const verify = (verifier: typeof amd) =>
    expect(
      verifyModelAttestation({
        attestation: model,
        clientBinding: { nonce },
        verifiers: { cpu: { amd: verifier } },
      }),
    ).rejects.toMatchObject({
      cause: { message: 'expected dstack KMS key provider' },
    });
  await verify(amd);
  await verify(amd);
  await verify(createDefaultAmdCpuVerifier({ kdsUrl: base }));
  await verify(createDefaultAmdCpuVerifier({ kdsUrl: '/other/amd' }));
  expect(get.mock.calls.map(([url]) => url)).toEqual(
    [base, base, '/other/amd'].flatMap((prefix) =>
      [paths.crlPath, paths.vcekPath, paths.chainPath].map(
        (suffix) => prefix + suffix,
      ),
    ),
  );
});

const customModel = createModelAttestation({
  appCompose: '{}',
  dstackAttestation: readFileSync(
    resolve(__dirname, '../../test-fixtures/custom-snp.scale'),
  ).toString('hex'),
});
const customClaims = {
  reportData: createModelQuote().reportData,
  hostData: Buffer.from(
    '6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6',
    'hex',
  ),
  measurement: Buffer.alloc(48, 0x42),
};

test('a custom AMD callback authenticates both certificate forms before deployment checks', async () => {
  jest.spyOn(Date, 'now').mockReturnValue(1797292800000);
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (url) => collateralResponse(String(url)));
  const verifyAmd = createDefaultAmdCpuVerifier({
    kdsUrl: 'https://kds.example/callback',
  });
  const authenticated: SnpReportVerificationResult[] = [];
  const amd = jest.fn(async (evidence: SnpReportEvidence) => {
    const claims = await verifyAmd(evidence);
    authenticated.push(claims);
    return claims;
  });
  const verify = (raw: Buffer) =>
    verifyModelAttestation({
      attestation: createModelAttestation({
        dstackAttestation: raw.toString('hex'),
      }),
      clientBinding: { nonce },
      verifiers: { cpu: { amd } },
    });

  const detached = fixture('turin.scale');
  const embedded = fixture('turin-with-chain.scale');
  for (const report of [detached, embedded]) {
    // The signed reports pass SNP authentication but lack a KMS deployment.
    await expect(verify(report)).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('expected dstack KMS key provider'),
      }),
    });
  }
  expect(amd.mock.calls[0][0].certChain).toHaveLength(0);
  expect(amd.mock.calls[1][0].certChain.length).toBeGreaterThan(0);
  expect(authenticated).toHaveLength(2);
  expect(authenticated[1]).toEqual(authenticated[0]);

  const damaged = Buffer.from(detached);
  damaged[4 + 0x2a0] ^= 1;
  await expect(verify(damaged)).rejects.toMatchObject({
    cause: expect.objectContaining({
      message: expect.stringContaining('invalid SNP report signature'),
    }),
  });
  expect(amd).toHaveBeenCalledTimes(3);
  expect(authenticated).toHaveLength(2);
});

test('a custom AMD verifier receives the evidence on every call, independently of Intel', async () => {
  const get = jest.spyOn(kds, 'fetchSnpCollateral');
  const amd = jest.fn((evidence: SnpReportEvidence) => {
    expect(evidence).toEqual({
      report: Buffer.from([1, 2, 3]),
      certChain: [Buffer.from([0xaa, 0xbb]), Buffer.from([0xcc])],
    });
    return customClaims;
  });
  const actionsHash = sha256('[]');
  const intel = jest.fn(() =>
    createModelQuote({
      reportData: Buffer.concat([actionsHash, Buffer.from(nonce, 'hex')]),
      mrConfigId: Buffer.concat([
        Buffer.from([1]),
        sha256('{}'),
        Buffer.alloc(15),
      ]),
    }),
  );
  const options = {
    clientBinding: { nonce },
    verifiers: { cpu: { intel, amd } },
  };
  const result = await verifyModelAttestation({
    ...options,
    attestation: {
      ...customModel,
      composeManagerAttestation: {
        intelQuote: 'bb',
        nonce,
        actions: [],
        actionsHash: actionsHash.toString('hex'),
        eventLog: customModel.eventLog,
      },
    },
  });
  expect(result.deployment.composeManager).toBeDefined();
  const plain = await verifyModelAttestation({
    ...options,
    attestation: customModel,
  });
  expect(plain.deployment.composeManager).toBeUndefined();
  for (const verified of [result, plain]) {
    expect(verified.tcbStatus).toBe('UpToDate');
    const measured = verified.deployment.runtimeMeasurements;
    expect(measured.snpLaunchMeasurement).toBe(
      measurements.custom_snp.snp_launch_measurement,
    );
    expect(measured.composeHash).toBe(measurements.custom_snp.compose_hash);
  }
  expect(amd).toHaveBeenCalledTimes(2);
  expect(intel).toHaveBeenCalledTimes(1);
  expect(intel).toHaveBeenCalledWith('bb');
  expect(get).not.toHaveBeenCalled();
});

test('rejects the SNP TCB policy before calling AMD', async () => {
  const amd = jest.fn(async () => customClaims);
  await expect(
    verifyModelAttestation({
      attestation: customModel,
      clientBinding: { nonce },
      policy: { acceptedTcbStatuses: ['OutOfDate'] },
      verifiers: { cpu: { amd } },
    }),
  ).rejects.toMatchObject({
    failure: {
      code: 'policy.tcb_status_not_allowed',
      details: { actual: 'UpToDate', accepted: ['OutOfDate'], advisoryIds: [] },
    },
  });
  expect(amd).not.toHaveBeenCalled();
});

test('AMD callback failures are final and returned claims must bind to the deployment', async () => {
  const get = jest.spyOn(kds, 'fetchSnpCollateral');
  const options = { attestation: customModel, clientBinding: { nonce } };
  const amd = jest.fn(async () => customClaims);
  const verifiers = { cpu: { amd } };
  const rejected = new Error('SNP verification rejected');
  amd.mockRejectedValueOnce(rejected);
  await expect(
    verifyModelAttestation({ ...options, verifiers }),
  ).rejects.toMatchObject({
    failure: {
      code: 'quote.verification_failed',
      details: { reason: 'verifier_error' },
    },
    cause: rejected,
  });
  amd.mockResolvedValueOnce({ ...customClaims, measurement: Buffer.alloc(47) });
  await expect(
    verifyModelAttestation({ ...options, verifiers }),
  ).rejects.toMatchObject({
    failure: { code: 'quote.invalid_result', details: { path: 'measurement' } },
  });
  amd.mockResolvedValueOnce({ ...customClaims, reportData: Buffer.alloc(64) });
  await expect(
    verifyModelAttestation({ ...options, verifiers }),
  ).rejects.toMatchObject({
    failure: { code: 'binding.report_data_mismatch' },
  });
  await expect(
    verifyModelAttestation({
      ...options,
      verifiers,
      attestation: { ...customModel, appCompose: '{ }' },
    }),
  ).rejects.toMatchObject({
    cause: { message: 'compose does not match SNP HOST_DATA' },
  });
  await expect(
    verifyModelAttestation({
      ...options,
      verifiers,
      collateral: {
        cpu: { kind: 'amd', collateral: { crl: Buffer.from([1]) } },
      },
    }),
  ).rejects.toMatchObject({
    failure: { code: 'input.invalid' },
  });
  expect(amd).toHaveBeenCalledTimes(4);
  expect(get).not.toHaveBeenCalled();
});
