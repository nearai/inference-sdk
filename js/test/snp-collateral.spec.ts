import { Buffer } from 'node:buffer';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  type AmdSnpCollateral,
  type SnpReportEvidence,
  type SnpReportVerificationResult,
  createDefaultAmdCpuVerifier,
  parseModelCpuCollateralParams,
  verifyModelAttestation,
} from '../src';
import { localAmdCpuVerifier } from '../src/utils/amd';
import { prepareModel, verifyModelHardware } from '../src/core/model-hardware';
import * as kds from '../src/core/snp-collateral';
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

test('skips the fallback when the first request used up the retry budget', async () => {
  jest.useFakeTimers();
  const get = jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
    await new Promise((resolve) => setTimeout(resolve, 5000));
    return new Response(null, { status: 429 });
  });
  const result = expect(kds.fetchSnpCollateral(path)).rejects.toMatchObject({
    failure: { code: 'quote.collateral_unavailable', retryable: true },
  });
  await jest.advanceTimersByTimeAsync(15000);
  await result;
  expect(get).toHaveBeenCalledTimes(1);
});

test.each([
  ['0', 2],
  ['60', 1],
  ['invalid', 1],
] as const)(
  'bounds KDS retries and recovers after Retry-After %s',
  async (delay, count) => {
    const get = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => throttled(delay));
    await expect(kds.fetchSnpCollateral(path)).rejects.toMatchObject({
      failure: { code: 'quote.collateral_unavailable', retryable: true },
    });
    expect(get).toHaveBeenCalledTimes(count);

    get.mockResolvedValueOnce(new Response('ok'));
    const entry = await kds.fetchSnpCollateral(path);
    expect(entry.value).toBe('6f6b');
    expect(get).toHaveBeenCalledTimes(count + 1);
  },
);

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
      detached.slice(2 * 0x54, 2 * 0x94),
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
  const verify = (
    raw: Buffer,
    amd?: ReturnType<typeof createDefaultAmdCpuVerifier>,
  ) =>
    verifyModelHardware(
      createModelAttestation({ dstackAttestation: raw.toString('hex') }),
      undefined,
      { amd },
    );
  await Promise.all([
    expect(verify(report)).rejects.toMatchObject({
      cause: expect.objectContaining({
        message: expect.stringContaining('expected dstack KMS key provider'),
      }),
    }),
    expect(
      verify(damaged, createDefaultAmdCpuVerifier()),
    ).rejects.toMatchObject({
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
      kdsUrl: 'https://proxy.example/amd' + suffix,
    });
    await expect(
      verifyModelHardware(model, undefined, { amd }),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'kdsUrl', reason: 'invalid_url' },
      },
    });
    expect(get).not.toHaveBeenCalled();
  },
);

test('AMD KDS preserves proxy prefixes, VCEK query parameters and per-URL cache isolation', async () => {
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
  const amd = createDefaultAmdCpuVerifier({ kdsUrl: base + '/' });
  const verify = (verifier: typeof amd) =>
    expect(
      verifyModelHardware(model, undefined, { amd: verifier }),
    ).rejects.toMatchObject({
      cause: { message: 'expected dstack KMS key provider' },
    });
  await verify(amd);
  await verify(createDefaultAmdCpuVerifier({ kdsUrl: base }));
  await verify(createDefaultAmdCpuVerifier({ kdsUrl: '/other/amd' }));
  expect(get.mock.calls.map(([url]) => url)).toEqual(
    [base, '/other/amd'].flatMap((prefix) =>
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
  const embedded = readFileSync(
    resolve(__dirname, '../../test-fixtures/turin-with-chain.scale'),
  );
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

test('a custom AMD verifier receives model evidence independently of Intel', async () => {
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
  expect(result.deployment.runtimeMeasurements.snpLaunchMeasurement).toBe(
    '42'.repeat(48),
  );
  expect(result.deployment.composeManager).toBeDefined();
  expect(amd).toHaveBeenCalledTimes(1);
  expect(intel).toHaveBeenCalledTimes(1);
  expect(intel).toHaveBeenCalledWith('bb');
  expect(get).not.toHaveBeenCalled();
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
