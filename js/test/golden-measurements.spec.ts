import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import appTable from '../../test-fixtures/golden-apps.json';
import bootServiceCases from '../../test-fixtures/golden-boot-services.json';
import composeCases from '../../test-fixtures/golden-compose.json';
import composeRepos from '../../test-fixtures/golden-compose-repos.json';
import managedPullCases from '../../test-fixtures/golden-managed-pull.json';
import refreshSteps from '../../test-fixtures/golden-refresh.json';
import snpVm from '../../test-fixtures/golden-snp-vm.json';
import type {
  RuntimeMeasurements,
  VerifiedComposeManagerAttestation,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../src';
import {
  createDefaultGoldenMeasurementsVerifier,
  GoldenMeasurementsCatalog,
  type GoldenMeasurementsReport,
  type GoldenMeasurementsResult,
  type GoldenMeasurementsVerifier,
  verifyGoldenMeasurements,
  checkGoldenBoot,
  composeFileUrl,
  DefaultGoldenMeasurementsVerifier,
  indexComposeFile,
  stripComposeComments,
} from '../src/core/golden-measurements';
import { createModelAttestation } from './fixtures';
import {
  GoldenTestClient as InferenceClient,
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  model,
} from './inference-client-fixtures';

const snapshot = readFileSync(
  resolve(__dirname, '../../test-fixtures/golden-boot.json'),
);
const vm =
  '{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}';
const bootMeasurements = {
  mrTd: Buffer.alloc(48, 1),
  rtMr0: Buffer.alloc(48, 2),
  rtMr1: Buffer.alloc(48, 3),
  rtMr2: Buffer.alloc(48, 4),
};
const runtimeMeasurements = {
  appId: '11'.repeat(20),
  mrKms: '33'.repeat(32),
  osImageHash: '55'.repeat(32),
};

const snpMeasurements = {
  appId: runtimeMeasurements.appId,
  snpLaunchMeasurement: '01'.repeat(48),
};
const mixed = readFileSync(
  resolve(__dirname, '../../test-fixtures/golden-mixed-images.yaml'),
);
const customCatalog = 'http://localhost:8080/releases/a%20b/catalog.json';
const query = '?version=one%2Btwo&channel=test';

function mockSignature() {
  return jest
    .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
    .mockResolvedValue(true);
}

function blockFetch() {
  return jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
}

function goldenFailure(reason: string) {
  return {
    failure: { code: 'policy.golden_measurements', details: { reason } },
  };
}

function fixtureCatalog(
  composeFiles: Uint8Array[] = [],
  catalogJson = snapshot,
) {
  mockSignature();
  return GoldenMeasurementsCatalog.fromSigned(catalogJson, '{}', composeFiles);
}

function onlineVerifier(
  catalogJson = snapshot,
  download?: (url: string) => Response,
) {
  const signature = mockSignature();
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(async (input) => {
      if (input === customCatalog)
        return new Response(new Uint8Array(catalogJson));
      if (input === `${customCatalog}.sigstore.json`) return new Response('{}');
      if (download) return download(String(input));
      throw new Error('unexpected HTTP');
    });
  const verifier = createDefaultGoldenMeasurementsVerifier({
    url: customCatalog,
  });
  return { verifier, signature, fetch };
}

function appCompose(digest = 'ab') {
  return JSON.stringify({
    docker_compose_file: `image: demo@sha256:${digest.repeat(32)}`,
  });
}

function verifiedReport(measurements: RuntimeMeasurements, digest = 'ab') {
  const snp = measurements.snpLaunchMeasurement !== undefined;
  const report = createModelAttestation({
    appCompose: appCompose(digest),
    vmConfig: snp ? JSON.stringify(snpVm) : vm,
    ...(snp && { intelQuote: '' }),
  });
  return {
    report,
    signer: report.signer,
    tcbStatus: 'UpToDate' as const,
    advisoryIds: [],
    deploymentProvenance: 'not_checked' as const,
    bootMeasurements: snp ? undefined : bootMeasurements,
    deployment: {
      appCompose: report.appCompose,
      runtimeMeasurements: measurements,
    },
  };
}

function gatewayReport(digest = 'ab'): VerifiedGatewayAttestation {
  const gateway = verifiedReport(
    {
      ...runtimeMeasurements,
      appId: '22'.repeat(20),
      osImageHash: '66'.repeat(32),
    },
    digest,
  );
  return {
    ...gateway,
    report: { ...gateway.report, reportedQuoteData: '00'.repeat(64) },
    tlsBinding: { kind: 'none' },
  };
}

function modelReport(
  measurements: RuntimeMeasurements = snpMeasurements,
  composeManager?: VerifiedComposeManagerAttestation,
): VerifiedModelAttestation {
  const model = verifiedReport(measurements);
  return {
    ...model,
    deployment: { ...model.deployment, composeManager },
    gpuEvidence: 'not_provided',
  };
}

beforeEach(() => {
  jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2025-02-01T00:00:00Z'));
});

afterEach(() => jest.restoreAllMocks());

describe('Golden Measurements catalog', () => {
  test('rejects invalid signatures before reading the schema version', async () => {
    const newer = Buffer.from('{"schema_version":2}');
    await expect(
      GoldenMeasurementsCatalog.fromSigned(newer, '{}'),
    ).rejects.toMatchObject(goldenFailure('signature'));
    const verify = mockSignature();
    await expect(
      GoldenMeasurementsCatalog.fromSigned(newer, '{"dsseEnvelope":{}}'),
    ).rejects.toMatchObject(goldenFailure('signature'));
    expect(verify).not.toHaveBeenCalled();
  });

  test('checks the signed schema before decoding v1 fields', async () => {
    mockSignature();
    const newer = Buffer.from('{"schema_version":2,"published_at":{}}');
    await expect(
      GoldenMeasurementsCatalog.fromSigned(newer, '{}'),
    ).rejects.toMatchObject({
      failure: {
        code: 'policy.golden_measurements',
        details: {
          reason: 'unsupported_schema_version',
          actual: 2,
          supported: [1],
        },
      },
    });
    for (const catalogJson of [
      '{}',
      '{"schema_version":"2"}',
      '{"schema_version":0}',
      '{"schema_version":1}',
    ]) {
      await expect(
        GoldenMeasurementsCatalog.fromSigned(Buffer.from(catalogJson), '{}'),
      ).rejects.toMatchObject(goldenFailure('snapshot'));
    }
  });

  test.each([
    '',
    'catalog.json',
    'https:///catalog.json',
    'file:///catalog.json',
    'https://user@example.com/catalog.json',
  ])('rejects invalid Golden source %s instead of disabling checks', (url) => {
    expect(() => createDefaultGoldenMeasurementsVerifier({ url })).toThrow(
      TypeError,
    );
  });

  test('pins the configured certificate identity on download and refresh', async () => {
    const identity = 'https://example.org/publish';
    const data = JSON.parse(snapshot.toString());
    const { oidc_issuer: issuer } = data.signing;
    data.signing.certificate_identity = identity;
    const catalogJson = Buffer.from(JSON.stringify(data));
    const verify = mockSignature();
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(
        async (input) =>
          new Response(
            input === customCatalog ? new Uint8Array(catalogJson) : '{}',
          ),
      );
    const cache = new DefaultGoldenMeasurementsVerifier({
      url: customCatalog,
      catalogCacheTimeToLiveMs: 60_000,
      certificateIdentity: identity,
    });
    for (const force of [false, true]) {
      await cache.getCatalog(force);
      expect(verify).toHaveBeenLastCalledWith(
        identity,
        issuer,
        {},
        expect.any(Uint8Array),
      );
    }
    expect(verify).toHaveBeenCalledTimes(2);
    const fixed = await GoldenMeasurementsCatalog.fromSigned(
      catalogJson,
      '{}',
      [],
      identity,
    );
    for (const option of [
      { certificateIdentity: identity },
      { url: customCatalog },
      { catalogCacheTimeToLiveMs: 0 },
    ]) {
      expect(() =>
        createDefaultGoldenMeasurementsVerifier({ catalog: fixed, ...option }),
      ).toThrow(TypeError);
    }
    await expect(
      GoldenMeasurementsCatalog.fromSigned(catalogJson, '{}'),
    ).rejects.toMatchObject(goldenFailure('snapshot'));
  });

  test('a custom URL still requires a valid signature and never falls back to production', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response('{}'));
    const cache = new DefaultGoldenMeasurementsVerifier({
      url: customCatalog + query,
      catalogCacheTimeToLiveMs: 0,
    });
    await expect(cache.getCatalog(false)).rejects.toMatchObject(
      goldenFailure('signature'),
    );
    expect(fetch.mock.calls.map(([input]) => input)).toEqual([
      customCatalog + query,
      `${customCatalog}.sigstore.json${query}`,
    ]);
  });
});

describe('Golden Measurements TDX boot', () => {
  const deployment = (image: string) => ({
    runtimeMeasurements,
    appCompose: JSON.stringify({ docker_compose_file: image }),
  });
  const image = `image: \${IMAGE:-docker.io/library/Demo:tag@sha256:${'ab'.repeat(32)}}`;

  test('accepts a pinned Docker Hub image with a tag and variable default', async () => {
    const catalog = await fixtureCatalog();
    catalog[checkGoldenBoot](
      'inference',
      bootMeasurements,
      deployment(image),
      vm,
    );
  });

  test.each([
    ['a bare library path', image.replace('docker.io/', '')],
    ['a mix of pinned and unpinned services', mixed.toString()],
    ['a revoked image', image.replace('ab'.repeat(32), 'cd'.repeat(32))],
  ])('rejects %s', async (_, text) => {
    const catalog = await fixtureCatalog();
    expect(() =>
      catalog[checkGoldenBoot](
        'inference',
        bootMeasurements,
        deployment(text),
        vm,
      ),
    ).toThrow(/image/);
  });

  test.each([
    ['missing', undefined],
    ['altered', { ...bootMeasurements, rtMr1: Buffer.alloc(48) }],
  ] as const)('rejects %s boot registers', async (_, boot) => {
    const catalog = await fixtureCatalog();
    expect(() =>
      catalog[checkGoldenBoot]('inference', boot, deployment(image), vm),
    ).toThrow(/shape/);
  });

  test('rejects the inference app ID for the Gateway', async () => {
    const catalog = await fixtureCatalog();
    expect(() =>
      catalog[checkGoldenBoot](
        'cloud_api',
        bootMeasurements,
        deployment(image),
        vm,
      ),
    ).toThrow(/keys/);
  });
});

describe('Golden Measurements app table', () => {
  const { cases, ...tables } = appTable;
  const withTables = (extra: object) =>
    Buffer.from(
      JSON.stringify({ ...JSON.parse(snapshot.toString()), ...extra }),
    );

  function check(
    catalog: GoldenMeasurementsCatalog,
    c: (typeof cases)[number],
  ) {
    const snp = c.platform === 'snp';
    catalog[checkGoldenBoot](
      c.kind as 'cloud_api' | 'inference',
      snp ? undefined : bootMeasurements,
      {
        appCompose: appCompose(),
        runtimeMeasurements: {
          ...(snp
            ? { snpLaunchMeasurement: snpMeasurements.snpLaunchMeasurement }
            : {
                osImageHash: (c.kind === 'inference' ? '55' : '66').repeat(32),
              }),
          ...(c.app_id !== null && { appId: c.app_id }),
          ...(c.mr_kms !== null && { mrKms: c.mr_kms }),
        },
      },
      snp ? JSON.stringify(snpVm) : vm,
    );
  }

  test.each(cases)('$name', async (c) => {
    const catalog = await fixtureCatalog([], withTables(tables));
    jest.mocked(Date.now).mockReturnValue(Date.parse(c.at));
    if (c.reason === null) return check(catalog, c);
    let error: unknown;
    try {
      check(catalog, c);
    } catch (thrown) {
      error = thrown;
    }
    expect(error).toMatchObject(goldenFailure(c.reason));
  });

  test('rejects an app table without KMS roots', async () => {
    await expect(
      fixtureCatalog([], withTables({ apps: {} })),
    ).rejects.toMatchObject(goldenFailure('snapshot'));
  });
});

describe('Golden Measurements SNP boot', () => {
  let catalog: GoldenMeasurementsCatalog;
  beforeEach(async () => {
    catalog = await fixtureCatalog();
  });

  function verify(measurements = snpMeasurements, overrides = {}) {
    catalog[checkGoldenBoot](
      'inference',
      undefined,
      { runtimeMeasurements: measurements, appCompose: appCompose() },
      JSON.stringify({ ...snpVm, ...overrides }),
    );
  }

  test('accepts an active launch digest and VM shape without TDX registers', () => {
    verify();
  });

  test('rejects an unknown app ID', () => {
    expect(() =>
      verify({ ...snpMeasurements, appId: '00'.repeat(20) }),
    ).toThrow(/keys/);
  });

  test('rejects an unknown launch digest', () => {
    expect(() =>
      verify({ ...snpMeasurements, snpLaunchMeasurement: '02'.repeat(48) }),
    ).toThrow(/shape/);
  });

  test('rejects the Gateway OS image for an inference VM', () => {
    expect(() =>
      verify(snpMeasurements, { os_image_hash: '66'.repeat(32) }),
    ).toThrow(/os_image/);
  });

  test.each([
    undefined,
    '{',
    '{"guest_features":1}',
    '{"vcpu_type":"EPYC-v4"}',
    '{"vcpu_type":"EPYC-v4","guest_features":true}',
    '{"vcpu_type":"EPYC-v4","guest_features":2}',
    '{"vcpu_type":"EPYC-v3","guest_features":1}',
  ])(
    'rejects invalid nested sev_snp_measurement %p even with valid top-level fields',
    (sev_snp_measurement) => {
      expect(() =>
        verify(snpMeasurements, {
          sev_snp_measurement,
          vcpu_type: 'EPYC-v4',
          guest_features: 1,
        }),
      ).toThrow(/shape/);
    },
  );

  test('rejects simultaneous SNP and TDX measurements', () => {
    expect(() =>
      catalog[checkGoldenBoot](
        'inference',
        bootMeasurements,
        modelReport().deployment,
        JSON.stringify(snpVm),
      ),
    ).toThrow(/shape/);
  });

  test('rejects a matching shape before it becomes active', () => {
    jest.mocked(Date.now).mockReturnValue(Date.parse('2025-01-14T23:59:59Z'));
    expect(() => verify()).toThrow(/shape/);
  });
});

describe('Golden Measurements Compose files', () => {
  test.each(composeCases)(
    'Compose comment after $name',
    async ({ prefix, comment }) => {
      const ref = `library/demo@sha256:${'ab'.repeat(32)}`;
      const raw = Buffer.from(`${prefix}# ${ref}`);
      const [digest, { text }] = await indexComposeFile(raw);
      expect(digest).toBe(createHash('sha256').update(raw).digest('hex'));
      expect(stripComposeComments(text).includes(ref)).toBe(!comment);
    },
  );

  test.each(composeRepos)('Compose repository $repo', ({ repo, slug }) => {
    const commit = 'a'.repeat(40);
    const url = () => composeFileUrl({ repo, commit, path: 'prod/test.yaml' });
    if (slug) {
      expect(url()).toBe(
        `https://raw.githubusercontent.com/${slug}/${commit}/prod/test.yaml`,
      );
    } else {
      expect(url).toThrow(
        expect.objectContaining({
          failure: expect.objectContaining({
            details: { reason: 'compose_file' },
          }),
        }),
      );
    }
  });
});

describe('Golden Measurements Compose Manager', () => {
  const first = readFileSync(
    resolve(__dirname, '../../test-fixtures/golden-managed-build.yaml'),
  );
  const second = Buffer.from('services: {}\r\n');
  const instanceId = '44'.repeat(20);
  const firstUp = composeUp('prod/0.yaml', first);
  const secondUp = composeUp('prod/1.yaml', second);
  const hashes = [firstUp.file_sha256, secondUp.file_sha256].sort();

  function composeUp(file: string, bytes: Uint8Array) {
    return {
      action: 'compose_up',
      timestamp: '2025-01-31T00:00:00Z',
      file,
      file_sha256: createHash('sha256').update(bytes).digest('hex'),
    };
  }

  function managedEvidence(
    overrides: Partial<VerifiedComposeManagerAttestation> = {},
    measurements: RuntimeMeasurements = runtimeMeasurements,
  ) {
    const manager: VerifiedComposeManagerAttestation = {
      tcbStatus: 'UpToDate',
      advisoryIds: [],
      runtimeMeasurements: { ...runtimeMeasurements, instanceId },
      actions: [firstUp, secondUp],
      ...overrides,
    };
    return {
      gateway: gatewayReport(),
      models: [modelReport({ ...measurements, instanceId }, manager)],
    };
  }

  async function fixed(files: Uint8Array[], evidence = managedEvidence()) {
    const catalog = await fixtureCatalog(files);
    return verifyGoldenMeasurements({ ...evidence, catalog });
  }

  test.each(bootServiceCases)(
    'boot services: $name',
    async ({ compose, requires_manager }) => {
      const base = modelReport(runtimeMeasurements);
      const appCompose = JSON.stringify({ docker_compose_file: compose });
      const model = {
        ...base,
        report: { ...base.report, appCompose },
        deployment: { ...base.deployment, appCompose },
      };
      const result = verifyGoldenMeasurements({
        gateway: gatewayReport(),
        models: [model],
        catalog: await fixtureCatalog(),
      });
      if (requires_manager) {
        await expect(result).rejects.toMatchObject(
          goldenFailure('missing_manager'),
        );
      } else {
        expect((await result).models[0].boot).toBe('verified');
      }
    },
  );

  test('selects fixed files by digest and returns sorted active hashes without downloading', async () => {
    const fetch = blockFetch();
    const summary = await fixed([second, Buffer.from('unused'), first, second]);
    expect(summary.models[0]).toMatchObject({
      composeManager: 'verified',
      composeFiles: hashes,
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test.each([
    { name: 'missing', files: [second] },
    { name: 'changed', files: [first, Buffer.from('services: {}\n')] },
  ])('rejects a $name fixed file without downloading it', async ({ files }) => {
    const fetch = blockFetch();
    await expect(fixed(files)).rejects.toMatchObject(
      goldenFailure('missing_compose_file'),
    );
    expect(fetch).not.toHaveBeenCalled();
  });

  test.each([
    { name: 'missing', id: undefined },
    { name: 'empty', id: '' },
    { name: 'mismatched', id: '55'.repeat(20) },
  ])('rejects a $name manager instance ID', async ({ id }) => {
    const evidence = managedEvidence({
      runtimeMeasurements: { ...runtimeMeasurements, instanceId: id },
    });
    await expect(fixed([first, second], evidence)).rejects.toMatchObject(
      goldenFailure('instance_binding'),
    );
  });

  test('rejects a Compose Manager on an SNP model', async () => {
    await expect(
      fixed([first, second], managedEvidence({}, snpMeasurements)),
    ).rejects.toMatchObject(goldenFailure('unsupported_snp_manager'));
  });

  const up = { ...firstUp, timestamp: '2025-01-31T00:00:00.000000900Z' };
  const down = {
    ...firstUp,
    action: 'compose_down',
    timestamp: '2025-01-31T00:00:00.000000100Z',
  };

  test.each([
    { order: 'up then down', actions: [secondUp, up, down] },
    { order: 'down then up', actions: [secondUp, down, up] },
  ])(
    'uses nanosecond timestamps to select active files for $order',
    async ({ actions }) => {
      const evidence = managedEvidence({ actions });
      const summary = await fixed([first, second], evidence);
      expect(summary.models[0].composeFiles).toEqual(hashes);
      await expect(fixed([second], evidence)).rejects.toMatchObject(
        goldenFailure('missing_compose_file'),
      );
    },
  );

  test('requires at least one active Compose file and ignores stopped files', async () => {
    const stopped = [firstUp, down];
    const evidence = managedEvidence({ actions: [...stopped, secondUp] });
    const result = await fixed([second], evidence);
    expect(result.models[0].composeFiles).toEqual([secondUp.file_sha256]);
    await expect(
      fixed([first], managedEvidence({ actions: stopped })),
    ).rejects.toMatchObject(goldenFailure('compose_file'));
  });

  test('rejects an unpinned image alongside an approved image in a signed file', async () => {
    const evidence = managedEvidence({
      actions: [composeUp('prod/mixed.yaml', mixed)],
    });
    await expect(fixed([mixed], evidence)).rejects.toMatchObject(
      goldenFailure('image'),
    );
  });

  test('rejects the revoked Gateway image before checking missing model files', async () => {
    const evidence = { ...managedEvidence(), gateway: gatewayReport('cd') };
    await expect(fixed([], evidence)).rejects.toMatchObject(
      goldenFailure('image'),
    );
  });

  async function prepareManagedCheck(file: Uint8Array) {
    const action = composeUp(firstUp.file, file);
    const data = JSON.parse(snapshot.toString());
    data.compose_files[action.file_sha256] =
      data.compose_files[firstUp.file_sha256];
    const catalog = await fixtureCatalog(
      [file, second],
      Buffer.from(JSON.stringify(data)),
    );
    const evidence = managedEvidence({ actions: [action, secondUp] });
    return () => verifyGoldenMeasurements({ ...evidence, catalog });
  }

  test.each(managedPullCases)(
    'managed image policy: $name',
    async ({ compose, accepted }) => {
      const check = await prepareManagedCheck(Buffer.from(compose));
      if (accepted) {
        const summary = await check();
        expect(summary.models[0].composeManager).toBe('verified');
      } else {
        await expect(check()).rejects.toMatchObject(goldenFailure('image'));
      }
    },
  );

  test('rechecks image revocation when reusing a parsed fixed file', async () => {
    const file = Buffer.from(`image: demo@sha256:${'cd'.repeat(32)}`);
    const recheck = await prepareManagedCheck(file);
    const at = Date.parse('2025-02-01T00:00:00Z');
    jest.mocked(Date.now).mockReturnValue(at - 1);
    await expect(recheck()).resolves.toBeDefined();
    jest.mocked(Date.now).mockReturnValue(at);
    await expect(recheck()).rejects.toMatchObject(goldenFailure('image'));
  });

  test('rejects a file revoked while the next file downloads', async () => {
    const at = '2030-01-01T00:00:00Z';
    const data = JSON.parse(snapshot.toString());
    data.compose_files[firstUp.file_sha256].revoked_at = at;
    jest.mocked(Date.now).mockReturnValue(Date.parse(at) - 1);
    const download = jest.fn((url: string) => {
      if (url.endsWith(firstUp.file)) return new Response(first);
      jest.mocked(Date.now).mockReturnValue(Date.parse(at));
      return new Response(second);
    });
    const { verifier } = onlineVerifier(
      Buffer.from(JSON.stringify(data)),
      download,
    );
    await expect(
      verifyGoldenMeasurements({ ...managedEvidence(), verifier }),
    ).rejects.toMatchObject(goldenFailure('compose_file'));
    expect(download).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenLastCalledWith(
      expect.stringMatching(/prod\/1\.yaml$/),
    );
  });

  test('downloads each active file only once across checks', async () => {
    const download = jest.fn(
      (url: string) =>
        new Response(url.endsWith(firstUp.file) ? first : second),
    );
    const { verifier } = onlineVerifier(snapshot, download);
    for (let i = 0; i < 2; i++) {
      const result = await verifyGoldenMeasurements({
        ...managedEvidence(),
        verifier,
      });
      expect(result.models[0].composeFiles).toEqual(hashes);
    }
    expect(download).toHaveBeenCalledTimes(2);
  });

  test('rejects a download that does not match the signed digest', async () => {
    const { verifier, fetch } = onlineVerifier(
      snapshot,
      () => new Response('changed'),
    );
    await expect(
      verifyGoldenMeasurements({ ...managedEvidence(), verifier }),
    ).rejects.toMatchObject(goldenFailure('compose_digest'));
    expect(fetch).toHaveBeenCalledWith(
      `https://raw.githubusercontent.com/Example-Org/compose_files.v2/${'a'.repeat(40)}/prod/0.yaml`,
      expect.anything(),
    );
  });
});

describe('Standalone Golden Measurements verification', () => {
  const evidence = { gateway: gatewayReport(), models: [modelReport()] };

  test('reports mrKms as verified for Intel and unavailable for AMD', async () => {
    const catalog = await fixtureCatalog();
    const summary = await verifyGoldenMeasurements({
      gateway: evidence.gateway,
      models: [modelReport(runtimeMeasurements), modelReport(snpMeasurements)],
      catalog,
    });
    expect(summary.gateway.mrKms).toBe('verified');
    expect(summary.models.map((m) => m.mrKms)).toEqual([
      'verified',
      'unavailable',
    ]);
  });

  test('a fixed verifier returns the same summary as its catalog', async () => {
    const catalog = await fixtureCatalog();
    const verifier = createDefaultGoldenMeasurementsVerifier({ catalog });
    expect(await verifyGoldenMeasurements({ ...evidence, verifier })).toEqual(
      await verifyGoldenMeasurements({ ...evidence, catalog }),
    );
  });

  test('rejects passing both a catalog and a verifier', async () => {
    const catalog = await fixtureCatalog();
    const verifier = createDefaultGoldenMeasurementsVerifier({ catalog });
    await expect(
      verifyGoldenMeasurements({ ...evidence, catalog, verifier }),
    ).rejects.toThrow(TypeError);
  });

  test.each([
    { name: 'array', models: [] },
    { name: 'iterator', models: [].values() },
  ])(
    'rejects an empty model $name before fetching a catalog or invoking a custom verifier',
    async ({ models }) => {
      const input = {
        gateway: evidence.gateway,
        models: models as VerifiedModelAttestation[],
      };
      const error = { failure: { code: 'policy.model_attestation_required' } };
      const fetch = blockFetch();
      const catalog = await fixtureCatalog();
      const verifier = jest.fn();
      await expect(
        verifyGoldenMeasurements({ ...input, catalog }),
      ).rejects.toMatchObject(error);
      await expect(
        verifyGoldenMeasurements({ ...input, verifier }),
      ).rejects.toMatchObject(error);
      await expect(
        createDefaultGoldenMeasurementsVerifier({ catalog })(input),
      ).rejects.toMatchObject(error);
      await expect(
        createDefaultGoldenMeasurementsVerifier()(input),
      ).rejects.toMatchObject(error);
      expect(fetch).not.toHaveBeenCalled();
      expect(verifier).not.toHaveBeenCalled();
    },
  );

  test('checks boot measurements on the second model', async () => {
    const catalog = await fixtureCatalog();
    const intel = modelReport(runtimeMeasurements);
    await expect(
      verifyGoldenMeasurements({
        gateway: evidence.gateway,
        models: [intel, { ...intel, bootMeasurements: undefined }],
        catalog,
      }),
    ).rejects.toMatchObject(goldenFailure('shape'));
  });

  test.each([undefined, '00'.repeat(20)])(
    'rejects the second model app ID %s',
    async (appId) => {
      const catalog = await fixtureCatalog();
      const invalid = modelReport({ ...runtimeMeasurements, appId });
      await expect(
        verifyGoldenMeasurements({
          ...evidence,
          models: [modelReport(runtimeMeasurements), invalid],
          catalog,
        }),
      ).rejects.toMatchObject(goldenFailure('keys'));
    },
  );

  test('passes the evidence to a custom verifier without loading a catalog', async () => {
    const fetch = blockFetch();
    const failure = new Error('custom policy rejected deployment');
    const verifier = jest.fn(() => {
      throw failure;
    });
    await expect(
      verifyGoldenMeasurements({ ...evidence, verifier }),
    ).rejects.toBe(failure);
    expect(verifier).toHaveBeenCalledWith(evidence);
    expect(fetch).not.toHaveBeenCalled();
  });

  test.each([undefined, false])(
    'rejects a custom verifier returning %p',
    async (rejected) => {
      const fetch = blockFetch();
      await expect(
        verifyGoldenMeasurements({
          ...evidence,
          verifier: () => rejected as never,
        }),
      ).rejects.toMatchObject(goldenFailure('invalid_result'));
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('reuses the configured verifier catalog across checks', async () => {
    const { verifier, signature } = onlineVerifier();
    const summary = await verifyGoldenMeasurements({ ...evidence, verifier });
    expect(await verifyGoldenMeasurements({ ...evidence, verifier })).toEqual(
      summary,
    );
    expect(signature).toHaveBeenCalledTimes(1);
  });

  test('refreshes a cached catalog once on a policy mismatch', async () => {
    const { verifier, signature, fetch } = onlineVerifier();
    await verifyGoldenMeasurements({ ...evidence, verifier });
    await expect(
      verifyGoldenMeasurements({
        ...evidence,
        gateway: gatewayReport('cd'),
        verifier,
      }),
    ).rejects.toMatchObject(goldenFailure('image'));
    expect(signature).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledTimes(4);
  });
});

describe('Golden Measurements verifier and client', () => {
  test('requires NEAR model attestation even with a fixed catalog and E2EE off', async () => {
    const gateway = createTestGateway({
      providerType: 'external',
      attestationSupported: false,
    });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const catalog = await fixtureCatalog();
    const check = jest.spyOn(catalog, checkGoldenBoot);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      e2ee: false,
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier({ catalog }),
    });
    await expect(client.verify(model)).rejects.toMatchObject({
      failure: { code: 'policy.model_attestation_required' },
    });
    expect(check).not.toHaveBeenCalled();
    expect(gateway.state.modelAttestationRequests).toBe(0);
  });

  test('standalone and client checks share the verifier cache and honor a forced refresh', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    const signature = mockSignature();
    jest
      .spyOn(GoldenMeasurementsCatalog.prototype, checkGoldenBoot)
      .mockImplementation(() => {});
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (input === customCatalog)
        return new Response(new Uint8Array(snapshot));
      if (input === `${customCatalog}.sigstore.json`) return new Response('{}');
      return gateway.fetch(input, init);
    });
    const verifier = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
    });
    const options = {
      ...inferenceClientOptions(gateway),
      goldenMeasurements: verifier,
    };
    const result = await new InferenceClient(options).verify(model);
    expect(await verifyGoldenMeasurements({ ...result, verifier })).toEqual(
      result.goldenMeasurements,
    );
    const second = new InferenceClient(options);
    await second.verify(model);
    expect(signature).toHaveBeenCalledTimes(1);
    await second.verify(model, { forceRefresh: true });
    expect(signature).toHaveBeenCalledTimes(2);
  });

  test('a custom verifier can stop inference on cached evidence without a retry', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const failure = new Error('custom policy rejected deployment');
    const passed: GoldenMeasurementsReport = {
      boot: 'verified',
      mrKms: 'verified',
    };
    const verifier = jest.fn<
      GoldenMeasurementsResult,
      Parameters<GoldenMeasurementsVerifier>
    >(() => {
      throw failure;
    });
    verifier.mockImplementationOnce(({ models }) => ({
      schemaVersion: 1,
      digest: 'ab'.repeat(32),
      publishedAt: '2025-02-01T00:00:00Z',
      gateway: passed,
      models: models.map(() => passed),
    }));
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: verifier,
    });
    await client.verify(model);
    const [first] = verifier.mock.calls[0];
    first.gateway.report.vmConfig = vm;
    first.models[0].report.vmConfig = vm;
    const requests = gateway.state.gatewayAttestationRequests;
    await expect(
      client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      }),
    ).rejects.toMatchObject({ cause: failure });
    expect(verifier).toHaveBeenCalledTimes(2);
    const [second] = verifier.mock.calls[1];
    expect(second.gateway.report.vmConfig).toBeUndefined();
    expect(second.models[0].report.vmConfig).toBeUndefined();
    expect(gateway.state.gatewayAttestationRequests).toBe(requests);
    expect(gateway.state.completionRequests).toBe(0);
  });

  test('Golden uses the boot measurements on both verified reports after copying', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const options = inferenceClientOptions({
      ...gateway,
      tdxQuoteVerifier: (quote) => ({
        ...gateway.tdxQuoteVerifier(quote),
        bootMeasurements,
      }),
    });
    const result = await new InferenceClient(options).verify(model);
    expect(result.gateway.bootMeasurements).toEqual(bootMeasurements);
    expect(result.models[0].bootMeasurements).toEqual(bootMeasurements);

    const catalog = await fixtureCatalog();
    const check = jest
      .spyOn(catalog, checkGoldenBoot)
      .mockImplementation(() => {});
    const client = new InferenceClient({
      ...options,
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier({ catalog }),
    });
    const exposed = await client.verify(model);
    exposed.models[0].bootMeasurements?.mrTd.fill(0);
    check.mockClear();
    const again = await client.verify(model);
    expect(again.models[0].deployment).not.toBe(exposed.models[0].deployment);
    expect(again.models[0].bootMeasurements?.mrTd[0]).toBe(1);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    expect(
      check.mock.calls.map(([role, measurements]) => [role, measurements]),
    ).toEqual([
      ['cloud_api', bootMeasurements],
      ['inference', bootMeasurements],
    ]);
  });

  test.each(['provider_tee', 'gateway'] as const)(
    '%s receipts cannot change the evidence used by later Golden checks',
    async (kind) => {
      const gateway = createTestGateway({
        includeSecondModelAttestation: true,
        sharedModelSigner: true,
      });
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(createSignatureFetch(gateway, kind));
      const catalog = await fixtureCatalog();
      const check = jest
        .spyOn(catalog, checkGoldenBoot)
        .mockImplementation(() => {});
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        goldenMeasurements: createDefaultGoldenMeasurementsVerifier({
          catalog,
        }),
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      });
      const receipt = await client.verifyResponse(completion.id);
      expect(receipt.signatureKind).toBe(kind);
      expect(await client.verifyResponse(completion.id)).toBe(receipt);
      receipt.attestation.report.vmConfig = vm;
      if (receipt.signatureKind === 'provider_tee') {
        expect(receipt.attestations[0]).toBe(receipt.attestation);
        receipt.attestations[1].report.vmConfig = vm;
      }
      check.mockClear();
      await client.verify(model);
      expect(check.mock.calls.map((args) => args[3])).toEqual([
        undefined,
        undefined,
        undefined,
      ]);
      expect(gateway.state.gatewayAttestationRequests).toBe(1);
      expect(gateway.state.modelAttestationRequests).toBe(1);
    },
  );

  test('a cached allow decision cannot survive a revocation boundary', async () => {
    const g = await fixtureCatalog();
    expect(g.digest).toBe(createHash('sha256').update(snapshot).digest('hex'));
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const boundary = Date.parse('2025-02-01T00:00:00Z');
    const now = jest.spyOn(Date, 'now').mockReturnValue(boundary - 1);
    const original = g[checkGoldenBoot].bind(g);
    const check = jest
      .spyOn(g, checkGoldenBoot)
      .mockImplementation(() =>
        original(
          'inference',
          bootMeasurements,
          { runtimeMeasurements, appCompose: appCompose('cd') },
          vm,
        ),
      );
    const options = inferenceClientOptions(gateway);
    const client = new InferenceClient({
      ...options,
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier({
        catalog: g,
      }),
    });
    await client.verify(model);
    const fixed = await client.verify(model, { forceRefresh: true });
    expect(fixed.goldenMeasurements?.digest).toBe(g.digest);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    check.mockClear();
    now.mockReturnValue(boundary);
    await expect(
      client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      }),
    ).rejects.toMatchObject({
      cause: goldenFailure('image'),
    });
    expect(check).toHaveBeenCalledTimes(2);
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
    expect(gateway.state.completionRequests).toBe(0);
  });

  function refreshClient(source?: string) {
    const gateway = createTestGateway();
    const requests = { catalogs: 0, bundles: 0 };
    const url =
      source === undefined
        ? 'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json'
        : customCatalog;
    const suffix = source === undefined ? '' : query;
    const check = jest
      .spyOn(GoldenMeasurementsCatalog.prototype, checkGoldenBoot)
      .mockImplementation(() => {});
    mockSignature();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (input === url + suffix || input === `${url}.sigstore.json${suffix}`) {
        expect(init?.credentials).toBe('omit');
        expect(init?.headers).toBeUndefined();
        if (input === url + suffix) {
          requests.catalogs++;
          return new Response(new Uint8Array(snapshot));
        }
        requests.bundles++;
        return new Response('{}');
      }
      return gateway.fetch(input, init);
    });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier({
        url: source,
      }),
    });
    return { client, check, requests, gateway };
  }

  test('the client skips the catalog without a verifier', async () => {
    const { gateway, requests } = refreshClient();
    const client = new InferenceClient(inferenceClientOptions(gateway));
    const result = await client.verify(model);
    expect(result.goldenMeasurements).toBeUndefined();
    expect(result.models).not.toHaveLength(0);
    expect(requests).toEqual({ catalogs: 0, bundles: 0 });
  });

  test.each(['window', 'worker'])(
    'loads the signed catalog in a %s',
    async (context) => {
      const scope: { self?: unknown; window?: unknown } = globalThis;
      scope.self = globalThis;
      if (context === 'window') scope.window = globalThis;
      try {
        const { client, gateway, requests } = refreshClient();
        const result = await client.verify(model);
        expect(result.goldenMeasurements?.gateway.boot).toBe('verified');
        expect(requests).toEqual({ catalogs: 1, bundles: 1 });

        const catalog = await GoldenMeasurementsCatalog.fromSigned(
          snapshot,
          '{}',
        );
        const fixed = new InferenceClient({
          ...inferenceClientOptions(gateway),
          goldenMeasurements: createDefaultGoldenMeasurementsVerifier({
            catalog,
          }),
        });
        expect((await fixed.verify(model)).goldenMeasurements?.digest).toBe(
          catalog.digest,
        );
        expect(requests).toEqual({ catalogs: 1, bundles: 1 });
        expect(gateway.state.completionRequests).toBe(0);
      } finally {
        delete scope.window;
        delete scope.self;
      }
    },
  );

  test('default verifiers cache catalogs independently', async () => {
    const { client, gateway, requests } = refreshClient();
    await client.verify(model);
    await client.verify('another-model');
    expect(requests.catalogs).toBe(1);

    const other = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier(),
    });
    const result = await other.verify(model);
    expect(result.goldenMeasurements?.gateway.boot).toBe('verified');
    expect(requests.catalogs).toBe(2);
  });

  describe.each([
    { name: 'production', source: undefined },
    { name: 'custom URL', source: customCatalog + query },
  ])('$name', ({ source }) => {
    test('force refresh updates both attestations and the catalog', async () => {
      const { client, gateway, requests } = refreshClient(source);
      for (const step of refreshSteps) {
        const r = await client.verify(model, { forceRefresh: step.force });
        const result: GoldenMeasurementsResult | undefined =
          r.goldenMeasurements;
        const report: GoldenMeasurementsReport | undefined = result?.gateway;
        expect(result?.digest).toBe(
          createHash('sha256').update(snapshot).digest('hex'),
        );
        expect(report?.boot).toBe('verified');
        expect(requests).toEqual({
          catalogs: step.catalogs,
          bundles: step.catalogs,
        });
        expect(gateway.state.gatewayAttestationRequests).toBe(
          step.attestations,
        );
      }
    });

    test('a cached mismatch refreshes both inputs once', async () => {
      const { client, gateway, requests, check } = refreshClient(source);
      await client.verify(model);
      check.mockRestore();
      await expect(client.verify(model)).rejects.toMatchObject(
        goldenFailure('keys'),
      );
      expect(requests.catalogs).toBe(2);
      expect(requests.bundles).toBe(2);
      expect(gateway.state.gatewayAttestationRequests).toBe(2);
    });
  });
});
