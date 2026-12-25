import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import actionTimes from '../../test-fixtures/golden-action-times.json';
import bootServiceCases from '../../test-fixtures/golden-boot-services.json';
import composeCases from '../../test-fixtures/golden-compose.json';
import composeRepos from '../../test-fixtures/golden-compose-repos.json';
import invalidShapes from '../../test-fixtures/golden-invalid-shapes.json';
import invalidSnapshots from '../../test-fixtures/golden-invalid-snapshots.json';
import invalidUrls from '../../test-fixtures/golden-invalid-urls.json';
import managedPullCases from '../../test-fixtures/golden-managed-pull.json';
import refreshSteps from '../../test-fixtures/golden-refresh.json';
import retryCases from '../../test-fixtures/golden-retries.json';
import snpVm from '../../test-fixtures/golden-snp-vm.json';
import {
  createDefaultGoldenMeasurementsVerifier,
  fetchGoldenMeasurementsCatalog,
  GoldenMeasurementsCatalog,
  type GoldenMeasurementsMaterials,
  type GoldenMeasurementsReport,
  type GoldenMeasurementsResult,
  type GoldenMeasurementsVerifier,
  InferenceClient,
  type RuntimeMeasurements,
  VerificationError,
  type VerifiedComposeManagerAttestation,
  type VerifiedGatewayAttestation,
  type VerifiedModelAttestation,
  verifyDeployment,
  verifyGoldenMeasurements,
} from '../src/browser';
import { canRefreshGolden } from '../src/golden';
import { indexComposeFile, stripComposeComments } from '../src/golden/compose';
import { composeFileUrl } from '../src/golden/source';
import {
  createDeferred,
  createModelAttestation,
  createRuntimeEvent,
  replayRtmr3,
  sha256,
} from './fixtures';
import {
  createSignatureFetch,
  createTestGateway,
  inferenceClientOptions,
  model,
  type TestGateway,
  verifyDeploymentOptions,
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
const defaultCatalog =
  'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json';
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

type ComposeFileDownload = (url: string) => Response | Promise<Response>;

function onlineVerifier(
  catalogJson = snapshot,
  download?: ComposeFileDownload,
  catalogCacheTimeToLiveMs?: number,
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
    catalogCacheTimeToLiveMs,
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
    bootMeasurements: snp ? undefined : bootMeasurements,
    deployment: {
      appCompose: report.appCompose,
      runtimeMeasurements: measurements,
    },
  };
}

function gatewayReport(
  digest = 'ab',
  appId = '22'.repeat(20),
): VerifiedGatewayAttestation {
  const gateway = verifiedReport(
    {
      ...runtimeMeasurements,
      appId,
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
  const evidence = { gateway: gatewayReport(), models: [modelReport()] };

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
    for (const version of ['2', '2.0']) {
      const newer = Buffer.from(
        `{"schema_version":${version},"published_at":{}}`,
      );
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
    }
    for (const catalogJson of [
      '{}',
      '{"schema_version":"2"}',
      '{"schema_version":0}',
      '{"schema_version":1.5}',
      '{"schema_version":9007199254740992}',
      '{"schema_version":1}',
    ]) {
      await expect(
        GoldenMeasurementsCatalog.fromSigned(Buffer.from(catalogJson), '{}'),
      ).rejects.toMatchObject(goldenFailure('snapshot'));
    }
  });

  test('ignores shape metadata but enforces signed VM constraints', async () => {
    const data = JSON.parse(snapshot.toString());
    const shapes = data.os_images[runtimeMeasurements.osImageHash].shapes;
    const load = () => fixtureCatalog([], Buffer.from(JSON.stringify(data)));
    const models = [
      modelReport(runtimeMeasurements),
      modelReport(snpMeasurements),
    ];
    const gateway = gatewayReport();
    for (const shape of shapes) shape.metadata = { revision: 2 };
    const result = await verifyGoldenMeasurements({
      gateway,
      models,
      catalog: await load(),
    });
    expect(result.models.map((m) => m.mrKms)).toEqual([
      'verified',
      'unavailable',
    ]);
    for (const shape of shapes)
      shape.vm_config = { ...shape.vm_config, revision: 2 };
    const catalog = await load();
    for (const model of models) {
      await expect(
        verifyGoldenMeasurements({ gateway, models: [model], catalog }),
      ).rejects.toMatchObject(goldenFailure('shape'));
      model.report.vmConfig = JSON.stringify({
        ...JSON.parse(model.report.vmConfig ?? '{}'),
        revision: 2,
      });
    }
    expect(
      (await verifyGoldenMeasurements({ gateway, models, catalog })).models,
    ).toEqual(result.models);
  });

  test.each(invalidShapes)(
    'rejects invalid signed shape $name',
    async ({ shape }) => {
      const data = JSON.parse(snapshot.toString());
      data.os_images[runtimeMeasurements.osImageHash].shapes.push(shape);
      await expect(
        fixtureCatalog([], Buffer.from(JSON.stringify(data))),
      ).rejects.toMatchObject(goldenFailure('snapshot'));
    },
  );

  test.each(['', ...invalidUrls])(
    'rejects invalid Golden source %s instead of disabling checks',
    (url) => {
      expect(() => createDefaultGoldenMeasurementsVerifier({ url })).toThrow(
        TypeError,
      );
    },
  );

  test.each([-1, Number.NaN, Number.POSITIVE_INFINITY])(
    'rejects invalid catalog TTL %s',
    (catalogCacheTimeToLiveMs) => {
      expect(() =>
        createDefaultGoldenMeasurementsVerifier({ catalogCacheTimeToLiveMs }),
      ).toThrow(TypeError);
    },
  );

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
    const verifier = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
      catalogCacheTimeToLiveMs: 60_000,
      certificateIdentity: identity,
    });
    for (const forceRefresh of [false, true]) {
      await verifier({ ...evidence, forceRefresh });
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
    const verifier = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog + query,
      catalogCacheTimeToLiveMs: 0,
    });
    await expect(verifier(evidence)).rejects.toMatchObject(
      goldenFailure('signature'),
    );
    expect(fetch.mock.calls.map(([input]) => input)).toEqual([
      customCatalog + query,
      `${customCatalog}.sigstore.json${query}`,
    ]);
  });

  test('a partial download is unavailable before signature verification', async () => {
    const signature = mockSignature();
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response('{}', { status: 206 }));
    await expect(
      createDefaultGoldenMeasurementsVerifier({ url: customCatalog })(evidence),
    ).rejects.toMatchObject(goldenFailure('unavailable'));
    expect(signature).not.toHaveBeenCalled();
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

describe('Golden Measurements TDX boot', () => {
  const deployment = (image: string) => ({
    runtimeMeasurements,
    appCompose: JSON.stringify({ docker_compose_file: image }),
  });
  const image = `image: \${IMAGE:-docker.io/library/Demo:tag@sha256:${'ab'.repeat(32)}}`;

  async function verify(report: VerifiedModelAttestation) {
    return verifyGoldenMeasurements({
      catalog: await fixtureCatalog(),
      gateway: gatewayReport(),
      models: [report],
    });
  }

  test('accepts a pinned Docker Hub image with a tag and variable default', async () => {
    await verify({
      ...modelReport(runtimeMeasurements),
      deployment: deployment(image),
    });
  });

  test.each([
    ['a bare library path', image.replace('docker.io/', '')],
    ['a mix of pinned and unpinned services', mixed.toString()],
    ['a revoked image', image.replace('ab'.repeat(32), 'cd'.repeat(32))],
  ])('rejects %s', async (_, text) => {
    await expect(
      verify({
        ...modelReport(runtimeMeasurements),
        deployment: deployment(text),
      }),
    ).rejects.toMatchObject(goldenFailure('image'));
  });

  test.each([
    ['missing', undefined],
    ['truncated', { ...bootMeasurements, rtMr1: Buffer.alloc(47) }],
    ['altered', { ...bootMeasurements, rtMr1: Buffer.alloc(48) }],
  ] as const)('rejects %s boot registers', async (_, boot) => {
    await expect(
      verify({ ...modelReport(runtimeMeasurements), bootMeasurements: boot }),
    ).rejects.toMatchObject(goldenFailure('shape'));
  });

  test('checks the OS image before decoding TDX registers', async () => {
    const report = modelReport({ ...runtimeMeasurements, osImageHash: '' });
    await expect(
      verify({
        ...report,
        bootMeasurements: { ...bootMeasurements, rtMr1: Buffer.alloc(47) },
      }),
    ).rejects.toMatchObject(goldenFailure('os_image'));
  });

  test('checks the keys before the VM, and accepts equivalent JSON numbers', async () => {
    const report = modelReport(runtimeMeasurements);
    report.report.vmConfig = vm.replace('"cpu_count":4', '"cpu_count":4.0');
    expect((await verify(report)).models).toEqual([
      { boot: 'verified', mrKms: 'verified' },
    ]);
    const invalid = modelReport({
      ...runtimeMeasurements,
      mrKms: '00'.repeat(32),
    });
    invalid.report.vmConfig = '{}';
    await expect(verify(invalid)).rejects.toMatchObject(goldenFailure('keys'));
  });

  test('rejects the inference app ID for the Gateway', async () => {
    const gateway = gatewayReport('ab', runtimeMeasurements.appId);
    await expect(
      verifyGoldenMeasurements({
        catalog: await fixtureCatalog(),
        gateway,
        models: [modelReport()],
      }),
    ).rejects.toMatchObject(goldenFailure('keys'));
  });
});

describe('Golden Measurements SNP boot', () => {
  async function verify(measurements = snpMeasurements, overrides = {}) {
    const report = modelReport(measurements);
    report.report.vmConfig = JSON.stringify({ ...snpVm, ...overrides });
    return verifyGoldenMeasurements({
      catalog: await fixtureCatalog(),
      gateway: gatewayReport(),
      models: [report],
    });
  }

  test('rejects an unknown app ID', async () => {
    await expect(
      verify({ ...snpMeasurements, appId: '00'.repeat(20) }),
    ).rejects.toMatchObject(goldenFailure('keys'));
  });

  test('rejects an unknown launch digest', async () => {
    await expect(
      verify({ ...snpMeasurements, snpLaunchMeasurement: '02'.repeat(48) }),
    ).rejects.toMatchObject(goldenFailure('shape'));
  });

  test('rejects the Gateway OS image for an inference VM', async () => {
    await expect(
      verify(snpMeasurements, { os_image_hash: '66'.repeat(32) }),
    ).rejects.toMatchObject(goldenFailure('os_image'));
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
    async (sev_snp_measurement) => {
      await expect(
        verify(snpMeasurements, {
          sev_snp_measurement,
          vcpu_type: 'EPYC-v4',
          guest_features: 1,
        }),
      ).rejects.toMatchObject(goldenFailure('shape'));
    },
  );

  test('rejects simultaneous SNP and TDX measurements', async () => {
    await expect(
      verifyGoldenMeasurements({
        catalog: await fixtureCatalog(),
        gateway: gatewayReport(),
        models: [{ ...modelReport(), bootMeasurements }],
      }),
    ).rejects.toMatchObject(goldenFailure('shape'));
  });

  test('rejects a matching shape before it becomes active', async () => {
    jest.mocked(Date.now).mockReturnValue(Date.parse('2025-01-14T23:59:59Z'));
    await expect(verify()).rejects.toMatchObject(goldenFailure('shape'));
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
      models: [modelReport({ instanceId, ...measurements }, manager)],
    };
  }

  async function fixed(files: Uint8Array[], evidence = managedEvidence()) {
    const catalog = await fixtureCatalog(files);
    return verifyGoldenMeasurements({ ...evidence, catalog });
  }

  test.each(invalidSnapshots)(
    'rejects an invalid signed $field before requesting Compose files',
    async ({ field, replace }) => {
      const raw = JSON.stringify(
        JSON.parse(snapshot.toString()),
        (key, value) => (key === field ? replace : value),
      );
      const { fetch, verifier } = onlineVerifier(Buffer.from(raw));
      await expect(verifier(managedEvidence())).rejects.toMatchObject(
        goldenFailure('snapshot'),
      );
      expect(fetch).toHaveBeenCalledTimes(2);
    },
  );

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
    const summary = await fixed([second, Buffer.from([255]), first, second]);
    expect(summary.models[0]).toEqual({
      boot: 'verified',
      mrKms: 'verified',
      composeManager: 'verified',
      composeFiles: hashes,
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test('checks all active catalog entries before downloading the first Compose file', async () => {
    const { verifier, fetch } = onlineVerifier(
      snapshot,
      () => new Response(''),
    );
    const evidence = managedEvidence({
      actions: [firstUp, { ...secondUp, file: 'prod/unknown.yaml' }],
    });
    await expect(verifier(evidence)).rejects.toMatchObject(
      goldenFailure('compose_file'),
    );
    expect(fetch).toHaveBeenCalledTimes(2);
    await expect(
      fetchGoldenMeasurementsCatalog({
        gateway: evidence.gateway,
        models: [...managedEvidence().models, ...evidence.models],
        url: customCatalog,
      }),
    ).rejects.toMatchObject(goldenFailure('compose_file'));
    expect(fetch).toHaveBeenCalledTimes(4);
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
    { name: 'prefixed', id: `0x${instanceId}` },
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

  const shortPrefixed = `0x${instanceId.slice(2)}`;
  test.each([
    [`0x${instanceId}`, instanceId],
    [`0x${instanceId}`, `0x${instanceId}`],
    [shortPrefixed, shortPrefixed],
  ])(
    'rejects a prefixed model instance ID %s even for manager %s',
    async (modelId, managerId) => {
      const evidence = managedEvidence(
        {
          runtimeMeasurements: {
            ...runtimeMeasurements,
            instanceId: managerId,
          },
        },
        { ...runtimeMeasurements, instanceId: modelId },
      );
      await expect(fixed([first, second], evidence)).rejects.toMatchObject(
        goldenFailure('instance_binding'),
      );
    },
  );

  const up = { ...firstUp, timestamp: '2025-01-31T00:00:00.000000900Z' };
  const down = {
    ...firstUp,
    action: 'compose_down',
    timestamp: '2025-01-31T00:00:00.000000100Z',
  };

  test.each(actionTimes)(
    'compares action offsets and rejects invalid dates at $timestamp',
    async ({ timestamp, active, invalid }) => {
      const evidence = managedEvidence({
        actions: [firstUp, secondUp, { ...down, timestamp }],
      });
      const { verifier, fetch } = onlineVerifier(
        snapshot,
        (url) => new Response(url.endsWith(firstUp.file) ? first : second),
      );
      const result = verifyGoldenMeasurements({ ...evidence, verifier });
      if (invalid) {
        await expect(result).rejects.toMatchObject(
          goldenFailure('invalid_evidence'),
        );
        expect(fetch).toHaveBeenCalledTimes(2);
      } else {
        expect((await result).models[0].composeFiles).toEqual(
          active ? hashes : [secondUp.file_sha256],
        );
        expect(fetch).toHaveBeenCalledTimes(active ? 4 : 3);
      }
    },
  );

  test.each([
    { order: 'up then down', actions: [secondUp, up, down] },
    { order: 'down then up', actions: [secondUp, down, up] },
  ])(
    'uses nanosecond timestamps to select active files for $order',
    async ({ actions }) => {
      const evidence = managedEvidence({ actions });
      const summary = await fixed([first, second], evidence);
      expect(summary.models[0].composeFiles).toEqual(hashes);
    },
  );

  test('rejects an unpinned image alongside an approved image in a signed file', async () => {
    const evidence = managedEvidence({
      actions: [composeUp('prod/mixed.yaml', mixed)],
    });
    const { fetch } = onlineVerifier(snapshot, () => new Response(mixed));
    const catalog = await fetchGoldenMeasurementsCatalog({
      ...evidence,
      url: customCatalog,
    });
    await expect(
      verifyGoldenMeasurements({ ...evidence, catalog }),
    ).rejects.toMatchObject(goldenFailure('image'));
    expect(fetch).toHaveBeenCalledTimes(3);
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

  test('rejects non-UTF-8 bytes in a selected file even inside a comment', async () => {
    const check = await prepareManagedCheck(
      Buffer.concat([second, Buffer.from([35, 255])]),
    );
    await expect(check()).rejects.toMatchObject(goldenFailure('image'));
  });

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

  test('exports the original signed files once and verifies them offline by digest', async () => {
    const identity = 'https://example.org/publish';
    const data = JSON.parse(snapshot.toString());
    data.signing.certificate_identity = identity;
    const json = Buffer.from(`${JSON.stringify(data, null, 4)}\r\n`);
    const bundle = '{ "example": true }\r\n';
    const verify = mockSignature();
    const unused = composeUp('prod/mixed.yaml', mixed);
    const { gateway, models } = managedEvidence({
      actions: [
        { ...firstUp, timestamp: '2025-01-31T01:00:00Z' },
        unused,
        secondUp,
        { ...unused, action: 'compose_down' },
      ],
    });
    const evidence = { gateway, models: [models[0], models[0]] };
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input) => {
        if (input === customCatalog) return new Response(json);
        if (input === `${customCatalog}.sigstore.json`)
          return new Response(bundle);
        if (String(input).endsWith(firstUp.file)) return new Response(first);
        if (String(input).endsWith(secondUp.file)) return new Response(second);
        throw new Error('unexpected download');
      });
    const fetched = await fetchGoldenMeasurementsCatalog({
      ...evidence,
      url: customCatalog,
      certificateIdentity: identity,
    });
    const files: GoldenMeasurementsMaterials = fetched.exportMaterials();
    expect(fetch).toHaveBeenCalledTimes(4);
    expect(files.catalogJson).toEqual(new Uint8Array(json));
    expect(files.signatureBundle).toBe(bundle);
    expect(files.composeFiles).toEqual([
      new Uint8Array(first),
      new Uint8Array(second),
    ]);
    expect(verify).toHaveBeenCalledWith(
      identity,
      data.signing.oidc_issuer,
      { example: true },
      files.catalogJson,
    );

    fetch.mockClear().mockRejectedValue(new Error('offline'));
    const direct = await verifyGoldenMeasurements({
      ...evidence,
      catalog: fetched,
    });
    expect(direct.models.map((m) => m.composeFiles)).toEqual([hashes, hashes]);
    expect(verify).toHaveBeenCalledTimes(1);

    const catalog = await GoldenMeasurementsCatalog.fromSigned(
      files.catalogJson,
      files.signatureBundle,
      files.composeFiles.reverse(),
      identity,
    );
    const result = await verifyGoldenMeasurements({ ...evidence, catalog });
    expect(result).toEqual(direct);
    expect(verify).toHaveBeenCalledTimes(2);
    const incomplete = await GoldenMeasurementsCatalog.fromSigned(
      files.catalogJson,
      files.signatureBundle,
      [files.composeFiles[0]],
      identity,
    );
    await expect(
      verifyGoldenMeasurements({ ...evidence, catalog: incomplete }),
    ).rejects.toMatchObject(goldenFailure('missing_compose_file'));
    expect(fetch).not.toHaveBeenCalled();
  });

  test('checks the signature before collecting Compose files and refuses changed bytes', async () => {
    const { signature, fetch } = onlineVerifier(
      snapshot,
      () => new Response('changed'),
    );
    const input = { ...managedEvidence(), url: customCatalog };
    signature.mockResolvedValueOnce(false);
    await expect(fetchGoldenMeasurementsCatalog(input)).rejects.toMatchObject(
      goldenFailure('signature'),
    );
    expect(fetch).toHaveBeenCalledTimes(2);
    await expect(fetchGoldenMeasurementsCatalog(input)).rejects.toMatchObject(
      goldenFailure('compose_digest'),
    );
    expect(fetch).toHaveBeenCalledTimes(5);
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

  const managed = managedEvidence({ actions: [firstUp] });

  function managedVerifier(ttl?: number) {
    const download = jest.fn(async () => new Response(first));
    const { verifier, signature, fetch } = onlineVerifier(
      snapshot,
      download,
      ttl,
    );
    const verify = (forceRefresh = false) =>
      verifyGoldenMeasurements({ ...managed, verifier, forceRefresh });
    return { verifier, signature, fetch, download, verify };
  }

  function mockManagedRequests(gateway: TestGateway) {
    const signature = mockSignature();
    const requests = { catalogs: 0, bundles: 0, files: 0 };
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (input === customCatalog) {
        requests.catalogs++;
        return new Response(snapshot);
      }
      if (input === `${customCatalog}.sigstore.json`) {
        requests.bundles++;
        return new Response('{}');
      }
      if (String(input).endsWith(firstUp.file)) {
        requests.files++;
        return new Response(first);
      }
      return gateway.fetch(input, init);
    });
    return { requests, signature };
  }

  test('two clients and a standalone check share the catalog and files across independent sessions', async () => {
    const gateway = createTestGateway();
    const { requests, signature } = mockManagedRequests(gateway);
    const verifier = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
    });
    const check = jest.fn((input: Parameters<GoldenMeasurementsVerifier>[0]) =>
      verifier({ ...input, ...managed }),
    );
    const options = {
      ...inferenceClientOptions(gateway),
      goldenMeasurements: check,
    };
    const client = new InferenceClient(options);
    const otherModel = 'another-model';
    const initial = await client.verifyDeployment(model);
    const summary = initial.goldenMeasurements;
    expect(summary?.models[0].composeFiles).toEqual([firstUp.file_sha256]);
    for (const name of [otherModel, model]) {
      expect((await client.verifyDeployment(name)).goldenMeasurements).toEqual(
        summary,
      );
    }
    expect(check).toHaveBeenCalledTimes(3);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    expect(gateway.state.modelAttestationModels).toEqual([model, otherModel]);
    expect(await verifyGoldenMeasurements({ ...managed, verifier })).toEqual(
      summary,
    );
    const second = new InferenceClient(options);
    expect((await second.verifyDeployment(model)).goldenMeasurements).toEqual(
      summary,
    );
    expect(check).toHaveBeenCalledTimes(4);
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
    expect(gateway.state.modelAttestationModels).toEqual([
      model,
      otherModel,
      model,
    ]);
    expect(requests).toEqual({ catalogs: 1, bundles: 1, files: 1 });
    expect(signature).toHaveBeenCalledTimes(1);
    await second.verifyDeployment(model, { forceRefresh: true });
    expect(requests).toEqual({ catalogs: 2, bundles: 2, files: 2 });
    expect(signature).toHaveBeenCalledTimes(2);
    const fresh = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
    });
    expect(
      await verifyGoldenMeasurements({ ...managed, verifier: fresh }),
    ).toEqual(summary);
    expect(requests).toEqual({ catalogs: 3, bundles: 3, files: 3 });
    expect(gateway.state.completionRequests).toBe(0);
  });

  test.each(['online', 'fixed'])(
    'client refresh follows the %s catalog for the same Compose digest',
    async (source) => {
      const gateway = createTestGateway();
      const catalog =
        source === 'fixed' ? await fixtureCatalog([first]) : undefined;
      const { requests } = mockManagedRequests(gateway);
      const verifier = createDefaultGoldenMeasurementsVerifier(
        catalog ? { catalog } : { url: customCatalog },
      );
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        goldenMeasurements: (input) => verifier({ ...input, ...managed }),
      });
      for (const step of refreshSteps) {
        const { goldenMeasurements } = await client.verifyDeployment(model, {
          forceRefresh: step.force,
        });
        expect(goldenMeasurements?.models[0].composeFiles).toEqual([
          firstUp.file_sha256,
        ]);
        const count = catalog ? 0 : step.catalogs;
        expect(requests).toEqual({
          catalogs: count,
          bundles: count,
          files: count,
        });
        expect(goldenMeasurements?.digest).toEqual(
          createHash('sha256').update(snapshot).digest('hex'),
        );
        expect(gateway.state.gatewayAttestationRequests).toBe(
          step.attestations,
        );
        expect(gateway.state.modelAttestationRequests).toBe(step.attestations);
      }
    },
  );

  test('retries a failed Compose download without refetching the catalog or bundle', async () => {
    const { verify, fetch, download, signature } = managedVerifier();
    download.mockResolvedValueOnce(
      new Response(null, { status: 503, headers: { 'Retry-After': '0' } }),
    );
    await verify();
    expect(download).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledTimes(4);
    expect(signature).toHaveBeenCalledTimes(1);
  });

  test('concurrent and subsequent checks share one file per verifier', async () => {
    const { verifier, signature, download } = managedVerifier();
    const other = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
    });
    await Promise.all([verifier(managed), verifier(managed), other(managed)]);
    await verifier(managed);
    await other(managed);
    expect(signature).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenCalledTimes(2);
  });

  test('a failed refresh preserves files only until the original catalog expiry', async () => {
    const start = Date.now();
    const { verifier, signature, download, verify } = managedVerifier(10);
    await verifier({ gateway: gatewayReport(), models: [modelReport()] });
    expect(download).not.toHaveBeenCalled();
    jest.mocked(Date.now).mockReturnValue(start + 5);
    await verify();
    signature.mockResolvedValueOnce(false);
    await expect(verify(true)).rejects.toMatchObject(
      goldenFailure('signature'),
    );
    await verify();
    expect(signature).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenCalledTimes(1);

    jest.mocked(Date.now).mockReturnValue(start + 10);
    signature.mockResolvedValueOnce(false);
    await expect(verify()).rejects.toMatchObject(goldenFailure('signature'));
    expect(download).toHaveBeenCalledTimes(1);
    await verify();
    await verify();
    expect(signature).toHaveBeenCalledTimes(4);
    expect(download).toHaveBeenCalledTimes(2);
  });

  test('zero TTL shares a digest within a check only', async () => {
    const { verifier, signature, download } = managedVerifier(0);
    const evidence = {
      ...managed,
      models: [...managed.models, ...managed.models],
    };
    await verifier(evidence);
    await verifier(evidence);
    expect(signature).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenCalledTimes(2);
  });

  test('a policy mismatch reloads the cached catalog and its files once', async () => {
    const { verifier, signature, download } = managedVerifier();
    await verifier(managed);
    await expect(
      verifier({
        ...managed,
        models: [
          ...managed.models,
          modelReport({ ...runtimeMeasurements, appId: '00'.repeat(20) }),
        ],
      }),
    ).rejects.toMatchObject(goldenFailure('keys'));
    expect(signature).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenCalledTimes(2);
    await verifier(managed);
    expect(signature).toHaveBeenCalledTimes(2);
    expect(download).toHaveBeenCalledTimes(2);
  });

  test.each(['unavailable', 'compose_digest'])(
    'a new catalog retries a failed file on the next check (%s)',
    async (reason) => {
      const { verify, signature, download } = managedVerifier();
      await verify();
      if (reason === 'unavailable')
        download.mockRejectedValueOnce(new Error('offline'));
      else download.mockResolvedValueOnce(new Response('changed'));
      await expect(verify(true)).rejects.toMatchObject(goldenFailure(reason));
      await verify();
      expect(signature).toHaveBeenCalledTimes(2);
      expect(download).toHaveBeenCalledTimes(3);
    },
  );

  test.each(['neither', 'old', 'new'])(
    'a late download cannot populate or evict the next catalog (failed download: %s)',
    async (failure) => {
      const { verify, signature, fetch, download } = managedVerifier();
      const started = createDeferred<void>();
      const file = createDeferred<Response>();
      download.mockImplementationOnce(() => {
        started.resolve();
        return file.promise;
      });
      const old = verify();
      await started.promise;
      const next = Buffer.concat([snapshot, Buffer.from('\n')]);
      const nextDigest = createHash('sha256').update(next).digest('hex');
      fetch.mockResolvedValueOnce(new Response(next));
      if (failure === 'new') {
        download.mockResolvedValueOnce(new Response('changed'));
        await expect(verify(true)).rejects.toMatchObject(
          goldenFailure('compose_digest'),
        );
      } else {
        expect((await verify(true)).digest).toBe(nextDigest);
      }
      if (failure === 'old') {
        file.reject(new Error('offline'));
        await expect(old).rejects.toMatchObject(goldenFailure('unavailable'));
      } else {
        file.resolve(new Response(first));
        expect((await old).digest).toBe(
          createHash('sha256').update(snapshot).digest('hex'),
        );
      }
      expect((await verify()).digest).toBe(nextDigest);
      expect(signature).toHaveBeenCalledTimes(2);
      expect(download).toHaveBeenCalledTimes(failure === 'new' ? 3 : 2);
    },
  );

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

  test('downloads only the catalog and signature for unmanaged deployments', async () => {
    mockSignature();
    const fetch = blockFetch()
      .mockResolvedValueOnce(new Response(new Uint8Array(snapshot)))
      .mockResolvedValueOnce(new Response('{}'));
    const catalog = await fetchGoldenMeasurementsCatalog(evidence);
    expect(catalog.exportMaterials().composeFiles).toEqual([]);
    expect(fetch.mock.calls.map(([input]) => input)).toEqual([
      defaultCatalog,
      `${defaultCatalog}.sigstore.json`,
    ]);
    for (const [, init] of fetch.mock.calls) {
      expect(init?.credentials).toBe('omit');
      expect(init?.headers).toBeUndefined();
    }
  });

  test('fetches the catalog before checking the deployment App ID', async () => {
    const { fetch } = onlineVerifier();
    const input = {
      gateway: gatewayReport('ab', '00'.repeat(20)),
      models: evidence.models,
    };
    const catalog = await fetchGoldenMeasurementsCatalog({
      ...input,
      url: customCatalog,
    });
    await expect(
      verifyGoldenMeasurements({ ...input, catalog }),
    ).rejects.toMatchObject(goldenFailure('keys'));
    expect(fetch).toHaveBeenCalledTimes(2);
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
      await expect(fetchGoldenMeasurementsCatalog(input)).rejects.toMatchObject(
        error,
      );
      expect(fetch).not.toHaveBeenCalled();
      expect(verifier).not.toHaveBeenCalled();
    },
  );

  test('rejects a missing Gateway signer before network or custom policy work', async () => {
    const fetch = blockFetch();
    const gateway = {
      ...evidence.gateway,
      signer: { ...evidence.gateway.signer, signingAddress: '' },
    };
    const input = { ...evidence, gateway };
    const verifier = jest.fn();
    const error = goldenFailure('invalid_evidence');
    await expect(fetchGoldenMeasurementsCatalog(input)).rejects.toMatchObject(
      error,
    );
    await expect(
      verifyGoldenMeasurements({ ...input, verifier }),
    ).rejects.toMatchObject(error);
    await expect(
      createDefaultGoldenMeasurementsVerifier()(input),
    ).rejects.toMatchObject(error);
    expect(fetch).not.toHaveBeenCalled();
    expect(verifier).not.toHaveBeenCalled();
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
    ).rejects.toThrow(failure.message);
    expect(verifier).toHaveBeenCalledWith({
      ...evidence,
      forceRefresh: false,
      isRetry: false,
    });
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

  test('treats a shared download as fresh, even when both checks fail', async () => {
    const { verifier, signature, fetch } = onlineVerifier();
    const mismatch = { ...evidence, gateway: gatewayReport('cd'), verifier };
    await Promise.all(
      [1, 2].map(() =>
        expect(verifyGoldenMeasurements(mismatch)).rejects.toMatchObject(
          goldenFailure('image'),
        ),
      ),
    );
    expect(signature).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  test('refreshes a cached catalog once on a policy mismatch', async () => {
    const { verifier, signature, fetch } = onlineVerifier();
    const summary = await verifyGoldenMeasurements({ ...evidence, verifier });
    expect(await verifyGoldenMeasurements({ ...evidence, verifier })).toEqual(
      summary,
    );
    expect(signature).toHaveBeenCalledTimes(1);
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

function acceptReports({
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

test.each(retryCases)(
  'Golden mismatch classification for $reason',
  ({ reason, catalog, attestations }) => {
    const error = new VerificationError({
      code: 'policy.golden_measurements',
      details: { reason },
    });
    expect(canRefreshGolden(error, 'catalog')).toBe(catalog);
    expect(canRefreshGolden(error, 'attestations')).toBe(attestations);
  },
);

describe('Golden Measurements verifier and client', () => {
  test('a cached mismatch retries once with fresh evidence before rejecting Chat', async () => {
    const gateway = createTestGateway();
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const failure = new VerificationError({
      code: 'policy.golden_measurements',
      details: { reason: 'keys' },
    });
    const verifier = jest.fn(acceptReports);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: verifier,
    });
    await client.verifyDeployment(model);
    verifier.mockImplementation(() => {
      throw failure;
    });
    const error = await client.chat.completions
      .create({ model, messages: [{ role: 'user', content: 'test' }] })
      .catch((error: Error) => error.cause);
    expect(error).toMatchObject(goldenFailure('keys'));
    if (!(error instanceof VerificationError) || !error.partialResult)
      throw new Error('Missing verified evidence');
    expect(verifier).toHaveBeenCalledTimes(3);
    const [[initial], [cached], [retry]] = verifier.mock.calls;
    expect(cached).toEqual(initial);
    expect(initial).toMatchObject({ forceRefresh: false, isRetry: false });
    expect(retry).toMatchObject({ forceRefresh: false, isRetry: true });
    expect(retry.gateway.report.nonce).not.toBe(initial.gateway.report.nonce);
    expect(error.partialResult).toMatchObject({
      gateway: retry.gateway,
      models: retry.models,
    });
    expect(error.partialResult).not.toHaveProperty('goldenMeasurements');
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 2,
      modelAttestationRequests: 2,
      completionRequests: 0,
    });
  });

  test('Golden rejects the second verified model before Chat even when the first matches', async () => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const catalog = await fixtureCatalog();
    const otherRtMr1 = Buffer.alloc(48, 9);
    const compose = appCompose();
    const mrConfigId = Buffer.concat([
      Buffer.from([1]),
      sha256(compose),
      Buffer.alloc(15),
    ]);
    const quotes = new Map<
      string,
      ReturnType<typeof gateway.tdxQuoteVerifier>
    >();
    jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const response = await gateway.fetch(input, init);
      if (
        new URL(new Request(input, init).url).pathname !==
        '/v1/attestation/report'
      )
        return response;
      const body = await response.json();
      const isModel = Boolean(body.model_attestations);
      // Bind the fixture deployment to the quote before ordinary event-log replay.
      const eventLog = [
        createRuntimeEvent('app-id', (isModel ? '11' : '22').repeat(20)),
        createRuntimeEvent('mr-kms', runtimeMeasurements.mrKms),
        createRuntimeEvent('os-image-hash', (isModel ? '55' : '66').repeat(32)),
        createRuntimeEvent('system-ready'),
      ];
      const rtMr3 = replayRtmr3(eventLog);
      const reports = body.model_attestations ?? [body.gateway_attestation];
      for (const [i, report] of reports.entries()) {
        report.info = { vm_config: vm, tcb_info: { app_compose: compose } };
        report.event_log = eventLog;
        quotes.set(report.intel_quote, {
          ...gateway.tdxQuoteVerifier(report.intel_quote),
          mrConfigId,
          rtMr3,
          bootMeasurements:
            i === 1
              ? { ...bootMeasurements, rtMr1: otherRtMr1 }
              : bootMeasurements,
        });
      }
      return Response.json(body);
    });
    const intel = jest.fn(
      (id: string) => quotes.get(id) ?? gateway.tdxQuoteVerifier(id),
    );
    const client = new InferenceClient({
      ...inferenceClientOptions({ ...gateway, tdxQuoteVerifier: intel }),
      goldenMeasurements: createDefaultGoldenMeasurementsVerifier({ catalog }),
    });
    const error = await client.chat.completions
      .create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      })
      .catch((err: Error) => err.cause);
    expect(error).toMatchObject(goldenFailure('shape'));
    if (!(error instanceof VerificationError) || !error.partialResult)
      throw new Error('Missing verified evidence');
    const partial = error.partialResult;
    expect(partial).not.toHaveProperty('goldenMeasurements');
    expect(partial.models).toHaveLength(2);
    expect(partial.models[1].bootMeasurements?.rtMr1).toEqual(otherRtMr1);
    await verifyGoldenMeasurements({
      gateway: partial.gateway,
      models: [partial.models[0]],
      catalog,
    });
    expect(intel).toHaveBeenCalledTimes(3);
    expect(gateway.state).toMatchObject({
      gatewayAttestationRequests: 1,
      modelAttestationRequests: 1,
      completionRequests: 0,
    });
  });

  test('deployment hooks cannot change the evidence used by Golden on a cache hit', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const options = inferenceClientOptions(gateway);
    const observations: (string | undefined)[] = [];
    const client = new InferenceClient({
      ...options,
      gatewayVerification: {
        ...options.gatewayVerification,
        policy: {
          deployment({ runtimeMeasurements }) {
            Object.assign(runtimeMeasurements, {
              appId: 'changed by Gateway policy',
            });
          },
        },
      },
      modelVerification: {
        ...options.modelVerification,
        policy: {
          deployment({ deployment }) {
            Object.assign(deployment.runtimeMeasurements, {
              appId: 'changed by model policy',
            });
          },
        },
      },
      goldenMeasurements(input) {
        observations.push(input.gateway.deployment.runtimeMeasurements.appId);
        observations.push(input.models[0].deployment.runtimeMeasurements.appId);
        return acceptReports(input);
      },
    });
    await client.verifyDeployment(model);
    await client.verifyDeployment(model);
    expect(observations).toEqual([undefined, undefined, undefined, undefined]);
    expect(gateway.state.modelAttestationRequests).toBe(1);
  });

  test('a custom verifier can stop inference on cached evidence without a retry', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const failure = new Error('custom policy rejected deployment');
    const verifier = jest.fn(acceptReports);
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: verifier,
    });
    await client.verifyDeployment(model);
    verifier.mockImplementation(() => {
      throw failure;
    });
    const [first] = verifier.mock.calls[0];
    first.gateway.report.vmConfig = vm;
    first.models[0].report.vmConfig = vm;
    const requests = gateway.state.gatewayAttestationRequests;
    const cause = await client.chat.completions
      .create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      })
      .catch((error: Error) => error.cause);
    expect(cause).toMatchObject({ message: failure.message });
    expect(cause).not.toHaveProperty('partialResult');
    expect(verifier).toHaveBeenCalledTimes(2);
    const [second] = verifier.mock.calls[1];
    expect(second.gateway.report.vmConfig).toBeUndefined();
    expect(second.models[0].report.vmConfig).toBeUndefined();
    expect(gateway.state.gatewayAttestationRequests).toBe(requests);
    expect(gateway.state.completionRequests).toBe(0);
  });

  test('Golden uses the boot measurements on both verified reports after copying', async () => {
    const registers = structuredClone(bootMeasurements);
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const options = inferenceClientOptions({
      ...gateway,
      tdxQuoteVerifier: (quote) => ({
        ...gateway.tdxQuoteVerifier(quote),
        bootMeasurements: registers,
      }),
    });
    const check = jest.fn(acceptReports);
    const client = new InferenceClient({
      ...options,
      goldenMeasurements: check,
    });
    const exposed = await client.verifyDeployment(model);
    expect(exposed.gateway.bootMeasurements).toEqual(bootMeasurements);
    expect(exposed.models[0].bootMeasurements).toEqual(bootMeasurements);
    exposed.models[0].bootMeasurements?.mrTd.fill(0);
    for (const register of Object.values(registers)) register.fill(0);
    check.mockClear();
    const again = await client.verifyDeployment(model);
    expect(again.gateway.bootMeasurements).toEqual(bootMeasurements);
    expect(again.models[0].bootMeasurements).toEqual(bootMeasurements);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    const [input] = check.mock.calls[0];
    expect(input.gateway.bootMeasurements).toEqual(bootMeasurements);
    expect(input.models[0].bootMeasurements).toEqual(bootMeasurements);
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
      const check = jest.fn(acceptReports);
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        goldenMeasurements: check,
      });
      const completion = await client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      });
      const receipt = await client.verifyResponse(completion.id);
      expect(receipt.signatureKind).toBe(kind);
      if (receipt.signatureKind === 'provider_tee') {
        expect(receipt.attestations).toHaveLength(2);
        for (const { report } of receipt.attestations) report.vmConfig = vm;
      } else {
        receipt.attestation.report.vmConfig = vm;
      }
      check.mockClear();
      await client.verifyDeployment(model);
      const [input] = check.mock.calls[0];
      for (const proof of [input.gateway, ...input.models]) {
        expect(proof.report.vmConfig).toBeUndefined();
      }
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
    const verifier = createDefaultGoldenMeasurementsVerifier({ catalog: g });
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: (input) =>
        verifier({
          ...input,
          gateway: gatewayReport('cd'),
          models: [modelReport()],
        }),
    });
    await client.verifyDeployment(model);
    const fixed = await client.verifyDeployment(model, { forceRefresh: true });
    expect(fixed.goldenMeasurements?.digest).toBe(g.digest);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    now.mockReturnValue(boundary);
    await expect(
      client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      }),
    ).rejects.toMatchObject({
      cause: goldenFailure('image'),
    });
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
    expect(gateway.state.completionRequests).toBe(0);
  });

  function mockCatalogDownloads(
    source?: string,
    gateway = createTestGateway(),
  ) {
    const requests = { catalogs: 0, bundles: 0 };
    const url = source === undefined ? defaultCatalog : customCatalog;
    const suffix = source === undefined ? '' : query;
    const signature = mockSignature();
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
    return { gateway, requests, signature };
  }

  test('goldenMeasurements true reuses the catalog only within one client', async () => {
    const { gateway, requests } = mockCatalogDownloads();
    const match = jest
      .spyOn(GoldenMeasurementsCatalog.prototype, 'match')
      .mockImplementation(async (input) => acceptReports(input));
    const options = {
      ...verifyDeploymentOptions(gateway),
      goldenMeasurements: true,
    };
    const client = new InferenceClient(options);
    const first = await client.verifyDeployment(model);
    expect(first.goldenMeasurements?.models).toHaveLength(1);
    await client.verifyDeployment(model);
    expect(requests.catalogs).toBe(1);
    await new InferenceClient(options).verifyDeployment(model);
    expect(requests.catalogs).toBe(2);
    await verifyDeployment(model, options);
    await verifyDeployment(model, options);
    expect(requests.catalogs).toBe(4);
    expect(match).toHaveBeenCalledTimes(5);
  });

  function refreshClient(source?: string, fixture?: TestGateway) {
    const { gateway, requests, signature } = mockCatalogDownloads(
      source,
      fixture,
    );
    const verify = createDefaultGoldenMeasurementsVerifier({ url: source });
    const reports = { gateway: gatewayReport(), models: [modelReport()] };
    const client = new InferenceClient({
      ...inferenceClientOptions(gateway),
      goldenMeasurements: (input) => verify({ ...input, ...reports }),
    });
    return { client, reports, requests, gateway, signature };
  }

  test.each(['window', 'worker'])(
    'downloads the signed catalog in a %s and reuses a supplied catalog offline',
    async (context) => {
      const scope: { self?: unknown; window?: unknown } = globalThis;
      scope.self = globalThis;
      if (context === 'window') scope.window = globalThis;
      try {
        const { client, reports, requests, signature } = refreshClient();
        const result = await client.verifyDeployment(model);
        expect(result.goldenMeasurements?.gateway.boot).toBe('verified');
        expect(requests).toEqual({ catalogs: 1, bundles: 1 });
        expect(signature).toHaveBeenCalledTimes(1);

        const catalog = await GoldenMeasurementsCatalog.fromSigned(
          snapshot,
          '{}',
        );
        const offline = await verifyGoldenMeasurements({ ...reports, catalog });
        expect(offline.digest).toBe(result.goldenMeasurements?.digest);
        expect(requests).toEqual({ catalogs: 1, bundles: 1 });
      } finally {
        delete scope.window;
        delete scope.self;
      }
    },
  );

  async function failedEvidence(client: InferenceClient, reason: string) {
    const error = await client
      .verifyDeployment(model)
      .catch((err: unknown) => err);
    expect(error).toMatchObject(goldenFailure(reason));
    if (!(error instanceof VerificationError) || !error.partialResult)
      throw new Error('Expected partial evidence on Golden failure');
    return error.partialResult;
  }

  test('a failed attestation refresh reports its own error without the previous evidence', async () => {
    const gateway = createTestGateway();
    const cpu = jest.spyOn(gateway, 'tdxQuoteVerifier');
    const { client, reports, requests } = refreshClient(undefined, gateway);
    const boundary = Date.parse('2025-02-01T00:00:00Z');
    jest.mocked(Date.now).mockReturnValue(boundary - 1000);
    reports.gateway = gatewayReport('cd');
    await client.verifyDeployment(model);

    jest.mocked(Date.now).mockReturnValue(boundary);
    const failure = new VerificationError({ code: 'policy.debug_enabled' });
    cpu.mockImplementationOnce(() => {
      throw failure;
    });
    const error = await client
      .verifyDeployment(model)
      .catch((cause: VerificationError) => cause);
    expect(error).toMatchObject({ failure: failure.failure });
    expect(error).not.toHaveProperty('partialResult', expect.anything());
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    expect(gateway.state.modelAttestationRequests).toBe(1);
    expect(requests.catalogs).toBe(2);
  });

  test('a shared catalog failure isolates evidence across callers and the cached session', async () => {
    const gateway = createTestGateway({ includeSecondModelAttestation: true });
    const { client, signature } = refreshClient(undefined, gateway);
    signature.mockResolvedValueOnce(false);
    const [first, second] = await Promise.all([
      failedEvidence(client, 'signature'),
      failedEvidence(client, 'signature'),
    ]);
    expect(signature).toHaveBeenCalledTimes(1);
    expect(first).toMatchObject({
      gateway: { tcbStatus: 'UpToDate' },
      models: [{ tcbStatus: 'UpToDate' }, { tcbStatus: 'UpToDate' }],
      verifiedAt: Date.now(),
    });
    const original = structuredClone(first);
    first.gateway.report.nonce = 'changed';
    first.models[1].report.nonce = 'changed';
    expect(second).toEqual(original);
    expect(await client.verifyDeployment(model)).toMatchObject(original);
    expect(gateway.state.gatewayAttestationRequests).toBe(1);
    expect(gateway.state.modelAttestationRequests).toBe(1);
  });

  test.each([
    { name: 'production', source: undefined },
    { name: 'custom URL', source: customCatalog + query },
  ])(
    '$name force refresh updates both attestations and the catalog',
    async ({ source }) => {
      const { client, gateway, requests } = refreshClient(source);
      for (const step of refreshSteps) {
        const r = await client.verifyDeployment(model, {
          forceRefresh: step.force,
        });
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
    },
  );

  test('a fresh catalog mismatch refreshes only cached attestations', async () => {
    const { client, gateway, requests, reports, signature } = refreshClient();
    signature.mockResolvedValueOnce(false);
    const cached = await failedEvidence(client, 'signature');
    reports.models = [modelReport({ ...snpMeasurements, appId: 'unknown' })];
    const fresh = await failedEvidence(client, 'keys');
    expect(fresh.gateway.report.nonce).not.toBe(cached.gateway.report.nonce);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
    expect(gateway.state.modelAttestationRequests).toBe(2);
    expect(requests.catalogs).toBe(2);
    expect(requests.bundles).toBe(2);
  });

  test('a cached mismatch refreshes both inputs once', async () => {
    const { client, gateway, requests, reports } = refreshClient();
    const cached = await client.verifyDeployment(model);
    jest.spyOn(Date, 'now').mockReturnValue(cached.verifiedAt + 1);
    reports.models = [modelReport({ ...snpMeasurements, appId: 'unknown' })];
    const fresh = await failedEvidence(client, 'keys');
    expect(fresh.verifiedAt).toBe(Date.now());
    expect(fresh.gateway.report.nonce).not.toBe(cached.gateway.report.nonce);
    expect(fresh.models[0].report.nonce).not.toBe(
      cached.models[0].report.nonce,
    );
    expect(requests.catalogs).toBe(2);
    expect(requests.bundles).toBe(2);
    expect(gateway.state.gatewayAttestationRequests).toBe(2);
  });
});
