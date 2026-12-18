import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SigstoreVerifier } from '@freedomofpress/sigstore-browser';
import composeCases from '../../test-fixtures/golden-compose.json';
import composeRepos from '../../test-fixtures/golden-compose-repos.json';
import snpVm from '../../test-fixtures/golden-snp-vm.json';
import {
  createDefaultGoldenMeasurementsVerifier,
  GoldenMeasurementsCatalog,
  type GoldenMeasurementsReport,
  type GoldenMeasurementsResult,
  InferenceClient,
  VerificationError,
  verifyGoldenMeasurements,
} from '../src';
import {
  checkGoldenBoot,
  composeFileUrl,
  DefaultGoldenMeasurementsVerifier,
  indexComposeFile,
  stripComposeComments,
} from '../src/core/golden';
import {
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

const customCatalog = 'http://localhost:8080/releases/a%20b/catalog.json';
const query = '?version=one%2Btwo&channel=test';

beforeEach(() => {
  jest.spyOn(Date, 'now').mockReturnValue(Date.parse('2025-02-01T00:00:00Z'));
});

afterEach(() => jest.restoreAllMocks());

describe('Golden Measurements catalog', () => {
  test('rejects invalid signatures before reading the schema version', async () => {
    const newer = Buffer.from('{"schema_version":2}');
    await expect(
      GoldenMeasurementsCatalog.fromSigned(newer, '{}'),
    ).rejects.toMatchObject({
      failure: {
        code: 'policy.golden_measurements',
        details: { reason: 'signature' },
      },
    });
    const verify = jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    await expect(
      GoldenMeasurementsCatalog.fromSigned(newer, '{"dsseEnvelope":{}}'),
    ).rejects.toMatchObject({
      failure: { details: { reason: 'signature' } },
    });
    expect(verify).not.toHaveBeenCalled();
  });

  test('checks the signed schema before decoding v1 fields', async () => {
    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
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
    for (const doc of [
      '{}',
      '{"schema_version":"2"}',
      '{"schema_version":0}',
      '{"schema_version":1}',
    ]) {
      await expect(
        GoldenMeasurementsCatalog.fromSigned(Buffer.from(doc), '{}'),
      ).rejects.toMatchObject({
        failure: { details: { reason: 'snapshot' } },
      });
    }
  });

  test('browser clients verify supplied catalog bytes without requesting a GitHub release', async () => {
    Object.defineProperty(globalThis, 'window', {
      configurable: true,
      value: globalThis,
    });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected HTTP'));
    try {
      await expect(
        new DefaultGoldenMeasurementsVerifier().getCatalog(false),
      ).rejects.toMatchObject({
        failure: { details: { reason: 'browser_requires_fixed_catalog' } },
      });
      const verify = jest
        .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
        .mockResolvedValue(true);
      const fixed = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
      const { catalog } = await new DefaultGoldenMeasurementsVerifier({
        catalog: fixed,
      }).getCatalog(false);
      expect(catalog.digest).toBe(
        createHash('sha256').update(snapshot).digest('hex'),
      );
      expect(verify).toHaveBeenCalledTimes(1);
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      Reflect.deleteProperty(globalThis, 'window');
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
    const document = Buffer.from(JSON.stringify(data));
    const verify = jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(
        async (input) =>
          new Response(
            input === customCatalog ? new Uint8Array(document) : '{}',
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
      document,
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
      GoldenMeasurementsCatalog.fromSigned(document, '{}'),
    ).rejects.toMatchObject({
      failure: { details: { reason: 'snapshot' } },
    });
  });

  test('a custom URL still requires a valid signature and never falls back to production', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () => new Response('{}'));
    const cache = new DefaultGoldenMeasurementsVerifier({
      url: customCatalog + query,
      catalogCacheTimeToLiveMs: 0,
    });
    await expect(cache.getCatalog(false)).rejects.toMatchObject({
      failure: { details: { reason: 'signature' } },
    });
    expect(fetch.mock.calls.map(([input]) => input)).toEqual([
      customCatalog + query,
      `${customCatalog}.sigstore.json${query}`,
    ]);
  });

  test('latest release rejects a redirect outside the production repository', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        Response.redirect(
          'https://github.com/other/golden-measurements/releases/tag/prod-2025-01-01',
        ),
      );
    await expect(
      new DefaultGoldenMeasurementsVerifier().getCatalog(false),
    ).rejects.toMatchObject({
      failure: { details: { reason: 'unavailable' } },
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe('Golden Measurements boot verification', () => {
  test('matches a signed boot policy and rejects revoked images or altered registers', async () => {
    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    const g = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
    const deployment = (digest: string) => ({
      runtimeMeasurements,
      appCompose: JSON.stringify({
        docker_compose_file:
          'image: ${IMAGE:-docker.io/library/Demo:tag@sha256:' +
          digest.repeat(32) +
          '}',
      }),
    });
    const bare = deployment('ab');
    bare.appCompose = bare.appCompose.replace('docker.io/', '');
    expect(() =>
      g[checkGoldenBoot]('inference', bootMeasurements, bare, vm),
    ).toThrow(/image/);
    g[checkGoldenBoot]('inference', bootMeasurements, deployment('ab'), vm);
    const mixed = readFileSync(
      resolve(__dirname, '../../test-fixtures/golden-mixed-images.yaml'),
      'utf8',
    );
    expect(() =>
      g[checkGoldenBoot](
        'inference',
        bootMeasurements,
        {
          runtimeMeasurements,
          appCompose: JSON.stringify({ docker_compose_file: mixed }),
        },
        vm,
      ),
    ).toThrow(/image/);
    expect(() =>
      g[checkGoldenBoot]('inference', undefined, deployment('ab'), vm),
    ).toThrow(/shape/);
    expect(() =>
      g[checkGoldenBoot]('inference', bootMeasurements, deployment('cd'), vm),
    ).toThrow(/image/);
    expect(() =>
      g[checkGoldenBoot](
        'inference',
        { ...bootMeasurements, rtMr1: Buffer.alloc(48) },
        deployment('ab'),
        vm,
      ),
    ).toThrow(/shape/);
    expect(() =>
      g[checkGoldenBoot]('cloud_api', bootMeasurements, deployment('ab'), vm),
    ).toThrow(/keys/);
  });

  test('SNP matches one active launch digest and VM shape without TDX registers', async () => {
    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    const catalog = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
    const snp = {
      appId: runtimeMeasurements.appId,
      snpLaunchMeasurement: '01'.repeat(48),
    };
    const deployment = {
      runtimeMeasurements: snp,
      appCompose: JSON.stringify({
        docker_compose_file: `image: demo@sha256:${'ab'.repeat(32)}`,
      }),
    };
    const verify = (measurements = snp, overrides = {}) =>
      catalog[checkGoldenBoot](
        'inference',
        undefined,
        { ...deployment, runtimeMeasurements: measurements },
        JSON.stringify({ ...snpVm, ...overrides }),
      );
    verify();
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const result = await new InferenceClient(
      inferenceClientOptions(gateway),
    ).verify(model);
    const { bootMeasurements: _tdx, ...modelReport } = result.models[0];
    const evidence = {
      gateway: {
        ...result.gateway,
        bootMeasurements,
        report: { ...result.gateway.report, vmConfig: vm },
        deployment: {
          ...deployment,
          runtimeMeasurements: {
            ...runtimeMeasurements,
            appId: '22'.repeat(20),
            osImageHash: '66'.repeat(32),
          },
        },
      },
      models: [
        {
          ...modelReport,
          report: { ...modelReport.report, vmConfig: JSON.stringify(snpVm) },
          deployment,
        },
      ],
    };
    const summary = await verifyGoldenMeasurements({ ...evidence, catalog });
    const fixed = createDefaultGoldenMeasurementsVerifier({ catalog });
    expect(
      await verifyGoldenMeasurements({ ...evidence, verifier: fixed }),
    ).toEqual(summary);
    await expect(
      verifyGoldenMeasurements({ ...evidence, catalog, verifier: fixed }),
    ).rejects.toThrow(TypeError);
    const gatewayOnly = await verifyGoldenMeasurements({
      ...evidence,
      models: [],
      catalog,
    });
    expect(gatewayOnly.gateway).toEqual(summary.gateway);
    expect(gatewayOnly.models).toEqual([]);
    const invalid = {
      ...evidence.models[0],
      deployment: {
        ...deployment,
        runtimeMeasurements: { ...snp, appId: '00'.repeat(20) },
      },
    };
    await expect(
      verifyGoldenMeasurements({
        ...evidence,
        models: [...evidence.models, invalid],
        catalog,
      }),
    ).rejects.toMatchObject({
      failure: { details: { reason: 'keys' } },
    });
    expect(summary.gateway.mrKms).toBe('verified');
    expect(summary.models[0].mrKms).toBe('unavailable');
    expect(() => verify({ ...snp, appId: '00'.repeat(20) })).toThrow(/keys/);
    expect(() =>
      verify({ ...snp, snpLaunchMeasurement: '02'.repeat(48) }),
    ).toThrow(/shape/);
    expect(() => verify(snp, { os_image_hash: '66'.repeat(32) })).toThrow(
      /os_image/,
    );
    for (const sev_snp_measurement of [
      undefined,
      '{',
      '{"guest_features":1}',
      '{"vcpu_type":"EPYC-v4"}',
      '{"vcpu_type":"EPYC-v4","guest_features":true}',
      '{"vcpu_type":"EPYC-v4","guest_features":2}',
      '{"vcpu_type":"EPYC-v3","guest_features":1}',
    ]) {
      expect(() =>
        verify(snp, {
          sev_snp_measurement,
          vcpu_type: 'EPYC-v4',
          guest_features: 1,
        }),
      ).toThrow(/shape/);
    }
    expect(() =>
      catalog[checkGoldenBoot](
        'inference',
        bootMeasurements,
        deployment,
        JSON.stringify(snpVm),
      ),
    ).toThrow(/shape/);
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

  test('Compose files match the signed digest in fixed and online catalogs', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const result = await new InferenceClient(
      inferenceClientOptions(gateway),
    ).verify(model);
    fetch.mockClear();
    const first = readFileSync(
      resolve(__dirname, '../../test-fixtures/golden-managed-build.yaml'),
    );
    const second = Buffer.from('# another file\n');
    const actions = [first, second].map((file, i) => ({
      action: 'compose_up',
      timestamp: '2025-01-31T00:00:00Z',
      file: `prod/${i}.yaml`,
      file_sha256: createHash('sha256').update(file).digest('hex'),
    }));
    const data = JSON.parse(snapshot.toString());
    for (const { file, file_sha256 } of actions) {
      data.compose_files[file_sha256] = {
        valid_from: data.published_at,
        repo: 'https://github.com/Example-Org/compose_files.v2',
        commit: 'a'.repeat(40),
        path: file,
      };
    }
    const report = result.models[0];
    const composeManager = {
      tcbStatus: report.tcbStatus,
      advisoryIds: [],
      runtimeMeasurements: {
        ...runtimeMeasurements,
        instanceId: '44'.repeat(20),
      },
      actions,
    };
    const evidence = {
      ...result,
      models: [
        {
          ...report,
          deployment: {
            ...report.deployment,
            runtimeMeasurements: {
              ...runtimeMeasurements,
              instanceId: '44'.repeat(20),
            },
            composeManager,
          },
        },
      ],
    };
    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    jest
      .spyOn(GoldenMeasurementsCatalog.prototype, checkGoldenBoot)
      .mockImplementation(() => {});
    const document = Buffer.from(JSON.stringify(data));
    const fixed = async (composeFiles: Uint8Array[]) => {
      const catalog = await GoldenMeasurementsCatalog.fromSigned(
        document,
        '{}',
        composeFiles,
      );
      return verifyGoldenMeasurements({ ...evidence, catalog });
    };
    // A revoked gateway takes precedence over the model's missing Compose file.
    jest
      .mocked(GoldenMeasurementsCatalog.prototype[checkGoldenBoot])
      .mockImplementationOnce((kind) => {
        expect(kind).toBe('cloud_api');
        throw new VerificationError({
          code: 'policy.golden_measurements',
          details: { reason: 'image' },
        });
      });
    await expect(fixed([])).rejects.toMatchObject({
      failure: { details: { reason: 'image' } },
    });
    const correctId = composeManager.runtimeMeasurements.instanceId;
    for (const id of ['', '55'.repeat(20)]) {
      composeManager.runtimeMeasurements.instanceId = id;
      await expect(fixed([first, second])).rejects.toMatchObject({
        failure: { details: { reason: 'instance_binding' } },
      });
    }
    composeManager.runtimeMeasurements.instanceId = correctId;
    const measurements = evidence.models[0].deployment.runtimeMeasurements;
    Object.assign(measurements, { snpLaunchMeasurement: '01'.repeat(48) });
    await expect(fixed([first, second])).rejects.toMatchObject({
      failure: { details: { reason: 'unsupported_snp_manager' } },
    });
    Reflect.deleteProperty(measurements, 'snpLaunchMeasurement');
    const up = { ...actions[0], timestamp: '2025-01-31T00:00:00.000000900Z' };
    const down = {
      ...up,
      action: 'compose_down',
      timestamp: '2025-01-31T00:00:00.000000100Z',
    };
    for (const order of [
      [up, down],
      [down, up],
    ]) {
      composeManager.actions = [actions[1], ...order];
      await expect(fixed([second])).rejects.toMatchObject({
        failure: { details: { reason: 'missing_compose_file' } },
      });
    }
    composeManager.actions = actions;
    const summary = await fixed([second, Buffer.from('unused'), first, second]);
    expect(summary.models[0].composeFiles).toEqual(
      actions.map((a) => a.file_sha256).sort(),
    );
    await expect(fixed([first, Buffer.from('changed')])).rejects.toMatchObject({
      failure: { details: { reason: 'missing_compose_file' } },
    });
    expect(fetch).not.toHaveBeenCalled();

    const mixed = readFileSync(
      resolve(__dirname, '../../test-fixtures/golden-mixed-images.yaml'),
    );
    const digest = createHash('sha256').update(mixed).digest('hex');
    const catalog = await GoldenMeasurementsCatalog.fromSigned(
      Buffer.from(
        JSON.stringify({
          ...data,
          compose_files: {
            [digest]: data.compose_files[actions[0].file_sha256],
          },
        }),
      ),
      '{}',
      [mixed],
    );
    composeManager.actions = [{ ...actions[0], file_sha256: digest }];
    await expect(
      verifyGoldenMeasurements({ ...evidence, catalog }),
    ).rejects.toMatchObject({
      failure: { details: { reason: 'image' } },
    });
    composeManager.actions = actions;

    const online = await GoldenMeasurementsCatalog.fromSigned(document, '{}');
    const at = '2030-01-01T00:00:00Z';
    const imagePolicy = JSON.parse(document.toString());
    imagePolicy.images.demo[`sha256:${'ab'.repeat(32)}`].revoked_at = at;
    const pinned = await GoldenMeasurementsCatalog.fromSigned(
      Buffer.from(JSON.stringify(imagePolicy)),
      '{}',
      [first, second],
    );
    const recheck = () =>
      verifyGoldenMeasurements({ ...evidence, catalog: pinned });
    await expect(recheck()).resolves.toBeDefined();
    jest.mocked(Date.now).mockReturnValue(Date.parse(at));
    await expect(recheck()).rejects.toMatchObject({
      failure: { details: { reason: 'image' } },
    });

    data.compose_files[actions[0].file_sha256].revoked_at = at;
    const expiring = await GoldenMeasurementsCatalog.fromSigned(
      Buffer.from(JSON.stringify(data)),
      '{}',
    );
    const clock = jest.spyOn(Date, 'now').mockReturnValue(Date.parse(at) - 1);
    fetch
      .mockImplementationOnce(async () => new Response(first))
      .mockImplementationOnce(async () => {
        clock.mockReturnValue(Date.parse(at));
        return new Response(second);
      });
    jest
      .spyOn(DefaultGoldenMeasurementsVerifier.prototype, 'getCatalog')
      .mockResolvedValueOnce({ catalog: expiring, cached: false })
      .mockResolvedValueOnce({ catalog: online, cached: false });
    await expect(verifyGoldenMeasurements(evidence)).rejects.toMatchObject({
      failure: { details: { reason: 'compose_file' } },
    });
    clock.mockRestore();
    fetch.mockResolvedValueOnce(new Response('changed'));
    await expect(verifyGoldenMeasurements(evidence)).rejects.toMatchObject({
      failure: { details: { reason: 'compose_digest' } },
    });
    expect(fetch).toHaveBeenCalledWith(
      `https://raw.githubusercontent.com/Example-Org/compose_files.v2/${'a'.repeat(40)}/prod/0.yaml`,
      expect.anything(),
    );
  });
});

describe('Golden Measurements verifier and client', () => {
  test('standalone verification reuses a configured verifier and refreshes a stale catalog once', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const evidence = await new InferenceClient(
      inferenceClientOptions(gateway),
    ).verify(model);
    fetch
      .mockClear()
      .mockImplementation(
        async (input) =>
          new Response(
            input === customCatalog ? new Uint8Array(snapshot) : '{}',
          ),
      );
    const signature = jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    const check = jest
      .spyOn(GoldenMeasurementsCatalog.prototype, checkGoldenBoot)
      .mockImplementation(() => {});
    const verifier = createDefaultGoldenMeasurementsVerifier({
      url: customCatalog,
    });
    const summary = await verifyGoldenMeasurements({ ...evidence, verifier });
    expect(await verifyGoldenMeasurements({ ...evidence, verifier })).toEqual(
      summary,
    );
    expect(signature).toHaveBeenCalledTimes(1);
    check.mockRestore();
    await expect(
      verifyGoldenMeasurements({ ...evidence, verifier }),
    ).rejects.toMatchObject({
      failure: { code: 'policy.golden_measurements' },
    });
    expect(signature).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledTimes(4);
  });

  test('standalone and client checks share the verifier cache and honor a forced refresh', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    const signature = jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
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

  test('a custom verifier replaces Golden checks and can stop inference without a retry', async () => {
    const gateway = createTestGateway({ attestationSupported: true });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(gateway.fetch);
    const options = inferenceClientOptions(gateway);
    const { gateway: report, models } = await new InferenceClient(
      options,
    ).verify(model);
    const evidence = { gateway: report, models };
    fetch.mockClear();
    const failure = new Error('custom policy rejected deployment');
    const verifier = jest.fn(
      (_input: typeof evidence): GoldenMeasurementsResult => {
        throw failure;
      },
    );
    await expect(
      verifyGoldenMeasurements({ ...evidence, verifier }),
    ).rejects.toBe(failure);
    expect(verifier).toHaveBeenCalledWith(evidence);
    for (const rejected of [undefined, false]) {
      await expect(
        verifyGoldenMeasurements({
          ...evidence,
          verifier: () => rejected as never,
        }),
      ).rejects.toMatchObject({
        failure: { details: { reason: 'invalid_result' } },
      });
    }
    expect(fetch).not.toHaveBeenCalled();
    const client = new InferenceClient({
      ...options,
      goldenMeasurements: verifier,
    });
    const passed: GoldenMeasurementsReport = {
      boot: 'verified',
      mrKms: 'verified',
    };
    verifier.mockReturnValueOnce({
      schemaVersion: 1,
      digest: 'ab'.repeat(32),
      publishedAt: '2025-02-01T00:00:00Z',
      gateway: passed,
      models: models.map(() => passed),
    });
    await client.verify(model);
    const [first] = verifier.mock.calls[1];
    first.gateway.report.vmConfig = vm;
    first.models[0].report.vmConfig = vm;
    const requests = gateway.state.gatewayAttestationRequests;
    await expect(
      client.chat.completions.create({
        model,
        messages: [{ role: 'user', content: 'test' }],
      }),
    ).rejects.toMatchObject({ cause: failure });
    expect(verifier).toHaveBeenCalledTimes(3);
    const [second] = verifier.mock.calls[2];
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

    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    const catalog = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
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
      jest
        .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
        .mockResolvedValue(true);
      const catalog = await GoldenMeasurementsCatalog.fromSigned(
        snapshot,
        '{}',
      );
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
    jest
      .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
      .mockResolvedValue(true);
    const g = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
    expect(g.digest).toBe(createHash('sha256').update(snapshot).digest('hex'));
    const gateway = createTestGateway({ attestationSupported: true });
    jest.spyOn(globalThis, 'fetch').mockImplementation(gateway.fetch);
    const boundary = Date.parse('2025-02-01T00:00:00Z');
    const now = jest.spyOn(Date, 'now').mockReturnValue(boundary - 1);
    const original = g[checkGoldenBoot].bind(g);
    const check = jest.spyOn(g, checkGoldenBoot).mockImplementation(() =>
      original(
        'inference',
        bootMeasurements,
        {
          runtimeMeasurements,
          appCompose: JSON.stringify({
            docker_compose_file: `image: demo@sha256:${'cd'.repeat(32)}`,
          }),
        },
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
      cause: {
        failure: {
          code: 'policy.golden_measurements',
          details: { reason: 'image' },
        },
      },
    });
    expect(check).toHaveBeenCalledTimes(2);
    expect(gateway.state.gatewayAttestationRequests).toBe(3);
    expect(gateway.state.completionRequests).toBe(0);
  });

  test.each([
    {
      source: undefined,
      url: 'https://github.com/nearai/golden-measurements/releases/download/prod-2025-01-01.1/golden-measurements.json',
      query: '',
    },
    { source: customCatalog + query, url: customCatalog, query },
  ])(
    'verify refreshes evidence and $url together and retries cached mismatches once',
    async ({ source, url, query }) => {
      jest
        .spyOn(SigstoreVerifier.prototype, 'verifyArtifact')
        .mockResolvedValue(true);
      const golden = await GoldenMeasurementsCatalog.fromSigned(snapshot, '{}');
      const check = jest
        .spyOn(golden, checkGoldenBoot)
        .mockImplementation(() => {});
      const gateway = createTestGateway({ attestationSupported: true });
      let catalogs = 0;
      let bundles = 0;
      let releases = 0;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          if (
            input ===
            'https://github.com/nearai/golden-measurements/releases/latest'
          ) {
            expect(init?.redirect).toBe('manual');
            expect(init?.method).toBe('HEAD');
            return Response.redirect(
              'https://github.com/nearai/golden-measurements/releases/tag/prod-2025-01-01.' +
                ++releases,
            );
          }
          const pinned =
            source === undefined
              ? url.replace(
                  'prod-2025-01-01.1',
                  'prod-2025-01-01.' + (catalogs + 1),
                )
              : url;
          const pinnedBundle =
            source === undefined
              ? url.replace(
                  'prod-2025-01-01.1',
                  'prod-2025-01-01.' + (bundles + 1),
                )
              : url;
          if (
            input === pinned + query ||
            input === pinnedBundle + '.sigstore.json' + query
          ) {
            expect(init?.credentials).toBe('omit');
            expect(init?.headers).toBeUndefined();
            if (input === pinned + query) {
              catalogs++;
              return new Response(new Uint8Array(snapshot));
            }
            bundles++;
            return new Response('{}');
          }
          return gateway.fetch(input, init);
        });
      jest
        .spyOn(GoldenMeasurementsCatalog, 'fromSigned')
        .mockResolvedValue(golden);
      const verifier =
        source === undefined
          ? createDefaultGoldenMeasurementsVerifier()
          : createDefaultGoldenMeasurementsVerifier({ url: source });
      const client = new InferenceClient({
        ...inferenceClientOptions(gateway),
        goldenMeasurements: verifier,
      });
      const steps = JSON.parse(
        readFileSync(
          resolve(__dirname, '../../test-fixtures/golden-refresh.json'),
          'utf8',
        ),
      );
      for (const step of steps) {
        const r = await client.verify(model, { forceRefresh: step.force });
        const result: GoldenMeasurementsResult | undefined =
          r.goldenMeasurements;
        const report: GoldenMeasurementsReport | undefined = result?.gateway;
        expect(result?.digest).toBe(golden.digest);
        expect(report?.boot).toBe('verified');
        expect(catalogs).toBe(step.catalogs);
        expect(bundles).toBe(step.catalogs);
        expect(releases).toBe(source === undefined ? step.catalogs : 0);
        expect(gateway.state.gatewayAttestationRequests).toBe(
          step.attestations,
        );
      }
      check.mockRestore();
      await expect(client.verify(model)).rejects.toMatchObject({
        failure: { code: 'policy.golden_measurements' },
      });
      expect(catalogs).toBe(4);
      expect(bundles).toBe(4);
      expect(gateway.state.gatewayAttestationRequests).toBe(4);
    },
  );
});
