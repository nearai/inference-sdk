import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type {
  AttestationClientOptions,
  CompletionSignature,
  VerifiedModelAttestation,
} from '../src';
import {
  AttestationClient,
  InferenceClient,
  findModelAttestationsForSignature,
  findModelAttestationForSignature,
} from '../src';
import {
  createCloudApiRequestConfiguration,
  mergeCloudApiRequestHeaders,
  supportsNearModelAttestation,
} from '../src/core/cloud-api';
import {
  AttestationClient as NodeAttestationClient,
  InferenceClient as NodeInferenceClient,
} from '../src/node';
import catalog from '../../test-fixtures/model-catalog.json';
import list from '../../test-fixtures/model-list.json';
import { createModelAttestation } from './fixtures';

const baseUrl = 'https://cloud-api.near.ai/v1';
const signingAddress = `0x${'22'.repeat(20)}`;
const ohttpWireAttestation = {
  signing_algo: 'ed25519',
  signing_key: '55'.repeat(32),
  key_config: '010020',
  signature: '66'.repeat(64),
};

type RequestAuthenticationCase = {
  name: string;
  options: AttestationClientOptions;
  expectedAuthorization: string | null;
};

function modelSignature(
  modelSigningAddress = signingAddress,
): CompletionSignature & { signer: { signingAlgo: 'ecdsa' } } {
  return {
    kind: 'provider_tee',
    signedText: 'canonical-model:request:response',
    signature: '00',
    signer: { signingAlgo: 'ecdsa', signingAddress: modelSigningAddress },
  };
}

function gatewaySignature(): CompletionSignature {
  return {
    kind: 'gateway',
    signedText: 'request:response',
    signature: '00',
    signer: { signingAlgo: 'ecdsa', signingAddress },
  };
}

function verifiedModelAttestation(
  overrides: Partial<VerifiedModelAttestation> = {},
): VerifiedModelAttestation {
  return {
    signer: { signingAlgo: 'ecdsa', signingAddress },
    tcbStatus: 'UpToDate',
    advisoryIds: [],
    deployment: { appCompose: '{}', runtimeMeasurements: {} },
    deploymentProvenance: 'not_checked',
    gpuEvidence: 'not_provided',
    report: createModelAttestation(),
    ...overrides,
  };
}

function cloudAttestation(
  requestNonce: string,
  overrides: Record<string, unknown> = {},
) {
  return {
    request_nonce: requestNonce,
    signing_algo: 'ecdsa',
    signing_address: signingAddress,
    intel_quote: 'aa',
    event_log: [],
    info: { tcb_info: { app_compose: '{}' } },
    tls_cert_fingerprint: '33'.repeat(32),
    ...overrides,
  };
}

function modelReport(
  requestNonce: string,
  attestations: unknown[] = [
    cloudAttestation(requestNonce, { report_data: '44'.repeat(64) }),
  ],
) {
  return { model_attestations: attestations };
}

function gatewayReport(
  requestNonce: string,
  overrides: Record<string, unknown> = {},
) {
  return {
    gateway_attestation: cloudAttestation(requestNonce, {
      signing_algo: 'ed25519',
      signing_address: '55'.repeat(32),
      report_data: '00'.repeat(64),
      ...overrides,
    }),
  };
}

function completionSignature(
  kind: CompletionSignature['kind'],
  signingAlgo: CompletionSignature['signer']['signingAlgo'] = 'ecdsa',
) {
  const signatureSigningAddress =
    signingAlgo === 'ecdsa' ? signingAddress : '66'.repeat(32);
  return {
    text:
      kind === 'provider_tee'
        ? 'canonical-model:request:response'
        : 'request:response',
    signature: '00',
    signing_address: signatureSigningAddress,
    signing_algo: signingAlgo,
    signature_kind: kind,
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status });
}

function cloudFor(
  response: (request: Request) => Response,
  options: AttestationClientOptions = { baseUrl, apiKey: 'test' },
) {
  let lastRequest: Request | undefined;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    lastRequest = new Request(input, init);
    return response(lastRequest);
  });
  const client = new AttestationClient(options);

  return {
    client,
    request(): Request {
      if (lastRequest === undefined) {
        throw new Error('Expected a Cloud API request');
      }
      return lastRequest;
    },
  };
}

function requestNonce(request: Request): string {
  const value = new URL(request.url).searchParams.get('nonce');
  if (value === null) {
    throw new Error('Expected the Cloud API request to include a nonce');
  }
  return value;
}

afterEach(() => {
  jest.restoreAllMocks();
});

test('lists and retrieves models without inference preflight', async () => {
  const requests: string[] = [];
  let sentApiKey = false;
  await using server = createServer((req, res) => {
    requests.push(`${req.method} ${req.url} ${req.headers.authorization}`);
    sentApiKey ||= 'api-key' in req.headers;
    const path = req.url?.split('?')[0];
    if (path === '/v1/models') res.end(JSON.stringify(list));
    else if (path === '/v1/model/list') res.end(JSON.stringify(catalog));
    else res.end(JSON.stringify(catalog.models[0]));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const client = new InferenceClient({
    baseUrl: `http://127.0.0.1:${port}/v1`,
    apiKey: 'test',
    headers: { 'Api-Key': 'fallback' },
    e2ee: true,
  });
  expect(await client.models.list()).toEqual(list);
  expect(await client.models.listCatalog({ limit: 1, offset: 0 })).toEqual(
    catalog,
  );
  expect(await client.models.retrieve('example/model')).toEqual(
    catalog.models[0],
  );
  expect(sentApiKey).toBe(false);
  expect(requests).toEqual([
    'GET /v1/models Bearer test',
    'GET /v1/model/list?limit=1&offset=0 Bearer test',
    'GET /v1/model/example%2Fmodel Bearer test',
  ]);
});

test('treats optional null model fields as absent', async () => {
  const model = {
    ...list.data[0],
    name: null,
    pricing: { ...list.data[0].pricing, input_cache_read: null },
  };
  const entry = {
    ...catalog.models[0],
    cacheReadCostPerToken: null,
    metadata: { ...catalog.models[0].metadata, modelIcon: null },
  };
  jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(Response.json({ ...list, data: [model] }))
    .mockResolvedValueOnce(Response.json({ ...catalog, models: [entry] }))
    .mockResolvedValueOnce(Response.json(entry));
  const client = new InferenceClient();
  expect(await client.models.list()).toStrictEqual(list);
  expect(await client.models.listCatalog()).toStrictEqual(catalog);
  expect(await client.models.retrieve('example/model')).toStrictEqual(
    catalog.models[0],
  );
});

test('uses a custom Api-Key for model requests without a configured key', async () => {
  const fetch = jest
    .spyOn(globalThis, 'fetch')
    .mockResolvedValue(Response.json(list));
  const client = new InferenceClient({ headers: { 'Api-Key': 'custom' } });
  await client.models.list();
  const request = fetch.mock.calls[0][0] as Request;
  expect(request.headers.get('api-key')).toBe('custom');
});

test('rejects empty model IDs returned by the model endpoints', async () => {
  const badList = { ...list, data: [{ ...list.data[0], id: '' }] };
  const badPage = {
    ...catalog,
    models: [{ ...catalog.models[0], modelId: '' }],
  };
  await using server = createServer((req, res) => {
    if (req.url === '/v1/models') res.end(JSON.stringify(badList));
    else if (req.url === '/v1/model/list') res.end(JSON.stringify(badPage));
    else res.end(JSON.stringify(badPage.models[0]));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const client = new InferenceClient({
    baseUrl: `http://127.0.0.1:${port}/v1`,
    apiKey: 'test',
  });
  const invalid = { failure: { code: 'api.invalid_response' } };
  await expect(client.models.list()).rejects.toMatchObject(invalid);
  await expect(client.models.listCatalog()).rejects.toMatchObject(invalid);
  await expect(client.models.retrieve('example/model')).rejects.toMatchObject(
    invalid,
  );
});

test.each(['', '.', '..'])(
  'rejects invalid model path %j before retrieval',
  async (model) => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error());
    await expect(
      new InferenceClient().models.retrieve(model),
    ).rejects.toMatchObject({
      failure: { code: 'api.invalid_input' },
    });
    expect(fetch).not.toHaveBeenCalled();
  },
);

describe('request authentication', () => {
  test.each<RequestAuthenticationCase>([
    {
      name: 'uses the configured API key over both Authorization headers',
      options: {
        apiKey: 'direct-key',
        headers: { Authorization: 'Bearer proxy-token', 'x-tenant': 'default' },
      },
      expectedAuthorization: 'Bearer direct-key',
    },
    {
      name: 'keeps proxy authentication when OpenAI adds its Authorization header',
      options: {
        headers: { Authorization: 'Bearer proxy-token', 'x-tenant': 'default' },
      },
      expectedAuthorization: 'Bearer proxy-token',
    },
    {
      name: 'omits request authorization when none is configured',
      options: { headers: { 'x-tenant': 'default' } },
      expectedAuthorization: null,
    },
  ])('$name', ({ options, expectedAuthorization }) => {
    const configuration = createCloudApiRequestConfiguration(options);
    const headers = mergeCloudApiRequestHeaders({
      configuration,
      requestHeaders: {
        authorization: 'Bearer openai-key',
        'x-tenant': 'request-tenant',
      },
    });

    expect(headers.get('authorization')).toBe(expectedAuthorization);
    expect(headers.get('x-tenant')).toBe('request-tenant');
  });
});

describe('AttestationClient', () => {
  test('constructs Gateway clients without options', () => {
    expect(() => new AttestationClient()).not.toThrow();
    expect(() => new NodeAttestationClient()).not.toThrow();
    expect(() => new InferenceClient()).not.toThrow();
    expect(() => new NodeInferenceClient()).not.toThrow();
  });

  test.each([AttestationClient, NodeAttestationClient])(
    'omits Gateway authentication and retains model/signature authentication with %p',
    async (Client) => {
      for (const apiKey of [undefined, 'test']) {
        for (const headers of [
          undefined,
          {
            Authorization: 'Bearer custom',
            'Api-Key': 'custom-api-key',
            'X-API-Key': 'custom-x-api-key',
            'X-Tenant': 'tenant',
          },
        ]) {
          const requests: Request[] = [];
          jest
            .spyOn(globalThis, 'fetch')
            .mockImplementation(async (input, init) => {
              const request = new Request(input, init);
              requests.push(request);
              const url = new URL(request.url);
              if (url.pathname.includes('/signature/')) {
                return jsonResponse(completionSignature('gateway'));
              }
              if (!url.searchParams.has('model')) {
                for (const name of ['authorization', 'api-key', 'x-api-key']) {
                  expect(request.headers.has(name)).toBe(false);
                }
              } else {
                expect(request.headers.get('authorization')).toBe(
                  apiKey ? 'Bearer test' : headers ? 'Bearer custom' : null,
                );
              }
              expect(request.headers.get('x-tenant')).toBe(
                headers ? 'tenant' : null,
              );
              return jsonResponse(
                url.searchParams.has('model')
                  ? modelReport(requestNonce(request))
                  : gatewayReport(requestNonce(request), {
                      tls_cert_fingerprint: null,
                    }),
              );
            });
          const client = new Client({
            baseUrl: 'http://gateway.test/v1',
            apiKey,
            headers,
          });
          await client.fetchGatewayAttestation({
            includeSpkiFingerprint: false,
          });
          await client.fetchModelAttestations({ model: 'test' });
          await client.fetchCompletionSignature({ completionId: 'test' });
          expect(requests).toHaveLength(3);
          expect(requests[2].headers.get('authorization')).toBe(
            apiKey ? 'Bearer test' : headers ? 'Bearer custom' : null,
          );
        }
      }
    },
  );

  test.each([undefined, 'other-org-key', 'allowed-org-key'])(
    'preserves organization authorization for unlisted model reports (key: %s)',
    async (apiKey) => {
      const api = cloudFor(
        (request) => {
          const url = new URL(request.url);
          if (!url.searchParams.has('model')) {
            expect(request.headers.has('authorization')).toBe(false);
            return jsonResponse(
              gatewayReport(requestNonce(request), {
                tls_cert_fingerprint: null,
              }),
            );
          }
          expect(url.searchParams.get('model')).toBe('unlisted-model');
          if (
            request.headers.get('authorization') !== 'Bearer allowed-org-key'
          ) {
            return jsonResponse({ error: { message: 'Unknown model' } }, 400);
          }
          return jsonResponse(modelReport(requestNonce(request)));
        },
        { baseUrl, apiKey },
      );
      await api.client.fetchGatewayAttestation();
      const report = api.client.fetchModelAttestations({
        model: 'unlisted-model',
      });
      if (apiKey === 'allowed-org-key') {
        expect((await report).attestations).toHaveLength(1);
      } else {
        await expect(report).rejects.toMatchObject({
          failure: { code: 'api.http_status', details: { status: 400 } },
        });
      }
    },
  );

  test.each(['not a URL', '/v1', 'ftp://cloud.example/v1'])(
    'rejects an invalid base URL: %s',
    (invalidBaseUrl) => {
      expect(
        () =>
          new AttestationClient({ apiKey: 'test', baseUrl: invalidBaseUrl }),
      ).toThrow(
        expect.objectContaining({
          failure: expect.objectContaining({
            code: 'api.invalid_input',
            details: expect.objectContaining({
              field: 'baseUrl',
              reason: 'invalid_url',
              expected: 'an absolute HTTP(S) URL without a query or fragment',
            }),
          }),
        }),
      );
    },
  );

  test.each([
    ['query', 'https://cloud.example/v1?tenant=example'],
    ['fragment', 'https://cloud.example/v1#attestation'],
  ])('rejects a base URL with a %s', (_kind, invalidBaseUrl) => {
    expect(
      () => new AttestationClient({ apiKey: 'test', baseUrl: invalidBaseUrl }),
    ).toThrow(
      expect.objectContaining({
        failure: {
          code: 'api.invalid_input',
          details: {
            field: 'baseUrl',
            reason: 'invalid_url',
            expected: 'an absolute HTTP(S) URL without a query or fragment',
          },
        },
      }),
    );
  });

  test('reports an invalid API key as client input', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected request'));
    const client = new AttestationClient({
      apiKey: 'invalid\nheader',
      baseUrl,
    });

    await expect(
      client.fetchCompletionSignature({ completionId: 'test' }),
    ).rejects.toMatchObject({
      name: 'ApiError',
      failure: {
        code: 'api.invalid_input',
        details: {
          field: 'apiKey',
          reason: 'invalid_header_value',
          expected: 'an HTTP header value',
        },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test('uses configured headers when no direct API key is provided', async () => {
    const api = cloudFor(
      (request) =>
        jsonResponse(
          gatewayReport(requestNonce(request), { tls_cert_fingerprint: null }),
        ),
      {
        baseUrl,
        headers: { 'x-aggregator-token': 'browser-token' },
      },
    );

    await api.client.fetchGatewayAttestation();

    expect(api.request().headers.get('x-aggregator-token')).toBe(
      'browser-token',
    );
    expect(api.request().headers.get('authorization')).toBeNull();
  });

  test('omits configured authentication from Gateway attestation', async () => {
    const api = cloudFor(
      (request) =>
        jsonResponse(
          gatewayReport(requestNonce(request), { tls_cert_fingerprint: null }),
        ),
      {
        baseUrl,
        apiKey: 'direct-key',
        headers: {
          authorization: 'Bearer aggregator-token',
          'Api-Key': 'api-key',
          'X-API-Key': 'x-api-key',
          'x-tenant-id': 'tenant-a',
        },
      },
    );

    await api.client.fetchGatewayAttestation();

    for (const name of ['authorization', 'api-key', 'x-api-key']) {
      expect(api.request().headers.has(name)).toBe(false);
    }
    expect(api.request().headers.get('x-tenant-id')).toBe('tenant-a');
  });

  describe('model metadata', () => {
    test('rejects a redirect when fetching evidence', async () => {
      await using server = createServer((request, response) => {
        if (request.url === '/model/model') {
          response.writeHead(302, { location: '/redirected' }).end();
        } else {
          response.end(
            JSON.stringify({
              metadata: { providerType: 'vllm', attestationSupported: true },
            }),
          );
        }
      });
      await new Promise<void>((resolve) =>
        server.listen(0, '127.0.0.1', resolve),
      );
      const { port } = server.address() as AddressInfo;
      const client = new AttestationClient({
        baseUrl: `http://127.0.0.1:${port}`,
      });
      await expect(client.fetchModelMetadata('model')).rejects.toMatchObject({
        failure: { code: 'api.transport_failed' },
      });
    });

    test.each([
      { providerType: 'vllm', attestationSupported: true },
      { providerType: 'vllm', attestationSupported: false },
      { providerType: 'external', attestationSupported: false },
      { providerType: 'chutes', attestationSupported: true },
      { providerType: 'future-provider', attestationSupported: true },
    ])(
      'reads $providerType metadata with attestationSupported=$attestationSupported',
      async (metadata) => {
        const api = cloudFor(() => jsonResponse({ metadata }));
        const model = 'provider/model.v1?revision=1#test%';

        await expect(api.client.fetchModelMetadata(model)).resolves.toEqual(
          metadata,
        );
        expect(api.request().method).toBe('GET');
        expect(api.request().url).toBe(
          `${baseUrl}/model/${encodeURIComponent(model)}`,
        );
        expect(api.request().headers.get('authorization')).toBe('Bearer test');
      },
    );

    test.each(['.', '..'])('rejects dot-segment model ID %s', async (model) => {
      const api = cloudFor(() =>
        jsonResponse({
          metadata: { providerType: 'external', attestationSupported: false },
        }),
      );

      await expect(api.client.fetchModelMetadata(model)).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_input',
          details: {
            field: 'model',
            reason: 'unsupported_value',
            actual: model,
          },
        },
      });
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });

    test.each([
      {},
      { metadata: null },
      { metadata: {} },
      { metadata: { providerType: 'external' } },
      { metadata: { attestationSupported: false } },
      { metadata: { providerType: null, attestationSupported: false } },
      { metadata: { providerType: 1, attestationSupported: false } },
      { metadata: { provider_type: 'external', attestationSupported: false } },
      { metadata: { providerType: 'external', attestation_supported: false } },
      { metadata: { providerType: 'external', attestationSupported: 'false' } },
      { metadata: { providerType: 'external', attestationSupported: null } },
    ])(
      'rejects malformed metadata instead of choosing Gateway-only: %j',
      async (body) => {
        const api = cloudFor(() => jsonResponse(body));

        await expect(
          api.client.fetchModelMetadata('model'),
        ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
      },
    );

    test.each([404, 503])('propagates catalog HTTP %s', async (status) => {
      const api = cloudFor(() => new Response('', { status }));

      await expect(
        api.client.fetchModelMetadata('model'),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { status },
          retryable: status >= 500,
        },
      });
    });
  });

  describe('model attestations', () => {
    test('preserves model report order and duplicates while sending explicit signer filters', async () => {
      const selectedSigningAddress = `0x${'44'.repeat(20)}`;
      const otherSigningAddress = `0x${'55'.repeat(20)}`;
      const signature = modelSignature(selectedSigningAddress);
      const api = cloudFor((request) => {
        const clientNonce = requestNonce(request);
        return jsonResponse(
          modelReport(clientNonce, [
            cloudAttestation(clientNonce, {
              signing_address: otherSigningAddress,
              report_data: '55'.repeat(64),
            }),
            cloudAttestation(clientNonce, {
              signing_address: selectedSigningAddress,
              report_data: '44'.repeat(64),
            }),
            cloudAttestation(clientNonce, {
              signing_address: otherSigningAddress,
              report_data: '55'.repeat(64),
            }),
          ]),
        );
      });

      const { attestations, clientBinding } =
        await api.client.fetchModelAttestations({
          model: 'canonical-model',
          signingAlgo: signature.signer.signingAlgo,
          signingAddress: signature.signer.signingAddress,
        });
      expect(attestations.map(({ signer }) => signer.signingAddress)).toEqual([
        otherSigningAddress,
        selectedSigningAddress,
        otherSigningAddress,
      ]);
      expect(attestations[0]).toEqual(attestations[2]);
      expect(
        attestations.every(
          (candidate) => candidate.nonce === clientBinding.nonce,
        ),
      ).toBe(true);

      const request = api.request();
      const query = new URL(request.url).searchParams;
      expect(query.get('model')).toBe('canonical-model');
      expect(query.get('provider')).toBe('near');
      expect(query.get('nonce')).toBe(clientBinding.nonce);
      expect(query.get('include_tls_fingerprint')).toBe('false');
      expect(query.get('signing_algo')).toBe('ecdsa');
      expect(query.get('signing_address')).toBe(selectedSigningAddress);
      expect(request.headers.get('authorization')).toBe('Bearer test');
      expect(request.headers.get('x-no-aliasing')).toBe('true');
    });

    test('selects a verified model attestation by signer bytes', () => {
      const signature = modelSignature(`0x${'ab'.repeat(20)}`);
      const attestation = verifiedModelAttestation({
        signer: {
          signingAlgo: 'ecdsa',
          signingAddress: `0X${'AB'.repeat(20)}`,
        },
      });

      expect(
        findModelAttestationsForSignature({
          attestations: [attestation],
          signature,
        }),
      ).toEqual([attestation]);
    });

    test.each(['ed25519', 'ecdsa'] as const)(
      'preserves nonadjacent and repeated %s reports without merging signers',
      (signingAlgo) => {
        const address = 'ab'.repeat(signingAlgo === 'ecdsa' ? 20 : 32);
        const firstModelAttestation = verifiedModelAttestation({
          signer: { signingAlgo, signingAddress: address },
        });
        const secondModelAttestation = verifiedModelAttestation({
          signer: {
            ...firstModelAttestation.signer,
            signingAddress: `0X${firstModelAttestation.signer.signingAddress.replace(/^0x/i, '').toUpperCase()}`,
          },
        });
        const otherModelAttestation = verifiedModelAttestation({
          signer: {
            signingAlgo,
            signingAddress: '44'.repeat(address.length / 2),
          },
        });
        const otherAlgorithmAttestation = verifiedModelAttestation({
          signer:
            signingAlgo === 'ecdsa'
              ? { signingAlgo: 'ed25519', signingAddress: 'ab'.repeat(32) }
              : { signingAlgo: 'ecdsa', signingAddress: 'ab'.repeat(20) },
        });
        const signature = {
          ...modelSignature(),
          signer: firstModelAttestation.signer,
        };
        const modelAttestations = [
          otherModelAttestation,
          secondModelAttestation,
          otherAlgorithmAttestation,
          firstModelAttestation,
          firstModelAttestation,
        ];
        const matchingAttestations = findModelAttestationsForSignature({
          attestations: modelAttestations,
          signature,
        });
        expect(matchingAttestations).toEqual([
          secondModelAttestation,
          firstModelAttestation,
          firstModelAttestation,
        ]);
        expect(() =>
          findModelAttestationsForSignature({ attestations: [], signature }),
        ).toThrow(
          expect.objectContaining({
            failure: expect.objectContaining({
              code: 'api.model_attestation_signer_not_found',
            }),
          }),
        );
      },
    );

    test.each([
      {
        signature: modelSignature(`0x${'44'.repeat(20)}`),
        code: 'api.model_attestation_signer_not_found',
      },
      { signature: gatewaySignature(), code: 'api.invalid_input' },
    ])('rejects invalid plural selection with $code', ({ signature, code }) => {
      expect(() =>
        findModelAttestationsForSignature({
          attestations: [verifiedModelAttestation()],
          signature,
        }),
      ).toThrow(
        expect.objectContaining({ failure: expect.objectContaining({ code }) }),
      );
    });

    test('fetches model evidence without signer filters', async () => {
      const api = cloudFor((request) =>
        jsonResponse(modelReport(requestNonce(request))),
      );

      const fetched = await api.client.fetchModelAttestations({
        model: 'canonical-model',
      });

      const query = new URL(api.request().url).searchParams;
      expect(query.get('model')).toBe('canonical-model');
      expect(query.get('provider')).toBe('near');
      expect(query.get('nonce')).toBe(fetched.clientBinding.nonce);
      expect(query.has('signing_algo')).toBe(false);
      expect(query.has('signing_address')).toBe(false);
    });

    test.each([
      undefined,
      'ed25519',
      'ecdsa',
      'ml-dsa-65',
      'ml-dsa-87',
    ] as const)(
      'ephemeral fetch sends and binds the selected algorithm (%s)',
      async (signingAlgo) => {
        const api = cloudFor((request) =>
          jsonResponse(modelReport(requestNonce(request))),
        );

        const fetched = await api.client.fetchModelAttestations({
          model: 'canonical-model',
          keyMode: signingAlgo?.startsWith('ml-dsa-') ? undefined : 'ephemeral',
          signingAlgo,
        });

        const query = new URL(api.request().url).searchParams;
        expect(query.get('key_mode')).toBe('ephemeral');
        expect(query.get('signing_algo')).toBe(signingAlgo ?? 'ed25519');
        expect(fetched.clientBinding.ephemeralSigningAlgo).toBe(
          query.get('signing_algo'),
        );
      },
    );

    test('rejects an invalid signer filter before requesting model evidence', async () => {
      const api = cloudFor(() => {
        throw new Error('The client must reject this before making a request');
      });

      await expect(
        api.client.fetchModelAttestations({
          model: 'canonical-model',
          signingAddress: 'not hexadecimal',
        }),
      ).rejects.toMatchObject({
        name: 'ApiError',
        failure: {
          code: 'api.invalid_input',
          details: {
            field: 'signingAddress',
            reason: 'invalid_hex',
          },
        },
      });
    });

    test('normalizes nullable service evidence to absent optional fields', async () => {
      const api = cloudFor((request) => {
        const clientNonce = requestNonce(request);
        return jsonResponse(
          modelReport(clientNonce, [
            cloudAttestation(clientNonce, {
              tls_cert_fingerprint: null,
              report_data: null,
              nvidia_payload: null,
            }),
          ]),
        );
      });

      const { attestations } = await api.client.fetchModelAttestations({
        model: 'canonical-model',
      });
      const [attestation] = attestations;

      expect(attestation).not.toHaveProperty('spkiFingerprint');
      expect(attestation).not.toHaveProperty('reportedQuoteData');
      expect(attestation).not.toHaveProperty('nvidiaPayload');
    });

    test('accepts a serialized tcb_info object from Cloud API', async () => {
      const api = cloudFor((request) => {
        const clientNonce = requestNonce(request);
        return jsonResponse(
          modelReport(clientNonce, [
            cloudAttestation(clientNonce, {
              info: {
                tcb_info: JSON.stringify({ app_compose: '{"services":{}}' }),
              },
            }),
          ]),
        );
      });

      const { attestations } = await api.client.fetchModelAttestations({
        model: 'canonical-model',
      });

      expect(attestations[0].appCompose).toBe('{"services":{}}');
    });

    test('reports the nested wire field when serialized TCB info is malformed', async () => {
      const api = cloudFor((request) => {
        const clientNonce = requestNonce(request);
        return jsonResponse(
          modelReport(clientNonce, [
            cloudAttestation(clientNonce, {
              info: { tcb_info: '{not JSON}' },
            }),
          ]),
        );
      });

      await expect(
        api.client.fetchModelAttestations({
          model: 'canonical-model',
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_response',
          details: { path: 'model_attestations[0].info.tcb_info' },
        },
      });
    });

    test('checks every model candidate nonce', async () => {
      const api = cloudFor((request) => {
        const clientNonce = requestNonce(request);
        return jsonResponse(
          modelReport(clientNonce, [
            cloudAttestation(clientNonce),
            cloudAttestation('44'.repeat(32)),
          ]),
        );
      });

      await expect(
        api.client.fetchModelAttestations({
          model: 'canonical-model',
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.nonce_mismatch',
          details: { resource: 'model_attestation' },
        },
      });
    });

    test('accepts an equivalent nonce encoding', async () => {
      const api = cloudFor((request) => {
        const responseNonce = `0X${requestNonce(request).toUpperCase()}`;
        return jsonResponse(modelReport(responseNonce));
      });

      const { attestations } = await api.client.fetchModelAttestations({
        model: 'canonical-model',
      });

      expect(attestations[0].nonce).toMatch(/^0X[0-9A-F]{64}$/);
    });

    test('returns an empty model-attestation collection when Cloud API omits it', async () => {
      const api = cloudFor(() => jsonResponse({}));

      const fetched = await api.client.fetchModelAttestations({
        model: 'canonical-model',
      });

      expect(fetched.attestations).toEqual([]);
    });

    test.each([
      {
        label: 'a provider signer with no matching attestation',
        attestations: [verifiedModelAttestation()],
        signature: modelSignature(`0x${'44'.repeat(20)}`),
        failure: {
          code: 'api.model_attestation_signer_not_found',
        },
      },
      {
        label: 'a gateway signature',
        attestations: [verifiedModelAttestation()],
        signature: gatewaySignature(),
        failure: {
          code: 'api.invalid_input',
          details: {
            field: 'signature.kind',
            reason: 'unsupported_value',
            expected: 'provider_tee',
            actual: 'gateway',
          },
        },
      },
    ])('rejects $label', ({ attestations, signature, failure }) => {
      expect(() =>
        findModelAttestationsForSignature({ attestations, signature }),
      ).toThrow(expect.objectContaining({ failure }));
    });

    test('reports malformed manually supplied signers as an API helper input error', () => {
      const signature = modelSignature('not hexadecimal');

      expect(() =>
        findModelAttestationsForSignature({
          attestations: [verifiedModelAttestation()],
          signature,
        }),
      ).toThrow(
        expect.objectContaining({
          name: 'ApiError',
          failure: expect.objectContaining({
            code: 'api.invalid_input',
            details: expect.objectContaining({
              field: 'signature.signer.signingAddress',
              reason: 'invalid_hex',
            }),
          }),
        }),
      );
    });
  });

  describe('gateway attestations', () => {
    test('preserves the envelope OHTTP attestation on the Gateway evidence', async () => {
      const api = cloudFor((request) =>
        jsonResponse({
          ...gatewayReport(requestNonce(request), {
            tls_cert_fingerprint: null,
          }),
          ohttp_attestation: ohttpWireAttestation,
        }),
      );

      const { attestation } = await api.client.fetchGatewayAttestation();
      expect(attestation.ohttpAttestation).toEqual({
        signingAlgo: 'ed25519',
        signingKey: ohttpWireAttestation.signing_key,
        keyConfig: ohttpWireAttestation.key_config,
        signature: ohttpWireAttestation.signature,
      });
    });

    test.each([undefined, null])(
      'normalizes absent OHTTP Gateway metadata: %s',
      async (ohttpAttestation) => {
        const api = cloudFor((request) =>
          jsonResponse({
            ...gatewayReport(requestNonce(request), {
              tls_cert_fingerprint: null,
            }),
            ohttp_attestation: ohttpAttestation,
          }),
        );

        const { attestation } = await api.client.fetchGatewayAttestation();
        expect(attestation).not.toHaveProperty('ohttpAttestation');
      },
    );

    test.each([
      ['signing_algo', 'ecdsa'],
      ['signing_key', 'ab'],
      ['key_config', null],
      ['key_config', 'not-hex'],
      ['signature', undefined],
    ])(
      'rejects malformed OHTTP Gateway metadata at %s',
      async (field, value) => {
        const api = cloudFor((request) =>
          jsonResponse({
            ...gatewayReport(requestNonce(request), {
              tls_cert_fingerprint: null,
            }),
            ohttp_attestation: { ...ohttpWireAttestation, [field]: value },
          }),
        );

        await expect(
          api.client.fetchGatewayAttestation(),
        ).rejects.toMatchObject({
          name: 'ApiError',
          failure: {
            code: 'api.invalid_response',
            details: { path: `ohttp_attestation.${field}` },
          },
        });
      },
    );

    test('fetches gateway evidence without TLS binding', async () => {
      const api = cloudFor((request) =>
        jsonResponse(
          gatewayReport(requestNonce(request), {
            tls_cert_fingerprint: null,
          }),
        ),
      );

      const fetched = await api.client.fetchGatewayAttestation();

      expect(fetched).toMatchObject({
        clientBinding: { nonce: fetched.attestation.nonce },
        attestation: {
          reportedQuoteData: '00'.repeat(64),
        },
      });
      expect(fetched.attestation).not.toHaveProperty('spkiFingerprint');
      const query = new URL(api.request().url).searchParams;
      expect(query.get('nonce')).toBe(fetched.clientBinding.nonce);
      expect(query.get('signing_algo')).toBeNull();
      expect(query.get('include_tls_fingerprint')).toBe('false');
    });

    test('requests the gateway signing algorithm needed by a response signature', async () => {
      const api = cloudFor((request) =>
        jsonResponse(
          gatewayReport(requestNonce(request), {
            signing_algo: 'ecdsa',
            signing_address: signingAddress,
            tls_cert_fingerprint: null,
          }),
        ),
      );

      await api.client.fetchGatewayAttestation({
        signingAlgo: 'ecdsa',
      });

      expect(new URL(api.request().url).searchParams.get('signing_algo')).toBe(
        'ecdsa',
      );
    });

    test('Node client defaults to TLS binding and can opt out', async () => {
      const capturedPeerRequests: boolean[] = [];
      class TestNodeClient extends NodeAttestationClient {
        protected override async requestGatewayAttestation(
          request: Request,
          capturePeerSpkiFingerprint: boolean,
        ) {
          capturedPeerRequests.push(capturePeerSpkiFingerprint);
          const tlsCertFingerprint = capturePeerSpkiFingerprint
            ? '33'.repeat(32)
            : null;
          return {
            response: jsonResponse(
              gatewayReport(requestNonce(request), {
                tls_cert_fingerprint: tlsCertFingerprint,
              }),
            ),
            ...(capturePeerSpkiFingerprint
              ? { peerSpkiFingerprint: '33'.repeat(32) }
              : {}),
          };
        }
      }

      const client = new TestNodeClient({ apiKey: 'test', baseUrl });
      const withTls = await client.fetchGatewayAttestation();
      const withoutTls = await client.fetchGatewayAttestation({
        includeSpkiFingerprint: false,
      });

      expect(capturedPeerRequests).toEqual([true, false]);
      expect(withTls.attestation.spkiFingerprint).toBe('33'.repeat(32));
      expect(withTls.clientBinding.spkiFingerprint).toBe('33'.repeat(32));
      expect(withoutTls.attestation.spkiFingerprint).toBeUndefined();
      expect(withoutTls.clientBinding.spkiFingerprint).toBeUndefined();
    });

    test('Node client supports no-TLS Gateway evidence from an HTTP endpoint', async () => {
      let receivedRequest: Request | undefined;
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          receivedRequest = new Request(input, init);
          return jsonResponse(
            gatewayReport(requestNonce(receivedRequest), {
              tls_cert_fingerprint: null,
            }),
          );
        });
      const client = new NodeAttestationClient({
        apiKey: 'test',
        baseUrl: 'http://cloud.example/v1',
      });

      const fetched = await client.fetchGatewayAttestation({
        includeSpkiFingerprint: false,
      });

      expect(fetched.attestation.spkiFingerprint).toBeUndefined();
      if (receivedRequest === undefined) {
        throw new Error('Expected an HTTP Gateway evidence request');
      }
      expect(
        new URL(receivedRequest.url).searchParams.get(
          'include_tls_fingerprint',
        ),
      ).toBe('false');
    });

    test('rejects a Gateway TLS fingerprint returned when it was not requested', async () => {
      const api = cloudFor((request) =>
        jsonResponse(gatewayReport(requestNonce(request))),
      );

      await expect(api.client.fetchGatewayAttestation()).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_response',
          details: {
            path: 'gateway_attestation.tls_cert_fingerprint',
            expected: 'missing',
            actual: 'present',
          },
        },
      });
    });

    test('rejects gateway evidence whose nonce does not match the request', async () => {
      const api = cloudFor(() =>
        jsonResponse(
          gatewayReport('44'.repeat(32), { tls_cert_fingerprint: null }),
        ),
      );

      await expect(api.client.fetchGatewayAttestation()).rejects.toMatchObject({
        failure: {
          code: 'api.nonce_mismatch',
          details: { resource: 'gateway_attestation' },
        },
      });
    });
  });

  describe('completion signatures', () => {
    test.each([
      { kind: 'provider_tee' as const, expected: modelSignature() },
      { kind: 'gateway' as const, expected: gatewaySignature() },
    ])('fetches a $kind completion signature', async ({ kind, expected }) => {
      const api = cloudFor(() => jsonResponse(completionSignature(kind)));

      const signature = await api.client.fetchCompletionSignature({
        completionId: 'chat-1',
      });

      expect(signature).toEqual(expected);
      expect(new URL(api.request().url).pathname).toBe('/v1/signature/chat-1');
    });

    test('passes an explicit signing algorithm when fetching a completion signature', async () => {
      const api = cloudFor(() =>
        jsonResponse(completionSignature('gateway', 'ed25519')),
      );

      const signature = await api.client.fetchCompletionSignature({
        completionId: 'chat-1',
        signingAlgo: 'ed25519',
      });

      expect(signature.signer.signingAlgo).toBe('ed25519');
      expect(new URL(api.request().url).searchParams.get('signing_algo')).toBe(
        'ed25519',
      );
    });

    test('reports an unavailable completion signature as an API error', async () => {
      const api = cloudFor(() =>
        jsonResponse({
          error_code: 'SIGNATURE_UNSUPPORTED',
          message: 'No provider signature',
        }),
      );

      await expect(
        api.client.fetchCompletionSignature({
          completionId: 'chat-1',
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.completion_signature_unavailable',
          details: {
            providerErrorCode: 'SIGNATURE_UNSUPPORTED',
            providerMessage: 'No provider signature',
          },
        },
      });
    });

    test('returns a retryable signature 404 without retrying or changing credentials', async () => {
      const requests: Request[] = [];
      const api = cloudFor((request) => {
        requests.push(request);
        return new Response('', { status: 404 });
      });

      await expect(
        api.client.fetchCompletionSignature({
          completionId: 'chat-1',
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'completion_signature', status: 404 },
          retryable: true,
        },
      });

      expect(requests).toHaveLength(1);
      expect(requests[0]?.headers.get('authorization')).toBe('Bearer test');
      expect(new URL(requests[0]!.url).pathname).toBe('/v1/signature/chat-1');
    });
  });

  describe('supportsNearModelAttestation', () => {
    test.each([
      [{ providerType: 'external', attestationSupported: false }, false],
      [{ providerType: 'tinfoil', attestationSupported: true }, false],
      [{ providerType: 'vllm', attestationSupported: true }, true],
      [{ providerType: 'vllm', attestationSupported: false }, false],
    ] as const)('metadata %j', (metadata, expected) => {
      expect(supportsNearModelAttestation(metadata)).toBe(expected);
    });
  });

  describe('API errors', () => {
    test('distinguishes missing gateway evidence from a transient gateway failure', async () => {
      const missing = cloudFor(() => new Response('', { status: 404 }));

      await expect(
        missing.client.fetchGatewayAttestation(),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'gateway_attestation', status: 404 },
          retryable: false,
        },
      });

      const unavailable = cloudFor(() => new Response('', { status: 503 }));
      await expect(
        unavailable.client.fetchGatewayAttestation(),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'gateway_attestation', status: 503 },
          retryable: true,
        },
      });
    });

    test('normalizes a malformed model-attestation response into an API error', async () => {
      const api = cloudFor(() =>
        jsonResponse({ model_attestations: 'not-an-array' }),
      );

      await expect(
        api.client.fetchModelAttestations({
          model: 'canonical-model',
        }),
      ).rejects.toMatchObject({
        failure: { code: 'api.invalid_response' },
      });
    });

    test('keeps a provider 503 from attestation reports as a retryable HTTP status', async () => {
      const api = cloudFor(
        () =>
          new Response(
            JSON.stringify({
              error: {
                message:
                  'Provider error: No provider found that supports attestation reports for model: openai/gpt-5',
                type: 'provider_error',
              },
            }),
            { status: 503 },
          ),
      );

      await expect(
        api.client.fetchModelAttestations({ model: 'openai/gpt-5' }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'model_attestation', status: 503 },
          retryable: true,
        },
      });
    });

    test('keeps a generic model attestation 503 retryable', async () => {
      const api = cloudFor(() => new Response('', { status: 503 }));

      await expect(
        api.client.fetchModelAttestations({ model: 'canonical-model' }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'model_attestation', status: 503 },
          retryable: true,
        },
      });
    });
  });
});

test('legacy signer selection returns the first matching report', () => {
  const first = verifiedModelAttestation();
  const second = verifiedModelAttestation();
  expect(
    findModelAttestationForSignature({
      attestations: [first, second],
      signature: { ...modelSignature(), signer: first.signer },
    }),
  ).toBe(first);
});

test('unsupported model key modes fail before fetching', async () => {
  const fetch = jest.spyOn(globalThis, 'fetch');
  try {
    const client = new AttestationClient();
    await expect(
      client.fetchModelAttestations({
        model: 'test-model',
        keyMode: 'future' as 'ephemeral',
      }),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});
