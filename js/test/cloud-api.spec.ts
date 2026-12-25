import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import inputs from '../../test-fixtures/cloud-api-inputs.json';
import * as browser from '../src/browser';
import {
  getGatewayAttestation,
  getModelAttestations,
} from '../src/cloud-api/attestation';
import {
  createCloudApiRequestConfiguration,
  mergeCloudApiRequestHeaders,
  resolveCloudApiOptions,
} from '../src/cloud-api/connection';
import {
  getModelAttestationCapabilities,
  supportsNearModelAttestation,
} from '../src/cloud-api/metadata';
import { getCompletionSignature } from '../src/cloud-api/signature';
import * as node from '../src/node';
import * as nodeHttps from '../src/node/https';
import type { CloudApiOptions } from '../src/types/cloud-api';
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
  options: CloudApiOptions;
  expectedAuthorization: string | null;
};

function modelSignature(
  modelSigningAddress = signingAddress,
): browser.CompletionSignature {
  return {
    kind: 'provider_tee',
    signedText: 'canonical-model:request:response',
    signature: '00',
    signer: { signingAlgo: 'ecdsa', signingAddress: modelSigningAddress },
  };
}

function gatewaySignature(): browser.CompletionSignature {
  return {
    kind: 'gateway',
    signedText: 'request:response',
    signature: '00',
    signer: { signingAlgo: 'ecdsa', signingAddress },
  };
}

function verifiedModelAttestation(
  overrides: Partial<browser.VerifiedModelAttestation> = {},
): browser.VerifiedModelAttestation {
  return {
    signer: { signingAlgo: 'ecdsa', signingAddress },
    tcbStatus: 'UpToDate',
    advisoryIds: [],
    deployment: { appCompose: '{}', runtimeMeasurements: {} },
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
  kind: browser.CompletionSignature['kind'],
  signingAlgo: browser.CompletionSignature['signer']['signingAlgo'] = 'ecdsa',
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

type CloudRequestHandler = (request: Request) => Response;

function cloudFor(
  response: CloudRequestHandler,
  options: CloudApiOptions = { baseUrl, apiKey: 'test' },
) {
  let lastRequest: Request | undefined;
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    lastRequest = new Request(input, init);
    return response(lastRequest);
  });
  return {
    cloud: resolveCloudApiOptions(options),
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

describe('request authentication', () => {
  test.each<RequestAuthenticationCase>([
    {
      name: 'uses the configured API key over both Authorization headers',
      options: {
        apiKey: 'configured-key',
        headers: { Authorization: 'Bearer proxy-token', 'x-tenant': 'default' },
      },
      expectedAuthorization: 'Bearer configured-key',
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

describe('Cloud API', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test.each(inputs.gateway_retry)(
    'Gateway retry for $status with $headers',
    async ({ status, headers, sends, retryable }) => {
      const urls: string[] = [];
      jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (input, init) => {
          urls.push(new Request(input, init).url);
          return new Response(null, {
            status,
            headers: Object.entries(headers),
          });
        });
      await expect(
        browser.fetchGatewayAttestation({ maxRetries: 1 }),
      ).rejects.toMatchObject({
        retryable,
        failure: {
          code: 'api.http_status',
          details: { status, resource: 'gateway_attestation' },
        },
      });
      expect(new URL(urls[0]).searchParams.get('nonce')).toMatch(
        /^[a-f0-9]{64}$/,
      );
      expect(urls).toEqual(Array(sends).fill(urls[0]));
    },
  );

  test.each([
    ['malformed JSON', '{', 'api.invalid_json'],
    [
      'non-JSON number',
      '{"model_attestations":[],"extra":NaN}',
      'api.invalid_json',
    ],
    [
      'invalid reports following a UTF-8 BOM',
      '\uFEFF{"model_attestations":false}',
      'api.invalid_response',
    ],
    [
      'malformed UTF-8 in a string',
      Buffer.from('{"extra":"\xff"}', 'latin1'),
      'api.invalid_json',
    ],
    [
      'malformed reports',
      '{"model_attestations":false}',
      'api.invalid_response',
    ],
    [
      'mismatched nonce',
      JSON.stringify(modelReport('00'.repeat(32))),
      'api.nonce_mismatch',
    ],
  ] as const)(
    'does not retry model evidence with %s',
    async (_, body, code) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async () => new Response(body));
      await expect(
        browser.fetchModelAttestations({
          model: 'example/model',
          maxRetries: 2,
        }),
      ).rejects.toMatchObject({
        failure: { code },
      });
      expect(fetch).toHaveBeenCalledTimes(1);
    },
  );

  test('model reports honor Retry-After and recover from a dropped connection', async () => {
    jest.useFakeTimers();
    try {
      const times: number[] = [];
      jest.spyOn(globalThis, 'fetch').mockImplementation(async () => {
        times.push(performance.now());
        if (times.length === 1)
          return new Response(null, {
            status: 503,
            headers: { 'Retry-After': '2' },
          });
        if (times.length === 2) throw new TypeError('fetch failed');
        return jsonResponse({ model_attestations: [] });
      });
      const result = browser.fetchModelAttestations({
        model: 'example/model',
        maxRetries: 2,
      });
      await jest.runAllTimersAsync();
      expect((await result).attestations).toEqual([]);
      expect(times).toEqual([0, 2000, expect.any(Number)]);
      expect(times[2] - times[1]).toBeGreaterThanOrEqual(750);
      expect(times[2] - times[1]).toBeLessThanOrEqual(1000);
    } finally {
      jest.useRealTimers();
    }
  });

  test.each(inputs.invalid_path_ids)(
    'rejects model path %j before requesting a deployment',
    async (model) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected lookup'));
      await expect(
        new browser.InferenceClient().verifyDeployment(model),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_input',
          details: {
            field: 'model',
            reason: model ? 'unsupported_value' : 'missing_model',
          },
        },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test.each([
    { runtime: 'browser', sdk: browser },
    { runtime: 'Node', sdk: node },
  ])(
    '$runtime omits Gateway authentication and retains model and signature authentication',
    async ({ sdk }) => {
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
              return jsonResponse(
                url.searchParams.has('model')
                  ? modelReport(requestNonce(request))
                  : gatewayReport(requestNonce(request), {
                      tls_cert_fingerprint: null,
                    }),
              );
            });
          const options = {
            baseUrl: 'http://gateway.test/v1',
            apiKey,
            headers,
          };
          const evidence = await sdk.fetchGatewayAttestation({
            ...options,
            includeSpkiFingerprint: false,
          });
          await sdk.fetchModelAttestations({
            ...options,
            model: 'unlisted-model',
          });
          await sdk.fetchCompletionSignature({
            ...options,
            completionId: 'test',
          });
          expect(requests).toHaveLength(3);
          const [gateway, model, signature] = requests;
          expect(evidence.attestation.spkiFingerprint).toBeUndefined();
          expect(
            new URL(gateway.url).searchParams.get('include_tls_fingerprint'),
          ).toBe('false');
          expect(new URL(model.url).searchParams.get('model')).toBe(
            'unlisted-model',
          );
          for (const name of ['authorization', 'api-key', 'x-api-key']) {
            expect(gateway.headers.has(name)).toBe(false);
          }
          for (const request of [model, signature]) {
            expect(request.headers.get('authorization')).toBe(
              apiKey ? 'Bearer test' : headers ? 'Bearer custom' : null,
            );
            expect(request.headers.get('api-key')).toBe(
              headers && !apiKey ? 'custom-api-key' : null,
            );
            expect(request.headers.get('x-api-key')).toBe(
              headers ? 'custom-x-api-key' : null,
            );
          }
          for (const request of requests) {
            expect(request.headers.get('x-tenant')).toBe(
              headers ? 'tenant' : null,
            );
          }
        }
      }
    },
  );

  test.each(inputs.invalid_base_urls)('rejects base URL %s', (baseUrl) => {
    const expected = expect.objectContaining({
      failure: expect.objectContaining({
        code: 'api.invalid_input',
        details: expect.objectContaining({
          field: 'baseUrl',
          reason: 'invalid_url',
          expected: 'an absolute HTTP(S) URL without a query or fragment',
        }),
      }),
    });
    expect(() => resolveCloudApiOptions({ baseUrl })).toThrow(expected);
    expect(() => new browser.InferenceClient({ baseUrl })).toThrow(expected);
  });

  test.each(inputs.invalid_path_ids)(
    'rejects completion ID %j before lookup',
    async (completionId) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected lookup'));
      await expect(
        browser.fetchCompletionSignature({ completionId }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_input',
          details: { field: 'completionId', reason: 'unsupported_value' },
        },
      });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('requires a model before requesting its evidence', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Unexpected lookup'));
    await expect(
      browser.fetchModelAttestations({ model: '' }),
    ).rejects.toMatchObject({
      failure: {
        code: 'api.invalid_input',
        details: { field: 'model', reason: 'missing_model' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

  test('reports an invalid API key as client input', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('unexpected request'));
    const cloud = resolveCloudApiOptions({
      apiKey: 'invalid\nheader',
      baseUrl,
    });

    await expect(
      getCompletionSignature(cloud, { completionId: 'test' }),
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

  describe('model attestation capabilities', () => {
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
      const cloud = resolveCloudApiOptions({
        baseUrl: `http://127.0.0.1:${port}`,
      });
      await expect(
        getModelAttestationCapabilities(cloud, 'model'),
      ).rejects.toMatchObject({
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

        await expect(
          getModelAttestationCapabilities(api.cloud, model),
        ).resolves.toEqual(metadata);
        expect(api.request().method).toBe('GET');
        expect(api.request().url).toBe(
          `${baseUrl}/model/${encodeURIComponent(model)}`,
        );
        expect(api.request().headers.get('authorization')).toBe('Bearer test');
      },
    );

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
          getModelAttestationCapabilities(api.cloud, 'model'),
        ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
      },
    );

    test.each([404, 503])('propagates catalog HTTP %s', async (status) => {
      const api = cloudFor(() => new Response('', { status }));

      await expect(
        getModelAttestationCapabilities(api.cloud, 'model'),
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

      const { attestations, clientBinding } = await getModelAttestations(
        api.cloud,
        {
          model: 'canonical-model',
          signingAlgo: signature.signer.signingAlgo,
          signingAddress: signature.signer.signingAddress,
        },
      );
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
            signingAddress: `0X${address.toUpperCase()}`,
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
        const matchingAttestations = browser.findModelAttestationsForSignature({
          attestations: modelAttestations,
          signature,
        });
        expect(matchingAttestations).toEqual([
          secondModelAttestation,
          firstModelAttestation,
          firstModelAttestation,
        ]);
        expect(() =>
          browser.findModelAttestationsForSignature({
            attestations: [],
            signature,
          }),
        ).toThrow(
          expect.objectContaining({
            failure: expect.objectContaining({
              code: 'api.model_attestation_signer_not_found',
            }),
          }),
        );
      },
    );

    test('fetches model evidence without signer filters', async () => {
      const api = cloudFor((request) =>
        jsonResponse(modelReport(requestNonce(request))),
      );

      const fetched = await getModelAttestations(api.cloud, {
        model: 'canonical-model',
      });

      const query = new URL(api.request().url).searchParams;
      expect(query.get('model')).toBe('canonical-model');
      expect(query.get('provider')).toBe('near');
      expect(query.get('nonce')).toBe(fetched.clientBinding.nonce);
      expect(query.has('signing_algo')).toBe(false);
      expect(query.has('signing_address')).toBe(false);
    });

    test.each([undefined, 'ed25519', 'ecdsa'] as const)(
      'ephemeral fetch sends and binds the selected algorithm (%s)',
      async (signingAlgo) => {
        const api = cloudFor((request) =>
          jsonResponse(modelReport(requestNonce(request))),
        );

        const fetched = await getModelAttestations(api.cloud, {
          model: 'canonical-model',
          keyMode: 'ephemeral',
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
        getModelAttestations(api.cloud, {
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

      const { attestations } = await getModelAttestations(api.cloud, {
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

      const { attestations } = await getModelAttestations(api.cloud, {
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
        getModelAttestations(api.cloud, {
          model: 'canonical-model',
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.invalid_response',
          details: { path: 'model_attestations[0].info.tcb_info' },
        },
      });
    });

    test.each([undefined, 'ephemeral'] as const)(
      'keeps the first invalid field path when every candidate fails (key mode %s)',
      async (keyMode) => {
        const api = cloudFor((request) => {
          const nonce = requestNonce(request);
          return jsonResponse(
            modelReport(nonce, [
              cloudAttestation(nonce, { signing_address: 1 }),
              null,
            ]),
          );
        });
        await expect(
          getModelAttestations(api.cloud, {
            model: 'canonical-model',
            keyMode,
          }),
        ).rejects.toMatchObject({
          failure: {
            code: 'api.invalid_response',
            details: { path: 'model_attestations[0].signing_address' },
          },
        });
      },
    );

    test.each([
      {
        name: 'short nonce',
        field: 'request_nonce',
        value: `0x${'aa'.repeat(31)}`,
        expected: '32-byte hexadecimal nonce',
      },
      {
        name: 'non-hex nonce',
        field: 'request_nonce',
        value: 'zz'.repeat(32),
        expected: '32-byte hexadecimal nonce',
      },
      {
        name: 'long ECDSA address',
        field: 'signing_address',
        value: 'aa'.repeat(32),
        expected: '20-byte hexadecimal signing address',
      },
      {
        name: 'short Ed25519 address',
        field: 'signing_address',
        signingAlgo: 'ed25519',
        value: 'aa'.repeat(20),
        expected: '32-byte hexadecimal signing address',
      },
    ])(
      'reports the field and expected format for a $name',
      async ({ field, value, expected, signingAlgo = 'ecdsa' }) => {
        const api = cloudFor((request) => {
          const nonce = requestNonce(request);
          return jsonResponse(
            modelReport(nonce, [
              cloudAttestation(nonce, {
                signing_algo: signingAlgo,
                [field]: value,
              }),
            ]),
          );
        });
        await expect(
          getModelAttestations(api.cloud, { model: 'canonical-model' }),
        ).rejects.toMatchObject({
          failure: {
            code: 'api.invalid_response',
            details: {
              path: `model_attestations[0].${field}`,
              expected,
              actual: 'string',
            },
          },
        });
      },
    );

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
        getModelAttestations(api.cloud, {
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

      const { attestations } = await getModelAttestations(api.cloud, {
        model: 'canonical-model',
      });

      expect(attestations[0].nonce).toMatch(/^0X[0-9A-F]{64}$/);
    });

    test('returns an empty model-attestation collection when Cloud API omits it', async () => {
      const api = cloudFor(() => jsonResponse({}));

      const fetched = await getModelAttestations(api.cloud, {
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
        browser.findModelAttestationsForSignature({ attestations, signature }),
      ).toThrow(expect.objectContaining({ failure }));
    });

    test.each(inputs.invalid_signers)(
      'reports $reason for an invalid signer address',
      ({ address, reason }) => {
        const good = verifiedModelAttestation();
        const bad = {
          ...good,
          signer: { ...good.signer, signingAddress: address },
        };
        for (const { attestations, signature, field } of [
          {
            attestations: [],
            signature: modelSignature(address),
            field: 'signature.signer.signingAddress',
          },
          {
            attestations: [good, bad],
            signature: modelSignature(),
            field: 'attestations[1].signer.signingAddress',
          },
        ]) {
          expect(() =>
            browser.findModelAttestationsForSignature({
              attestations,
              signature,
            }),
          ).toThrow(
            expect.objectContaining({
              name: 'ApiError',
              failure: expect.objectContaining({
                code: 'api.invalid_input',
                details: expect.objectContaining({ field, reason }),
              }),
            }),
          );
        }
      },
    );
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

      const { attestation } = await getGatewayAttestation(api.cloud);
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

        const { attestation } = await getGatewayAttestation(api.cloud);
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

        await expect(getGatewayAttestation(api.cloud)).rejects.toMatchObject({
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

      const fetched = await getGatewayAttestation(api.cloud);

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

      await getGatewayAttestation(api.cloud, {
        signingAlgo: 'ecdsa',
      });

      expect(new URL(api.request().url).searchParams.get('signing_algo')).toBe(
        'ecdsa',
      );
    });

    test('Node defaults to TLS binding and can opt out', async () => {
      const fingerprint = '33'.repeat(32);
      const send = jest
        .spyOn(nodeHttps, 'requestGatewayAttestation')
        .mockImplementation(async (request, capturePeerSpkiFingerprint) => ({
          response: jsonResponse(
            gatewayReport(requestNonce(request), {
              tls_cert_fingerprint: capturePeerSpkiFingerprint
                ? fingerprint
                : null,
            }),
          ),
          peerSpkiFingerprint: capturePeerSpkiFingerprint
            ? fingerprint
            : undefined,
        }));

      const options = { baseUrl: 'https://gateway.test/v1' };
      const withTls = await node.fetchGatewayAttestation(options);
      const withoutTls = await node.fetchGatewayAttestation({
        ...options,
        includeSpkiFingerprint: false,
      });

      expect(send.mock.calls.map(([, capture]) => capture)).toEqual([
        true,
        false,
      ]);
      expect(withTls.attestation.spkiFingerprint).toBe(fingerprint);
      expect(withTls.clientBinding.spkiFingerprint).toBe(fingerprint);
      expect(withoutTls.attestation.spkiFingerprint).toBeUndefined();
      expect(withoutTls.clientBinding.spkiFingerprint).toBeUndefined();
    });

    test('Node omits credentials on every attempt and binds the successful TLS peer', async () => {
      const send = jest
        .spyOn(nodeHttps, 'requestGatewayAttestation')
        .mockResolvedValueOnce({
          response: new Response(null, {
            status: 503,
            headers: { 'Retry-After': '0' },
          }),
          peerSpkiFingerprint: '11'.repeat(32),
        })
        .mockImplementation(async (request) => ({
          response: jsonResponse(gatewayReport(requestNonce(request))),
          peerSpkiFingerprint: '22'.repeat(32),
        }));

      const fetched = await node.fetchGatewayAttestation({
        baseUrl: 'https://gateway.test/v1',
        maxRetries: 1,
        headers: {
          Authorization: 'Bearer test',
          'Api-Key': 'test',
          'X-API-Key': 'test',
          'X-Tenant': 'example',
        },
      });

      expect(send).toHaveBeenCalledTimes(2);
      for (const [request, capture] of send.mock.calls) {
        expect(capture).toBe(true);
        expect(requestNonce(request)).toBe(fetched.clientBinding.nonce);
        expect(request.headers.get('x-tenant')).toBe('example');
        for (const name of ['authorization', 'api-key', 'x-api-key']) {
          expect(request.headers.has(name)).toBe(false);
        }
      }
      expect(fetched.clientBinding.spkiFingerprint).toBe('22'.repeat(32));
      expect(fetched.attestation.spkiFingerprint).toBe('33'.repeat(32));
    });

    test('rejects a Gateway TLS fingerprint returned when it was not requested', async () => {
      const api = cloudFor((request) =>
        jsonResponse(gatewayReport(requestNonce(request))),
      );

      await expect(getGatewayAttestation(api.cloud)).rejects.toMatchObject({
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

      await expect(getGatewayAttestation(api.cloud)).rejects.toMatchObject({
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

      const signature = await getCompletionSignature(api.cloud, {
        completionId: 'chat-1',
      });

      expect(signature).toEqual(expected);
      expect(new URL(api.request().url).pathname).toBe('/v1/signature/chat-1');
    });

    test('passes an explicit signing algorithm when fetching a completion signature', async () => {
      const api = cloudFor(() =>
        jsonResponse(completionSignature('gateway', 'ed25519')),
      );

      const signature = await getCompletionSignature(api.cloud, {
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
        getCompletionSignature(api.cloud, {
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

    test.each([{ text: 'abc' }, { signing_algo: null }])(
      'rejects a pending response containing signature fields %j',
      async (fields) => {
        const api = cloudFor(() =>
          jsonResponse({
            error_code: 'pending',
            message: 'Try later',
            ...fields,
          }),
        );
        await expect(
          getCompletionSignature(api.cloud, { completionId: 'chat-1' }),
        ).rejects.toMatchObject({ failure: { code: 'api.invalid_response' } });
      },
    );

    test.each([undefined, 2])(
      'preserves credentials on signature 404 with maxRetries=%s',
      async (maxRetries) => {
        const requests: Request[] = [];
        const api = cloudFor(
          (request) => {
            requests.push(request);
            return new Response(null, {
              status: 404,
              headers: { 'Retry-After': '0' },
            });
          },
          { baseUrl, apiKey: 'test', maxRetries },
        );

        await expect(
          getCompletionSignature(api.cloud, {
            completionId: 'test/1',
            signingAlgo: 'ed25519',
          }),
        ).rejects.toMatchObject({
          failure: {
            code: 'api.http_status',
            details: { resource: 'completion_signature', status: 404 },
            retryable: true,
          },
        });

        expect(requests).toHaveLength(1 + (maxRetries ?? 0));
        for (const request of requests) {
          expect(request.headers.get('authorization')).toBe('Bearer test');
          expect(request.url).toBe(
            `${baseUrl}/signature/test%2F1?signing_algo=ed25519`,
          );
        }
      },
    );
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

  test.each([
    [400, 'Unknown model', false],
    [
      503,
      'Provider error: No provider found that supports attestation reports for model: openai/gpt-5',
      true,
    ],
  ] as const)(
    'reports model attestation HTTP %i with the correct retry policy',
    async (status, message, retryable) => {
      const api = cloudFor(() =>
        jsonResponse({ error: { type: 'provider_error', message } }, status),
      );
      await expect(
        getModelAttestations(api.cloud, { model: 'openai/gpt-5' }),
      ).rejects.toMatchObject({
        failure: {
          code: 'api.http_status',
          details: { resource: 'model_attestation', status },
          retryable,
        },
      });
    },
  );
});

test('unsupported model key modes fail before fetching', async () => {
  const fetch = jest.spyOn(globalThis, 'fetch');
  try {
    await expect(
      browser.fetchModelAttestations({
        model: 'test-model',
        keyMode: 'future' as 'ephemeral',
      }),
    ).rejects.toMatchObject({ failure: { code: 'api.invalid_input' } });
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});
