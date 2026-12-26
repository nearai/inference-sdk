import { Buffer } from 'node:buffer';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { computeAddress, SigningKey } from 'ethers';
import eventErrors from '../../test-fixtures/attestation-event-errors.json';
import payloadErrors from '../../test-fixtures/nvidia-payload-errors.json';
import requestErrors from '../../test-fixtures/nvidia-request-errors.json';
import type {
  IntelCpuVerifier,
  ModelAttestationPolicy,
  ModelVerificationPolicy,
} from '../src/browser';
import {
  ApiError,
  createDefaultNvidiaGpuVerifier,
  modelAttestationFromDstack,
  VerificationError,
  verifyModelAttestation,
} from '../src/browser';
import * as intel from '../src/hardware/intel';
import { localGpuVerifier } from '../src/hardware/nvidia';
import {
  appCompose,
  createDeferred,
  createModelAttestation,
  createModelQuote,
  createRuntimeEvent,
  nonce,
  replayRtmr3,
  sha256,
  signingAddress,
} from './fixtures';

const NRAS_KEYS = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const NRAS_JWKS = {
  keys: [
    { ...NRAS_KEYS.publicKey.export({ format: 'jwk' }), kid: 'test-nras' },
  ],
};

function createModelQuoteForSigner(signer: string) {
  const signerBinding = Buffer.alloc(32);
  Buffer.from(signer.startsWith('0x') ? signer.slice(2) : signer, 'hex').copy(
    signerBinding,
  );
  return createModelQuote({
    reportData: Buffer.concat([signerBinding, Buffer.from(nonce, 'hex')]),
  });
}

describe('model attestation verification', () => {
  const tdxQuoteVerifier: IntelCpuVerifier = async () => createModelQuote();

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('returns verified model evidence with explicit verification states', async () => {
    const attestation = createModelAttestation();
    const result = await verifyModelAttestation({
      attestation,
      clientBinding: { nonce },
      verifiers: { cpu: { intel: tdxQuoteVerifier } },
    });

    expect(result).toMatchObject({
      signer: { signingAlgo: 'ecdsa', signingAddress },
      tcbStatus: 'UpToDate',
      gpuEvidence: 'not_provided',
      report: attestation,
    });
    expect(result.deployment).toEqual({ appCompose, runtimeMeasurements: {} });
  });

  test.each([3, 5])(
    'rejects the Milan fixture with report version %i',
    async (version) => {
      const evidence = readFileSync(
        resolve(__dirname, '../../test-fixtures/milan.scale'),
      );
      // Changing the version does not make the Milan CPU an approved Turin stepping.
      evidence.writeUInt32LE(version, 4);
      await expect(
        verifyModelAttestation({
          attestation: modelAttestationFromDstack({
            nonce,
            appCompose,
            signer: createModelAttestation().signer,
            dstackAttestation: evidence.toString('hex'),
          }),
          clientBinding: { nonce },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'quote.verification_failed' },
      });
    },
  );

  test('invalid dstack evidence cannot fall back to a valid Intel quote', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ dstackAttestation: 'ff' }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({ failure: { code: 'quote.verification_failed' } });
  });

  test.each([
    ['ed25519', '00', 32],
    ['ecdsa', '00', 20],
    ['ed25519', 'zz', 0],
  ] as const)(
    'rejects malformed %s signer %s before quote verification',
    async (signingAlgo, signingAddress, expectedBytes) => {
      const intel = jest.fn(() => createModelQuote());
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({
            signer: { signingAlgo, signingAddress },
          }),
          clientBinding: { nonce },
          verifiers: { cpu: { intel } },
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'input.invalid',
          details: {
            field: 'attestation.signer.signingAddress',
            ...(expectedBytes
              ? { reason: 'wrong_length', expectedBytes, actualBytes: 1 }
              : { reason: 'invalid_hex' }),
          },
        },
      });
      expect(intel).not.toHaveBeenCalled();
    },
  );

  test('rejects a report whose echoed nonce is not the caller nonce', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nonce: '44'.repeat(32),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.nonce_mismatch',
        details: { source: 'attestationNonce' },
      },
    });
  });

  test('binds an Ed25519 key to the quote signer with a serialized event log', async () => {
    const address = 'a6'.repeat(32);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        signer: { signingAlgo: 'ed25519', signingAddress: address },
        signingPublicKey: address.toUpperCase(),
        eventLog: JSON.stringify(createModelAttestation().eventLog),
      }),
      clientBinding: { nonce },
      verifiers: { cpu: { intel: () => createModelQuoteForSigner(address) } },
    });
    expect(result.signer).toEqual({
      signingAlgo: 'ed25519',
      signingAddress: address,
    });
    expect(result.signingPublicKey).toBe(address);
  });

  test.each(['raw', 'uncompressed'])(
    'binds a %s ECDSA public key to the quote signer',
    async (format) => {
      const { publicKey } = new SigningKey(
        '0x0123456789012345678901234567890123456789012345678901234567890123',
      );
      const signingAddress = computeAddress(publicKey);
      const raw = publicKey.slice(4);
      const result = await verifyModelAttestation({
        attestation: createModelAttestation({
          signer: { signingAlgo: 'ecdsa', signingAddress },
          signingPublicKey:
            format === 'raw' ? raw.toUpperCase() : publicKey.slice(2),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: () => createModelQuoteForSigner(signingAddress) },
        },
      });
      expect(result.signingPublicKey).toBe(raw);
    },
  );

  test('rejects an ECDSA model public key for a different quote signer', async () => {
    const expectedSigner = new SigningKey(
      '0x0123456789012345678901234567890123456789012345678901234567890123',
    );
    const suppliedKey = new SigningKey(
      '0xabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd',
    );
    const signingAddress = computeAddress(expectedSigner.publicKey);

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          signer: { signingAlgo: 'ecdsa', signingAddress },
          signingPublicKey: suppliedKey.publicKey.slice(4),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: async () => createModelQuoteForSigner(signingAddress) },
        },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'binding.model_public_key_mismatch' },
    });
  });

  test.each(eventErrors)(
    'rejects $name before checking compose, model binding or GPU',
    async ({ log, code, reason, path }) => {
      const intel = jest.fn(() => createModelQuote());
      const nvidia = jest.fn();
      const deployment = jest.fn();
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({
            eventLog: log,
            appCompose: 'changed',
            reportedQuoteData: 'ff'.repeat(64),
            nvidiaPayload: JSON.stringify({ nonce }),
          }),
          clientBinding: { nonce },
          verifiers: { cpu: { intel }, gpu: { nvidia }, deployment },
        }),
      ).rejects.toMatchObject({
        failure: {
          code,
          details: {
            reason,
            ...(path && { path }),
            ...(reason === 'wrong_length' && {
              expectedBytes: 48,
              actualBytes: 1,
            }),
          },
        },
      });
      expect(intel).toHaveBeenCalledTimes(1);
      expect(nvidia).not.toHaveBeenCalled();
      expect(deployment).not.toHaveBeenCalled();
    },
  );

  test('rejects a model report whose padded signer does not match', async () => {
    const quote = createModelQuote({
      reportData: Buffer.concat([
        Buffer.alloc(32, 0x44),
        Buffer.from(nonce, 'hex'),
      ]),
    });

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: async () => quote } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.report_data_mismatch',
        details: { source: 'signerBinding' },
      },
    });
  });

  test('rejects debug-enabled TDX quotes before accepting measurements', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: async () => createModelQuote({ debugEnabled: true }) },
        },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'policy.debug_enabled' },
    });
  });

  test('normalizes an API failure from a custom quote verifier', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel: async () => {
              throw new ApiError({
                code: 'api.transport_failed',
                details: { resource: 'model_attestation', reason: 'request' },
                retryable: true,
              });
            },
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'quote.verification_failed',
        details: { reason: 'verifier_error' },
      },
    });
  });

  test('rejects a structurally malformed Intel quote without suggesting retry', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ intelQuote: '00' }),
        clientBinding: { nonce },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'quote.verification_failed',
        details: { reason: 'invalid_quote' },
      },
      retryable: false,
    });
  });

  test('accepts OutOfDate by default and supports an explicit TCB policy', async () => {
    const accepted = await verifyModelAttestation({
      attestation: createModelAttestation(),
      clientBinding: { nonce },
      verifiers: {
        cpu: {
          intel: async () => createModelQuote({ tcbStatus: 'OutOfDate' }),
        },
      },
    });

    expect(accepted.tcbStatus).toBe('OutOfDate');

    const policy: ModelAttestationPolicy = {
      acceptedTcbStatuses: ['UpToDate'],
    };
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        policy,
        verifiers: {
          cpu: {
            intel: async () => createModelQuote({ tcbStatus: 'OutOfDate' }),
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'policy.tcb_status_not_allowed',
        details: { actual: 'OutOfDate', accepted: ['UpToDate'] },
      },
    });
  });

  test.each([
    ['zz', 'invalid_hex'],
    ['00'.repeat(63), 'wrong_length'],
  ])(
    'rejects malformed reported quote data with %s',
    async (reportedQuoteData, reason) => {
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({ reportedQuoteData }),
          clientBinding: { nonce },
          verifiers: { cpu: { intel: tdxQuoteVerifier } },
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'binding.report_data_invalid',
          details: {
            source: 'reportedQuoteData',
            reason,
            expectedBytes: 64,
            ...(reason === 'wrong_length' && { actualBytes: 63 }),
          },
        },
      });
    },
  );

  test.each(['mrConfigId', 'rtMr3'] as const)(
    'rejects a truncated %s from a custom Intel verifier',
    async (field) => {
      const quote = createModelQuote();
      quote[field] = quote[field].subarray(0, 47);
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation(),
          clientBinding: { nonce },
          verifiers: { cpu: { intel: () => quote } },
        }),
      ).rejects.toMatchObject({
        failure: {
          code: 'quote.invalid_result',
          details: {
            path: `quote.${field}`,
            expected: '48 bytes',
            actual: '47 bytes',
          },
        },
      });
    },
  );

  test('rejects malformed Intel-verified report data', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          reportedQuoteData: '00'.repeat(64),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel: async () =>
              createModelQuote({ reportData: Buffer.alloc(63) }),
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.report_data_invalid',
        details: {
          source: 'quoteReportData',
          reason: 'wrong_length',
          expectedBytes: 64,
          actualBytes: 63,
        },
      },
    });
  });

  test('rejects a log without RTMR3 events even when the quoted register is zero', async () => {
    const event = { ...createRuntimeEvent('app-id', 'aa'), imr: 2 };
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ eventLog: [event] }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: () => createModelQuote({ rtMr3: Buffer.alloc(48) }) },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.rtmr3_mismatch',
        details: { reason: 'no_events' },
      },
    });
  });

  test('rejects an invalid runtime event even after system-ready', async () => {
    const eventLog = [
      createRuntimeEvent('system-ready'),
      { ...createRuntimeEvent('app-id', 'aa'), event_type: 0 },
    ];
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ eventLog }),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel: () => createModelQuote({ rtMr3: replayRtmr3(eventLog) }),
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.event_log_invalid',
        details: {
          reason: 'invalid_event_type',
          path: 'eventLog[1].event_type',
        },
      },
    });
  });

  test.each(['', 'aa'.repeat(32)])(
    'rejects a mismatched boot compose hash (%p)',
    async (hash) => {
      const eventLog = [
        createRuntimeEvent('compose-hash', hash),
        createRuntimeEvent('system-ready'),
      ];
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({ eventLog }),
          clientBinding: { nonce },
          verifiers: {
            cpu: {
              intel: () => createModelQuote({ rtMr3: replayRtmr3(eventLog) }),
            },
          },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'measurement.app_compose_mrconfigid_mismatch' },
      });
    },
  );

  test('rejects an unsupported MRCONFIGID version even with a matching digest', async () => {
    const quote = createModelQuote();
    quote.mrConfigId[0] = 2;
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: () => quote } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.mrconfigid_invalid',
        details: { reason: 'unsupported_version', version: 2 },
      },
    });
  });

  test('rejects app compose data that is not bound to MRCONFIGID', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          appCompose: '{"changed":true}',
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.app_compose_mrconfigid_mismatch',
      },
    });
  });

  test('rejects NVIDIA evidence with a different nonce', async () => {
    const getGpu = jest.fn(() => ({
      nvidia: createDefaultNvidiaGpuVerifier(),
    }));
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce: '55'.repeat(32) }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          get gpu() {
            return getGpu();
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.nonce_mismatch',
        details: { source: 'nvidiaPayload' },
      },
    });
    expect(getGpu).not.toHaveBeenCalled();
  });

  test('models GPU evidence as an explicit status', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        policy: { gpuEvidence: 'required' },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'policy.gpu_evidence_required' },
    });

    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        nvidiaPayload: JSON.stringify({ nonce }),
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: tdxQuoteVerifier },
        gpu: { nvidia: async () => undefined },
      },
    });
    expect(result.gpuEvidence).toBe('verified');
  });

  test('skips GPU verification if the CPU quote is rejected', async () => {
    const nvidia = jest.fn();
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel() {
              throw new Error('Quote rejected');
            },
          },
          gpu: { nvidia },
        },
      }),
    ).rejects.toMatchObject({ failure: { code: 'quote.verification_failed' } });
    expect(nvidia).not.toHaveBeenCalled();
  });

  test('normalizes NVIDIA verifier failures', async () => {
    const verify = (error: Error) =>
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: {
            nvidia: async () => {
              throw error;
            },
          },
        },
      });
    const cause = new Error('GPU evidence was rejected');
    await expect(verify(cause)).rejects.toMatchObject({
      cause,
      retryable: false,
      failure: {
        code: 'gpu.attestation_rejected',
        details: { source: 'custom_verifier' },
      },
    });
    const original = new VerificationError({
      code: 'gpu.jwks_request_failed',
      details: { reason: 'transport' },
      retryable: true,
    });
    await expect(verify(original)).rejects.toMatchObject({
      failure: original.failure,
      retryable: true,
    });
  });

  test('fetches NRAS evidence and JWKS concurrently before verifying the GPU', async () => {
    const nras = createDeferred<Response>();
    const jwks = createDeferred<Response>();
    const nvidiaPayload = JSON.stringify({ nonce });
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation((url) =>
        String(url).endsWith('/.well-known/jwks.json')
          ? jwks.promise
          : nras.promise,
      );
    const verifyGpu = createDefaultNvidiaGpuVerifier({
      jwksUrl: '/concurrent/.well-known/jwks.json',
    });
    const verification = verifyGpu(nvidiaPayload);

    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledWith('/concurrent/.well-known/jwks.json', {
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
      signal: expect.any(AbortSignal),
    });
    expect(fetch).toHaveBeenCalledWith(
      'https://nras.attestation.nvidia.com/v3/attest/gpu',
      expect.objectContaining({
        method: 'POST',
        body: nvidiaPayload,
        credentials: 'omit',
        redirect: 'error',
        signal: expect.any(AbortSignal),
      }),
    );
    jwks.resolve(new Response(JSON.stringify(NRAS_JWKS)));
    nras.resolve(
      new Response(JSON.stringify([['JWT', createNrasJwt(nrasClaims())]])),
    );
    await verification;
  });

  test.each(requestErrors)(
    'reports $method $status failures without retrying the other resource',
    async ({ method, status, noRetry, code, retryable, gets, posts }) => {
      jest.useFakeTimers();
      try {
        const payload = JSON.stringify({ nonce });
        const http = jest
          .spyOn(globalThis, 'fetch')
          .mockImplementation(async (_, init) => {
            const current = init?.method ?? 'GET';
            if (current !== method)
              return Response.json(
                current === 'GET' ? NRAS_JWKS : [['JWT', 'unused']],
              );
            if (status === null)
              throw Object.assign(new Error('connection reset'), {
                code: 'ECONNRESET',
              });
            return new Response(null, {
              status,
              headers: noRetry ? { 'x-should-retry': 'false' } : {},
            });
          });
        const verify = createDefaultNvidiaGpuVerifier();
        const details =
          status === null
            ? { reason: 'transport' }
            : { reason: 'http_status', status };
        const result = expect(verify(payload)).rejects.toMatchObject({
          failure: { code, details },
          retryable,
        });
        await jest.advanceTimersByTimeAsync(1500);
        await result;
        const sent = http.mock.calls.filter(
          ([, init]) => init?.method === 'POST',
        );
        expect(sent).toHaveLength(posts);
        for (const [, init] of sent) expect(init?.body).toBe(payload);
        expect(http).toHaveBeenCalledTimes(posts + gets);
      } finally {
        jest.useRealTimers();
      }
    },
  );

  test.each(['/jwks', '/nras'])(
    'retries only %s and preserves the original evidence',
    async (failedUrl) => {
      const payload = `{ "nonce": "${nonce}" }\n`;
      const token = createNrasJwt(nrasClaims());
      let attempts = 0;
      const http = jest
        .spyOn(globalThis, 'fetch')
        .mockImplementation(async (url) => {
          if (url === failedUrl && ++attempts < 3)
            return new Response(null, {
              status: 429,
              headers: { 'Retry-After': '0' },
            });
          return Response.json(url === '/jwks' ? NRAS_JWKS : [['JWT', token]]);
        });
      const verify = createDefaultNvidiaGpuVerifier({
        jwksUrl: '/jwks',
        nrasUrl: '/nras',
      });
      await verify(payload);
      expect(http).toHaveBeenCalledTimes(4);
      const posts = http.mock.calls.filter(([url]) => url === '/nras');
      expect(posts).toHaveLength(failedUrl === '/nras' ? 3 : 1);
      for (const [, init] of posts)
        expect(init).toMatchObject({ method: 'POST', body: payload });
    },
  );

  test.each([
    ['/jwks', 'invalid_jwks'],
    ['/nras', 'invalid_json'],
  ])('does not retry malformed JSON from %s', async (failedUrl, reason) => {
    const http = jest
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (url) => {
        if (url === failedUrl) return new Response('{');
        return Response.json(
          url === '/jwks' ? NRAS_JWKS : [['JWT', createNrasJwt(nrasClaims())]],
        );
      });
    const verify = createDefaultNvidiaGpuVerifier({
      jwksUrl: '/jwks',
      nrasUrl: '/nras',
    });
    await expect(verify(JSON.stringify({ nonce }))).rejects.toMatchObject({
      failure: { code: 'gpu.nras_response_invalid', details: { reason } },
    });
    expect(http).toHaveBeenCalledTimes(2);
  });

  test.each([
    {
      nrasUrl: '/api/proxy/nras/v3/attest/gpu',
      jwksUrl: undefined,
    },
    {
      nrasUrl: '/api/attestation/nvidia',
      jwksUrl: '/api/keys/.well-known/jwks.json',
    },
    {
      nrasUrl: '/api/attestation/nvidia?route=gpu%2Fv3',
      jwksUrl: '/api/keys/.well-known/jwks.json?route=keys',
    },
  ])(
    'verifies NVIDIA evidence at $nrasUrl with independent JWKS',
    async (params) => {
      mockNrasOverallResult(true);
      const nvidiaPayload = JSON.stringify({ nonce });
      const gpuEvidence = createDefaultNvidiaGpuVerifier(params);

      const result = await verifyModelAttestation({
        attestation: createModelAttestation({ nvidiaPayload }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: { nvidia: gpuEvidence },
        },
      });

      expect(result.gpuEvidence).toBe('verified');
      await gpuEvidence(nvidiaPayload);
      expect(globalThis.fetch).toHaveBeenCalledTimes(3);
      expect(globalThis.fetch).toHaveBeenNthCalledWith(3, params.nrasUrl, {
        method: 'POST',
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        headers: { 'content-type': 'application/json' },
        body: nvidiaPayload,
        signal: expect.any(AbortSignal),
      });
      expect(globalThis.fetch).toHaveBeenCalledWith(
        params.jwksUrl ??
          'https://nras.attestation.nvidia.com/.well-known/jwks.json',
        {
          credentials: 'omit',
          redirect: 'error',
          cache: 'no-store',
          signal: expect.any(AbortSignal),
        },
      );
    },
  );

  test.each(['nrasUrl', 'jwksUrl'])(
    'rejects a fragment in %s before either NVIDIA request',
    async (field) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockResolvedValue(new Response(null, { status: 400 }));
      for (const suffix of ['#section', '#', '?route=one#section']) {
        const verify = createDefaultNvidiaGpuVerifier({
          [field]: `https://proxy.example/nvidia${suffix}`,
        });
        await expect(verify(JSON.stringify({ nonce }))).rejects.toMatchObject({
          failure: {
            code: 'input.invalid',
            details: {
              field,
              reason: 'invalid_url',
              expected: 'a URL without a fragment',
            },
          },
        });
      }
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test.each(payloadErrors)(
    'rejects invalid NVIDIA payload $payload before contacting NRAS',
    async ({ payload, code, reason }) => {
      const fetch = jest
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Unexpected GPU network request'));
      const verify = createDefaultNvidiaGpuVerifier();
      const expected = { failure: { code, details: { reason } } };
      await expect(verify(payload)).rejects.toMatchObject(expected);
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({ nvidiaPayload: payload }),
          clientBinding: { nonce },
          verifiers: {
            cpu: { intel: tdxQuoteVerifier },
            gpu: { nvidia: verify },
          },
        }),
      ).rejects.toMatchObject(expected);
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  test('reports rejected NVIDIA evidence from NRAS', async () => {
    mockNrasOverallResult(false);

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.attestation_rejected',
        details: { source: 'nras' },
      },
    });
  });

  test('rejects an NRAS result whose overall verdict is not boolean', async () => {
    mockNrasOverallResult('PASS');

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.jwt_verification_failed',
        details: { reason: 'invalid_claims' },
      },
    });
  });

  test('preserves an invalid NRAS response from the default NVIDIA verifier', async () => {
    mockNrasJwtPayload(null);

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.jwt_verification_failed',
        details: { reason: 'invalid_claims' },
      },
    });
  });

  test.each([
    ['TOKEN', 'gpu.nras_response_invalid', 'invalid_schema'],
    ['JWT', 'gpu.jwt_verification_failed', 'invalid_claims'],
  ])('rejects malformed NRAS data labeled %s', async (label, code, reason) => {
    mockNrasResponse([[label, 'not-a-jwt']]);

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: { code, details: { reason } },
    });
    expect(globalThis.fetch).toHaveBeenCalledTimes(2);
  });

  test.each([
    ['expired', { exp: 1 }, 'expired'],
    ['not yet valid', { nbf: 4102444800 }, 'not_yet_valid'],
    ['issued in the future', { iat: 4102444800 }, 'not_yet_valid'],
    ['wrong issuer', { iss: 'https://untrusted.example' }, 'invalid_claims'],
    ['missing expiration', { exp: undefined }, 'invalid_claims'],
    ['missing not-before time', { nbf: undefined }, 'invalid_claims'],
    ['invalid not-before time', { nbf: [] }, 'invalid_claims'],
    ['missing signed nonce', { eat_nonce: undefined }, 'invalid_claims'],
    ['prefixed signed nonce', { eat_nonce: `0x${nonce}` }, 'invalid_claims'],
    ['wrong signed nonce', { eat_nonce: '44'.repeat(32) }, 'nonce_mismatch'],
  ])('rejects an NRAS token with %s', async (_, overrides, reason) => {
    mockNrasJwtPayload(nrasClaims(overrides));
    const gpuEvidence = createDefaultNvidiaGpuVerifier({
      nrasUrl: '/api/attestation/nvidia',
    });
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: { nvidia: gpuEvidence },
        },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'gpu.jwt_verification_failed', details: { reason } },
    });
  });

  test('only shares pending and verified JWKS within one NVIDIA verifier', async () => {
    mockNrasOverallResult(true);
    const payload = JSON.stringify({ nonce });
    const first = createDefaultNvidiaGpuVerifier();
    const second = createDefaultNvidiaGpuVerifier();
    await Promise.all([first(payload), first(payload), second(payload)]);
    await first(payload);
    await second(payload);
    const verify = () =>
      verifyModelAttestation({
        attestation: createModelAttestation({ nvidiaPayload: payload }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      });
    await Promise.all([verify(), verify()]);
    const calls = jest.mocked(globalThis.fetch).mock.calls;
    expect(calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(7);
    expect(
      calls.filter(([url]) => String(url).endsWith('/jwks.json')),
    ).toHaveLength(4);
  });

  test('refreshes JWKS only if it expires before the verdict arrives', async () => {
    const clock = jest.spyOn(performance, 'now').mockReturnValue(0);
    const nrasUrl = '/expiry/gpu';
    const jwksUrl = '/expiry/jwks.json';
    const verify = createDefaultNvidiaGpuVerifier({ nrasUrl, jwksUrl });
    const payload = JSON.stringify({ nonce });
    mockNrasOverallResult(true);
    await verify(payload);

    clock.mockReturnValue(29_900);
    await verify(payload);
    const pending = verify(payload);
    clock.mockReturnValue(31_500);
    await pending;

    expect(
      jest.mocked(globalThis.fetch).mock.calls.map(([url]) => url),
    ).toEqual([nrasUrl, jwksUrl, nrasUrl, nrasUrl, jwksUrl]);
  });

  test.each([
    { warm: false, rotate: true },
    { warm: false, rotate: false },
    { warm: true, rotate: true },
    { warm: true, rotate: false },
  ])(
    'refreshes JWKS once for a new kid without reposting (warm: $warm, rotated: $rotate)',
    async ({ warm, rotate }) => {
      const jwksUrl = `/rotation/${warm}/${rotate}/jwks.json`;
      const firstKeys = createDeferred<void>();
      const gpuEvidence = createDefaultNvidiaGpuVerifier({ jwksUrl });
      let gets = 0;
      let posts = 0;
      jest.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
        if (String(url) === jwksUrl) {
          gets++;
          if (gets === 1) firstKeys.resolve();
          const kid = rotate && gets > 1 ? 'rotated' : 'test-nras';
          return Response.json({ keys: [{ ...NRAS_JWKS.keys[0], kid }] });
        }
        posts++;
        await firstKeys.promise;
        const kid = warm && posts === 1 ? 'test-nras' : 'rotated';
        return Response.json([
          ['JWT', createNrasJwt(nrasClaims(), { alg: 'ES384', kid })],
        ]);
      });
      const payload = JSON.stringify({ nonce });
      if (warm) await gpuEvidence(payload);
      if (warm && rotate) {
        await Promise.all([gpuEvidence(payload), gpuEvidence(payload)]);
        expect(posts).toBe(3);
      } else if (rotate) {
        await gpuEvidence(payload);
        expect(posts).toBe(1);
      } else {
        await expect(gpuEvidence(payload)).rejects.toMatchObject({
          failure: {
            code: 'gpu.jwt_verification_failed',
            details: { reason: 'key_not_found' },
          },
        });
        expect(posts).toBe(warm ? 2 : 1);
      }
      expect(gets).toBe(2);
    },
  );

  test('rejects a modified NRAS token even when its verdict is true', async () => {
    const token = createNrasJwt(
      nrasClaims({ 'x-nvidia-overall-att-result': false }),
    );
    const [header, , signature] = token.split('.');
    const modifiedPayload = Buffer.from(JSON.stringify(nrasClaims())).toString(
      'base64url',
    );
    mockNrasResponse([['JWT', `${header}.${modifiedPayload}.${signature}`]]);
    const gpuEvidence = createDefaultNvidiaGpuVerifier({
      nrasUrl: '/api/attestation/nvidia',
    });
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: { nvidia: gpuEvidence },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.jwt_verification_failed',
        details: { reason: 'invalid_signature' },
      },
    });
    expect(globalThis.fetch).toHaveBeenCalledTimes(2);
  });

  test.each([
    [{ alg: 'none', kid: 'test-nras' }, 'unsupported_algorithm'],
    [{ alg: 'ES384', kid: 'unknown-key' }, 'key_not_found'],
  ])(
    'rejects an NRAS token with untrusted signing metadata %p',
    async (header, reason) => {
      mockNrasResponse([['JWT', createNrasJwt(nrasClaims(), header)]]);
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({
            nvidiaPayload: JSON.stringify({ nonce }),
          }),
          clientBinding: { nonce },
          verifiers: { cpu: { intel: tdxQuoteVerifier } },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'gpu.jwt_verification_failed', details: { reason } },
      });
    },
  );

  test('rejects model report data that contradicts the verified quote', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          reportedQuoteData: 'ff'.repeat(64),
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.report_data_mismatch',
        details: { source: 'reportedQuoteData' },
      },
    });
  });

  test('returns authenticated configuration for application checks', async () => {
    const composeHash = `0X${sha256(appCompose).toString('hex').toUpperCase()}`;
    const events = [
      createRuntimeEvent('os-image-hash', 'cafe'),
      createRuntimeEvent('compose-hash', composeHash),
      createRuntimeEvent('system-ready'),
      createRuntimeEvent('compose-hash', 'beef'),
    ];
    const quote = createModelQuote({ rtMr3: replayRtmr3(events) });
    // A runtime event may omit its stored digest. Its payload is still hashed.
    events[0].digest = '';
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({ eventLog: events }),
      clientBinding: { nonce },
      verifiers: { cpu: { intel: () => quote } },
    });
    expect(result.deployment).toEqual({
      appCompose,
      runtimeMeasurements: { osImageHash: 'cafe', composeHash },
    });
  });

  test('bare model verification rejects a deployment policy from client options', async () => {
    const policy: ModelVerificationPolicy = {
      acceptedTcbStatuses: ['UpToDate'],
      deployment: jest.fn(),
    };
    const intel = jest.fn(() => createModelQuote());
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        policy,
        verifiers: { cpu: { intel } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'policy.deployment', reason: 'unsupported_policy' },
      },
    });
    expect(intel).not.toHaveBeenCalled();
    expect(policy.deployment).not.toHaveBeenCalled();
  });
});

test('local GPU verification checks the signed verdict against the caller nonce without HTTP', async () => {
  const http = jest
    .spyOn(globalThis, 'fetch')
    .mockRejectedValue(new Error('unexpected HTTP'));
  try {
    const jwks = { keys: NRAS_JWKS.keys.map((key) => ({ ...key, kty: 'EC' })) };
    const requestPayload = JSON.stringify({ nonce, evidence: 'a' });
    const collateral = {
      kind: 'nvidia' as const,
      requestPayload,
      attestationJwt: createNrasJwt(nrasClaims()),
      trustedJwks: jwks,
    };
    const verify = localGpuVerifier(collateral);
    const pcs = { body: new Uint8Array(), headers: {} };
    const quote = jest
      .spyOn(intel, 'localQuoteVerifier')
      .mockReturnValue(async () => createModelQuote());
    try {
      const result = await verifyModelAttestation({
        attestation: createModelAttestation({ nvidiaPayload: requestPayload }),
        clientBinding: { nonce },
        collateral: {
          cpu: {
            kind: 'intel',
            collateral: {
              pckCrl: pcs,
              tcbInfo: pcs,
              qeIdentity: pcs,
              rootCaCrl: pcs.body,
            },
          },
          gpu: collateral,
        },
        policy: { gpuEvidence: 'required' },
      });
      expect(result.gpuEvidence).toBe('verified');
    } finally {
      quote.mockRestore();
    }
    await expect(
      verify(JSON.stringify({ nonce, evidence: 'b' })),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'collateral.gpu', reason: 'invalid_collateral' },
      },
    });
    const wrongNonce = JSON.stringify({ nonce: '00'.repeat(32) });
    await expect(
      localGpuVerifier({ ...collateral, requestPayload: wrongNonce })(
        wrongNonce,
      ),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.jwt_verification_failed',
        details: { reason: 'nonce_mismatch' },
      },
    });
    await expect(
      localGpuVerifier()(JSON.stringify({ nonce })),
    ).rejects.toMatchObject({
      failure: {
        code: 'input.invalid',
        details: { field: 'collateral.gpu', reason: 'invalid_collateral' },
      },
    });
    expect(http).not.toHaveBeenCalled();
  } finally {
    http.mockRestore();
  }
});

function mockNrasOverallResult(result: boolean | string): void {
  mockNrasJwtPayload(nrasClaims({ 'x-nvidia-overall-att-result': result }));
}

function nrasClaims(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://nras.attestation.nvidia.com',
    exp: now + 3600,
    nbf: now - 60,
    iat: now - 60,
    eat_nonce: nonce,
    'x-nvidia-overall-att-result': true,
    ...overrides,
  };
}

function mockNrasJwtPayload(payload: unknown): void {
  mockNrasResponse([['JWT', createNrasJwt(payload)]]);
}

function createNrasJwt(
  payload: unknown,
  protectedHeader = { alg: 'ES384', kid: 'test-nras' },
): string {
  const header = Buffer.from(JSON.stringify(protectedHeader)).toString(
    'base64url',
  );
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString(
    'base64url',
  );
  const signingInput = `${header}.${encodedPayload}`;
  const signature = sign('sha384', Buffer.from(signingInput), {
    key: NRAS_KEYS.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${signingInput}.${signature.toString('base64url')}`;
}

function mockNrasResponse(body: unknown): void {
  jest
    .spyOn(globalThis, 'fetch')
    .mockImplementation(
      async (_, init) =>
        new Response(
          JSON.stringify(init?.method === 'POST' ? body : NRAS_JWKS),
          { status: 200 },
        ),
    );
}
