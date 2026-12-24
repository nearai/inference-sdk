import * as intel from '../src/utils/intel';
import { localGpuVerifier } from '../src/utils/nvidia';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Buffer } from 'node:buffer';
import { generateKeyPairSync, sign } from 'node:crypto';
import { SigningKey, computeAddress } from 'ethers';
import {
  ApiError,
  createDefaultNvidiaGpuVerifier,
  modelAttestationFromDstack,
  verifyModelAttestation,
} from '../src';
import type { MeasuredDeployment, IntelCpuVerifier } from '../src';
import type { VerifiedTdxQuote } from '../src/types/verification';
import {
  appCompose,
  createDeferred,
  createModelAttestation,
  createModelQuote,
  nonce,
  sha256,
  createRuntimeEvent,
  replayRtmr3,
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
      deploymentProvenance: 'not_checked',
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

  test('supports serialized event logs for an Ed25519 model signer', async () => {
    const ed25519SigningAddress = '66'.repeat(32);
    const eventLog = createModelAttestation().eventLog;
    const quote = createModelQuote({
      reportData: Buffer.concat([
        Buffer.from(ed25519SigningAddress, 'hex'),
        Buffer.from(nonce, 'hex'),
      ]),
    });
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        signer: {
          signingAlgo: 'ed25519',
          signingAddress: ed25519SigningAddress,
        },
        eventLog: JSON.stringify(eventLog),
      }),
      clientBinding: { nonce },
      verifiers: { cpu: { intel: async () => quote } },
    });

    expect(result).toMatchObject({
      signer: { signingAlgo: 'ed25519', signingAddress: ed25519SigningAddress },
    });
  });

  test('binds an Ed25519 model public key to the quote signer', async () => {
    const ed25519SigningAddress = '66'.repeat(32);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        signer: {
          signingAlgo: 'ed25519',
          signingAddress: ed25519SigningAddress,
        },
        signingPublicKey: ed25519SigningAddress.toUpperCase(),
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: {
          intel: async () => createModelQuoteForSigner(ed25519SigningAddress),
        },
      },
    });

    expect(result.signingPublicKey).toBe(ed25519SigningAddress);
  });

  test('binds a raw ECDSA model public key to the quote signer', async () => {
    const signingKey = new SigningKey(
      '0x0123456789012345678901234567890123456789012345678901234567890123',
    );
    const signingPublicKey = signingKey.publicKey.slice(4);
    const signingAddress = computeAddress(signingKey.publicKey);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        signer: { signingAlgo: 'ecdsa', signingAddress },
        signingPublicKey: signingPublicKey.toUpperCase(),
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: async () => createModelQuoteForSigner(signingAddress) },
      },
    });

    expect(result.signingPublicKey).toBe(signingPublicKey);
  });

  test('accepts an uncompressed-prefix ECDSA model public key', async () => {
    const signingKey = new SigningKey(
      '0x0123456789012345678901234567890123456789012345678901234567890123',
    );
    const signingAddress = computeAddress(signingKey.publicKey);
    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        signer: { signingAlgo: 'ecdsa', signingAddress },
        signingPublicKey: signingKey.publicKey.slice(2),
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: async () => createModelQuoteForSigner(signingAddress) },
      },
    });

    expect(result.signingPublicKey).toBe(signingKey.publicKey.slice(4));
  });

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

  test('rejects an event log entry with a missing required field', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ eventLog: '[{}]' }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.event_log_invalid',
        details: { path: 'eventLog[0].digest', reason: 'invalid_type' },
      },
    });
  });

  test('rejects an invalid serialized event log', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ eventLog: '[' }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.event_log_invalid',
        details: { path: 'eventLog', reason: 'invalid_json' },
      },
    });
  });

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

    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        policy: { acceptedTcbStatuses: ['UpToDate'] },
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

  test('rejects malformed Intel-verified report data', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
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

  test.each([
    [{ event_type: 0 }, 'invalid_event_type'],
    [{ event_type: undefined }, 'invalid_event_type'],
    [{ event: 'a:b' }, 'invalid_event_name'],
  ] as const)(
    'rejects invalid runtime events %p',
    async (overrides, reason) => {
      const eventLog = [
        { ...createRuntimeEvent('system-ready'), ...overrides },
      ];
      await expect(
        verifyModelAttestation({
          attestation: createModelAttestation({ eventLog }),
          clientBinding: { nonce },
          verifiers: { cpu: { intel: tdxQuoteVerifier } },
        }),
      ).rejects.toMatchObject({
        failure: { code: 'measurement.event_log_invalid', details: { reason } },
      });
    },
  );

  test.each([
    { events: [], reason: 'no_events' },
    {
      events: [createRuntimeEvent('app-id', 'aa')],
      reason: 'missing_system_ready',
    },
  ])('requires system-ready in RTMR3 ($reason)', async ({ events, reason }) => {
    const eventLog = [
      ...events,
      { ...createRuntimeEvent('system-ready'), imr: 2 },
    ];
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ eventLog }),
        clientBinding: { nonce },
        verifiers: {
          cpu: {
            intel: () => createModelQuote({ rtMr3: replayRtmr3(events) }),
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.rtmr3_mismatch',
        details: { reason },
      },
    });
  });

  test('rejects an event log that cannot replay the quoted RTMR3', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          eventLog: [
            createRuntimeEvent('system-ready'),
            createRuntimeEvent('app-id', 'aa'),
          ],
        }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'measurement.rtmr3_mismatch',
        details: { reason: 'replay_mismatch' },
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

  test.each(['', 'aa'.repeat(32)])(
    'rejects a mismatched boot compose hash (%s)',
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

  test('rejects NVIDIA evidence with a different nonce', async () => {
    const gpuEvidence = jest.fn(createDefaultNvidiaGpuVerifier());
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce: '55'.repeat(32) }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: { nvidia: gpuEvidence },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'binding.nonce_mismatch',
        details: { source: 'nvidiaPayload' },
      },
    });
    expect(gpuEvidence).not.toHaveBeenCalled();
  });

  test('rejects NVIDIA evidence without a nonce', async () => {
    const fetch = jest
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Unexpected GPU network request'));
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({ nvidiaPayload: '{}' }),
        clientBinding: { nonce },
        verifiers: { cpu: { intel: tdxQuoteVerifier } },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.payload_invalid',
        details: { reason: 'nonce_missing' },
      },
    });
    expect(fetch).not.toHaveBeenCalled();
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

  test.each(['CPU', 'GPU'] as const)(
    'starts CPU and GPU verification together and requires both when %s finishes first',
    async (first) => {
      const cpu = createDeferred<VerifiedTdxQuote>();
      const gpu = createDeferred<void>();
      const deploymentChecked = createDeferred<void>();
      const tdxQuote = jest.fn(() => cpu.promise);
      const gpuEvidence = jest.fn(() => gpu.promise);
      const deployment = jest.fn(() => deploymentChecked.resolve());
      const verification = verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuote },
          deployment,
          gpu: { nvidia: gpuEvidence },
        },
      });

      expect(tdxQuote).toHaveBeenCalledTimes(1);
      expect(gpuEvidence).toHaveBeenCalledTimes(1);
      expect(deployment).not.toHaveBeenCalled();

      const rejection = expect(verification).rejects.toMatchObject({
        failure: {
          code:
            first === 'CPU'
              ? 'gpu.attestation_rejected'
              : 'quote.verification_failed',
        },
      });
      if (first === 'CPU') {
        cpu.resolve(createModelQuote());
        await deploymentChecked.promise;
        gpu.reject(new Error('GPU evidence rejected'));
      } else {
        gpu.resolve();
        await gpu.promise;
        cpu.reject(new Error('CPU evidence rejected'));
      }

      await rejection;
      expect(deployment).toHaveBeenCalledTimes(first === 'CPU' ? 1 : 0);
    },
  );

  test('normalizes NVIDIA verifier failures', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation({
          nvidiaPayload: JSON.stringify({ nonce }),
        }),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          gpu: {
            nvidia: async () => {
              throw new Error('GPU evidence was rejected');
            },
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: {
        code: 'gpu.attestation_rejected',
        details: { source: 'custom_verifier' },
      },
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
    const verification = verifyModelAttestation({
      attestation: createModelAttestation({
        nvidiaPayload,
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: tdxQuoteVerifier },
        gpu: {
          nvidia: createDefaultNvidiaGpuVerifier({
            jwksUrl: '/concurrent/.well-known/jwks.json',
          }),
        },
      },
    });

    expect(fetch).toHaveBeenCalledTimes(2);
    expect(fetch).toHaveBeenCalledWith('/concurrent/.well-known/jwks.json');
    expect(fetch).toHaveBeenCalledWith(
      'https://nras.attestation.nvidia.com/v3/attest/gpu',
      expect.objectContaining({ method: 'POST', body: nvidiaPayload }),
    );
    jwks.resolve(new Response(JSON.stringify(NRAS_JWKS)));
    nras.resolve(
      new Response(JSON.stringify([['JWT', createNrasJwt(nrasClaims())]])),
    );
    const result = await verification;
    expect(result.gpuEvidence).toBe('verified');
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
        headers: { 'content-type': 'application/json' },
        body: nvidiaPayload,
      });
      expect(globalThis.fetch).toHaveBeenCalledWith(
        params.jwksUrl ??
          'https://nras.attestation.nvidia.com/.well-known/jwks.json',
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

  test('rejects a malformed payload nonce before contacting NRAS', async () => {
    const fetch = jest.spyOn(globalThis, 'fetch');
    const verify = createDefaultNvidiaGpuVerifier();

    // A helper can be used independently, outside verifyModelAttestation.
    const payload = JSON.stringify({ nonce: 'not-a-nonce' });
    await expect(verify(payload)).rejects.toMatchObject({
      failure: { code: 'input.invalid' },
    });
    expect(fetch).not.toHaveBeenCalled();
  });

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

  test('rejects an NRAS response without a JWT envelope', async () => {
    mockNrasResponse([['TOKEN', 'not-a-jwt']]);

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
        code: 'gpu.nras_response_invalid',
        details: { reason: 'invalid_schema' },
      },
    });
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

  test('passes raw measured configuration to a deployment verifier', async () => {
    const osImageEvent = createRuntimeEvent('os-image-hash', 'cafe');
    const composeHash = sha256(appCompose).toString('hex').toUpperCase();
    const composeEvent = createRuntimeEvent('compose-hash', composeHash);
    const eventLog = [
      osImageEvent,
      composeEvent,
      createRuntimeEvent('system-ready'),
    ];
    const quote = createModelQuote({ rtMr3: replayRtmr3(eventLog) });
    const verifiedDeployments: MeasuredDeployment[] = [];

    async function verifyDeployment(
      deployment: MeasuredDeployment,
    ): Promise<void> {
      verifiedDeployments.push(deployment);
    }

    const result = await verifyModelAttestation({
      attestation: createModelAttestation({
        eventLog,
      }),
      clientBinding: { nonce },
      verifiers: {
        cpu: { intel: async () => quote },
        deployment: verifyDeployment,
      },
    });

    expect(verifiedDeployments).toEqual([
      {
        appCompose,
        runtimeMeasurements: {
          osImageHash: 'cafe',
          composeHash,
        },
      },
    ]);
    expect(result.deploymentProvenance).toBe('verified');
  });

  test('normalizes deployment verifier failures', async () => {
    await expect(
      verifyModelAttestation({
        attestation: createModelAttestation(),
        clientBinding: { nonce },
        verifiers: {
          cpu: { intel: tdxQuoteVerifier },
          deployment: async () => {
            throw new Error('verifier implementation detail');
          },
        },
      }),
    ).rejects.toMatchObject({
      failure: { code: 'provenance.verification_failed' },
    });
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
